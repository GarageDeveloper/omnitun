//! Portal authentication: password (+ FortiToken/OTP challenge) and SAML.
//! Both end with an `SVPNCOOKIE` session cookie in the client's jar.

use std::time::Duration;

use anyhow::{Context, bail};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use vpn_core::failure::kind_of;
use vpn_core::{FailureKind, FortiSslProfile, Prompt, PromptKind, SessionContext, failure};

use crate::http::{Client, Response, post_form, session_cookie};

const MAX_CHALLENGES: usize = 3;
const SAML_TIMEOUT: Duration = Duration::from_secs(300);
/// Per-connection limit for the browser callback request.
const SAML_READ_TIMEOUT: Duration = Duration::from_secs(5);

pub async fn password_login(
    client: &mut Client,
    profile: &FortiSslProfile,
    ctx: &SessionContext,
) -> anyhow::Result<()> {
    let username = match &profile.username {
        Some(u) => u.clone(),
        None => ask(ctx, "username", PromptKind::Text, format!("Username for {}", profile.host)).await?.to_string(),
    };
    let password =
        ask(ctx, "password", PromptKind::Secret, format!("Password for {username}@{}", profile.host)).await?;
    let realm = profile.realm.clone().unwrap_or_default();

    let resp = post_form(
        client,
        "/remote/logincheck",
        &[
            ("ajax", "1"),
            ("username", &username),
            ("realm", &realm),
            ("credential", &password),
            ("just_logged_in", "1"),
        ],
    )
    .await?;
    let mut reply = check_reply(client, &resp)?;

    for _ in 0..MAX_CHALLENGES {
        let fields = match reply {
            Reply::Success => return Ok(()),
            Reply::Challenge(fields) => fields,
            Reply::Form(form) => {
                let resp = form_round(client, ctx, &realm, &form).await?;
                reply = check_reply(client, &resp).map_err(otp_refused)?;
                continue;
            }
        };
        let token = field(&fields, "tokeninfo");
        let push = token == "ftm_push";
        let message = match field(&fields, "chal_msg") {
            "" if push => "FortiToken code (leave empty to approve the push notification)".to_owned(),
            "" => "FortiToken / one-time code".to_owned(),
            msg => msg.to_owned(),
        };
        // A FortiGate token (FortiToken, e-mail, SMS) is a 6-digit code; a
        // RADIUS challenge (no token info) may want a PIN and a code, or
        // letters, so it is sent as typed.
        let digits = if token.is_empty() { 0 } else { 6 };
        let prompt = Prompt { push, digits, ..Prompt::new("otp", PromptKind::Otp, message) };
        let code = ctx.prompter.ask(prompt).await?;

        let mut form = vec![("ajax", "1"), ("username", username.as_str()), ("realm", realm.as_str())];
        for key in ["reqid", "polid", "grp", "portal", "peer", "magic"] {
            form.push((key, field(&fields, key)));
        }
        if push && code.trim().is_empty() {
            form.push(("ftmpush", "1"));
        } else {
            form.push(("code", code.trim()));
            form.push(("code2", ""));
        }
        let resp = post_form(client, "/remote/logincheck", &form).await?;
        reply = check_reply(client, &resp).map_err(otp_refused)?;
    }
    match reply {
        Reply::Success => Ok(()),
        Reply::Challenge(_) | Reply::Form(_) => bail!("authentication failed: too many challenges"),
    }
}

/// Wrong credentials after a code was sent: the code was refused.
fn otp_refused(e: anyhow::Error) -> anyhow::Error {
    match kind_of(&e) {
        FailureKind::AuthFailed => failure(FailureKind::OtpRejected, "the code or push approval was refused"),
        _ => e,
    }
}

/// Answers a challenge sent as an HTML form (a RADIUS challenge: an OTP
/// server, FortiAuthenticator…): its hidden fields as they came, the code in
/// its password field, sent to the form's action on the gateway.
async fn form_round(
    client: &mut Client,
    ctx: &SessionContext,
    realm: &str,
    form: &HtmlForm,
) -> anyhow::Result<Response> {
    let secret = form.inputs.iter().find(|i| i.kind == "password").map(|i| i.name.as_str()).unwrap_or("credential");
    let message = if form.prompt.is_empty() { "One-time code".to_owned() } else { form.prompt.clone() };
    // A RADIUS challenge may want a PIN and a code, or letters: sent as typed.
    let code = ctx.prompter.ask(Prompt::new("otp", PromptKind::Otp, message)).await?;

    let mut fields: Vec<(&str, &str)> = Vec::new();
    for input in &form.inputs {
        match input.kind.as_str() {
            "hidden" if !input.name.is_empty() => fields.push((&input.name, &input.value)),
            "password" if input.name == secret => fields.push((secret, code.trim())),
            _ => {}
        }
    }
    // As openfortivpn: the realm, when the form does not carry it.
    if !realm.is_empty() && !form.inputs.iter().any(|i| i.name == "realm") {
        fields.push(("realm", realm));
    }
    post_form(client, &form.target(), &fields).await
}

pub async fn saml_login(
    client: &mut Client,
    profile: &FortiSslProfile,
    port: u16,
    ctx: &SessionContext,
) -> anyhow::Result<()> {
    // Listen before opening the browser so the redirect cannot be missed.
    let listener = TcpListener::bind(("127.0.0.1", port))
        .await
        .with_context(|| format!("cannot listen on 127.0.0.1:{port} for the SAML redirect"))?;
    let url = if profile.port == 443 {
        format!("https://{}/remote/saml/start?redirect=1", profile.host)
    } else {
        format!("https://{}:{}/remote/saml/start?redirect=1", profile.host, profile.port)
    };
    ctx.prompter.open_url(&url).await?;
    tracing::info!(session = ctx.name, "waiting for SAML login in the browser");

    let id = tokio::select! {
        id = wait_saml_redirect(&listener) => id?,
        _ = tokio::time::sleep(SAML_TIMEOUT) => return Err(failure(FailureKind::Timeout, "SAML login timed out")),
        _ = ctx.cancel.cancelled() => return Err(failure(FailureKind::Cancelled, "SAML login cancelled")),
    };
    let resp = client.get(&format!("/remote/saml/auth_id?id={}", crate::http::urlencode(&id))).await?;
    if session_cookie(client).is_none() {
        bail!("SAML login rejected by gateway (HTTP {}){}", resp.status, portal_error(&resp));
    }
    Ok(())
}

/// Accepts browser connections until one carries `?id=<saml session>`.
///
/// Each connection is served on its own task with a short read timeout so
/// an idle local connection cannot hold the login. Only a top-level
/// navigation to `GET /?id=` is accepted: an `<img>` or `fetch()` planted by
/// a web page announces another destination through `Sec-Fetch-Dest`.
async fn wait_saml_redirect(listener: &TcpListener) -> anyhow::Result<String> {
    let (found_tx, mut found_rx) = tokio::sync::mpsc::channel::<String>(1);
    // Connections served at once: a local flood cannot exhaust descriptors
    // and end the login.
    let slots = std::sync::Arc::new(tokio::sync::Semaphore::new(16));
    loop {
        let slot = tokio::select! {
            Some(id) = found_rx.recv() => return Ok(id),
            slot = slots.clone().acquire_owned() => slot?,
        };
        let sock = tokio::select! {
            Some(id) = found_rx.recv() => return Ok(id),
            accepted = listener.accept() => match accepted {
                Ok((sock, _)) => sock,
                // Out of descriptors, or a connection reset before it was
                // accepted: the browser's may still come.
                Err(e) => {
                    tracing::debug!("SAML listener: {e}");
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    continue;
                }
            },
        };
        let found_tx = found_tx.clone();
        tokio::spawn(async move {
            if let Ok(Some(id)) = tokio::time::timeout(SAML_READ_TIMEOUT, serve_saml_callback(sock)).await {
                let _ = found_tx.try_send(id);
            }
            drop(slot);
        });
    }
}

async fn serve_saml_callback(mut sock: tokio::net::TcpStream) -> Option<String> {
    let mut buf = vec![0u8; 8192];
    let mut len = 0;
    while len < buf.len() && !buf[..len].windows(4).any(|w| w == b"\r\n\r\n") {
        match sock.read(&mut buf[len..]).await {
            Ok(0) | Err(_) => break,
            Ok(n) => len += n,
        }
    }
    let request = String::from_utf8_lossy(&buf[..len]);
    let mut lines = request.lines();
    let mut start = lines.next().unwrap_or_default().split_whitespace();
    let (method, target) = (start.next().unwrap_or_default(), start.next().unwrap_or_default());
    let dest_ok = lines
        .filter_map(|l| l.split_once(':'))
        .find(|(name, _)| name.trim().eq_ignore_ascii_case("sec-fetch-dest"))
        .is_none_or(|(_, value)| value.trim().eq_ignore_ascii_case("document"));
    let id = (method == "GET" && target.starts_with("/?") && dest_ok).then(|| saml_id(target)).flatten();
    let (status, body) = match &id {
        Some(_) => (
            "200 OK",
            "<html><body><h3>VPN authentication complete.</h3><p>You can close this window.</p></body></html>",
        ),
        None => ("404 Not Found", "<html><body>Not found</body></html>"),
    };
    let reply = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = sock.write_all(reply.as_bytes()).await;
    let _ = sock.shutdown().await;
    id
}

fn saml_id(target: &str) -> Option<String> {
    let query = target.split_once('?')?.1;
    query
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .find(|(k, _)| *k == "id")
        .map(|(_, v)| v.to_owned())
        .filter(|v| !v.is_empty())
}

#[derive(Debug, PartialEq)]
enum Reply {
    Success,
    /// `ret=2,reqid=…,tokeninfo=…`: a FortiToken, e-mail or SMS code, or a
    /// RADIUS challenge the gateway words itself.
    Challenge(Vec<(String, String)>),
    /// HTTP 401 and an HTML form asking for a code: a RADIUS challenge as
    /// some gateways send it (as openfortivpn handles it).
    Form(HtmlForm),
}

fn check_reply(client: &Client, resp: &Response) -> anyhow::Result<Reply> {
    let text = resp.text();
    if text.contains("permission_denied")
        || text.contains("Permission denied")
        || text.contains("sslvpnerrmsgkey=sslvpn_login_permission_denied")
    {
        return Err(failure(
            FailureKind::PermissionDenied,
            "permission denied: this user is not allowed to use the SSL VPN",
        ));
    }
    if resp.status != 200 && resp.status != 401 {
        bail!("login failed: HTTP {}{}", resp.status, portal_error(resp));
    }
    if session_cookie(client).is_some() {
        return Ok(Reply::Success);
    }
    if resp.status == 401
        && let Some(form) = parse_form(&text).filter(HtmlForm::asks_for_code)
    {
        return Ok(Reply::Form(form));
    }
    let fields = parse_ret_fields(&text);
    match field(&fields, "ret") {
        "0" => Err(failure(
            FailureKind::AuthFailed,
            format!("authentication failed: wrong credentials{}", portal_error(resp)),
        )),
        "6" => bail!("authentication failed: unsupported challenge from gateway{}", reply_shape(resp)),
        _ if fields.iter().any(|(k, _)| k == "tokeninfo" || k == "reqid") => Ok(Reply::Challenge(fields)),
        "2" => Ok(Reply::Challenge(fields)),
        _ => bail!("login failed: no session cookie returned{}{}", portal_error(resp), reply_shape(resp)),
    }
}

/// Most names, keys and inputs listed in a reply's shape.
const SHAPE_ITEMS: usize = 20;

/// What a logincheck reply the client does not understand looks like, for
/// the error and so the diagnostic report: status, content type, then the
/// `key=value` names or the HTML form's inputs. Never a value: one may be a
/// session, a request id or the user's name. Only `ret` (a small number)
/// and the path of `redir` are kept.
fn reply_shape(resp: &Response) -> String {
    let text = resp.text();
    let mut parts = vec![format!("HTTP {}", resp.status)];
    if let Some(kind) = resp.header("content-type") {
        parts.push(safe_name(kind.split(';').next().unwrap_or_default()));
    }
    let lower = text.to_ascii_lowercase();
    if text.trim().is_empty() {
        parts.push("empty body".into());
    } else if let Some(form) = html_form(&text) {
        parts.push(form);
    } else if lower.contains("<html") || lower.contains("<!doctype") {
        parts.push(format!("HTML page without a form, {} bytes", resp.body.len()));
    } else {
        // Split on every separator a gateway might use, not only the comma
        // the client expects: which ones appear is part of the answer.
        let fields: Vec<(String, String)> = text
            .trim()
            .split([',', '&', '\n'])
            .filter_map(|kv| kv.split_once('='))
            .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
            .collect();
        if fields.is_empty() {
            parts.push(format!("{} bytes, no key=value", resp.body.len()));
        } else {
            let keys: Vec<String> = fields.iter().take(SHAPE_ITEMS).map(|(k, _)| safe_name(k)).collect();
            parts.push(format!("keys {}", keys.join(",")));
            let seps: String = [',', '&', '\n'].into_iter().filter(|c| text.trim().contains(*c)).collect();
            if !seps.is_empty() {
                parts.push(format!("separators {}", seps.replace('\n', "\\n")));
            }
            let ret = field(&fields, "ret");
            if !ret.is_empty() && ret.len() <= 3 && ret.bytes().all(|b| b.is_ascii_digit()) {
                parts.push(format!("ret={ret}"));
            }
            let redir = field(&fields, "redir");
            if !redir.is_empty() {
                parts.push(format!("redir={}", safe_name(url_path(redir))));
            }
        }
    }
    format!(" [{}]", parts.join("; "))
}

/// The first `<form>` of an HTML reply, described by names only.
fn html_form(text: &str) -> Option<String> {
    let form = parse_form(text)?;
    let inputs: Vec<String> = form
        .inputs
        .iter()
        .take(SHAPE_ITEMS)
        .map(|i| format!("{}({})", safe_name(if i.name.is_empty() { "?" } else { &i.name }), safe_name(&i.kind)))
        .collect();
    Some(format!(
        "HTML form action={} inputs {}",
        safe_name(url_path(&form.action)),
        if inputs.is_empty() { "none".to_owned() } else { inputs.join(",") }
    ))
}

/// Most inputs read from a form: a challenge has a handful.
const FORM_INPUTS: usize = 64;

#[derive(Debug, PartialEq)]
struct HtmlForm {
    /// As written in the page, possibly absolute or relative.
    action: String,
    inputs: Vec<Input>,
    /// The page's text before the password field, as the question to ask.
    prompt: String,
}

#[derive(Debug, PartialEq)]
struct Input {
    name: String,
    /// In lower case; `text` when the tag says nothing.
    kind: String,
    value: String,
}

impl HtmlForm {
    /// A form that asks for a code: a password field, and nothing to type
    /// the user's name into, which a login page would have.
    fn asks_for_code(&self) -> bool {
        self.inputs.iter().any(|i| i.kind == "password" && !i.name.is_empty())
            && !self.inputs.iter().any(|i| matches!(i.kind.as_str(), "text" | "email"))
    }

    /// Where to send the answer, on the gateway: the action's path only (an
    /// absolute action cannot send the code elsewhere), `/remote/logincheck`
    /// when there is none.
    fn target(&self) -> String {
        match url_path(self.action.trim()) {
            "" => "/remote/logincheck".to_owned(),
            p if p.starts_with('/') => p.to_owned(),
            p => format!("/remote/{p}"),
        }
    }
}

/// The first `<form>` of an HTML page: its action, its inputs with their
/// values, and the text before its password field.
fn parse_form(text: &str) -> Option<HtmlForm> {
    // ASCII lower case keeps the offsets of `text`.
    let lower = text.to_ascii_lowercase();
    let start = lower.find("<form")?;
    let end = lower[start..].find("</form").map_or(text.len(), |e| start + e);
    let tag_end = lower[start..end].find('>').map_or(end, |e| start + e);
    let action = attribute(&text[start..tag_end], &lower[start..tag_end], "action").unwrap_or_default();
    let mut form = HtmlForm { action: html_unescape(action), inputs: Vec::new(), prompt: String::new() };
    let mut at = tag_end;
    while let Some(i) = lower[at..end].find("<input") {
        let open = at + i;
        let close = lower[open..end].find('>').map_or(end, |e| open + e);
        let (tag, tag_lower) = (&text[open..close], &lower[open..close]);
        let kind = attribute(tag, tag_lower, "type").unwrap_or("text").to_ascii_lowercase();
        if kind == "password" && form.prompt.is_empty() {
            form.prompt = visible_text(&text[tag_end..open]);
        }
        form.inputs.push(Input {
            name: html_unescape(attribute(tag, tag_lower, "name").unwrap_or_default()),
            kind,
            value: html_unescape(attribute(tag, tag_lower, "value").unwrap_or_default()),
        });
        at = close;
        if form.inputs.len() == FORM_INPUTS {
            break;
        }
    }
    Some(form)
}

/// Longest question taken from a page.
const PROMPT_CHARS: usize = 200;

/// The text of an HTML fragment as a browser shows it, on one line, with no
/// control character: the last words before a field are its question.
fn visible_text(html: &str) -> String {
    let mut out = String::new();
    let mut in_tag = false;
    for c in html.chars() {
        match c {
            '<' => in_tag = true,
            '>' => {
                in_tag = false;
                out.push(' ');
            }
            _ if !in_tag => out.push(if c.is_control() { ' ' } else { c }),
            _ => {}
        }
    }
    let text = html_unescape(&out).split_whitespace().collect::<Vec<_>>().join(" ");
    let skip = text.chars().count().saturating_sub(PROMPT_CHARS);
    text.chars().skip(skip).collect::<String>().trim().to_owned()
}

/// The few entities a gateway's page may use in values and text.
fn html_unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&#x27;", "'")
        .replace("&nbsp;", " ")
        .replace("&amp;", "&")
}

/// The path of a URL, without its query: an absolute URL names the
/// gateway, a query may carry a token.
fn url_path(url: &str) -> &str {
    let url = url.split(['?', '#']).next().unwrap_or_default();
    match url.split_once("://") {
        Some((_, rest)) => rest.find('/').map_or("/", |i| &rest[i..]),
        None => url,
    }
}

/// Value of the attribute `name` in an HTML tag, quoted or not.
fn attribute<'a>(tag: &'a str, tag_lower: &str, name: &str) -> Option<&'a str> {
    let mut from = 0;
    while let Some(i) = tag_lower[from..].find(name) {
        let pos = from + i;
        from = pos + name.len();
        // A whole attribute name: not `data-name=` nor `typename=`.
        if tag_lower[..pos].chars().next_back().is_some_and(|c| !c.is_ascii_whitespace()) {
            continue;
        }
        let Some(rest) = tag[from..].trim_start().strip_prefix('=') else { continue };
        let rest = rest.trim_start();
        return Some(match rest.chars().next() {
            Some(q @ ('"' | '\'')) => rest[1..].split(q).next().unwrap_or_default(),
            _ => rest.split(|c: char| c.is_ascii_whitespace()).next().unwrap_or_default(),
        });
    }
    None
}

/// A name or a path as the gateway sent it, reduced to harmless characters
/// and a short length.
fn safe_name(s: &str) -> String {
    let clean: String = s
        .trim()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || "_-./".contains(c) { c } else { '?' })
        .take(40)
        .collect();
    if clean.is_empty() { "-".to_owned() } else { clean }
}

/// Parses the `ret=1,redir=...,reqid=...` body returned by logincheck. Some
/// gateways separate with `&` or line breaks: as openfortivpn, all are.
fn parse_ret_fields(text: &str) -> Vec<(String, String)> {
    text.trim()
        .split([',', '&', '\r', '\n'])
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
        .collect()
}

fn field<'a>(fields: &'a [(String, String)], key: &str) -> &'a str {
    fields.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str()).unwrap_or_default()
}

/// Extracts the `<!--sslvpnerrmsg=...-->` hint the portal embeds in pages.
fn portal_error(resp: &Response) -> String {
    let text = resp.text();
    let Some(start) = text.find("sslvpnerrmsg=") else {
        return String::new();
    };
    let rest = &text[start + "sslvpnerrmsg=".len()..];
    let msg = rest.split("-->").next().unwrap_or_default().trim();
    if msg.is_empty() { String::new() } else { format!(" ({msg})") }
}

async fn ask(
    ctx: &SessionContext,
    key: &str,
    kind: PromptKind,
    message: String,
) -> anyhow::Result<zeroize::Zeroizing<String>> {
    ctx.prompter.ask(Prompt::new(key, kind, message)).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_token_challenge() {
        let f = parse_ret_fields(
            "ret=2,reqid=12,polid=1-1-3,grp=vpn,portal=full,magic=1-4c,tokeninfo=,chal_msg=Please enter code\n",
        );
        assert_eq!(field(&f, "ret"), "2");
        assert_eq!(field(&f, "polid"), "1-1-3");
        assert_eq!(field(&f, "chal_msg"), "Please enter code");
        assert_eq!(field(&f, "missing"), "");
    }

    #[test]
    fn extracts_saml_id() {
        assert_eq!(saml_id("/?id=abc123").as_deref(), Some("abc123"));
        assert_eq!(saml_id("/favicon.ico"), None);
        assert_eq!(saml_id("/?x=1&id=zz").as_deref(), Some("zz"));
    }

    fn client() -> Client {
        let profile = FortiSslProfile {
            host: "gw.example".into(),
            port: 443,
            realm: None,
            username: None,
            auth: Default::default(),
            trusted_cert: vec![],
            ca_file: None,
            client_cert: None,
            client_key: None,
            ca_pem: None,
            client_cert_pem: None,
            client_key_pem: None,
            client_certificate: None,
            client_chain_pem: None,
            keychain_ca_pem: None,
        };
        let endpoint =
            vpn_tls::Endpoint::new(&crate::tls::settings(&profile).unwrap(), "192.0.2.1:443".parse().unwrap(), None)
                .unwrap();
        Client::new(endpoint, &profile.host, profile.port, "test")
    }

    #[test]
    fn logincheck_replies() {
        let c = client();
        let resp = |status: u16, body: &str| Response {
            reason: String::new(),
            status,
            headers: vec![],
            body: body.as_bytes().to_vec().into(),
            keep_alive: false,
        };
        let err = |status, body| format!("{:#}", check_reply(&c, &resp(status, body)).unwrap_err());
        assert!(err(401, "ret=0,redir=/remote/login").contains("wrong credentials"));
        assert!(err(200, "ret=6").contains("unsupported challenge"));
        assert!(err(500, "oops<!--sslvpnerrmsg=Internal-->").contains("HTTP 500 (Internal)"));
        assert!(err(200, "ret=1,redir=/remote/index").contains("no session cookie"));
        assert!(err(200, "/remote/login?err=sslvpn_login_permission_denied").contains("permission denied"));
        assert!(matches!(check_reply(&c, &resp(200, "ret=2,reqid=1")), Ok(Reply::Challenge(_))));
        assert!(matches!(check_reply(&c, &resp(200, "tokeninfo=ftm_push")), Ok(Reply::Challenge(_))));
        let mut c = client();
        c.set_cookie("SVPNCOOKIE", "x");
        assert_eq!(check_reply(&c, &resp(200, "")).unwrap(), Reply::Success);
    }

    /// Random portal answers and browser callbacks: errors are fine, panics
    /// are not.
    #[tokio::test]
    async fn fuzz_portal_and_saml_callback() {
        use rand::rngs::StdRng;
        use rand::{Rng, SeedableRng};
        let mut rng = StdRng::seed_from_u64(0x5341_4d4c);
        let alphabet = b"ret=0126,&reqid=tokeninfo:chal_msg<!--sslvpnerrmsg=-->?id/ \r\n\xc3\xa9";
        let random_text = |rng: &mut StdRng, max: usize| -> String {
            let len = rng.random_range(0..=max);
            let bytes: Vec<u8> = (0..len)
                .map(
                    |_| if rng.random_bool(0.8) { alphabet[rng.random_range(0..alphabet.len())] } else { rng.random() },
                )
                .collect();
            String::from_utf8_lossy(&bytes).into_owned()
        };
        let c = client();
        for _ in 0..3000 {
            let text = random_text(&mut rng, 80);
            let _ = parse_ret_fields(&text);
            let _ = saml_id(&text);
            let resp = Response {
                reason: String::new(),
                status: rng.random_range(0..600),
                headers: vec![],
                body: text.into_bytes().into(),
                keep_alive: false,
            };
            let _ = portal_error(&resp);
            let _ = check_reply(&c, &resp);
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        for i in 0..100 {
            let request = match i % 3 {
                0 => random_text(&mut rng, 200).into_bytes(),
                1 => format!("GET /?{} HTTP/1.1\r\n{}\r\n\r\n", random_text(&mut rng, 30), random_text(&mut rng, 60))
                    .into_bytes(),
                _ => (0..rng.random_range(0..9000)).map(|_| rng.random()).collect(),
            };
            let client = tokio::spawn(async move {
                let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
                let _ = s.write_all(&request).await;
                let _ = s.shutdown().await;
                let mut out = Vec::new();
                let _ = s.read_to_end(&mut out).await;
            });
            let (sock, _) = listener.accept().await.unwrap();
            let _ = tokio::time::timeout(SAML_READ_TIMEOUT, serve_saml_callback(sock)).await;
            client.await.unwrap();
        }
    }

    /// Unknown replies are described by their names only, never a value.
    #[test]
    fn unknown_reply_shapes() {
        let c = client();
        let resp = |status: u16, kind: &str, body: &str| Response {
            reason: String::new(),
            status,
            headers: vec![("Content-Type".into(), kind.to_owned().into())],
            body: body.as_bytes().to_vec().into(),
            keep_alive: false,
        };
        let err = |r: Response| format!("{:#}", check_reply(&c, &r).unwrap_err());

        let form = r#"<html><body><FORM name="f" ACTION="https://gw.example/remote/logincheck?q=SECRET" method=post>
            <b>Answer: </b><input type="password" name="credential" value="">
            <INPUT TYPE=hidden NAME=magic VALUE="SECRET-MAGIC"><input type='text' name='username' value='SECRET-USER'/>
            </form></body></html>"#;
        // A login page (a name to type), not a code to give: not a challenge.
        let e = err(resp(401, "text/html; charset=utf-8", form));
        assert!(
            e.contains(
                "no session cookie returned [HTTP 401; text/html; HTML form action=/remote/logincheck \
                 inputs credential(password),magic(hidden),username(text)]"
            ),
            "{e}"
        );
        assert!(!e.contains("SECRET") && !e.contains("gw.example"), "{e}");

        let e = err(resp(200, "text/plain", "ret=1&lang=SECRET&chal_msg=Code"));
        assert!(
            e.contains("[HTTP 200; text/plain; keys ret,lang,chal_msg; separators &; ret=1]") && !e.contains("SECRET"),
            "{e}"
        );

        let e = err(resp(200, "text/plain", "ret=1,redir=/remote/hostcheck_install?token=SECRET\n"));
        assert!(
            e.contains("[HTTP 200; text/plain; keys ret,redir; separators ,; ret=1; redir=/remote/hostcheck_install]"),
            "{e}"
        );
        assert!(!e.contains("SECRET"), "{e}");

        let e = err(resp(200, "text/html", "<!DOCTYPE html><html><p>SECRET</p></html>"));
        assert!(e.contains("HTML page without a form") && !e.contains("SECRET"), "{e}");
        assert!(err(resp(200, "text/plain", "  ")).contains("empty body"));
        let e = err(resp(200, "text/plain", "ret=6"));
        assert!(e.contains("unsupported challenge from gateway [HTTP 200; text/plain; keys ret; ret=6]"), "{e}");
    }

    /// A RADIUS challenge sent as an HTTP 401 HTML form, as openfortivpn
    /// answers it.
    #[test]
    fn form_challenge() {
        let c = client();
        let page = r#"<html><body><FORM name="f" ACTION="https://gw.example/remote/logincheck?x=1" method="post">
            <p>Please enter the code<br>sent to your phone &amp; press OK:</p>
            <input type="password" name="credential" value="">
            <INPUT TYPE=HIDDEN NAME=magic VALUE="1-4c&amp;z"><input type='hidden' name='username' value='bob'>
            <input type="submit" value="OK"></form></body></html>"#;
        let resp = |status: u16, body: &str| Response {
            reason: String::new(),
            status,
            headers: vec![("Content-Type".into(), "text/html".to_owned().into())],
            body: body.as_bytes().to_vec().into(),
            keep_alive: false,
        };
        let Ok(Reply::Form(form)) = check_reply(&c, &resp(401, page)) else { panic!("not a form challenge") };
        assert_eq!(form.target(), "/remote/logincheck", "the gateway's path, never another host");
        assert_eq!(form.prompt, "Please enter the code sent to your phone & press OK:");
        let inputs: Vec<(&str, &str, &str)> =
            form.inputs.iter().map(|i| (i.name.as_str(), i.kind.as_str(), i.value.as_str())).collect();
        assert_eq!(
            inputs,
            [
                ("credential", "password", ""),
                ("magic", "hidden", "1-4c&z"),
                ("username", "hidden", "bob"),
                ("", "submit", "OK")
            ]
        );
        assert!(form.asks_for_code());

        // Only an HTTP 401 page is a challenge.
        assert!(check_reply(&c, &resp(200, page)).is_err());
        // Where the answer goes.
        let target = |action: &str| HtmlForm { action: action.into(), inputs: vec![], prompt: String::new() }.target();
        assert_eq!(target(""), "/remote/logincheck");
        assert_eq!(target("logincheck"), "/remote/logincheck");
        assert_eq!(target("/remote/logincheck?a=b"), "/remote/logincheck");
        assert_eq!(target("https://elsewhere.example"), "/");
    }

    /// Fields separated by `&` or line breaks are read like commas.
    #[test]
    fn token_challenge_with_other_separators() {
        let c = client();
        for body in [
            "ret=2&reqid=12&polid=1-1-3&grp=vpn&magic=1-4c&tokeninfo=ftm_push&chal_msg=Enter code",
            "ret=2\nreqid=12\npolid=1-1-3\ngrp=vpn\nmagic=1-4c\ntokeninfo=ftm_push\nchal_msg=Enter code\n",
        ] {
            let resp = Response {
                reason: String::new(),
                status: 200,
                headers: vec![],
                body: body.as_bytes().to_vec().into(),
                keep_alive: false,
            };
            let Ok(Reply::Challenge(f)) = check_reply(&c, &resp) else { panic!("not a challenge: {body:?}") };
            let got: Vec<&str> =
                ["ret", "reqid", "polid", "magic", "tokeninfo", "chal_msg"].map(|k| field(&f, k)).into();
            assert_eq!(got, ["2", "12", "1-1-3", "1-4c", "ftm_push", "Enter code"], "{body:?}");
        }
    }

    #[test]
    fn portal_error_hint() {
        let resp = Response {
            reason: String::new(),
            status: 200,
            headers: vec![],
            body: b"<html><!--sslvpnerrmsg=Account locked--></html>".to_vec().into(),
            keep_alive: false,
        };
        assert_eq!(portal_error(&resp), " (Account locked)");
    }
}
