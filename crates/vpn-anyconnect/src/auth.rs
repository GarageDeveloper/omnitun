//! The login: the gateway sends forms (user name, group, password, code)
//! until it is satisfied, then a session cookie. Which fields come, and in
//! how many forms, is up to the gateway: ocserv asks one thing at a time,
//! an ASA several.

use anyhow::{Context, bail};
use vpn_core::prompt::{LoginPage, SSO_TOKEN};
use vpn_core::{AnyConnectProfile, DomainRules, FailureKind, Prompt, PromptKind, SessionContext, failure};
use vpn_tls::http::{Client, Response};
use zeroize::Zeroizing;

use crate::clean;
use crate::strap::Strap;
use crate::xml::{self, Choice, Field, Form, Reply};

/// Forms answered at most: user name, group, password, code and some.
const MAX_ROUNDS: usize = 12;
const MAX_REDIRECTS: usize = 3;
const SESSION_COOKIE: &str = "webvpn";

/// What the last form answered held: what a refusal is about.
#[derive(Clone, Copy, PartialEq)]
enum Sent {
    Nothing,
    Password,
    Code,
    Token,
}

struct Login<'a> {
    profile: &'a AnyConnectProfile,
    ctx: &'a SessionContext,
    username: Option<String>,
    password_given: bool,
    sent: Sent,
    /// The group the login was started again for.
    group: Option<String>,
}

enum Next {
    Answer {
        path: String,
        body: Zeroizing<String>,
    },
    /// The gateway selects a group on the first message.
    Restart,
}

/// Logs in; the session cookie the tunnel is opened with.
pub async fn login(
    client: &mut Client,
    profile: &AnyConnectProfile,
    strap: Option<&Strap>,
    ctx: &SessionContext,
) -> anyhow::Result<(Zeroizing<String>, DomainRules)> {
    let start = format!("/{}", profile.user_group.as_deref().unwrap_or_default());
    let address = format!("https://{}{start}", client.host_header());
    let mut login = Login {
        profile,
        ctx,
        username: profile.username.clone(),
        password_given: false,
        sent: Sent::Nothing,
        group: None,
    };
    let key = strap.map(Strap::announcement).unwrap_or_default();
    let mut path = start.clone();
    let mut body = xml::init(&address, None);
    let mut redirects = 0;
    let mut certificate_asked = false;

    for _ in 0..MAX_ROUNDS {
        let response = post(client, &path, &key, body).await.with_context(|| {
            // In TLS 1.3 the gateway refuses it after the handshake.
            if login.sent == Sent::Nothing && has_certificate(profile) {
                "login failed (does the gateway accept the client certificate?)"
            } else {
                "login failed"
            }
        })?;
        if matches!(response.status, 301 | 302 | 303 | 307 | 308) && login.sent == Sent::Nothing {
            redirects += 1;
            if redirects > MAX_REDIRECTS {
                bail!("the gateway redirects in circles");
            }
            path = redirect(response.header("location").unwrap_or_default(), client.host_header(), profile)?;
            body = xml::init(&address, login.group.as_deref());
            continue;
        }
        let reply = login.check(&response)?;
        if reply.complete || reply.auth_id == "success" {
            let cookie = reply.session_token.as_ref().map(|t| t.as_str()).or(client.cookie(SESSION_COOKIE));
            if let Some(cookie) = cookie.filter(|c| valid_cookie(c)) {
                return Ok((Zeroizing::new(cookie.to_owned()), reply.domain_rules));
            }
            // A Meraki MX ends the login this way when it refuses it.
            if let Some(error) = &reply.error {
                return Err(login.refused(error));
            }
            bail!("logged in, but got no session cookie");
        }
        if reply.wants_certificate {
            // Asked in the TLS handshake of the next connection.
            if certificate_asked || !has_certificate(profile) {
                return Err(failure(FailureKind::PermissionDenied, "the gateway requires a client certificate"));
            }
            certificate_asked = true;
            body = xml::init(&address, login.group.as_deref());
            continue;
        }
        match login.answer(&reply, &path).await? {
            Next::Answer { path: next, body: answer } => (path, body) = (next, answer),
            Next::Restart => (path, body) = (start.clone(), xml::init(&address, login.group.as_deref())),
        }
    }
    bail!("authentication failed: the gateway asks too many questions");
}

/// The length of the body, hence of the password, is hidden in a multiple
/// of 64.
async fn post(client: &mut Client, path: &str, key: &str, body: Zeroizing<String>) -> anyhow::Result<Response> {
    let headers = format!(
        "X-Transcend-Version: 1\r\nX-Aggregate-Auth: 1\r\nX-Pad: {}\r\n{key}Content-Type: application/xml; charset=utf-8\r\n",
        "0".repeat(64 - body.len() % 64)
    );
    client.post(path, &headers, body).await
}

impl Login<'_> {
    /// The gateway's message, unless it refuses what was sent.
    fn check(&self, response: &Response) -> anyhow::Result<Reply> {
        let status = response.status;
        if status == 401 || status == 403 {
            return Err(self.refused(&response.reason));
        }
        if status == 404 && self.sent == Sent::Nothing {
            let group = self.profile.user_group.as_deref();
            let group =
                group.map(|g| format!("does not know the group in the address (\"{g}\"), or ")).unwrap_or_default();
            bail!(
                "login failed: HTTP 404 Not Found. Maybe the gateway {group}does not accept the client name \"{}\"; \
                 it can be changed in the VPN's advanced options",
                crate::client_name(self.profile)
            );
        }
        if status != 200 {
            bail!("login failed: HTTP {status} {}", clean(&response.reason));
        }
        let reply = xml::parse(&response.text())
            .context("the server does not answer as an AnyConnect gateway (no XML login)")?;
        // Before the forms: they would ask for a password in vain.
        if reply.host_scan {
            bail!("the gateway wants to scan this computer first (Cisco host scan / posture), which is not supported");
        }
        // The password's form again, with "Login failed." before its text.
        let message = &reply.message;
        let failed = message.get(..12).is_some_and(|m| m.eq_ignore_ascii_case("login failed"));
        if let Some(error) = reply.error.as_deref().or(failed.then_some(message.as_str()))
            && !reply.complete
        {
            return Err(self.refused(error));
        }
        Ok(reply)
    }

    fn refused(&self, reason: &str) -> anyhow::Error {
        let reason = clean(reason);
        let detail = if reason.is_empty() { String::new() } else { format!(" ({reason})") };
        match self.sent {
            Sent::Password => {
                failure(FailureKind::AuthFailed, format!("authentication failed: wrong credentials{detail}"))
            }
            Sent::Code => failure(FailureKind::OtpRejected, format!("the code was refused{detail}")),
            Sent::Token => failure(FailureKind::AuthFailed, format!("the login in the web page was refused{detail}")),
            Sent::Nothing if reason.to_ascii_lowercase().contains("certificate") => {
                failure(FailureKind::PermissionDenied, format!("the gateway requires a client certificate{detail}"))
            }
            Sent::Nothing => failure(FailureKind::PermissionDenied, format!("the gateway refused the login{detail}")),
        }
    }

    async fn answer(&mut self, reply: &Reply, path: &str) -> anyhow::Result<Next> {
        let form = reply.form.as_ref().with_context(|| match clean(&reply.message) {
            message if message.is_empty() => "the gateway sent no login form".to_owned(),
            message => format!("the gateway sent no login form: {message}"),
        })?;
        let mut group = None;
        for field in &form.fields {
            if let Field::Select { name, options, .. } = field
                && is_group(name)
            {
                let choice = self.group(options).await?;
                // A group with settings of its own may have another form.
                if options.iter().any(|o| o.selected) && !choice.selected && self.group.is_none() {
                    self.group = Some(choice.value);
                    return Ok(Next::Restart);
                }
                group = Some(choice.value);
            }
        }
        let (fields, sent) = self.fill(form, reply).await?;
        self.sent = sent;
        Ok(Next::Answer {
            path: action(&form.action, path),
            body: xml::answer(reply.opaque.as_deref(), &fields, group.as_deref()),
        })
    }

    async fn fill(&mut self, form: &Form, reply: &Reply) -> anyhow::Result<(Vec<(String, Zeroizing<String>)>, Sent)> {
        let codes = form.fields.iter().filter(|f| self.is_code(f)).count();
        let mut fields = Vec::new();
        let mut sent = Sent::Nothing;
        for field in &form.fields {
            let (name, label) = match field {
                Field::Input { name, label, .. } | Field::Select { name, label, .. } => (name, clean(label)),
            };
            let label = label.trim_end_matches([':', ' ']);
            let value = match field {
                Field::Select { name, .. } if is_group(name) => continue,
                Field::Select { options, .. } => {
                    let message = if label.is_empty() { "Choose an answer" } else { label };
                    let choice = self.choose(&format!("choice_{}", clean(name)), message, options).await?;
                    Zeroizing::new(choice.value)
                }
                Field::Input { kind, value, .. } if kind == "hidden" => Zeroizing::new(value.clone()),
                Field::Input { kind, .. } if matches!(kind.as_str(), "submit" | "reset" | "button" | "checkbox") => {
                    continue;
                }
                Field::Input { kind, .. } if kind == "sso" => {
                    sent = Sent::Token;
                    self.web_login(reply.sso.as_ref()).await?
                }
                Field::Input { .. } if self.is_code(field) => {
                    // The form's text tells more than its label, except when
                    // it has several.
                    let text = clean(&reply.message);
                    let message = match (codes, text.as_str(), label) {
                        (1, text, _) if !text.is_empty() => text,
                        (_, _, "") => "One-time code",
                        (_, _, label) => label,
                    };
                    if sent == Sent::Nothing {
                        sent = Sent::Code;
                    }
                    // Sent as typed: a PIN and a code, or letters.
                    let answer = self.ask(Prompt::new("otp", PromptKind::Otp, message)).await?;
                    Zeroizing::new(answer.trim().to_owned())
                }
                Field::Input { kind, .. } if kind == "password" => {
                    let host = &self.profile.host;
                    let whom = self.username.as_ref().map_or(host.clone(), |user| format!("{user}@{host}"));
                    self.password_given = true;
                    sent = Sent::Password;
                    self.ask(Prompt::new("password", PromptKind::Secret, format!("Password for {whom}"))).await?
                }
                Field::Input { name, .. } if name == "secondary_username" => {
                    self.ask(Prompt::new("secondary_username", PromptKind::Text, "Second username")).await?
                }
                Field::Input { .. } => {
                    let username = match &self.username {
                        Some(username) => username.clone(),
                        None => {
                            let message = format!("Username for {}", self.profile.host);
                            self.ask(Prompt::new("username", PromptKind::Text, message)).await?.trim().to_owned()
                        }
                    };
                    self.username = Some(username.clone());
                    Zeroizing::new(username)
                }
            };
            if !xml::valid_name(name) {
                bail!("the gateway's login form has a field this client cannot answer: {:?}", clean(name));
            }
            fields.push((name.clone(), value));
        }
        Ok((fields, sent))
    }

    /// The login in a web page (SAML): the client shows it, and answers
    /// with the cookie it ends with.
    async fn web_login(&self, sso: Option<&xml::Sso>) -> anyhow::Result<Zeroizing<String>> {
        let sso = sso.context("the gateway wants a login in a web page (SAML) but gives no page")?;
        let page = LoginPage {
            url: sso.url.clone(),
            end_url: sso.end_url.clone(),
            cookie: sso.cookie.clone(),
            error_cookie: Some(sso.error_cookie.clone()).filter(|c| !c.is_empty()),
        };
        if !page.is_on(&self.profile.host, self.profile.port) {
            bail!("the gateway's login page is not on the gateway: {:?}", clean(&page.url));
        }
        let message = format!("Log in to {}", self.profile.host);
        let prompt = Prompt { login: Some(page), ..Prompt::new(SSO_TOKEN, PromptKind::Otp, message) };
        tracing::info!(session = self.ctx.name, "waiting for the login in the web page");
        let token = self.ask(prompt).await?;
        if token.is_empty() || token.len() > 16 * 1024 || !token.bytes().all(|b| b.is_ascii_graphic()) {
            bail!("the login page gave no valid token");
        }
        Ok(token)
    }

    /// A field for a one-time code, or for something else to ask each
    /// time: any but the user name and the first password. ocserv asks for
    /// the code in a second form with the password's name.
    fn is_code(&self, field: &Field) -> bool {
        let Field::Input { name, kind, .. } = field else { return false };
        match kind.as_str() {
            "password" => self.password_given || matches!(name.as_str(), "secondary_password" | "answer"),
            "text" | "" => !name.to_ascii_lowercase().contains("user"),
            _ => false,
        }
    }

    async fn group(&self, options: &[Choice]) -> anyhow::Result<Choice> {
        // Chosen already, for the form it was asked in.
        if let Some(chosen) = self.group.as_deref()
            && let Some(choice) = find(options, chosen)
        {
            return Ok(choice);
        }
        if let Some(group) = &self.profile.group {
            return find(options, group).with_context(|| {
                let list: Vec<String> = options.iter().take(20).map(|o| clean(&o.label)).collect();
                format!("the gateway has no group {group:?}; it offers: {}", list.join(", "))
            });
        }
        match options {
            [] => bail!("the gateway wants a group but offers none"),
            [only] => Ok(only.clone()),
            _ => self.choose("group", &format!("Group on {}", self.profile.host), options).await,
        }
    }

    async fn choose(&self, key: &str, message: &str, options: &[Choice]) -> anyhow::Result<Choice> {
        let choices = options.iter().map(|o| clean(&o.label)).collect();
        let answer = self.ask(Prompt { choices, ..Prompt::new(key, PromptKind::Text, message) }).await?;
        find(options, &answer).with_context(|| format!("{:?} is not one of the gateway's choices", answer.trim()))
    }

    async fn ask(&self, prompt: Prompt) -> anyhow::Result<Zeroizing<String>> {
        self.ctx.prompter.ask(prompt).await
    }
}

fn is_group(name: &str) -> bool {
    matches!(name, "group_list" | "group-select" | "group_select")
}

/// By value or label, as people write it.
fn find(options: &[Choice], text: &str) -> Option<Choice> {
    let text = text.trim();
    let exact = options.iter().find(|o| o.value == text || clean(&o.label) == text);
    let lower = text.to_lowercase();
    exact
        .or_else(|| options.iter().find(|o| o.value.to_lowercase() == lower || clean(&o.label).to_lowercase() == lower))
        .cloned()
}

fn has_certificate(profile: &AnyConnectProfile) -> bool {
    profile.client_chain_pem.is_some() || profile.client_cert_pem.is_some()
}

/// It goes into a header.
fn valid_cookie(cookie: &str) -> bool {
    !cookie.is_empty() && cookie.len() <= 8192 && cookie.bytes().all(|b| b.is_ascii_graphic() && b != b';')
}

/// Where a form goes: a path of the gateway, or the page it came from.
fn action(action: &str, current: &str) -> String {
    if action.starts_with('/') && !action.starts_with("//") && valid_path(action) {
        action.to_owned()
    } else {
        current.to_owned()
    }
}

fn valid_path(path: &str) -> bool {
    path.len() <= 2048 && path.bytes().all(|b| b.is_ascii_graphic())
}

/// Only on the gateway itself: the certificate and the password are its
/// own.
fn redirect(location: &str, host: &str, profile: &AnyConnectProfile) -> anyhow::Result<String> {
    let path = match location.split_once("://") {
        Some((scheme, rest)) => {
            let (server, path) = rest.split_once('/').unwrap_or((rest, ""));
            let same = server.eq_ignore_ascii_case(host)
                || server.eq_ignore_ascii_case(&format!("{}:{}", profile.host, profile.port));
            if !scheme.eq_ignore_ascii_case("https") || !same {
                bail!(
                    "the gateway sends to another server, {:?}: use its address in the profile",
                    clean(&format!("{scheme}://{server}"))
                );
            }
            format!("/{path}")
        }
        None => location.to_owned(),
    };
    if !path.starts_with('/') || path.starts_with("//") || !valid_path(&path) {
        bail!("the gateway redirects to an invalid address {:?}", clean(location));
    }
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirects_stay_on_the_gateway() {
        let profile: AnyConnectProfile = toml::from_str("host = \"vpn.example.com\"\nport = 8443").unwrap();
        let to = |location: &str| redirect(location, "vpn.example.com:8443", &profile);
        assert_eq!(to("/staff").unwrap(), "/staff");
        assert_eq!(to("https://VPN.example.com:8443/a?b=1").unwrap(), "/a?b=1");
        assert_eq!(to("https://vpn.example.com:8443").unwrap(), "/");
        for bad in
            ["https://other.example/", "http://vpn.example.com:8443/", "//evil.example/", "", "/a b", "/a\r\nX: 1"]
        {
            assert!(to(bad).is_err(), "{bad:?}");
        }
        assert!(to("https://node2.example.com/").unwrap_err().to_string().contains("node2.example.com"));
    }

    #[test]
    fn form_actions() {
        assert_eq!(action("/auth", "/"), "/auth");
        for other in ["", "auth", "//evil.example/x", "https://evil.example/", "/a b"] {
            assert_eq!(action(other, "/staff"), "/staff", "{other:?}");
        }
    }

    #[test]
    fn groups_by_name_or_label() {
        let choice = |value: &str, label: &str| Choice { value: value.into(), label: label.into(), selected: false };
        let options = [choice("staff", "Staff members"), choice("ADMINS", "Administrators"), choice("Staff", "x")];
        assert_eq!(find(&options, "Staff").unwrap().label, "x", "exact first");
        assert_eq!(find(&options, " administrators ").unwrap().value, "ADMINS");
        assert_eq!(find(&options, "STAFF MEMBERS").unwrap().value, "staff");
        assert!(find(&options, "other").is_none());
    }

    #[test]
    fn cookies_fit_a_header() {
        assert!(valid_cookie("AAaLbzmi+/=@12"));
        for bad in ["", "a b", "a;b", "a\r\nX: 1", "é"] {
            assert!(!valid_cookie(bad), "{bad:?}");
        }
    }
}
