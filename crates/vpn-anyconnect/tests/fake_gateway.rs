//! End-to-end tests: the real `AnyConnectEngine`, driven through the
//! `Engine` trait, against an in-process gateway that plays a script. For
//! what ocserv does not do (`interop/anyconnect` tests the rest): the forms
//! of an ASA, refusals, sessions that cannot be resumed.

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use bytes::Bytes;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use vpn_anyconnect::AnyConnectEngine;
use vpn_core::failure::kind_of;
use vpn_core::{
    AnyConnectProfile, Engine, FailureKind, PacketIo, Prompt, PromptKind, Prompter, SessionContext, TunnelSettings,
};

const T: Duration = Duration::from_secs(30);

// ---------------------------------------------------------------------------
// Scripts
// ---------------------------------------------------------------------------

/// The answer to one POST.
struct Answer {
    status: &'static str,
    headers: &'static str,
    body: String,
}

fn form(fields: &str) -> Answer {
    request(&format!("<auth id=\"main\"><message>Log in</message><form action=\"/auth\">{fields}</form></auth>"))
}

fn request(content: &str) -> Answer {
    let body =
        format!("<?xml version=\"1.0\"?><config-auth client=\"vpn\" type=\"auth-request\">{content}</config-auth>");
    Answer { status: "200 OK", headers: "Set-Cookie: webvpncontext=c0nt3xt; Secure\r\n", body }
}

/// A login in a web page (SAML), as a Meraki MX asks for it.
fn web_login(url: &str) -> Answer {
    request(&format!(
        "<opaque is-for=\"sg\"><aggauth-handle>42</aggauth-handle></opaque><auth id=\"main\"><message>Log in</message>\
         <sso-v2-login>{url}</sso-v2-login><sso-v2-login-final>https://127.0.0.1:4443/saml/final</sso-v2-login-final>\
         <sso-v2-token-cookie-name>acSamlv2Token</sso-v2-token-cookie-name>\
         <form><input type=\"sso\" name=\"sso-token\"></input></form></auth>"
    ))
}

fn success() -> Answer {
    Answer {
        status: "200 OK",
        headers: "Set-Cookie: webvpn=s3ss10n; Secure; HttpOnly\r\n",
        body: "<config-auth type=\"complete\"><auth id=\"success\"/></config-auth>".into(),
    }
}

fn status(status: &'static str, headers: &'static str) -> Answer {
    Answer { status, headers, body: String::new() }
}

/// What becomes of one tunnel connection.
#[derive(Clone, Copy)]
enum Tunnel {
    /// Sends the packets back, answers probes.
    Echo,
    /// The same, with another address.
    OtherAddress,
    /// The same, with another route.
    OtherRoute,
    Refuse,
    /// Cuts the connection after the first packet.
    Cut,
    /// Never says anything.
    Silent,
    /// Ends the session after the first packet.
    Disconnect,
    /// Probes the client, then echoes.
    Probe,
}

const USER: &str = "<input type=\"text\" name=\"username\" label=\"Username:\"/>";
const PASSWORD: &str = "<input type=\"password\" name=\"password\" label=\"Password:\"/>";

struct Gateway {
    addr: SocketAddr,
    fingerprint: String,
    /// Requests ("POST /auth <config-auth…"), then the frames received
    /// ("frame 3").
    log: Arc<Mutex<Vec<String>>>,
    script: Arc<Mutex<Script>>,
}

struct Script {
    answers: VecDeque<Answer>,
    tunnels: VecDeque<Tunnel>,
    strap: Option<Vec<u8>>,
}

impl Gateway {
    async fn start(answers: Vec<Answer>, tunnels: &[Tunnel]) -> Self {
        Self::with_versions(rustls::ALL_VERSIONS, answers, tunnels).await
    }

    async fn with_versions(
        versions: &[&'static rustls::SupportedProtocolVersion],
        answers: Vec<Answer>,
        tunnels: &[Tunnel],
    ) -> Self {
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).unwrap();
        let der: CertificateDer<'static> = cert.cert.der().clone();
        let fingerprint = hex::encode(ring::digest::digest(&ring::digest::SHA256, &der));
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(versions)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![der], key)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let log = Arc::new(Mutex::new(Vec::new()));
        let script =
            Arc::new(Mutex::new(Script { answers: answers.into(), tunnels: tunnels.to_vec().into(), strap: None }));
        let log2 = log.clone();
        let script2 = script.clone();
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else { return };
                let (acceptor, log, script) = (acceptor.clone(), log2.clone(), script2.clone());
                tokio::spawn(async move {
                    if let Ok(tls) = acceptor.accept(tcp).await {
                        let connection = tls.get_ref().1;
                        let tls13 = connection.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3);
                        let binding = tls13.then(|| {
                            connection.export_keying_material([0u8; 32], b"EXPORTER-Channel-Binding", None).unwrap()
                        });
                        serve(tls, binding, script, log).await;
                    }
                });
            }
        });
        Gateway { addr, fingerprint, log, script }
    }

    fn profile(&self, extra: &str) -> AnyConnectProfile {
        toml::from_str(&format!(
            "host = \"127.0.0.1\"\nport = {}\ntrusted_cert = [\"{}\"]\n{extra}",
            self.addr.port(),
            self.fingerprint
        ))
        .unwrap()
    }

    fn log(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }

    /// The bodies posted, in order.
    fn posts(&self) -> Vec<String> {
        self.log().into_iter().filter(|e| e.starts_with("POST ")).collect()
    }

    fn count(&self, entry: &str) -> usize {
        self.log().iter().filter(|e| *e == entry).count()
    }
}

async fn read_request<S: AsyncRead + Unpin>(s: &mut S) -> Option<(String, String)> {
    let mut buf = Vec::new();
    let end = loop {
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p + 4;
        }
        let n = s.read_buf(&mut buf).await.ok()?;
        if n == 0 {
            return None;
        }
    };
    let head = String::from_utf8(buf[..end].to_vec()).unwrap();
    let length = head
        .lines()
        .filter_map(|l| l.split_once(": "))
        .find(|(k, _)| *k == "Content-Length")
        .map_or(0, |(_, v)| v.parse::<usize>().unwrap());
    let mut body = buf[end..].to_vec();
    while body.len() < length {
        if s.read_buf(&mut body).await.ok()? == 0 {
            return None;
        }
    }
    Some((head, String::from_utf8(body).unwrap()))
}

/// The session's key, announced at the login, signs the tunnel request on
/// the connection it comes on. Nothing of it below TLS 1.3.
fn check_strap(head: &str, binding: Option<[u8; 32]>, script: &Mutex<Script>) {
    let value = |name: &str| {
        let line = head.lines().find_map(|l| l.strip_prefix(name)?.strip_prefix(": "));
        line.map(|v| base64::engine::general_purpose::STANDARD.decode(v).unwrap())
    };
    let Some(binding) = binding else { return assert!(!head.contains("STRAP"), "{head}") };
    let key = value("X-AnyConnect-STRAP-Pubkey").expect("the session's key");
    let known = script.lock().unwrap().strap.get_or_insert(key.clone()).clone();
    assert_eq!(key, known, "one key for the session");
    if head.starts_with("CONNECT ") {
        let signed = [binding.as_slice(), &key].concat();
        let public = ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_ASN1, &key[26..]);
        public.verify(&signed, &value("X-AnyConnect-STRAP-Verify").unwrap()).expect("the signature");
    } else {
        assert_ne!(value("X-AnyConnect-STRAP-DH-Pubkey").unwrap(), key);
    }
}

async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
    mut s: S,
    binding: Option<[u8; 32]>,
    script: Arc<Mutex<Script>>,
    log: Arc<Mutex<Vec<String>>>,
) {
    let push = |e: String| log.lock().unwrap().push(e);
    while let Some((head, body)) = read_request(&mut s).await {
        check_strap(&head, binding, &script);
        // As recent ASAs do, to any client that is not called that way.
        if !head.contains("\r\nUser-Agent: AnyConnect") {
            let _ = s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n").await;
            let _ = s.flush().await;
            continue;
        }
        let start = head.lines().next().unwrap().trim_end_matches(" HTTP/1.1").to_owned();
        if start.starts_with("CONNECT ") {
            assert_eq!(start, "CONNECT /CSCOSSLC/tunnel");
            assert!(head.contains("\r\nCookie: webvpn=s3ss10n\r\n"), "{head}");
            let secret = head.lines().find_map(|l| l.strip_prefix("X-DTLS-Master-Secret: ")).unwrap();
            assert_eq!(hex::decode(secret).unwrap().len(), 48);
            assert!(head.contains("\r\nX-CSTP-Protocol: Copyright (c) 2004 Cisco Systems, Inc.\r\n"), "{head}");
            push(start);
            let tunnel = script.lock().unwrap().tunnels.pop_front().unwrap_or(Tunnel::Refuse);
            return carry(s, tunnel, push).await;
        }
        assert!(head.contains("\r\nX-Aggregate-Auth: 1\r\n"), "{head}");
        let pad = head.lines().find_map(|l| l.strip_prefix("X-Pad: ")).unwrap();
        assert_eq!((pad.len() + body.len()) % 64, 0, "the password's length does not show");
        assert!(!body.contains("auth-reply") || head.contains("\r\nCookie: webvpncontext=c0nt3xt\r\n"), "{head}");
        push(format!("{start} {body}"));
        let answer = script.lock().unwrap().answers.pop_front().expect("no more answers");
        let text = format!(
            "HTTP/1.1 {}\r\n{}Content-Type: text/xml\r\nContent-Length: {}\r\n\r\n{}",
            answer.status,
            answer.headers,
            answer.body.len(),
            answer.body
        );
        s.write_all(text.as_bytes()).await.unwrap();
        s.flush().await.unwrap();
    }
}

fn frame(kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut frame = b"STF\x01".to_vec();
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(&[kind, 0]);
    frame.extend_from_slice(payload);
    frame
}

async fn carry<S: AsyncRead + AsyncWrite + Unpin>(mut s: S, tunnel: Tunnel, push: impl Fn(String)) {
    if let Tunnel::Refuse = tunnel {
        let _ = s.write_all(b"HTTP/1.1 503 Service Unavailable\r\nX-Reason: too many clients\r\n\r\n").await;
        let _ = s.shutdown().await;
        return;
    }
    let address = if let Tunnel::OtherAddress = tunnel { "10.9.0.51" } else { "10.9.0.50" };
    let route = if let Tunnel::OtherRoute = tunnel { "10.8.0.0" } else { "10.9.0.0" };
    let mut hello = format!(
        "HTTP/1.1 200 CONNECTED\r\nX-CSTP-Version: 1\r\nX-CSTP-Address: {address}\r\nX-CSTP-DNS: 10.9.0.53\r\n\
         X-CSTP-Split-Include: {route}/255.255.0.0\r\nX-CSTP-DPD: 5\r\nX-CSTP-MTU: 1300\r\n\r\n"
    )
    .into_bytes();
    if let Tunnel::Probe = tunnel {
        // In the same record as the headers.
        hello.extend_from_slice(&frame(3, b"probe"));
    }
    s.write_all(&hello).await.unwrap();
    let _ = s.flush().await;
    loop {
        let mut header = [0u8; 8];
        if s.read_exact(&mut header).await.is_err() {
            return;
        }
        assert_eq!(header[..4], *b"STF\x01");
        let mut payload = vec![0; usize::from(u16::from_be_bytes([header[4], header[5]]))];
        s.read_exact(&mut payload).await.unwrap();
        push(match header[6] {
            4 | 5 => format!("frame {} {}", header[6], String::from_utf8_lossy(&payload)),
            kind => format!("frame {kind}"),
        });
        let answer = match (tunnel, header[6]) {
            (Tunnel::Silent, _) => continue,
            (Tunnel::Cut, 0) => return,
            (Tunnel::Disconnect, 0) => frame(5, b"\x04Idle\x1b[2J timeout"),
            (_, 0) => frame(0, &payload),
            (_, 3) => frame(4, &payload),
            _ => continue,
        };
        let _ = s.write_all(&answer).await;
        let _ = s.flush().await;
    }
}

// ---------------------------------------------------------------------------
// Client side
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Answers {
    values: Vec<(&'static str, &'static str)>,
    asked: Mutex<Vec<Prompt>>,
}

#[async_trait]
impl Prompter for Answers {
    async fn ask(&self, prompt: Prompt) -> anyhow::Result<zeroize::Zeroizing<String>> {
        self.asked.lock().unwrap().push(prompt.clone());
        match self.values.iter().find(|(k, _)| *k == prompt.key) {
            Some((_, v)) => Ok(zeroize::Zeroizing::new(v.to_string())),
            None => anyhow::bail!("unexpected prompt {}", prompt.key),
        }
    }

    async fn open_url(&self, _: &str) -> anyhow::Result<()> {
        anyhow::bail!("no browser")
    }
}

impl Answers {
    fn asked(&self) -> Vec<(String, PromptKind)> {
        self.asked.lock().unwrap().iter().map(|p| (p.key.clone(), p.kind)).collect()
    }
}

fn answers(values: &[(&'static str, &'static str)]) -> Arc<Answers> {
    Arc::new(Answers { values: values.to_vec(), ..Default::default() })
}

const ALICE: &[(&str, &str)] = &[("username", "alice"), ("password", "s&cret"), ("otp", " 123456 ")];

fn context(prompter: Arc<Answers>) -> SessionContext {
    SessionContext { name: "test".into(), prompter, cancel: CancellationToken::new(), stats: Arc::default() }
}

async fn connect(gateway: &Gateway, extra: &str, user: &Arc<Answers>) -> anyhow::Result<TunnelSettings> {
    let mut engine = AnyConnectEngine::new(gateway.profile(extra));
    timeout(T, engine.connect(&context(user.clone()))).await.expect("connect timed out")
}

async fn refused(gateway: &Gateway, extra: &str) -> anyhow::Error {
    connect(gateway, extra, &answers(ALICE)).await.unwrap_err()
}

/// A connected engine that runs.
struct Running {
    ctx: SessionContext,
    to_engine: mpsc::Sender<Bytes>,
    from_engine: mpsc::Receiver<Bytes>,
    task: tokio::task::JoinHandle<anyhow::Result<()>>,
}

async fn run(gateway: &Gateway) -> Running {
    let ctx = context(answers(ALICE));
    let mut engine = AnyConnectEngine::new(gateway.profile("username = \"alice\""));
    timeout(T, engine.connect(&ctx)).await.unwrap().unwrap();
    let (to_tun, from_engine) = mpsc::channel(16);
    let (to_engine, from_tun) = mpsc::channel(16);
    let run_ctx = ctx.clone();
    let task = tokio::spawn(async move {
        let result = engine.run(&run_ctx, PacketIo { to_tun, from_tun }).await;
        engine.disconnect().await.unwrap();
        result
    });
    Running { ctx, to_engine, from_engine, task }
}

impl Running {
    async fn send(&self, id: u8) {
        self.to_engine.send(Bytes::from(vec![0x45, 0, 0, id])).await.unwrap();
    }

    async fn echoed(&mut self, id: u8) {
        self.send(id).await;
        let packet = timeout(T, self.from_engine.recv()).await.unwrap().unwrap();
        assert_eq!(packet[..], [0x45, 0, 0, id]);
    }

    async fn end(self) -> anyhow::Result<()> {
        timeout(T, self.task).await.expect("still running").unwrap()
    }
}

// ---------------------------------------------------------------------------
// Login
// ---------------------------------------------------------------------------

#[tokio::test]
async fn an_asa_login_with_a_second_password() {
    let opaque = "<opaque is-for=\"sg\"><tunnel-group>A &amp; B</tunnel-group></opaque>";
    let two = format!(
        "{USER}{PASSWORD}<input type=\"password\" name=\"secondary_password\" label=\"Token:\"/>\
         <input type=\"hidden\" name=\"nonce\" value=\"n1\"/><input type=\"submit\" name=\"Login\"/>"
    );
    let first = request(&format!("{opaque}<auth id=\"main\"><form>{two}</form></auth>"));
    let gateway = Gateway::start(vec![first, success()], &[Tunnel::Echo]).await;
    let user = answers(ALICE);
    let s = connect(&gateway, "user_group = \"staff\"", &user).await.unwrap();
    assert_eq!((s.address, s.mtu, s.full_tunnel), (Ipv4Addr::new(10, 9, 0, 50), 1300, false));
    assert_eq!(s.gateway, IpAddr::from([127, 0, 0, 1]));

    let posts = gateway.posts();
    assert!(posts[0].starts_with("POST /staff ") && posts[0].contains("type=\"init\""), "{}", posts[0]);
    assert!(posts[0].contains(&format!("<group-access>https://127.0.0.1:{}/staff<", gateway.addr.port())));
    // Without an action, the form goes back where it came from.
    assert!(posts[1].starts_with("POST /staff "), "{}", posts[1]);
    assert!(
        posts[1].contains(&format!(
            "{opaque}<auth><username>alice</username><password>s&amp;cret</password>\
             <secondary_password>123456</secondary_password><nonce>n1</nonce></auth></config-auth>"
        )),
        "{}",
        posts[1]
    );
    assert_eq!(
        user.asked(),
        [
            ("username".into(), PromptKind::Text),
            ("password".into(), PromptKind::Secret),
            ("otp".into(), PromptKind::Otp)
        ]
    );
    assert_eq!(user.asked.lock().unwrap()[2].message, "Token");
}

const GROUPS: &str = "<select name=\"group_list\" label=\"GROUP:\"><option selected=\"true\">STAFF</option>\
                      <option value=\"adm\">ADMINS</option></select>";

/// A group other than the preselected one: the login starts again for it.
#[tokio::test]
async fn another_group_starts_the_login_again() {
    let gateway = Gateway::start(
        vec![
            form(&format!("{USER}{PASSWORD}{GROUPS}")),
            // Its own form, still with the list.
            form(&format!("{PASSWORD}{GROUPS}")),
            success(),
        ],
        &[Tunnel::Echo],
    )
    .await;
    let user = answers(&[("group", "admins"), ("password", "s&cret")]);
    connect(&gateway, "", &user).await.unwrap();
    let posts = gateway.posts();
    assert!(posts[1].contains("type=\"init\"") && posts[1].contains("<group-select>adm</group-select>"));
    assert!(posts[2].contains("</auth><group-select>adm</group-select>"), "{}", posts[2]);
    assert_eq!(user.asked().len(), 2, "the group is asked once: {:?}", user.asked());
    assert_eq!(user.asked.lock().unwrap()[0].choices, ["STAFF", "ADMINS"]);
}

#[tokio::test]
async fn the_preselected_group_is_kept() {
    let gateway = Gateway::start(vec![form(&format!("{USER}{PASSWORD}{GROUPS}")), success()], &[Tunnel::Echo]).await;
    connect(&gateway, "group = \"staff\"", &answers(ALICE)).await.unwrap();
    assert!(gateway.posts()[1].contains("</auth><group-select>STAFF</group-select>"));

    let gateway = Gateway::start(vec![form(&format!("{USER}{PASSWORD}{GROUPS}"))], &[]).await;
    let error = refused(&gateway, "group = \"other\"").await;
    assert!(error.to_string().contains("no group \"other\"; it offers: STAFF, ADMINS"), "{error:#}");
}

#[tokio::test]
async fn the_profile_can_name_the_client() {
    let gateway = Gateway::start(vec![], &[]).await;
    let error = refused(&gateway, "user_agent = \"Open AnyConnect VPN Agent v5.01\"").await;
    let error = format!("{error:#}");
    assert!(error.contains("404 Not Found. Maybe the gateway does not accept the client name \"Open Any"), "{error}");
    let gateway = Gateway::start(vec![], &[]).await;
    let error = refused(&gateway, "user_agent = \"Other\"\nuser_group = \"staff\"").await.to_string();
    assert!(error.contains("the group in the address (\"staff\"), or does not accept"), "{error}");
    let gateway = Gateway::start(vec![form(&format!("{USER}{PASSWORD}")), success()], &[Tunnel::Echo]).await;
    connect(&gateway, "user_agent = \"AnyConnect\"", &answers(ALICE)).await.unwrap();
}

#[tokio::test]
async fn refusals_say_what_was_refused() {
    let failed = || {
        request(&format!(
            "<auth id=\"main\"><error id=\"13\" param1=\"\">Login failed.</error><form>{USER}{PASSWORD}</form></auth>"
        ))
    };
    let gateway = Gateway::start(vec![form(&format!("{USER}{PASSWORD}")), failed()], &[]).await;
    let error = refused(&gateway, "").await;
    assert_eq!(kind_of(&error), FailureKind::AuthFailed, "{error:#}");
    assert!(!format!("{error:#}").contains("cret"));

    // The password was right, the challenge's answer is not.
    let challenge = || form("<input type=\"password\" name=\"answer\" label=\"Response:\"/>");
    let gateway = Gateway::start(vec![form(&format!("{USER}{PASSWORD}")), challenge(), failed()], &[]).await;
    let error = refused(&gateway, "").await;
    assert_eq!(kind_of(&error), FailureKind::OtpRejected, "{error:#}");
    assert!(gateway.posts()[2].contains("<auth><answer>123456</answer></auth>"));

    let gateway = Gateway::start(vec![status("401 No certificate", "")], &[]).await;
    let error = refused(&gateway, "").await;
    assert_eq!(kind_of(&error), FailureKind::PermissionDenied);
    assert!(error.to_string().contains("client certificate"), "{error:#}");
    let gateway = Gateway::start(vec![request("<client-cert-request/>")], &[]).await;
    assert_eq!(kind_of(&refused(&gateway, "").await), FailureKind::PermissionDenied);

    // A Meraki MX that only takes SAML: a refusal, though "complete".
    let body = "<config-auth client=\"vpn\" type=\"complete\"><error id=\"108\" param1=\"\" param2=\"\">Your AnyConnect \
                version does not support the requested authentication type.</error></config-auth>";
    let gateway = Gateway::start(vec![Answer { status: "200 OK", headers: "", body: body.into() }], &[]).await;
    let error = refused(&gateway, "").await;
    assert_eq!(kind_of(&error), FailureKind::PermissionDenied);
    assert!(error.to_string().contains("requested authentication type"), "{error:#}");
}

#[tokio::test]
async fn a_login_in_a_web_page() {
    // The pages are those of the profile's port, unknown until it listens.
    let start = async |answers: Vec<Answer>| {
        let gateway = Gateway::start(vec![], &[Tunnel::Echo]).await;
        let port = gateway.addr.port();
        let mut script = gateway.script.lock().unwrap();
        for mut answer in answers {
            answer.body = answer.body.replace(":4443/", &format!(":{port}/"));
            script.answers.push_back(answer);
        }
        drop(script);
        gateway
    };
    let page = "https://127.0.0.1:4443/saml/login";
    let mut end = success();
    end.body = end.body.replace(
        "</config-auth>",
        "<config><opaque><custom-attr><dynamic-split-exclude-domains>zoom.us</dynamic-split-exclude-domains></custom-attr>\
         </opaque></config></config-auth>",
    );
    let gateway = start(vec![web_login(page), end]).await;
    let user = answers(&[("sso_token", "t0k&en")]);
    let settings = connect(&gateway, "", &user).await.unwrap();
    assert_eq!(settings.domain_rules.excluded, ["*.zoom.us".parse().unwrap()]);
    let asked = user.asked.lock().unwrap()[0].clone();
    let login = asked.login.unwrap();
    assert!(login.url.ends_with("/saml/login") && login.end_url.ends_with("/saml/final"), "{login:?}");
    assert_eq!((login.cookie.as_str(), login.error_cookie), ("acSamlv2Token", None));
    let posts = gateway.posts();
    assert!(posts[0].contains("<auth-method>single-sign-on-v2</auth-method>"));
    assert!(posts[1].contains("<aggauth-handle>42</aggauth-handle>"));
    assert!(posts[1].contains("<auth><sso-token>t0k&amp;en</sso-token></auth>"));

    let failed = request("<auth id=\"main\"><error id=\"1\">Not in the group</error></auth>");
    let gateway = start(vec![web_login(page), failed]).await;
    let error = connect(&gateway, "", &user).await.unwrap_err();
    assert_eq!(kind_of(&error), FailureKind::AuthFailed);
    assert!(error.to_string().contains("web page was refused (Not in the group)"), "{error:#}");

    let gateway = start(vec![web_login(page)]).await;
    let error = connect(&gateway, "", &answers(&[("sso_token", "a\r\nb")])).await.unwrap_err();
    assert!(error.to_string().contains("no valid token"), "{error:#}");
}

#[tokio::test]
async fn what_is_not_supported_is_said() {
    for (answer, why) in [
        (request("<host-scan><host-scan-ticket>1</host-scan-ticket></host-scan>"), "posture"),
        (web_login("https://idp.example.com/login"), "not on the gateway"),
        (form("<input type=\"sso\" name=\"sso-token\"/>"), "SAML"),
        (form("<input type=\"text\" name=\"user><x\"/>"), "cannot answer"),
        (request("<auth id=\"main\"><message>Closed today</message></auth>"), "Closed today"),
        (Answer { status: "200 OK", headers: "", body: "<html/>".into() }, "does not answer as an AnyConnect"),
        (status("302 Found", "Location: https://other.example.com/\r\n"), "https://other.example.com"),
        (status("404 Not Found", ""), "HTTP 404"),
    ] {
        let gateway = Gateway::start(vec![answer], &[]).await;
        let error = format!("{:#}", refused(&gateway, "").await);
        assert!(error.contains(why), "{why}: {error}");
    }
}

#[tokio::test]
async fn redirects_and_questions_have_an_end() {
    let gateway =
        Gateway::start(vec![status("302 Found", "Location: /+webvpn+/index.html\r\n"), success()], &[Tunnel::Echo])
            .await;
    connect(&gateway, "", &answers(ALICE)).await.unwrap();
    assert!(gateway.posts()[1].starts_with("POST /+webvpn+/index.html <?xml"));

    let circle = (0..9).map(|_| status("302 Found", "Location: /\r\n")).collect();
    let gateway = Gateway::start(circle, &[]).await;
    assert!(format!("{:#}", refused(&gateway, "").await).contains("circles"));

    let endless = (0..20).map(|_| form(USER)).collect();
    let gateway = Gateway::start(endless, &[]).await;
    assert!(format!("{:#}", refused(&gateway, "").await).contains("too many questions"));
}

#[tokio::test]
async fn the_engine_reads_no_file_and_takes_no_key() {
    let gateway = Gateway::start(vec![], &[]).await;
    for (extra, why) in [("client_cert = \"/c.pem\"", "inlined"), ("client_key_pem = \"K\"", "stays with the user")] {
        let error = refused(&gateway, extra).await;
        assert!(error.to_string().contains(why), "{error:#}");
    }
    assert!(gateway.log().is_empty());
}

// ---------------------------------------------------------------------------
// Tunnel
// ---------------------------------------------------------------------------

fn password_login() -> Vec<Answer> {
    vec![form(&format!("{USER}{PASSWORD}")), success()]
}

/// No session key there (`check_strap`).
#[tokio::test]
async fn a_gateway_with_tls_1_2_only() {
    let gateway = Gateway::with_versions(&[&rustls::version::TLS12], vec![success()], &[Tunnel::Echo]).await;
    connect(&gateway, "", &answers(ALICE)).await.unwrap();
    assert_eq!(gateway.count("CONNECT /CSCOSSLC/tunnel"), 1);
}

#[tokio::test]
async fn packets_probes_and_logout() {
    let gateway = Gateway::start(password_login(), &[Tunnel::Probe]).await;
    let mut tunnel = run(&gateway).await;
    tunnel.echoed(1).await;
    // IPv6 does not go through.
    tunnel.to_engine.send(Bytes::from_static(&[0x60, 0, 0, 0])).await.unwrap();
    tunnel.echoed(2).await;
    assert_eq!(tunnel.ctx.stats.snapshot(), (8, 8, 2, 2));
    tunnel.ctx.cancel.cancel();
    tunnel.end().await.unwrap();
    timeout(T, async {
        while gateway.count("frame 5 \u{fffd}Client disconnected") == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("no logout");
    assert_eq!(gateway.count("frame 4 probe"), 1, "{:?}", gateway.log());
    assert_eq!(gateway.count("frame 0"), 2);
}

#[tokio::test]
async fn a_lost_connection_is_resumed_without_a_login() {
    let gateway = Gateway::start(password_login(), &[Tunnel::Cut, Tunnel::Echo]).await;
    let mut tunnel = run(&gateway).await;
    tunnel.send(1).await;
    // The packet that met the cut is lost, as on any network.
    while gateway.count("CONNECT /CSCOSSLC/tunnel") < 2 {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tunnel.echoed(2).await;
    assert_eq!(gateway.posts().len(), 2, "no second login");
    tunnel.ctx.cancel.cancel();
    tunnel.end().await.unwrap();
}

#[tokio::test]
async fn a_session_that_cannot_be_resumed_ends() {
    for (next, why) in [
        (Tunnel::Refuse, "HTTP 503 too many clients"),
        (Tunnel::OtherAddress, "another address"),
        (Tunnel::OtherRoute, "changed the routes"),
    ] {
        let gateway = Gateway::start(password_login(), &[Tunnel::Cut, next]).await;
        let tunnel = run(&gateway).await;
        tunnel.send(1).await;
        let error = format!("{:#}", tunnel.end().await.unwrap_err());
        assert!(error.contains(why), "{error}");
    }
}

#[tokio::test]
async fn a_tunnel_that_does_not_hold_ends() {
    let gateway = Gateway::start(password_login(), &[Tunnel::Cut; 10]).await;
    let tunnel = run(&gateway).await;
    let sender = tunnel.to_engine.clone();
    tokio::spawn(async move {
        while sender.send(Bytes::from_static(&[0x45, 0, 0, 1])).await.is_ok() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });
    let error = format!("{:#}", tunnel.end().await.unwrap_err());
    assert!(error.contains("does not hold"), "{error}");
    assert_eq!(gateway.count("CONNECT /CSCOSSLC/tunnel"), 3);
}

#[tokio::test]
async fn the_gateway_ends_the_session() {
    let gateway = Gateway::start(password_login(), &[Tunnel::Disconnect, Tunnel::Echo]).await;
    let tunnel = run(&gateway).await;
    tunnel.send(1).await;
    let error = format!("{:#}", tunnel.end().await.unwrap_err());
    assert_eq!(error, "the gateway ended the session: Idle[2J timeout", "without control characters");
    assert_eq!(gateway.count("CONNECT /CSCOSSLC/tunnel"), 1, "not resumed");
}

/// Probes every 5 s, the shortest accepted, then another connection.
#[tokio::test]
async fn a_silent_gateway_is_given_up() {
    let gateway = Gateway::start(password_login(), &[Tunnel::Silent, Tunnel::Echo]).await;
    let mut tunnel = run(&gateway).await;
    while gateway.count("CONNECT /CSCOSSLC/tunnel") < 2 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!tunnel.task.is_finished());
    }
    assert_eq!(gateway.count("frame 3"), 2, "{:?}", gateway.log());
    tunnel.echoed(1).await;
    tunnel.ctx.cancel.cancel();
    tunnel.end().await.unwrap();
}
