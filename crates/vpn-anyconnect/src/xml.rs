//! The `config-auth` messages of the login: what we send, and what the
//! gateway answers (a form to fill in, or the end of the login).

use anyhow::{Context, ensure};
use quick_xml::XmlVersion;
use quick_xml::events::{BytesStart, Event};
use quick_xml::reader::Reader;
use vpn_core::{DomainPattern, DomainRules};
use zeroize::Zeroizing;

use crate::Ignored;

const VERSION: &str = concat!("v", env!("CARGO_PKG_VERSION"));

/// Platform names as Cisco's clients write them.
const DEVICE: &str = if cfg!(target_os = "macos") {
    "mac-intel"
} else if cfg!(windows) {
    "win"
} else {
    "linux-64"
};

// Limits on what the gateway sends: far more than a login needs.
const MAX_MESSAGE: usize = 256 * 1024;
const MAX_DEPTH: usize = 16;
const MAX_FIELDS: usize = 32;
const MAX_OPTIONS: usize = 256;
/// A list of domains is the longest.
const MAX_TEXT: usize = 32 * 1024;
const MAX_RULES: usize = 1024;

#[derive(Debug, Default, PartialEq)]
pub struct Reply {
    /// `type="complete"`: the login is over.
    pub complete: bool,
    /// The `id` of `<auth>`: `main`, `challenge`, `success`…
    pub auth_id: String,
    pub message: String,
    pub error: Option<String>,
    pub form: Option<Form>,
    /// State of the gateway, sent back as it came.
    pub opaque: Option<String>,
    pub session_token: Option<Zeroizing<String>>,
    pub wants_certificate: bool,
    pub host_scan: bool,
    pub sso: Option<Sso>,
    pub domain_rules: DomainRules,
}

/// A login in a web page.
#[derive(Debug, Default, PartialEq)]
pub struct Sso {
    pub url: String,
    pub end_url: String,
    pub cookie: String,
    pub error_cookie: String,
}

#[derive(Debug, Default, PartialEq)]
pub struct Form {
    pub action: String,
    pub fields: Vec<Field>,
}

#[derive(Debug, PartialEq)]
pub enum Field {
    Input { name: String, kind: String, label: String, value: String },
    Select { name: String, label: String, options: Vec<Choice> },
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct Choice {
    pub value: String,
    pub label: String,
    pub selected: bool,
}

pub fn parse(xml: &str) -> anyhow::Result<Reply> {
    ensure!(xml.len() <= MAX_MESSAGE, "login message too large");
    let mut reader = Reader::from_str(xml);
    let mut reply = Reply::default();
    let mut path: Vec<String> = Vec::new();
    // It may hold the session token: erased, and `push` never makes it grow.
    let mut content = Zeroizing::new(String::with_capacity(MAX_TEXT));
    // `%s` in an error's text stand for its parameters.
    let mut parameters: Vec<String> = Vec::new();
    let mut opaque_start = None;
    let mut known = false;
    let mut ignored = Ignored::default();
    let mut too_long = false;
    loop {
        let before = reader.buffer_position() as usize;
        let event = reader.read_event().context("malformed login message")?;
        match event {
            Event::Start(e) => {
                ensure!(path.len() < MAX_DEPTH, "login message too deep");
                let name = e.local_name().as_ref().to_owned();
                if path.is_empty() {
                    known = name == "config-auth";
                }
                if name == "opaque" && opaque_start.is_none() {
                    opaque_start = Some((path.len(), before));
                }
                if name == "error" {
                    parameters = ["param1", "param2"].iter().filter_map(|p| attr(&e, p)).collect();
                }
                element(&e, &name, &mut reply)?;
                path.push(name);
                content.clear();
            }
            Event::Empty(e) => {
                let name = e.local_name().as_ref().to_owned();
                element(&e, &name, &mut reply)?;
            }
            Event::Text(e) => too_long |= !push(&mut content, &e.xml10_content()),
            Event::CData(e) => too_long |= !push(&mut content, &e.xml10_content()),
            Event::GeneralRef(e) => {
                if let Ok(Some(c)) = e.resolve_char_ref() {
                    too_long |= !push(&mut content, c.encode_utf8(&mut [0; 4]));
                } else if let Some(text) = quick_xml::escape::resolve_predefined_entity(&e) {
                    too_long |= !push(&mut content, text);
                }
            }
            Event::End(_) => {
                let name = path.pop().context("malformed login message")?;
                let text = content.trim();
                match name.as_str() {
                    "message" if reply.message.is_empty() => reply.message = text.to_owned(),
                    "error" if !text.is_empty() => {
                        let text = parameters.iter().fold(text.to_owned(), |t, p| t.replacen("%s", p, 1));
                        reply.error = Some(text.replace("%s", "").trim().to_owned());
                    }
                    "session-token" if !text.is_empty() => {
                        reply.session_token = Some(Zeroizing::new(text.to_owned()));
                    }
                    "sso-v2-login" | "sso-v2-login-final" | "sso-v2-token-cookie-name" | "sso-v2-error-cookie-name" => {
                        let sso = reply.sso.get_or_insert_default();
                        let field = match name.as_str() {
                            "sso-v2-login" => &mut sso.url,
                            "sso-v2-login-final" => &mut sso.end_url,
                            "sso-v2-token-cookie-name" => &mut sso.cookie,
                            _ => &mut sso.error_cookie,
                        };
                        *field = text.to_owned();
                    }
                    "option" => {
                        if let Some(Field::Select { options, .. }) =
                            reply.form.as_mut().and_then(|f| f.fields.last_mut())
                            && let Some(option) = options.last_mut()
                        {
                            option.label = text.to_owned();
                            if option.value.is_empty() {
                                option.value = text.to_owned();
                            }
                        }
                    }
                    "dynamic-split-exclude-domains" if in_attributes(&path) => {
                        add_domains(&mut reply.domain_rules.excluded, text, &mut ignored);
                    }
                    "dynamic-split-include-domains" if in_attributes(&path) => {
                        add_domains(&mut reply.domain_rules.included, text, &mut ignored);
                    }
                    "opaque" => {
                        if let Some((depth, start)) = opaque_start
                            && depth == path.len()
                        {
                            reply.opaque = xml.get(start..reader.buffer_position() as usize).map(str::to_owned);
                        }
                    }
                    _ => {}
                }
                content.clear();
            }
            Event::Eof => break,
            _ => {}
        }
    }
    ensure!(known && path.is_empty(), "not an AnyConnect login message");
    ignored.log("domain");
    if too_long {
        tracing::warn!("a part of the gateway's login message is too long: not read whole");
    }
    Ok(reply)
}

fn in_attributes(path: &[String]) -> bool {
    path.last().is_some_and(|parent| parent == "custom-attr")
}

/// `corp.example,zoom.us`: each stands for every name under it too.
fn add_domains(list: &mut Vec<DomainPattern>, text: &str, ignored: &mut Ignored) {
    for name in text.split([',', ';', ' ', '\n', '\t', '\r']).filter(|n| !n.is_empty()) {
        match format!("*.{}", name.strip_prefix("*.").unwrap_or(name)).parse() {
            Ok(domain) if list.contains(&domain) => {}
            Ok(domain) if list.len() < MAX_RULES => list.push(domain),
            _ => ignored.add(name),
        }
    }
}

/// What the start of an element says.
fn element(e: &BytesStart, name: &str, reply: &mut Reply) -> anyhow::Result<()> {
    let text = |key| attr(e, key).unwrap_or_default();
    match name {
        "config-auth" => reply.complete = text("type") == "complete",
        "auth" => reply.auth_id = text("id"),
        "client-cert-request" => reply.wants_certificate = true,
        "host-scan" => reply.host_scan = true,
        "sso-v2-login" => reply.sso = Some(Sso::default()),
        "form" if reply.form.is_none() => reply.form = Some(Form { action: text("action"), fields: Vec::new() }),
        "input" | "select" => {
            let Some(form) = &mut reply.form else { return Ok(()) };
            ensure!(form.fields.len() < MAX_FIELDS, "too many fields in the login form");
            let (field, label) = (text("name"), text("label"));
            form.fields.push(if name == "select" {
                Field::Select { name: field, label, options: Vec::new() }
            } else {
                Field::Input { name: field, kind: text("type").to_ascii_lowercase(), label, value: text("value") }
            });
        }
        "option" => {
            if let Some(Field::Select { options, .. }) = reply.form.as_mut().and_then(|f| f.fields.last_mut()) {
                ensure!(options.len() < MAX_OPTIONS, "too many choices in the login form");
                let selected = matches!(text("selected").as_str(), "true" | "selected");
                options.push(Choice { value: text("value"), label: String::new(), selected });
            }
        }
        _ => {}
    }
    Ok(())
}

/// Whether there was room.
fn push(content: &mut String, text: &str) -> bool {
    let room = content.len() + text.len() <= MAX_TEXT;
    if room {
        content.push_str(text);
    }
    room
}

fn attr(e: &BytesStart, name: &str) -> Option<String> {
    e.attributes()
        .flatten()
        .find(|a| a.key.local_name().as_ref() == name)
        .and_then(|a| a.normalized_value(XmlVersion::Implicit1_0).ok().map(|v| v.into_owned()))
}

/// Logins in a web page: in a window of ours, not in the user's browser.
const CAPABILITIES: &str = "<capabilities><auth-method>single-sign-on-v2</auth-method></capabilities>";

/// The first message: who we are and the address we came for.
pub fn init(address: &str, group: Option<&str>) -> Zeroizing<String> {
    message("init", &[address, group.unwrap_or_default(), CAPABILITIES], |body| {
        body.push_str(CAPABILITIES);
        if let Some(group) = group {
            tag(body, "group-select", group);
        }
        tag(body, "group-access", address);
    })
}

/// A form filled in: `fields` in the order of the form, the group apart.
pub fn answer(opaque: Option<&str>, fields: &[(String, Zeroizing<String>)], group: Option<&str>) -> Zeroizing<String> {
    let texts: Vec<&str> = fields
        .iter()
        .flat_map(|(name, value)| [name.as_str(), name, value])
        .chain([opaque.unwrap_or_default(), group.unwrap_or_default()])
        .collect();
    message("auth-reply", &texts, |body| {
        body.push_str(opaque.unwrap_or_default());
        body.push_str("<auth>");
        for (name, value) in fields {
            tag(body, name, value);
        }
        body.push_str("</auth>");
        if let Some(group) = group {
            tag(body, "group-select", group);
        }
    })
}

/// The buffer is sized for the worst case (every character of `texts`
/// escaped): a password in it is never copied elsewhere.
fn message(kind: &str, texts: &[&str], content: impl FnOnce(&mut String)) -> Zeroizing<String> {
    let capacity = 512 + texts.iter().map(|t| 6 * t.len() + 32).sum::<usize>();
    let mut body = Zeroizing::new(String::with_capacity(capacity));
    body.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<config-auth client=\"vpn\" type=\"");
    body.push_str(kind);
    body.push_str("\" aggregate-auth-version=\"2\"><version who=\"vpn\">");
    body.push_str(VERSION);
    body.push_str("</version><device-id>");
    body.push_str(DEVICE);
    body.push_str("</device-id>");
    content(&mut body);
    body.push_str("</config-auth>\n");
    debug_assert!(body.len() <= capacity);
    body
}

fn tag(body: &mut String, name: &str, value: &str) {
    for part in ["<", name, ">"] {
        body.push_str(part);
    }
    for c in value.chars() {
        match c {
            '&' => body.push_str("&amp;"),
            '<' => body.push_str("&lt;"),
            '>' => body.push_str("&gt;"),
            '"' => body.push_str("&quot;"),
            '\'' => body.push_str("&apos;"),
            c => body.push(c),
        }
    }
    for part in ["</", name, ">"] {
        body.push_str(part);
    }
}

/// Whether a field's name can be the element that answers it.
pub fn valid_name(name: &str) -> bool {
    name.len() <= 64
        && name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
}

#[cfg(test)]
mod tests {
    use rand::{Rng, SeedableRng};

    use super::*;

    /// Damaged messages are refused or read, never a panic.
    #[test]
    fn damaged_messages_do_not_panic() {
        let sample = "<?xml version=\"1.0\"?><config-auth type=\"auth-request\"><opaque is-for=\"sg\"><a b=\"c\">d&amp;é</a></opaque>\
                      <auth id=\"main\"><message id=\"1\" param1=\"x\">Hi %s</message><error id=\"2\" param1=\"y\">No %s</error>\
                      <form action=\"/auth\"><input type=\"text\" name=\"username\" label=\"U\"/><select name=\"group_list\">\
                      <option value=\"g\" selected=\"true\">G</option></select></form></auth></config-auth>";
        parse(sample).unwrap();
        let mut rng = rand::rngs::StdRng::seed_from_u64(66);
        for _ in 0..20_000 {
            let mut bytes = sample.as_bytes().to_vec();
            for _ in 0..rng.random_range(1..6) {
                let at = rng.random_range(0..bytes.len());
                match rng.random_range(0..4) {
                    0 => bytes[at] = rng.random(),
                    1 => bytes.truncate(at.max(1)),
                    2 => drop(bytes.drain(at..(at + 9).min(bytes.len()).max(at + 1))),
                    _ => bytes.extend_from_within(at..),
                }
                if bytes.is_empty() {
                    bytes.push(b'<');
                }
            }
            let _ = parse(&String::from_utf8_lossy(&bytes));
        }
    }

    /// As ocserv 1.3 sends it.
    const GROUPS: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="auth-request">
<version who="sg">0.1(1)</version>
<auth id="main">
<message>Please enter your username.</message>
<form method="post" action="/auth">
<input type="text" name="username" label="Username:" />
<select name="group_list" label="Group:">
<option value="staff">Staff members</option>
<option value="admins">Administrators</option>
</select>
</form></auth>
</config-auth>"#;

    /// The shape of an ASA's answers.
    const ASA: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="auth-request" aggregate-auth-version="2">
<opaque is-for="sg"><tunnel-group>Staff &amp; co</tunnel-group><config-hash>1700000000000</config-hash></opaque>
<auth id="main"><title>Login</title><message>Please enter your username and password.</message><banner></banner>
<error id="13" param1="7" param2="">Login failed, code %s&#46;</error>
<form><input type="text" name="username" label="Username:"></input>
<input type="password" name="password" label="Password:"></input>
<input type="hidden" name="nonce" value="a&quot;b"/>
<select name="group_list" label="GROUP:"><option selected="true">STAFF</option><option>ADMINS</option></select>
</form></auth></config-auth>"#;

    /// As a Meraki MX that takes SAML sends it.
    const SSO: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="auth-request" aggregate-auth-version="2">
<opaque is-for="sg"><auth-method>single-sign-on-v2</auth-method></opaque>
<auth id="main">
<title>Login</title>
<message>Please complete the authentication process in the AnyConnect Login window.</message>
<sso-v2-login>https://vpn.example.com/saml/sp/login?a=1&amp;b=2</sso-v2-login>
<sso-v2-login-final>https://vpn.example.com/saml/sp/login_final</sso-v2-login-final>
<sso-v2-token-cookie-name>acSamlv2Token</sso-v2-token-cookie-name>
<sso-v2-error-cookie-name>acSamlv2Error</sso-v2-error-cookie-name>
<form>
<input type="sso" name="sso-token"></input>
</form>
</auth>
</config-auth>"#;

    #[test]
    fn rules_by_domain() {
        // As a Meraki MX sends them.
        let rules = |attributes: &str| {
            let end = format!(
                "<config-auth type=\"complete\"><auth id=\"success\"/><config client=\"vpn\" type=\"private\">\
                 <opaque is-for=\"vpn-client\">{attributes}</opaque></config></config-auth>"
            );
            let reply = parse(&end).unwrap();
            assert!(reply.complete && reply.opaque.is_some());
            let text = |list: &[DomainPattern]| list.iter().map(ToString::to_string).collect::<Vec<_>>().join(" ");
            (text(&reply.domain_rules.excluded), text(&reply.domain_rules.included))
        };
        let both = "<custom-attr><dynamic-split-exclude-domains><![CDATA[Zoom.us,a.example, zoom.us,b_d,*.c.example]]>\
                    </dynamic-split-exclude-domains><dynamic-split-include-domains>crm.example</dynamic-split-include-domains></custom-attr>";
        assert_eq!(rules(both), ("*.zoom.us *.a.example *.c.example".into(), "*.crm.example".into()));
        assert_eq!(rules("<custom-attr><dynamic-split-exclude-domains/></custom-attr>"), Default::default());
        assert_eq!(
            rules("<dynamic-split-exclude-domains>a.example</dynamic-split-exclude-domains>"),
            Default::default()
        );
        let long = (0..300).map(|i| format!("some-long-name-{i}.example.com")).collect::<Vec<_>>().join(",");
        let many = rules(&format!(
            "<custom-attr><dynamic-split-exclude-domains>{long}</dynamic-split-exclude-domains></custom-attr>"
        ));
        assert_eq!(many.0.split(' ').count(), 300);
    }

    #[test]
    fn parses_a_web_login() {
        let reply = parse(SSO).unwrap();
        let sso = Sso {
            url: "https://vpn.example.com/saml/sp/login?a=1&b=2".into(),
            end_url: "https://vpn.example.com/saml/sp/login_final".into(),
            cookie: "acSamlv2Token".into(),
            error_cookie: "acSamlv2Error".into(),
        };
        assert_eq!(reply.sso, Some(sso));
        assert!(matches!(&reply.form.unwrap().fields[..], [Field::Input { kind, .. }] if kind == "sso"));
    }

    #[test]
    fn parses_ocserv_form() {
        let reply = parse(GROUPS).unwrap();
        assert!(!reply.complete && reply.error.is_none() && reply.opaque.is_none());
        assert_eq!((reply.auth_id.as_str(), reply.message.as_str()), ("main", "Please enter your username."));
        let form = reply.form.unwrap();
        assert_eq!(form.action, "/auth");
        let choice = |value: &str, label: &str| Choice { value: value.into(), label: label.into(), selected: false };
        assert_eq!(
            form.fields,
            [
                Field::Input {
                    name: "username".into(),
                    kind: "text".into(),
                    label: "Username:".into(),
                    value: String::new()
                },
                Field::Select {
                    name: "group_list".into(),
                    label: "Group:".into(),
                    options: vec![choice("staff", "Staff members"), choice("admins", "Administrators")]
                }
            ]
        );
    }

    #[test]
    fn parses_asa_form() {
        let reply = parse(ASA).unwrap();
        assert_eq!(reply.error.as_deref(), Some("Login failed, code 7."));
        assert_eq!(
            reply.opaque.as_deref(),
            Some(
                "<opaque is-for=\"sg\"><tunnel-group>Staff &amp; co</tunnel-group><config-hash>1700000000000</config-hash></opaque>"
            )
        );
        let form = reply.form.unwrap();
        assert!(matches!(&form.fields[2], Field::Input { kind, value, .. } if kind == "hidden" && value == "a\"b"));
        let Field::Select { options, .. } = &form.fields[3] else { panic!() };
        assert_eq!(options[0], Choice { value: "STAFF".into(), label: "STAFF".into(), selected: true });
        assert_eq!(options[1].value, "ADMINS");
    }

    #[test]
    fn parses_the_end_of_a_login() {
        let reply = parse(
            "<config-auth client='vpn' type='complete'><session-token>ab@12</session-token>\
             <auth id='success'><title>SSL VPN Service</title></auth></config-auth>",
        )
        .unwrap();
        assert!(reply.complete);
        assert_eq!(
            (reply.auth_id.as_str(), reply.session_token.as_ref().map(|t| t.as_str())),
            ("success", Some("ab@12"))
        );
    }

    #[test]
    fn refuses_other_and_oversized_documents() {
        assert!(parse("<html><body>portal</body></html>").is_err());
        assert!(parse("").is_err());
        assert!(parse("<config-auth><auth>").is_err(), "truncated");
        let deep = format!("<config-auth>{}{}</config-auth>", "<a>".repeat(20), "</a>".repeat(20));
        assert!(parse(&deep).is_err());
        let fields = format!("<config-auth><form>{}</form></config-auth>", "<input name='a'/>".repeat(33));
        assert!(parse(&fields).is_err());
        assert!(parse(&format!("<config-auth>{}</config-auth>", " ".repeat(MAX_MESSAGE))).is_err());
    }

    #[test]
    fn answers_are_escaped_in_one_buffer() {
        let secret = "&<>\"'é".repeat(200);
        let fields = [("password".to_owned(), Zeroizing::new(secret))];
        let body = answer(Some("<opaque/>"), &fields, Some("R&D"));
        assert!(body.contains("<opaque/><auth><password>&amp;&lt;&gt;&quot;&apos;é"));
        assert!(body.contains("</password></auth><group-select>R&amp;D</group-select></config-auth>"));
        let hello = init("https://vpn.example.com/staff", None);
        assert!(hello.contains("type=\"init\"") && !hello.contains("group-select"));
        assert!(hello.contains("<group-access>https://vpn.example.com/staff</group-access>"));
    }

    #[test]
    fn field_names() {
        assert!(valid_name("secondary_password") && valid_name("a.b-c"));
        for bad in ["", "a b", "1a", "a>b", "a/"] {
            assert!(!valid_name(bad), "{bad}");
        }
    }
}
