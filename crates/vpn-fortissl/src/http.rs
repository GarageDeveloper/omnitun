//! What is particular to the FortiGate web portal: its session cookie and
//! its URL-encoded forms.

pub use vpn_tls::http::{Client, Response};
use zeroize::Zeroizing;

pub const USER_AGENT: &str = "Mozilla/5.0 SV1";

/// Value of `SVPNCOOKIE`, once the portal has issued a non-empty one.
pub fn session_cookie(client: &Client) -> Option<&str> {
    client.cookie("SVPNCOOKIE")
}

pub async fn post_form(client: &mut Client, path: &str, form: &[(&str, &str)]) -> anyhow::Result<Response> {
    client.post(path, "Content-Type: application/x-www-form-urlencoded\r\n", encode_form(form)).await
}

/// The form, URL-encoded into one buffer sized for the worst case (every
/// byte escaped): a password in it is never copied elsewhere.
pub fn encode_form(fields: &[(&str, &str)]) -> Zeroizing<String> {
    let capacity = fields.iter().map(|(k, v)| 3 * (k.len() + v.len()) + 2).sum();
    let mut out = Zeroizing::new(String::with_capacity(capacity));
    for (i, (k, v)) in fields.iter().enumerate() {
        if i > 0 {
            out.push('&');
        }
        urlencode_into(&mut out, k);
        out.push('=');
        urlencode_into(&mut out, v);
    }
    out
}

pub fn urlencode(s: &str) -> String {
    let mut out = String::with_capacity(3 * s.len());
    urlencode_into(&mut out, s);
    out
}

fn urlencode_into(out: &mut String, s: &str) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[usize::from(b >> 4)] as char);
            out.push(HEX[usize::from(b & 15)] as char);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn form_encoding() {
        assert_eq!(
            encode_form(&[("username", "a b"), ("credential", "p&=é")]).as_str(),
            "username=a%20b&credential=p%26%3D%C3%A9"
        );
    }
}
