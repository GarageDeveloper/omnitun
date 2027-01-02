//! AnyConnect profiles: Cisco AnyConnect / Secure Client SSL VPN gateways
//! (ASA, FTD, Meraki) and ocserv. A login in XML over HTTPS, then IP
//! packets in a TLS connection.

use serde::{Deserialize, Serialize};

#[derive(Clone, Serialize, Deserialize)]
pub struct AnyConnectProfile {
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    /// Path of the address people are given (`vpn.example.com/staff`),
    /// which selects a connection profile; `UserGroup` in AnyConnect XML
    /// profiles.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_group: Option<String>,
    /// Group to choose, by its name or label, when the gateway lists some;
    /// asked when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    /// Sent instead of ours: some gateways only accept Cisco's client.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    /// Follow the domains the gateway keeps outside the tunnel, or sends
    /// through it ([`crate::DomainRules`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub gateway_domains: bool,
    /// SHA-256 fingerprints (hex) of accepted gateway certificates, for
    /// self-signed ones. Empty: normal PKI validation.
    #[serde(default)]
    pub trusted_cert: Vec<String>,
    /// Additional CA bundle (PEM file), read by omnitunctl as the user.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_file: Option<String>,
    /// Client certificate and key (PEM files), read by omnitunctl as the
    /// user.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_cert: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_key: Option<String>,
    /// Contents of the files above: the daemon never opens user-supplied
    /// paths.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_pem: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_cert_pem: Option<String>,
    /// The client keeps the key: it signs for the engine (see
    /// [`crate::SignRequest`]) and never sends this field to the daemon.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_key_pem: Option<String>,
    /// Client certificate of the user's Keychain, by SHA-256 (hex); the
    /// key stays in the Keychain. Replaces the PEM files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_certificate: Option<String>,
    /// That certificate's chain (PEM), added by the client at each
    /// connection, never stored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_chain_pem: Option<String>,
    /// Certificate authorities the user's Keychain trusts (PEM), added by
    /// the client at each connection, never stored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keychain_ca_pem: Option<String>,
}

/// The client key is never written to logs.
impl std::fmt::Debug for AnyConnectProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnyConnectProfile")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("user_group", &self.user_group)
            .field("group", &self.group)
            .field("username", &self.username)
            .field("user_agent", &self.user_agent)
            .field("gateway_domains", &self.gateway_domains)
            .field("trusted_cert", &self.trusted_cert)
            .field("ca_file", &self.ca_file)
            .field("client_cert", &self.client_cert)
            .field("client_key", &self.client_key)
            .field("ca_pem", &self.ca_pem.as_ref().map(|_| "…"))
            .field("client_cert_pem", &self.client_cert_pem.as_ref().map(|_| "…"))
            .field("client_key_pem", &self.client_key_pem.as_ref().map(|_| "<redacted>"))
            .field("client_certificate", &self.client_certificate)
            .field("client_chain_pem", &self.client_chain_pem.as_ref().map(|_| "…"))
            .field("keychain_ca_pem", &self.keychain_ca_pem.as_ref().map(|_| "…"))
            .finish()
    }
}

fn default_port() -> u16 {
    443
}

const MAX_TEXT: usize = 128;

/// A path of the gateway, without the slash before it.
pub fn valid_user_group(group: &str) -> bool {
    !group.is_empty()
        && group.len() <= MAX_TEXT
        && !group.starts_with('/')
        && group.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._~%+/".contains(&b))
}

impl AnyConnectProfile {
    pub fn validate(&self) -> anyhow::Result<()> {
        use anyhow::ensure;
        if let Some(group) = &self.user_group {
            ensure!(valid_user_group(group), "the group URL is the path after the server's address, as in \"staff\"");
        }
        for (what, text) in [("group", &self.group), ("username", &self.username)] {
            let ok = text.as_ref().is_none_or(|t| !t.is_empty() && !t.chars().any(char::is_control));
            ensure!(ok, "the {what} must be a line of text");
        }
        // It goes into HTTP headers.
        let agent = self.user_agent.as_ref();
        ensure!(
            agent.is_none_or(|a| {
                !a.is_empty() && a.len() <= MAX_TEXT && a.bytes().all(|b| (b' '..=b'~').contains(&b))
            }),
            "the client name (user_agent) must be one line of at most {MAX_TEXT} ASCII characters"
        );
        crate::profile::check_pins(&self.trusted_cert)?;
        if let Some(certificate) = &self.client_certificate {
            ensure!(
                self.client_cert.is_none() && self.client_key.is_none() && self.client_cert_pem.is_none(),
                "client_certificate (Keychain) replaces client_cert and client_key"
            );
            ensure!(crate::profile::is_sha256_hex(certificate), "client_certificate must be the certificate's SHA-256");
        }
        Ok(())
    }

    /// Replaces file paths with their contents (done by the client).
    pub fn inline_files(&mut self) -> anyhow::Result<()> {
        use anyhow::Context;
        for (path, pem) in [
            (&mut self.ca_file, &mut self.ca_pem),
            (&mut self.client_cert, &mut self.client_cert_pem),
            (&mut self.client_key, &mut self.client_key_pem),
        ] {
            if let Some(path) = path.as_ref() {
                *pem = Some(std::fs::read_to_string(path).with_context(|| format!("cannot read {path}"))?);
            }
            *path = None;
        }
        Ok(())
    }

    pub fn has_file_paths(&self) -> bool {
        self.ca_file.is_some() || self.client_cert.is_some() || self.client_key.is_some()
    }
}

#[cfg(test)]
mod tests {
    use crate::{Profile, ProtocolConfig};

    fn profile(extra: &str) -> Profile {
        toml::from_str(&format!("name = \"t\"\nprotocol = \"anyconnect\"\nhost = \"vpn.example.com\"\n{extra}"))
            .unwrap()
    }

    #[test]
    fn validation() {
        let p = profile("");
        assert!(p.validate().is_ok());
        assert_eq!((p.protocol.name(), p.protocol.endpoint()), ("anyconnect", ("vpn.example.com", 443)));
        for ok in ["user_group = \"staff/eu\"", "group = \"Équipe\"", "user_agent = \"AnyConnect Darwin 5.1\""] {
            assert!(profile(ok).validate().is_ok(), "{ok}");
        }
        for bad in [
            "user_group = \"/staff\"",
            "user_group = \"a?b\"",
            "user_group = \"a b\"",
            "user_group = \"\"",
            "group = \"a\\nb\"",
            "username = \"\"",
            "user_agent = \"a\\r\\nX-Evil: 1\"",
            "trusted_cert = [\"ab12\"]",
            "client_certificate = \"ab12\"",
        ] {
            assert!(profile(bad).validate().is_err(), "{bad}");
        }
        let both = format!("client_certificate = \"{}\"\nclient_cert = \"c.pem\"", "ab".repeat(32));
        assert!(profile(&both).validate().is_err());
    }

    #[test]
    fn debug_output_hides_the_client_key() {
        let text = format!("{:?}", profile("client_key_pem = \"SECRET-KEY\""));
        assert!(text.contains("vpn.example.com") && !text.contains("SECRET-KEY"), "{text}");
    }

    #[test]
    fn files_are_inlined() {
        let path = std::env::temp_dir().join(format!("omnitun-anyconnect-{}.pem", std::process::id()));
        std::fs::write(&path, "PEM").unwrap();
        let mut p = profile("ca_pem = \"kept\"");
        let ProtocolConfig::AnyConnect(a) = &mut p.protocol else { panic!() };
        a.client_cert = Some(path.to_str().unwrap().into());
        assert!(a.has_file_paths());
        a.inline_files().unwrap();
        std::fs::remove_file(&path).unwrap();
        assert!(!a.has_file_paths());
        assert_eq!((a.client_cert_pem.as_deref(), a.ca_pem.as_deref()), (Some("PEM"), Some("kept")));
    }
}
