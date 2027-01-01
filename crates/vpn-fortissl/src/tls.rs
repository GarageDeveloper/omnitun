//! The gateway's TLS settings, taken from the profile.

use anyhow::bail;
use vpn_core::FortiSslProfile;
use vpn_tls::GatewaySettings;

pub fn settings(profile: &FortiSslProfile) -> anyhow::Result<GatewaySettings<'_>> {
    if profile.has_file_paths() {
        bail!("certificate files must be inlined by the client, not read by the daemon");
    }
    if profile.client_key_pem.is_some() {
        bail!("the client certificate's key stays with the user's client");
    }
    Ok(GatewaySettings {
        host: &profile.host,
        port: profile.port,
        trusted_cert: &profile.trusted_cert,
        ca_pem: profile.ca_pem.as_deref(),
        keychain_ca_pem: profile.keychain_ca_pem.as_deref(),
        // From the Keychain, or the PEM file the client inlined.
        client_chain: profile.client_chain_pem.as_deref().or(profile.client_cert_pem.as_deref()),
        resume: true,
    })
}
