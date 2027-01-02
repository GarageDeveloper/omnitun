//! Client for Cisco AnyConnect / Secure Client SSL VPN gateways and ocserv:
//! login in XML over HTTPS, then IP packets over TLS (CSTP), or DTLS where UDP
//! goes through. Written from draft-mavrogiannopoulos-openconnect and tests
//! against ocserv and a Meraki MX.

mod auth;
mod config;
mod cstp;
mod dtls;
mod strap;
mod tunnel;
mod udp;
mod xml;

use std::time::Duration;

use anyhow::{Context, bail};
use async_trait::async_trait;
use vpn_core::{AnyConnectProfile, Engine, PacketIo, SessionContext, TunnelSettings};
use vpn_tls::http::Client;
use vpn_tls::{Endpoint, GatewaySettings};

use crate::strap::Strap;
use crate::tunnel::{Session, Tunnel};

/// Recent Cisco gateways answer "404 Not Found" to clients whose name does
/// not start with "AnyConnect"; ocserv takes it for Cisco's client.
const USER_AGENT: &str = concat!("AnyConnect-compatible Omnitun ", env!("CARGO_PKG_VERSION"));

fn client_name(profile: &AnyConnectProfile) -> &str {
    profile.user_agent.as_deref().unwrap_or(USER_AGENT)
}

pub struct AnyConnectEngine {
    profile: AnyConnectProfile,
    session: Option<Session>,
    tunnel: Option<Tunnel>,
}

impl AnyConnectEngine {
    pub fn new(profile: AnyConnectProfile) -> Self {
        Self { profile, session: None, tunnel: None }
    }
}

fn tls_settings(profile: &AnyConnectProfile) -> anyhow::Result<GatewaySettings<'_>> {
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
        // ocserv forgets the client certificate in a resumed TLS session.
        resume: false,
    })
}

/// A gateway's text for people: one line, without control or invisible
/// characters.
/// Entries of a list from the gateway that are of no use: one line in the
/// log, however many they are.
#[derive(Default)]
struct Ignored {
    count: usize,
    first: String,
}

impl Ignored {
    fn add(&mut self, entry: &str) {
        if self.count == 0 {
            self.first = clean(entry);
        }
        self.count += 1;
    }

    fn log(&self, what: &str) {
        match self.count {
            0 => {}
            1 => tracing::warn!("ignoring a {what} from the gateway: {:?}", self.first),
            n => tracing::warn!("ignoring {n} {what}s from the gateway, such as {:?}", self.first),
        }
    }
}

fn clean(text: &str) -> String {
    let spaced = text.chars().map(|c| if c.is_whitespace() { ' ' } else { c });
    let text: String = spaced.filter(|c| !c.is_control() && !vpn_core::is_invisible(*c)).take(200).collect();
    text.trim().to_owned()
}

#[async_trait]
impl Engine for AnyConnectEngine {
    async fn connect(&mut self, ctx: &SessionContext) -> anyhow::Result<TunnelSettings> {
        let profile = &self.profile;
        let addr = vpn_tls::resolve(&profile.host, profile.port).await?;
        let (endpoint, stream, _) = Endpoint::verified(&tls_settings(profile)?, addr, ctx).await?;
        let user_agent = client_name(profile);
        // One connection for all as long as the gateway keeps it: each
        // takes a signature with the client certificate.
        let mut client = Client::new(endpoint, &profile.host, profile.port, user_agent);
        let strap = Strap::for_connection(&stream)?;
        client.set_connection(stream);

        let (cookie, domain_rules) = auth::login(&mut client, profile, strap.as_ref(), ctx).await?;
        tracing::info!(session = ctx.name, "authenticated to {}", profile.host);
        let session = self.session.insert(Session::new(&ctx.name, &client, cookie, strap));

        let tunnel = session.open(client.take_connection()).await?;
        tracing::debug!(session = ctx.name, config = ?tunnel.config, "tunnel configuration");
        let settings = TunnelSettings { domain_rules, ..tunnel.config.settings(addr.ip()) };
        tracing::info!(
            session = ctx.name,
            address = %settings.address,
            routes = settings.routes.len(),
            full_tunnel = settings.full_tunnel,
            "tunnel up"
        );
        self.tunnel = Some(tunnel);
        Ok(settings)
    }

    async fn run(&mut self, ctx: &SessionContext, io: PacketIo) -> anyhow::Result<()> {
        let session = self.session.as_ref().context("run called before connect")?;
        session.run(&mut self.tunnel, ctx, io).await
    }

    async fn disconnect(&mut self) -> anyhow::Result<()> {
        self.session = None;
        if let Some(tunnel) = self.tunnel.take() {
            match tokio::time::timeout(Duration::from_secs(3), tunnel.log_out()).await {
                Ok(Ok(())) => tracing::debug!("logged out of {}", self.profile.host),
                Ok(Err(e)) => tracing::debug!("logout failed: {e:#}"),
                Err(_) => tracing::debug!("logout timed out"),
            }
        }
        Ok(())
    }
}
