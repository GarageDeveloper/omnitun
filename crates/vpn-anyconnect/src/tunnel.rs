//! The tunnel, opened with `CONNECT /CSCOSSLC/tunnel` and the session
//! cookie: packets, probes and keepalives, new keys, and the same session
//! resumed when the connection is lost.

use std::time::Duration;

use anyhow::{Context, anyhow, bail};
use rustls::ProtocolVersion;
use tokio::io::AsyncWriteExt;
use tokio::time::{Instant, sleep, sleep_until, timeout};
use vpn_core::failure::kind_of;
use vpn_core::{FailureKind, PacketIo, SessionContext, failure};
use vpn_tls::http::{Client, joined, read_head};
use vpn_tls::{Endpoint, Stream};
use zeroize::Zeroizing;

use crate::clean;
use crate::config::{self, Config, RekeyMethod};
use crate::cstp::{self, Link};
use crate::dtls::{self, Params, SUITES};
use crate::strap::Strap;
use crate::udp::Udp;

const ANSWER_TIMEOUT: Duration = Duration::from_secs(30);
/// Silences of the DPD interval after which the gateway is gone.
const DPD_TRIES: u32 = 3;
/// How long to try to resume the session: longer, the daemon knows better
/// (another network, another address of the gateway).
const RESUME_TIME: Duration = Duration::from_secs(60);
const MAX_RESUME_DELAY: Duration = Duration::from_secs(10);
/// A connection this short does not count as resumed.
const SHORT: Duration = Duration::from_secs(10);
const MAX_SHORT: u32 = 3;
/// DISCONNECT reason of a user who logs out: the session ends with it.
const LOGGED_OUT: &[u8] = b"\xb0Client disconnected";

/// What a session is opened, and resumed, with.
pub struct Session {
    name: String,
    endpoint: Endpoint,
    host_header: String,
    user_agent: String,
    cookie: Zeroizing<String>,
    strap: Option<Strap>,
}

pub struct Tunnel {
    link: Link<Stream>,
    udp: Udp,
    pub config: Config,
    opened: Instant,
}

enum OpenError {
    /// The gateway answered, and does not want this session.
    Refused(anyhow::Error),
    Failed(anyhow::Error),
}

/// Why packets stopped.
enum End {
    /// By our side.
    Stopped,
    /// The gateway ended the session.
    Closed(anyhow::Error),
    /// The connection broke; the session may still be there.
    Lost(anyhow::Error),
    Rekey,
}

impl Session {
    pub fn new(name: &str, client: &Client, cookie: Zeroizing<String>, strap: Option<Strap>) -> Self {
        Self {
            name: name.to_owned(),
            endpoint: client.endpoint().clone(),
            host_header: client.host_header().to_owned(),
            user_agent: client.user_agent().to_owned(),
            cookie,
            strap,
        }
    }

    /// `stream`: the connection of the login, if the gateway kept it.
    pub async fn open(&self, stream: Option<Stream>) -> anyhow::Result<Tunnel> {
        if let Some(stream) = stream {
            match self.open_on(stream).await {
                Ok(tunnel) => return Ok(tunnel),
                Err(OpenError::Refused(e)) => return Err(e),
                Err(OpenError::Failed(e)) => tracing::debug!("the login's connection failed ({e:#}), reconnecting"),
            }
        }
        self.try_open().await.map_err(|e| match e {
            OpenError::Refused(e) | OpenError::Failed(e) => e,
        })
    }

    async fn try_open(&self) -> Result<Tunnel, OpenError> {
        self.open_on(self.endpoint.connect().await.map_err(OpenError::Failed)?).await
    }

    async fn open_on(&self, mut stream: Stream) -> Result<Tunnel, OpenError> {
        use OpenError::{Failed, Refused};
        let proof = match &self.strap {
            Some(strap) => strap.proof(&stream).map_err(Failed)?,
            None => String::new(),
        };
        // Meraki MX gateways want the protocol's name as Cisco's client writes
        // it, and the proof: without either, HTTP 401.
        // A new secret for each connection.
        let master = dtls::new_master().map_err(Failed)?;
        let mut secret = Zeroizing::new([0; 96]);
        hex::encode_to_slice(master.as_slice(), &mut *secret).expect("twice the length");
        let secret = std::str::from_utf8(&*secret).expect("hexadecimal");
        let suites = SUITES.map(|s| s.name).join(":");
        let request = joined(&[
            "CONNECT /CSCOSSLC/tunnel HTTP/1.1\r\nHost: ",
            &self.host_header,
            "\r\nUser-Agent: ",
            &self.user_agent,
            "\r\nCookie: webvpn=",
            &self.cookie,
            "\r\nX-CSTP-Version: 1\r\nX-CSTP-Protocol: Copyright (c) 2004 Cisco Systems, Inc.\r\nX-CSTP-Hostname: omnitun\r\nX-CSTP-Base-MTU: 1500\r\nX-CSTP-MTU: 1400\r\n\
             X-CSTP-Address-Type: IPv4\r\nX-DTLS12-CipherSuite: ",
            &suites,
            "\r\nX-DTLS-Master-Secret: ",
            secret,
            "\r\n",
            &proof,
            "\r\n",
        ]);
        let exchange = async {
            stream.write_all(request.as_bytes()).await?;
            stream.flush().await?;
            read_head(&mut stream).await
        };
        let head = timeout(ANSWER_TIMEOUT, exchange)
            .await
            .map_err(|_| Failed(failure(FailureKind::Timeout, "the gateway did not open the tunnel in time")))?
            .context("no valid answer to the tunnel request")
            .map_err(Failed)?;
        if head.status != 200 {
            let named = head.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("x-reason"));
            let reason = clean(named.map_or(head.reason.as_str(), |(_, v)| v));
            return Err(Refused(anyhow!("the gateway refused the tunnel: HTTP {} {reason}", head.status)));
        }
        let mut config = config::parse(&head.headers).map_err(Refused)?;
        let offer = config::dtls(&head.headers);
        if let Some(mtu) = offer.as_ref().and_then(|o| o.mtu) {
            config.limit_mtu(mtu);
        }
        let timers = offer.as_ref().map(|o| o.timers).unwrap_or_default();
        let params = offer.map(|offer| Params {
            gateway: (self.endpoint.addr.ip(), offer.port).into(),
            suite: offer.suite,
            session_id: offer.session_id,
            master,
            mtu: config.mtu,
        });
        let udp = Udp::new(&self.name, params, timers);
        Ok(Tunnel { link: Link::new(stream, &head.rest), udp, config, opened: Instant::now() })
    }

    /// Carries packets until the session is over. `tunnel` is the last
    /// connection, `None` once lost.
    pub async fn run(&self, tunnel: &mut Option<Tunnel>, ctx: &SessionContext, mut io: PacketIo) -> anyhow::Result<()> {
        let mut short = 0;
        let mtu = tunnel.as_ref().context("no tunnel")?.config.mtu;
        loop {
            let current = tunnel.as_mut().context("no tunnel")?;
            let reason = match current.pump(ctx, &mut io).await {
                End::Stopped => return Ok(()),
                End::Closed(e) => {
                    *tunnel = None;
                    return Err(e);
                }
                End::Rekey => None,
                End::Lost(e) => Some(e),
            };
            let (config, opened) = (current.config.clone(), current.opened);
            // Without a DISCONNECT: the session stays.
            *tunnel = None;
            match &reason {
                None => tracing::info!(session = ctx.name, "new tunnel connection for new keys"),
                Some(e) => {
                    tracing::warn!(session = ctx.name, "{e:#}; resuming the session");
                    short = if opened.elapsed() < SHORT { short + 1 } else { 0 };
                    if short >= MAX_SHORT {
                        bail!("the tunnel does not hold: {e:#}");
                    }
                }
            }
            let Some(mut resumed) = self.resume(ctx).await? else { return Ok(()) };
            let (new, address) = (resumed.config.address, config.address);
            if new != address {
                *tunnel = Some(resumed);
                bail!("the gateway resumed the session with another address ({new} instead of {address})");
            }
            // The interface keeps what it was set up with: a new session
            // takes the new settings, and the daemon checks them.
            if !resumed.config.same_network(&config) {
                *tunnel = Some(resumed);
                bail!("the gateway changed the routes or the DNS of the session");
            }
            resumed.udp.carry(mtu);
            tracing::info!(session = ctx.name, "session resumed");
            *tunnel = Some(resumed);
        }
    }

    /// Opens the tunnel again with the same cookie; `None` when stopped.
    async fn resume(&self, ctx: &SessionContext) -> anyhow::Result<Option<Tunnel>> {
        let deadline = Instant::now() + RESUME_TIME;
        let mut delay = Duration::from_millis(500);
        loop {
            let opened = tokio::select! {
                _ = ctx.cancel.cancelled() => return Ok(None),
                opened = self.try_open() => opened,
            };
            let error = match opened {
                Ok(tunnel) => return Ok(Some(tunnel)),
                Err(OpenError::Refused(e)) => return Err(e.context("the session cannot be resumed")),
                Err(OpenError::Failed(e)) => e,
            };
            // Someone else answers at the gateway's address.
            let certificate = matches!(
                kind_of(&error),
                FailureKind::CertificateUntrusted { .. } | FailureKind::CertificateChanged { .. }
            );
            if certificate || Instant::now() + delay >= deadline {
                return Err(error.context("the session cannot be resumed"));
            }
            tracing::debug!(session = ctx.name, "cannot resume yet: {error:#}");
            tokio::select! {
                _ = ctx.cancel.cancelled() => return Ok(None),
                _ = sleep(delay) => {}
            }
            delay = (delay * 2).min(MAX_RESUME_DELAY);
        }
    }
}

impl Tunnel {
    async fn pump(&mut self, ctx: &SessionContext, io: &mut PacketIo) -> End {
        let timers = self.config.timers;
        let after = |last: Instant, delay: Option<Duration>| delay.map(|d| last + d);
        let start = Instant::now();
        let (mut received, mut probed, mut sent) = (start, start, start);
        let mut rekey_at = after(start, timers.rekey.map(|(time, _)| time));
        loop {
            let probe_at = after(received.max(probed), timers.dpd);
            let dead_at = after(received, timers.dpd.map(|d| d * DPD_TRIES));
            let keepalive_at = after(sent, timers.keepalive);
            let next = [probe_at, dead_at, keepalive_at, rekey_at].into_iter().flatten().min();
            tokio::select! {
                _ = ctx.cancel.cancelled() => return End::Stopped,
                frame = self.link.next() => {
                    let frame = match frame {
                        Ok(Some(frame)) => frame,
                        Ok(None) => return End::Lost(anyhow!("tunnel closed by the gateway")),
                        Err(e) => return End::Lost(e),
                    };
                    received = Instant::now();
                    let answer = match frame.kind {
                        // IPv4 only: IPv6 is blocked into the tunnel interface.
                        cstp::DATA if frame.payload.first().is_some_and(|b| b >> 4 == 4) => {
                            ctx.stats.record_rx(frame.payload.len());
                            if io.to_tun.send(frame.payload).await.is_err() {
                                return End::Stopped;
                            }
                            None
                        }
                        cstp::DPD_REQUEST => Some((cstp::DPD_RESPONSE, frame.payload)),
                        // Keepalives answer each other: not in a loop.
                        cstp::KEEPALIVE if sent.elapsed() > Duration::from_secs(5) => {
                            Some((cstp::KEEPALIVE, Default::default()))
                        }
                        cstp::DISCONNECT => {
                            let reason = clean(&String::from_utf8_lossy(frame.payload.get(1..).unwrap_or_default()));
                            let reason = if reason.is_empty() { String::new() } else { format!(": {reason}") };
                            return End::Closed(anyhow!("the gateway ended the session{reason}"));
                        }
                        cstp::TERMINATE => return End::Closed(anyhow!("the gateway is shutting down")),
                        _ => None,
                    };
                    // One answer waiting at most per frame queued: a gateway
                    // that does not read cannot fill our memory.
                    if let Some((kind, payload)) = answer && !self.link.congested() {
                        if let Err(e) = self.link.send(kind, &payload) {
                            return End::Lost(e);
                        }
                        sent = Instant::now();
                    }
                }
                packet = self.udp.next() => {
                    if packet.first().is_some_and(|b| b >> 4 == 4) {
                        ctx.stats.record_rx(packet.len());
                        if io.to_tun.send(packet).await.is_err() {
                            return End::Stopped;
                        }
                    }
                }
                packet = io.from_tun.recv(), if self.udp.is_up() || !self.link.congested() => {
                    let Some(packet) = packet else { return End::Stopped };
                    if packet.first().is_some_and(|b| b >> 4 == 4) {
                        ctx.stats.record_tx(packet.len());
                        // The timers below are those of the TLS connection.
                        if self.udp.is_up() {
                            self.udp.send(&packet).await;
                            continue;
                        }
                        if let Err(e) = self.link.send(cstp::DATA, &packet) {
                            tracing::debug!("packet dropped: {e:#}");
                        }
                        sent = Instant::now();
                    }
                }
                _ = sleep_until(next.unwrap_or(start)), if next.is_some() => {
                    let now = Instant::now();
                    let due = |at: Option<Instant>| at.is_some_and(|at| at <= now);
                    if due(dead_at) {
                        return End::Lost(anyhow!("the gateway does not answer any more"));
                    }
                    if due(rekey_at) {
                        let Some((time, method)) = timers.rekey else { continue };
                        if method == RekeyMethod::NewTunnel || !self.refresh_keys() {
                            return End::Rekey;
                        }
                        tracing::debug!(session = ctx.name, "new TLS keys");
                        rekey_at = Some(now + time);
                    }
                    let kind = if due(probe_at) {
                        probed = now;
                        cstp::DPD_REQUEST
                    } else if due(keepalive_at) {
                        cstp::KEEPALIVE
                    } else {
                        continue;
                    };
                    sent = now;
                    if !self.link.congested() && let Err(e) = self.link.send(kind, &[]) {
                        return End::Lost(e);
                    }
                }
            }
        }
    }

    /// New keys for both directions: a KeyUpdate in TLS 1.3. In TLS 1.2 it
    /// takes a renegotiation, which rustls does not do.
    fn refresh_keys(&mut self) -> bool {
        let (_, connection) = self.link.stream().get_mut();
        connection.protocol_version() == Some(ProtocolVersion::TLSv1_3) && connection.refresh_traffic_keys().is_ok()
    }

    /// Ends the session on the gateway: its cookie is no longer valid.
    pub async fn log_out(mut self) -> anyhow::Result<()> {
        self.udp.close();
        self.link.send(cstp::DISCONNECT, LOGGED_OUT)?;
        self.link.flush().await?;
        self.link.stream().shutdown().await?;
        Ok(())
    }
}
