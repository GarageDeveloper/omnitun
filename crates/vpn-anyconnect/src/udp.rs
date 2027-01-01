//! When packets go over DTLS: as soon as it is known to work, and back into
//! the TLS connection, always there, when it stops. Opening it never delays
//! the tunnel, and failing to never ends it.

use std::future::{Future, pending};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::time::{Instant, sleep_until};

use crate::cstp;
use crate::dtls::{Channel, Params};

/// Before another attempt: doubled at each failure.
const FIRST_RETRY: Duration = Duration::from_secs(30);
const MAX_RETRY: Duration = Duration::from_secs(600);
/// Packets sent without anything back for this long: is the gateway there?
const DOUBT: Duration = Duration::from_secs(2);
/// Small packets may go through and large ones not (a network with a smaller
/// MTU): while packets are sent, one of full size is tried this often.
const FULL_SIZE_AGAIN: Duration = Duration::from_secs(10);
const PROBE_AGAIN: Duration = Duration::from_secs(1);
/// Probes without an answer before packets go over TLS meanwhile, and
/// before the channel is given up.
const DOUBTFUL_PROBES: u32 = 2;
const MAX_PROBES: u32 = 5;

#[derive(Debug, Clone, Copy, Default)]
pub struct Timers {
    pub dpd: Option<Duration>,
    pub keepalive: Option<Duration>,
    /// New keys after this time.
    pub rekey: Option<Duration>,
}

type Opening = Pin<Box<dyn Future<Output = anyhow::Result<Channel>> + Send + Sync>>;

struct Active {
    channel: Channel,
    /// Since when packets go over UDP, whatever the keys.
    since: Instant,
    /// When these keys were agreed.
    keyed: Instant,
    received: Instant,
    sent: Instant,
    /// The first packet sent since something came.
    waiting: Option<Instant>,
    /// Probes without an answer, all of full size. Only an answer to one
    /// ends the doubt: other packets may be small.
    probes: u32,
    probed: Instant,
    /// The last time a probe was answered, and whether packets went out since.
    proven: Instant,
    used: bool,
}

pub struct Udp {
    session: String,
    params: Option<Arc<Params>>,
    timers: Timers,
    active: Option<Active>,
    opening: Option<Opening>,
    open_at: Option<Instant>,
    retry: Duration,
}

impl Udp {
    /// Without `params`, the gateway does no DTLS.
    pub fn new(session: &str, params: Option<Params>, timers: Timers) -> Self {
        let open_at = params.is_some().then(Instant::now);
        let params = params.map(Arc::new);
        Self { session: session.to_owned(), params, timers, active: None, opening: None, open_at, retry: FIRST_RETRY }
    }

    /// The size of packets to carry: that of the interface, which stays as
    /// it was when the session resumes. Before the channel opens.
    pub fn carry(&mut self, mtu: u16) {
        if let Some(params) = self.params.as_mut().and_then(Arc::get_mut) {
            params.mtu = mtu;
        }
    }

    /// Whether packets should go here.
    pub fn is_up(&self) -> bool {
        self.active.as_ref().is_some_and(|a| a.probes < DOUBTFUL_PROBES)
    }

    /// Only when up.
    pub async fn send(&mut self, packet: &[u8]) {
        let Some(active) = &mut self.active else { return };
        let now = Instant::now();
        (active.sent, active.used) = (now, true);
        active.waiting.get_or_insert(now);
        if let Err(e) = active.channel.send_data(packet).await {
            self.lost(&e);
        }
    }

    /// The next packet received. Meanwhile opens the channel, watches it
    /// and gives it up. Nothing is lost when cancelled.
    pub async fn next(&mut self) -> Bytes {
        loop {
            if let Some(packet) = self.active.as_mut().and_then(|a| a.channel.early()) {
                return packet;
            }
            let wake = [self.open_at, self.active.as_ref().and_then(|a| a.wake(&self.timers))];
            let wake = wake.into_iter().flatten().min();
            tokio::select! {
                opened = async { match &mut self.opening { Some(o) => o.await, None => pending().await } } => {
                    self.opening = None;
                    self.opened(opened);
                }
                message = async { match &mut self.active { Some(a) => a.channel.recv().await, None => pending().await } } => {
                    let (kind, payload) = match message {
                        Ok(message) => message,
                        Err(e) => { self.lost(&e); continue }
                    };
                    let Some(active) = &mut self.active else { continue };
                    active.received = Instant::now();
                    active.waiting = None;
                    match kind {
                        cstp::DATA => return payload,
                        cstp::DPD_RESPONSE => {
                            (active.probes, active.used, active.proven) = (0, false, active.received);
                        }
                        cstp::DPD_REQUEST => self.say(cstp::DPD_RESPONSE, &payload),
                        _ => {}
                    }
                }
                _ = async { match wake { Some(at) => sleep_until(at).await, None => pending().await } } => self.due(),
            }
        }
    }

    fn opened(&mut self, opened: anyhow::Result<Channel>) {
        match opened {
            Ok(channel) => {
                if self.active.is_none() {
                    tracing::info!(session = self.session, "packets go over DTLS (UDP)");
                } else {
                    tracing::debug!(session = self.session, "new DTLS keys");
                }
                let now = Instant::now();
                self.active = Some(Active {
                    channel,
                    since: self.active.as_ref().map_or(now, |a| a.since),
                    keyed: now,
                    received: now,
                    sent: now,
                    waiting: None,
                    probes: 0,
                    probed: now,
                    proven: now,
                    used: false,
                });
                self.open_at = self.timers.rekey.map(|time| now + time);
            }
            Err(e) => {
                let retry = self.retry;
                tracing::debug!(session = self.session, "no DTLS: {e:#}; next attempt in {retry:?}");
                let old = |a: &Active| self.timers.rekey.is_some_and(|time| a.keyed.elapsed() > time * 2);
                if self.active.as_ref().is_some_and(old) {
                    return self.lost(&e.context("no new keys"));
                }
                self.open_at = Some(Instant::now() + retry);
                self.retry = (retry * 2).min(MAX_RETRY);
            }
        }
    }

    fn due(&mut self) {
        let now = Instant::now();
        if self.open_at.is_some_and(|at| at <= now) {
            self.open_at = None;
            self.opening = self.params.clone().map(|params| Box::pin(Channel::open(params)) as Opening);
        }
        let Some(active) = &mut self.active else { return };
        if active.probe_at(&self.timers).is_some_and(|at| at <= now) {
            if active.probes >= MAX_PROBES {
                return self.lost(&anyhow::anyhow!("no answer over UDP any more"));
            }
            active.probes += 1;
            active.probed = now;
            let padding = vec![0; self.params.as_ref().map_or(0, |p| usize::from(p.mtu))];
            self.say(cstp::DPD_REQUEST, &padding);
        } else if active.keepalive_at(&self.timers).is_some_and(|at| at <= now) {
            self.say(cstp::KEEPALIVE, &[]);
        }
    }

    fn say(&mut self, kind: u8, payload: &[u8]) {
        let Some(active) = &mut self.active else { return };
        active.sent = Instant::now();
        if let Err(e) = active.channel.send(kind, payload) {
            self.lost(&e);
        }
    }

    fn lost(&mut self, error: &anyhow::Error) {
        tracing::info!(session = self.session, "packets go over TLS again: {error:#}");
        if let Some(active) = self.active.take() {
            // Opening again does not prove much: only lasting does.
            if active.since.elapsed() > self.retry {
                self.retry = FIRST_RETRY;
            }
            active.channel.close();
        }
        if self.opening.is_none() {
            self.open_at = Some(Instant::now() + self.retry);
            self.retry = (self.retry * 2).min(MAX_RETRY);
        }
    }

    /// At the end of the session.
    pub fn close(&mut self) {
        if let Some(active) = self.active.take() {
            active.channel.close();
        }
    }
}

impl Active {
    fn probe_at(&self, timers: &Timers) -> Option<Instant> {
        if self.probes > 0 {
            return Some(self.probed + PROBE_AGAIN);
        }
        let idle = timers.dpd.map(|d| self.received + d);
        let doubt = self.waiting.map(|at| at + DOUBT);
        let full_size = self.used.then(|| self.proven + FULL_SIZE_AGAIN);
        idle.into_iter().chain(doubt).chain(full_size).min()
    }

    fn keepalive_at(&self, timers: &Timers) -> Option<Instant> {
        timers.keepalive.map(|k| self.sent + k)
    }

    fn wake(&self, timers: &Timers) -> Option<Instant> {
        self.probe_at(timers).into_iter().chain(self.keepalive_at(timers)).min()
    }
}

#[cfg(test)]
mod tests {
    use tokio::time::timeout;

    use super::*;
    use crate::dtls::SUITES;
    use crate::dtls::tests::{Gateway, params, serve};

    /// Opens, carries, notices that the gateway is gone (real sockets, so
    /// real time) and plans another attempt.
    #[tokio::test]
    async fn packets_go_over_udp_until_it_stops() {
        let address = serve(SUITES[0], Gateway { packets: Some(1), ..Default::default() }).await;
        let mut udp = Udp::new("test", Some(params(address, SUITES[0])), Timers::default());
        assert!(!udp.is_up());
        assert!(timeout(Duration::from_millis(500), udp.next()).await.is_err());
        assert!(udp.is_up());
        udp.send(b"E1").await;
        assert_eq!(timeout(Duration::from_secs(1), udp.next()).await.unwrap(), b"E1"[..]);
        udp.send(b"E2").await;
        assert!(timeout(Duration::from_secs(4), udp.next()).await.is_err());
        assert!(!udp.is_up() && udp.active.is_some(), "in doubt");
        assert!(timeout(Duration::from_secs(4), udp.next()).await.is_err());
        assert!(udp.active.is_none());
        assert!(udp.open_at.is_some());
    }

    async fn opened(behaviour: Gateway) -> Udp {
        let address = serve(SUITES[0], behaviour).await;
        let mut udp = Udp::new("test", Some(params(address, SUITES[0])), Timers::default());
        assert!(timeout(Duration::from_millis(500), udp.next()).await.is_err());
        assert!(udp.is_up());
        udp
    }

    /// Small packets still go through: that is not enough.
    #[tokio::test]
    async fn large_packets_that_stop_going_through() {
        let shrinks = Gateway { largest_later: Some(1200), ..Default::default() };
        let mut udp = opened(shrinks).await;
        let end = Instant::now() + FULL_SIZE_AGAIN + Duration::from_secs(3);
        let mut answers = 0;
        while udp.is_up() && Instant::now() < end {
            udp.send(b"E1").await;
            answers += usize::from(timeout(Duration::from_millis(200), udp.next()).await.is_ok());
        }
        assert!(!udp.is_up() && answers > 20, "{answers} answers");
    }

    #[tokio::test]
    async fn packets_stay_over_udp_while_it_works() {
        let mut udp = opened(Gateway::default()).await;
        let end = Instant::now() + FULL_SIZE_AGAIN + Duration::from_secs(3);
        while Instant::now() < end {
            udp.send(b"E1").await;
            let _ = timeout(Duration::from_millis(200), udp.next()).await;
            assert!(udp.is_up());
        }
        assert!(udp.active.unwrap().proven.elapsed() < FULL_SIZE_AGAIN, "checked meanwhile");
    }

    /// A channel that opens and is lost at once waits longer each time.
    #[tokio::test]
    async fn only_a_channel_that_lasts_is_soon_tried_again() {
        let mut udp = opened(Gateway::default()).await;
        for (lasted, retry, next) in [(0, 30, 60), (20, 60, 120), (121, 30, 60), (0, 60, 120)] {
            if udp.active.is_none() {
                let channel = Channel::open(udp.params.clone().unwrap()).await.unwrap();
                udp.opened(Ok(channel));
            }
            let Some(since) = Instant::now().checked_sub(Duration::from_secs(lasted)) else { return };
            udp.active.as_mut().unwrap().since = since;
            udp.lost(&anyhow::anyhow!("test"));
            let wait = udp.open_at.unwrap() - Instant::now();
            assert_eq!((wait.as_secs_f32().round() as u64, udp.retry.as_secs()), (retry, next), "after {lasted} s");
        }
    }

    #[tokio::test]
    async fn nothing_without_dtls() {
        let mut udp = Udp::new("test", None, Timers::default());
        assert!(timeout(Duration::from_millis(50), udp.next()).await.is_err());
        assert!(!udp.is_up());
    }
}
