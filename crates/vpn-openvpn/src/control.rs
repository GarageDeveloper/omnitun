//! The control channel: one TLS session per key state, carried by the
//! reliability layer inside wrapped control packets. Each key state ends
//! with key method 2: both sides send random material (and we our
//! credentials), from which the data channel keys are derived.

use std::io::{Read, Write};
use std::time::{Duration, Instant};

use anyhow::{Context, bail, ensure};
use rustls::ClientConnection;
use rustls::pki_types::ServerName;
use vpn_core::{FailureKind, failure};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{DataCipher, DataKeys, EKM_LABEL, KeySource, Wrap, prf_key_block};
use crate::reliable::Reliable;
use crate::tls::TlsSetup;
use crate::wire::{self, ControlBody, Reader, SessionId};

/// TLS bytes per control packet: below the 1250 bytes OpenVPN servers
/// expect, wrapping included.
const CHUNK: usize = 1000;
/// TLS bytes sent at least with a wrapped `tls-crypt-v2` key, however long
/// it is (1024 bytes at most: the packet stays below 1250).
const MIN_CHUNK: usize = 16;
/// Longest plaintext kept while waiting for a message's end.
const MAX_PLAINTEXT: usize = 64 * 1024;

/// What we send in key method 2.
pub struct Hello {
    /// The OCC options string.
    pub options: String,
    pub username: String,
    pub password: Zeroizing<String>,
    pub peer_info: String,
}

/// A control packet that fails its checks: dropped, the session goes on.
#[derive(Debug)]
pub struct BadPacket(pub String);

impl std::fmt::Display for BadPacket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for BadPacket {}

pub enum Event {
    /// Both sides' key material is in: keys can be derived.
    KeyExchanged(u8),
    /// A text message (`PUSH_REPLY,…`, `AUTH_FAILED`, …).
    Message(String),
}

pub struct KeyState {
    pub key_id: u8,
    reliable: Reliable,
    tls: ClientConnection,
    reset_received: bool,
    /// The server asked for the wrapped `tls-crypt-v2` key again, with our
    /// first message after the reset.
    send_wrapped_key: bool,
    hello_sent: bool,
    source: KeySource,
    server_random: Option<ServerRandom>,
    plaintext: Zeroizing<Vec<u8>>,
    pub data: Option<DataKeys>,
    pub started: Instant,
    /// Lame duck: kept to decrypt until then.
    pub retire_at: Option<Instant>,
}

impl KeyState {
    pub fn negotiated(&self) -> bool {
        self.server_random.is_some()
    }

    /// Derives the data channel keys from the exchanged material, or from
    /// the TLS exporter (`key-derivation tls-ekm`).
    pub fn derive(&mut self, cipher: DataCipher, ekm: bool, sessions: (&SessionId, &SessionId)) -> anyhow::Result<()> {
        let (r1, r2) = self.server_random.context("key material not exchanged")?;
        let block = if ekm {
            let mut block = Zeroizing::new([0u8; 256]);
            self.tls
                .export_keying_material(&mut *block, EKM_LABEL, None)
                .map_err(|e| anyhow::anyhow!("TLS key export failed: {e}"))?;
            block
        } else {
            prf_key_block(&self.source, &r1, &r2, sessions.0, sessions.1)
        };
        self.data = Some(DataKeys::new(cipher, &block)?);
        Ok(())
    }
}

pub struct Control {
    wrap: Wrap,
    pub local_sid: SessionId,
    pub remote_sid: Option<SessionId>,
    pub keys: Vec<KeyState>,
    tls: TlsSetup,
    server_name: ServerName<'static>,
    resend: bool,
    pub hello: Hello,
}

impl Control {
    /// Starts key state 0 with a hard reset.
    pub fn new(
        wrap: Wrap,
        tls: TlsSetup,
        server_name: ServerName<'static>,
        resend: bool,
        hello: Hello,
    ) -> anyhow::Result<Self> {
        let mut control = Self {
            wrap,
            local_sid: rand::random(),
            remote_sid: None,
            keys: Vec::new(),
            tls,
            server_name,
            resend,
            hello,
        };
        let v2_key = control.wrap.wrapped_key_len().is_some();
        control.add_key(0, if v2_key { wire::HARD_RESET_CLIENT_V3 } else { wire::HARD_RESET_CLIENT_V2 })?;
        Ok(control)
    }

    fn add_key(&mut self, key_id: u8, reset: u8) -> anyhow::Result<&mut KeyState> {
        let tls =
            ClientConnection::new(self.tls.config.clone(), self.server_name.clone()).context("cannot start TLS")?;
        let mut reliable = Reliable::new(self.resend);
        reliable.push(reset, Vec::new());
        self.keys.push(KeyState {
            key_id,
            reliable,
            tls,
            reset_received: false,
            send_wrapped_key: false,
            hello_sent: false,
            source: KeySource { pre_master: rand::random(), random1: rand::random(), random2: rand::random() },
            server_random: None,
            plaintext: Zeroizing::new(Vec::new()),
            data: None,
            started: Instant::now(),
            retire_at: None,
        });
        Ok(self.keys.last_mut().unwrap())
    }

    /// Starts a new key state (1 to 7, never 0 again): renegotiation. The
    /// id follows the primary key's, not the highest one: a lame duck 7
    /// next to a primary 1 must give 2, not replace the primary.
    pub fn renegotiate(&mut self) -> anyhow::Result<u8> {
        let current = self.primary().map_or(0, |k| k.key_id);
        let key_id = if current >= 7 { 1 } else { current + 1 };
        self.keys.retain(|k| k.key_id != key_id);
        self.add_key(key_id, wire::SOFT_RESET_V1)?;
        Ok(key_id)
    }

    pub fn key(&mut self, key_id: u8) -> Option<&mut KeyState> {
        self.keys.iter_mut().find(|k| k.key_id == key_id)
    }

    /// The key state that carries data now: the newest with keys.
    pub fn primary(&mut self) -> Option<&mut KeyState> {
        self.keys.iter_mut().filter(|k| k.data.is_some()).max_by_key(|k| k.started)
    }

    pub fn sessions(&self) -> (SessionId, SessionId) {
        (self.local_sid, self.remote_sid.unwrap_or_default())
    }

    /// Sends a text message on the key state's TLS session.
    pub fn send_message(&mut self, key_id: u8, text: &str) -> anyhow::Result<()> {
        let key = self.key(key_id).context("no such key state")?;
        // In one TLS record: an OpenVPN 2.4 server reads each on its own,
        // and takes the last byte for the final NUL.
        key.tls.writer().write_all(&[text.as_bytes(), &[0]].concat())?;
        Ok(())
    }

    /// Handles a received control packet.
    pub fn receive(&mut self, packet: &[u8]) -> anyhow::Result<Vec<Event>> {
        let (opcode, key_id) = (wire::opcode(packet[0]), wire::key_id(packet[0]));
        let bad = |e: anyhow::Error| anyhow::Error::from(BadPacket(format!("{e:#}")));
        let (body, pid) = self.wrap.open(packet).map_err(bad)?;
        let sender: SessionId = packet[1..9].try_into().unwrap();
        let body = ControlBody::decode(opcode, &body).map_err(bad)?;
        match self.remote_sid {
            // Only a packet that acknowledges our reset: without tls-auth,
            // a spoofed reset arriving first would otherwise lock us out.
            // The server's own reset does, but not when a server before
            // 2.6 sends it again: its bare ACK then names its session.
            None if matches!(opcode, wire::HARD_RESET_SERVER_V2 | wire::ACK_V1)
                && body.acked_session == Some(self.local_sid) =>
            {
                self.remote_sid = Some(sender)
            }
            Some(sid) if sid == sender => {}
            _ => {
                tracing::debug!("control packet from another session ignored");
                return Ok(Vec::new());
            }
        }
        self.wrap.accept(pid);
        if !body.acks.is_empty() && body.acked_session != Some(self.local_sid) {
            tracing::debug!("acknowledgments for another session ignored");
            return Ok(Vec::new());
        }
        if self.key(key_id).is_none() {
            if opcode != wire::SOFT_RESET_V1 || key_id == 0 {
                tracing::debug!(key_id, opcode, "packet for an unknown key state ignored");
                return Ok(Vec::new());
            }
            // The server renegotiates.
            tracing::info!(key_id, "the server renegotiates the keys");
            self.add_key(key_id, wire::SOFT_RESET_V1)?;
        }
        let rejected = self.tls.rejected.clone();
        let sign_error = self.tls.sign_error.clone();
        let hello = &self.hello;
        let key = self.keys.iter_mut().find(|k| k.key_id == key_id).unwrap();
        key.reliable.acknowledged(&body.acks);
        let Some(id) = body.message_id else { return Ok(Vec::new()) };
        let mut events = Vec::new();
        for (opcode, payload) in key.reliable.receive(id, opcode, body.payload) {
            match opcode {
                wire::HARD_RESET_SERVER_V2 | wire::SOFT_RESET_V1 => {
                    key.reset_received = true;
                    if opcode == wire::HARD_RESET_SERVER_V2 && self.wrap.wrapped_key_len().is_some() {
                        key.send_wrapped_key =
                            wire::asks_wrapped_key(&payload).context("invalid reset from the server")?;
                    }
                }
                wire::CONTROL_V1 if key.reset_received => {
                    let mut input = payload.as_slice();
                    while !input.is_empty() {
                        // Nothing read: the server closed this TLS session
                        // (close_notify), the rest is dropped.
                        if key.tls.read_tls(&mut input)? == 0 {
                            tracing::debug!(key_id, "data after the end of the TLS session ignored");
                            break;
                        }
                        if let Err(e) = key.tls.process_new_packets() {
                            if let Some(error) = sign_error.lock().unwrap().take() {
                                return Err(error.context("cannot sign with the client certificate"));
                            }
                            if let Some(reason) = rejected.lock().unwrap().take() {
                                return Err(failure(FailureKind::Other, reason));
                            }
                            return Err(tls_failure(e));
                        }
                    }
                    if !key.tls.is_handshaking() && !key.hello_sent {
                        let message = key_method_2(&key.source, hello);
                        key.tls.writer().write_all(&message)?;
                        key.hello_sent = true;
                    }
                    read_plaintext(key, &mut events)?;
                }
                _ => tracing::debug!(opcode, "unexpected control message ignored"),
            }
        }
        Ok(events)
    }

    /// Packets to send now: TLS output, resends, acknowledgments.
    pub fn outgoing(&mut self, now: Instant) -> anyhow::Result<Vec<Vec<u8>>> {
        let mut packets = Vec::new();
        for key in &mut self.keys {
            if key.reset_received {
                let mut out = Vec::new();
                while key.tls.wants_write() {
                    key.tls.write_tls(&mut out)?;
                }
                let mut out = out.as_slice();
                if key.send_wrapped_key && (!out.is_empty() || key.reliable.has_acks()) {
                    // Even without TLS bytes to send: a bare ACK cannot
                    // carry the key, nor be sent again.
                    key.send_wrapped_key = false;
                    let room = CHUNK.saturating_sub(self.wrap.wrapped_key_len().unwrap_or_default()).max(MIN_CHUNK);
                    let (first, rest) = out.split_at(room.min(out.len()));
                    key.reliable.push(wire::CONTROL_WKC_V1, first.to_vec());
                    out = rest;
                }
                for chunk in out.chunks(CHUNK) {
                    key.reliable.push(wire::CONTROL_V1, chunk.to_vec());
                }
            }
            for message in key.reliable.due(now) {
                let acks = if self.remote_sid.is_some() { key.reliable.take_acks(wire::MAX_ACKS) } else { Vec::new() };
                let body = ControlBody {
                    acked_session: (!acks.is_empty()).then_some(self.remote_sid).flatten(),
                    acks,
                    message_id: Some(message.id),
                    payload: message.payload,
                };
                packets.push(seal(&mut self.wrap, message.opcode, key.key_id, &self.local_sid, &body));
            }
            while self.remote_sid.is_some() && key.reliable.has_acks() {
                let acks = key.reliable.take_acks(wire::MAX_ACKS);
                let body = ControlBody { acks, acked_session: self.remote_sid, ..Default::default() };
                packets.push(seal(&mut self.wrap, wire::ACK_V1, key.key_id, &self.local_sid, &body));
            }
        }
        Ok(packets)
    }

    /// When a resend is due.
    pub fn next_due(&self) -> Option<Instant> {
        self.keys.iter().filter_map(|k| k.reliable.next_due()).min()
    }
}

fn seal(wrap: &mut Wrap, opcode: u8, key_id: u8, sid: &SessionId, body: &ControlBody) -> Vec<u8> {
    let mut header = [0u8; crate::crypto::HEADER_LEN];
    header[0] = wire::header_byte(opcode, key_id);
    header[1..].copy_from_slice(sid);
    wrap.seal(&header, &body.encode())
}

fn tls_failure(error: rustls::Error) -> anyhow::Error {
    let text = match &error {
        rustls::Error::AlertReceived(alert) => format!(
            "the server ended the TLS handshake ({alert:?}): it may require a client certificate, \
             or refuse ours"
        ),
        e => format!("TLS handshake with the server failed: {e}"),
    };
    failure(FailureKind::Other, text)
}

/// Our key method 2 message: a zero, the method, our key material, the
/// options string, the credentials and the peer info.
fn key_method_2(source: &KeySource, hello: &Hello) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(512));
    out.extend_from_slice(&0u32.to_be_bytes());
    out.push(2);
    out.extend_from_slice(&source.pre_master);
    out.extend_from_slice(&source.random1);
    out.extend_from_slice(&source.random2);
    wire::put_string(&mut out, &hello.options);
    wire::put_string(&mut out, &hello.username);
    wire::put_string(&mut out, &hello.password);
    wire::put_string(&mut out, &hello.peer_info);
    out
}

/// The server's random1 and random2.
type ServerRandom = ([u8; 32], [u8; 32]);

/// The server's key method 2 message, if complete: its randoms and the
/// bytes it took.
fn server_key_method_2(data: &[u8]) -> anyhow::Result<Option<(ServerRandom, usize)>> {
    let mut r = Reader(data);
    let parse = |r: &mut Reader| -> anyhow::Result<ServerRandom> {
        ensure!(r.u32()? == 0, "unexpected key method message");
        ensure!(r.u8()? & 0x0f == 2, "the server does not use key method 2");
        let random1 = r.take(32)?.try_into().unwrap();
        let random2 = r.take(32)?.try_into().unwrap();
        let options = r.string()?;
        tracing::debug!("server options: {options}");
        for _ in 0..3 {
            r.string()?; // user name, password, peer info: empty
        }
        Ok((random1, random2))
    };
    match parse(&mut r) {
        Ok(randoms) => Ok(Some((randoms, data.len() - r.0.len()))),
        Err(e) if e.to_string() == "truncated message" => Ok(None),
        Err(e) => Err(e),
    }
}

fn read_plaintext(key: &mut KeyState, events: &mut Vec<Event>) -> anyhow::Result<()> {
    let mut buf = [0u8; 4096];
    loop {
        match key.tls.reader().read(&mut buf) {
            Ok(0) => break,
            Ok(n) => key.plaintext.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(e) => bail!("TLS: {e}"),
        }
    }
    buf.zeroize();
    ensure!(key.plaintext.len() <= MAX_PLAINTEXT, "the server sent an oversized control message");
    if key.server_random.is_none() {
        let Some((randoms, used)) = server_key_method_2(&key.plaintext)? else { return Ok(()) };
        key.server_random = Some(randoms);
        key.plaintext.drain(..used);
        tracing::info!(
            key_id = key.key_id,
            version = ?key.tls.protocol_version(),
            suite = ?key.tls.negotiated_cipher_suite().map(|s| s.suite()),
            "OpenVPN control channel keys exchanged"
        );
        events.push(Event::KeyExchanged(key.key_id));
    }
    while let Some(end) = key.plaintext.iter().position(|b| *b == 0) {
        let text = String::from_utf8_lossy(&key.plaintext[..end]).into_owned();
        key.plaintext.drain(..=end);
        if !text.is_empty() {
            events.push(Event::Message(text));
        }
    }
    Ok(())
}

/// How long a key negotiation may take (OpenVPN's `hand-window`).
pub const HAND_WINDOW: Duration = Duration::from_secs(60);

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::crypto::DataKeys;

    #[test]
    fn server_key_material() {
        let mut message = vec![0, 0, 0, 0, 2];
        message.extend_from_slice(&[1; 32]);
        message.extend_from_slice(&[2; 32]);
        wire::put_string(&mut message, "V4,dev-type tun");
        assert!(server_key_method_2(&message).unwrap().is_none(), "strings missing");
        for _ in 0..3 {
            wire::put_string(&mut message, "");
        }
        let full = message.len();
        message.extend_from_slice(b"PUSH_REPLY\0");
        let ((r1, r2), used) = server_key_method_2(&message).unwrap().unwrap();
        assert_eq!((r1, r2, used), ([1; 32], [2; 32], full));
        message[4] = 1;
        assert!(server_key_method_2(&message).is_err(), "key method 1");
    }

    const SERVER_SID: SessionId = [5; 8];

    /// A control channel without tls-auth, trusting the returned server.
    fn control() -> (Control, rustls::ServerConnection) {
        control_with(Wrap::None, false)
    }

    fn control_with(wrap: Wrap, resend: bool) -> (Control, rustls::ServerConnection) {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["server".into()]).unwrap().self_signed(&key).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.der().clone()).unwrap();
        let config = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let setup = TlsSetup { config: Arc::new(config), rejected: Default::default(), sign_error: Default::default() };
        let hello = Hello {
            options: "V4".into(),
            username: String::new(),
            password: Zeroizing::new(String::new()),
            peer_info: String::new(),
        };
        let control = Control::new(wrap, setup, ServerName::try_from("server").unwrap(), resend, hello).unwrap();
        let server_config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], key.serialize_der().try_into().unwrap())
            .unwrap();
        (control, rustls::ServerConnection::new(Arc::new(server_config)).unwrap())
    }

    /// A packet from `sender`, acknowledging `acked` (our message 0).
    fn packet(opcode: u8, sender: SessionId, acked: Option<SessionId>, id: u32, payload: &[u8]) -> Vec<u8> {
        let body = ControlBody {
            acks: acked.map(|_| vec![0]).unwrap_or_default(),
            acked_session: acked,
            message_id: Some(id),
            payload: payload.to_vec(),
        };
        let mut packet = vec![wire::header_byte(opcode, 0)];
        packet.extend_from_slice(&sender);
        packet.extend_from_slice(&body.encode());
        packet
    }

    /// The TLS bytes in our pending control packets.
    fn tls_out(control: &mut Control) -> Vec<u8> {
        let mut out = Vec::new();
        for packet in control.outgoing(Instant::now()).unwrap() {
            if wire::opcode(packet[0]) == wire::CONTROL_V1 {
                out.extend(ControlBody::decode(wire::CONTROL_V1, &packet[9..]).unwrap().payload);
            }
        }
        out
    }

    #[test]
    fn session_adopted_only_from_a_reset_acknowledging_ours() {
        let (mut control, _) = control();
        let local = control.local_sid;
        let spoofed = packet(wire::HARD_RESET_SERVER_V2, [6; 8], None, 0, &[]);
        assert!(control.receive(&spoofed).unwrap().is_empty());
        let other = packet(wire::HARD_RESET_SERVER_V2, [6; 8], Some([7; 8]), 0, &[]);
        assert!(control.receive(&other).unwrap().is_empty());
        assert_eq!(control.remote_sid, None, "a reset that does not acknowledge ours");
        control.receive(&packet(wire::HARD_RESET_SERVER_V2, SERVER_SID, Some(local), 0, &[])).unwrap();
        assert_eq!(control.remote_sid, Some(SERVER_SID));
    }

    /// A server before 2.6 whose first answer was lost: it acknowledges
    /// our reset, sent again, on its own, and its reset comes without.
    #[test]
    fn session_adopted_from_a_bare_ack() {
        let (mut control, _) = control();
        let local = control.local_sid;
        let ack = |acked| {
            let body = ControlBody { acks: vec![0], acked_session: Some(acked), ..Default::default() };
            [&[wire::header_byte(wire::ACK_V1, 0)][..], &SERVER_SID, &body.encode()].concat()
        };
        let reset = packet(wire::HARD_RESET_SERVER_V2, SERVER_SID, None, 0, &[]);
        control.receive(&reset).unwrap();
        control.receive(&ack([7; 8])).unwrap();
        assert_eq!(control.remote_sid, None, "nothing acknowledges our session");
        control.receive(&ack(local)).unwrap();
        assert_eq!(control.remote_sid, Some(SERVER_SID));
        assert!(tls_out(&mut control).is_empty(), "no TLS before the reset");
        control.receive(&packet(wire::HARD_RESET_SERVER_V2, [6; 8], Some(local), 0, &[])).unwrap();
        assert_eq!(control.remote_sid, Some(SERVER_SID), "the first session stays");
        control.receive(&reset).unwrap();
        assert!(!tls_out(&mut control).is_empty());
    }

    /// Our packets as the server reads them: opcode, wrapped key, body.
    fn unwrap(server: &mut Wrap, packets: Vec<Vec<u8>>, key_len: usize) -> Vec<(u8, Vec<u8>, ControlBody)> {
        let mut out = Vec::new();
        for mut packet in packets {
            let opcode = wire::opcode(packet[0]);
            let carries_key = matches!(opcode, wire::HARD_RESET_CLIENT_V3 | wire::CONTROL_WKC_V1);
            let key = if carries_key { packet.split_off(packet.len() - key_len) } else { Vec::new() };
            let (body, pid) = server.open(&packet).unwrap();
            server.accept(pid);
            out.push((opcode, key, ControlBody::decode(opcode, &body).unwrap()));
        }
        out
    }

    /// The server's reset, with `payload` as its early negotiation.
    fn server_reset(server: &mut Wrap, client: SessionId, payload: &[u8]) -> Vec<u8> {
        let body =
            ControlBody { acks: vec![0], acked_session: Some(client), message_id: Some(0), payload: payload.to_vec() };
        seal(server, wire::HARD_RESET_SERVER_V2, 0, &SERVER_SID, &body)
    }

    const ASKS_KEY: [u8; 6] = [0, 1, 0, 2, 0, 1];

    /// OpenVPN 2.6 over UDP: the wrapped key goes with the reset, then
    /// with the first TLS bytes, which also go again with the
    /// acknowledgment the stateless server needs.
    #[test]
    fn tls_crypt_v2_sends_the_key_again_when_asked() {
        for key_len in [290, 1024] {
            let wrapped = vec![0xaa; key_len];
            let (ours, mut server) = Wrap::v2_pair(&[7; 256], wrapped.clone());
            let (mut control, _) = control_with(ours, true);
            let now = Instant::now();
            let reset = unwrap(&mut server, control.outgoing(now).unwrap(), key_len);
            assert_eq!(reset.len(), 1);
            assert_eq!((reset[0].0, &reset[0].1), (wire::HARD_RESET_CLIENT_V3, &wrapped));

            let answer = server_reset(&mut server, control.local_sid, &ASKS_KEY);
            control.receive(&answer).unwrap();
            let packets = control.outgoing(now).unwrap();
            assert!(packets.iter().all(|p| p.len() <= 1250 - 48), "IPv6 and UDP headers included");
            let sent = unwrap(&mut server, packets, key_len);
            let (opcode, key, body) = &sent[0];
            assert_eq!((*opcode, key), (wire::CONTROL_WKC_V1, &wrapped));
            assert_eq!((body.message_id, &body.acks, body.acked_session), (Some(1), &vec![0], Some(SERVER_SID)));
            assert!(body.payload.len() >= MIN_CHUNK);
            assert!(sent[1..].iter().all(|(opcode, ..)| *opcode == wire::CONTROL_V1), "the key goes once");

            let later = now + Duration::from_secs(5);
            let again = unwrap(&mut server, control.outgoing(later).unwrap(), key_len);
            assert_eq!((again[0].0, &again[0].1, &again[0].2), (wire::CONTROL_WKC_V1, &wrapped, body));

            control.renegotiate().unwrap();
            let soft = unwrap(&mut server, control.outgoing(now).unwrap(), key_len);
            assert!(soft.iter().any(|(opcode, key, _)| *opcode == wire::SOFT_RESET_V1 && key.is_empty()));
        }
    }

    /// A server that keeps the key (TCP, or older than 2.6).
    #[test]
    fn tls_crypt_v2_sends_the_key_once_otherwise() {
        let (ours, mut server) = Wrap::v2_pair(&[7; 256], vec![0xaa; 290]);
        let (mut control, _) = control_with(ours, true);
        let now = Instant::now();
        unwrap(&mut server, control.outgoing(now).unwrap(), 290);
        let answer = server_reset(&mut server, control.local_sid, &[]);
        control.receive(&answer).unwrap();
        let sent = unwrap(&mut server, control.outgoing(now).unwrap(), 290);
        assert!(!sent.is_empty() && sent.iter().all(|(opcode, ..)| *opcode == wire::CONTROL_V1));

        let (ours, mut server) = Wrap::v2_pair(&[7; 256], vec![0xaa; 290]);
        let (mut control, _) = control_with(ours, true);
        let malformed = server_reset(&mut server, control.local_sid, &[0, 1, 0]);
        assert!(control.receive(&malformed).is_err());
    }

    /// Without `tls-crypt-v2`, there is no key to send again.
    #[test]
    fn early_negotiation_is_ignored_without_tls_crypt_v2() {
        let (mut control, _) = control();
        let local = control.local_sid;
        control.receive(&packet(wire::HARD_RESET_SERVER_V2, SERVER_SID, Some(local), 0, &ASKS_KEY)).unwrap();
        assert!(!tls_out(&mut control).is_empty(), "the TLS bytes go in ordinary packets");
    }

    #[test]
    fn messages_then_data_after_close_notify() {
        let (mut control, mut server) = control();
        let local = control.local_sid;
        control.receive(&packet(wire::HARD_RESET_SERVER_V2, SERVER_SID, Some(local), 0, &[])).unwrap();
        let mut id = 1;
        while server.is_handshaking() {
            server.read_tls(&mut tls_out(&mut control).as_slice()).unwrap();
            server.process_new_packets().unwrap();
            let mut reply = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut reply).unwrap();
            }
            if !reply.is_empty() {
                control.receive(&packet(wire::CONTROL_V1, SERVER_SID, None, id, &reply)).unwrap();
                id += 1;
            }
        }
        assert!(!control.keys[0].tls.is_handshaking());

        // A message goes in one TLS record, its NUL included.
        server.read_tls(&mut tls_out(&mut control).as_slice()).unwrap();
        server.process_new_packets().unwrap();
        control.send_message(0, "PUSH_REQUEST").unwrap();
        let record = tls_out(&mut control);
        let len = usize::from(u16::from_be_bytes([record[3], record[4]]));
        assert_eq!(record.len(), 5 + len, "one record");
        let mut plaintext = [0; 1024];
        assert!(server.reader().read(&mut plaintext).unwrap() > 0, "our key method 2");
        server.read_tls(&mut record.as_slice()).unwrap();
        server.process_new_packets().unwrap();
        let n = server.reader().read(&mut plaintext).unwrap();
        assert_eq!(&plaintext[..n], b"PUSH_REQUEST\0");

        server.send_close_notify();
        let mut closing = Vec::new();
        server.write_tls(&mut closing).unwrap();
        // Before the fix, the bytes after the alert spun the loop forever.
        closing.extend_from_slice(&[0x17, 3, 3, 0, 1, 0]);
        control.receive(&packet(wire::CONTROL_V1, SERVER_SID, None, id, &closing)).unwrap();
        let more = packet(wire::CONTROL_V1, SERVER_SID, None, id + 1, &[0x17, 3, 3, 0, 1, 0]);
        control.receive(&more).unwrap();
    }

    #[test]
    fn renegotiation_follows_the_primary_key() {
        let (mut control, _) = control();
        control.keys.clear();
        let now = Instant::now();
        for (key_id, age) in [(7, 30), (1, 10)] {
            let key = control.add_key(key_id, wire::SOFT_RESET_V1).unwrap();
            key.data = Some(DataKeys::new(DataCipher::Aes256Gcm, &[key_id; 256]).unwrap());
            key.started = now - Duration::from_secs(age);
        }
        control.keys[0].retire_at = Some(now + Duration::from_secs(5));
        assert_eq!(control.renegotiate().unwrap(), 2, "the lame duck 7 is not the current id");
        let ids: Vec<u8> = control.keys.iter().map(|k| k.key_id).collect();
        assert_eq!(ids, [7, 1, 2], "the primary key is kept");

        control.keys.retain(|k| k.key_id == 7);
        control.keys[0].retire_at = None;
        assert_eq!(control.renegotiate().unwrap(), 1, "7 wraps to 1, never 0");
    }
}
