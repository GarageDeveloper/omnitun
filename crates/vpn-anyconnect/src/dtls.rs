//! DTLS 1.2 (RFC 6347) as AnyConnect uses it for packets: the client
//! chooses the master secret and the gateway the session's identifier, both
//! exchanged in the tunnel's TLS connection, and the handshake only resumes
//! that session. Hence no certificate nor key exchange here: who does not
//! know the secret cannot answer. AES-GCM only.

use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail, ensure};
use bytes::Bytes;
use ring::aead::{AES_128_GCM, AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};
use ring::{digest, hmac};
use tokio::net::UdpSocket;
use tokio::time::{Instant, timeout_at};
use zeroize::Zeroizing;

use crate::cstp;

const VERSION: [u8; 2] = [0xfe, 0xfd];
/// DTLS 1.0, in the headers of the first records, as others write it.
const FIRST_VERSION: [u8; 2] = [0xfe, 0xff];

const CHANGE_CIPHER_SPEC: u8 = 20;
const ALERT: u8 = 21;
const HANDSHAKE: u8 = 22;
const APPLICATION_DATA: u8 = 23;

const CLIENT_HELLO: u8 = 1;
const SERVER_HELLO: u8 = 2;
const HELLO_VERIFY_REQUEST: u8 = 3;
const FINISHED: u8 = 20;

const RECORD_HEADER: usize = 13;
const HANDSHAKE_HEADER: usize = 12;
const EXPLICIT_NONCE: usize = 8;
const TAG: usize = 16;
const MAX_DATAGRAM: usize = 4096;

/// Waits for an answer to the handshake, then to the first probe.
const HANDSHAKE_WAITS: [Duration; 4] =
    [Duration::from_secs(1), Duration::from_secs(2), Duration::from_secs(4), Duration::from_secs(4)];
const PROBE_WAITS: [Duration; 4] = [Duration::from_secs(1); 4];
/// Anyone may send these before the keys are agreed, or have the network
/// report errors: cookies and errors in a row that are put up with.
const MAX_COOKIES: u32 = 4;
const MAX_ERRORS: u32 = 8;
/// Packets received while the first probe is out.
const MAX_EARLY: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Suite {
    pub name: &'static str,
    id: u16,
    aes256: bool,
}

/// By preference. The key exchange they name does not take place.
pub const SUITES: [Suite; 6] = [
    Suite { name: "ECDHE-RSA-AES256-GCM-SHA384", id: 0xc030, aes256: true },
    Suite { name: "ECDHE-ECDSA-AES256-GCM-SHA384", id: 0xc02c, aes256: true },
    Suite { name: "AES256-GCM-SHA384", id: 0x009d, aes256: true },
    Suite { name: "ECDHE-RSA-AES128-GCM-SHA256", id: 0xc02f, aes256: false },
    Suite { name: "ECDHE-ECDSA-AES128-GCM-SHA256", id: 0xc02b, aes256: false },
    Suite { name: "AES128-GCM-SHA256", id: 0x009c, aes256: false },
];

impl Suite {
    /// The hash of the key derivation and of the handshake.
    fn hash(self) -> (&'static digest::Algorithm, hmac::Algorithm) {
        if self.aes256 { (&digest::SHA384, hmac::HMAC_SHA384) } else { (&digest::SHA256, hmac::HMAC_SHA256) }
    }
}

pub type Master = Zeroizing<[u8; 48]>;

pub fn new_master() -> anyhow::Result<Master> {
    let mut master = Zeroizing::new([0; 48]);
    random(&mut *master)?;
    Ok(master)
}

fn random(out: &mut [u8]) -> anyhow::Result<()> {
    SystemRandom::new().fill(out).map_err(|_| anyhow::anyhow!("no random numbers"))
}

/// The session to resume, and where. Without `Debug`: it holds the secret.
pub struct Params {
    pub gateway: SocketAddr,
    pub suite: Suite,
    pub session_id: [u8; 32],
    pub master: Master,
    /// Largest packet of the tunnel.
    pub mtu: u16,
}

/// The PRF of TLS 1.2 (RFC 5246, section 5).
fn prf(algorithm: hmac::Algorithm, secret: &[u8], label: &[u8], seed: &[&[u8]], out: &mut [u8]) {
    let key = hmac::Key::new(algorithm, secret);
    let mut a = {
        let mut context = hmac::Context::with_key(&key);
        context.update(label);
        seed.iter().for_each(|s| context.update(s));
        context.sign()
    };
    for chunk in out.chunks_mut(algorithm.digest_algorithm().output_len()) {
        let mut context = hmac::Context::with_key(&key);
        context.update(a.as_ref());
        context.update(label);
        seed.iter().for_each(|s| context.update(s));
        chunk.copy_from_slice(&context.sign().as_ref()[..chunk.len()]);
        a = hmac::sign(&key, a.as_ref());
    }
}

struct Half {
    key: LessSafeKey,
    salt: [u8; 4],
}

impl Half {
    fn nonce(&self, explicit: &[u8]) -> Nonce {
        let mut nonce = [0; 12];
        nonce[..4].copy_from_slice(&self.salt);
        nonce[4..].copy_from_slice(explicit);
        Nonce::assume_unique_for_key(nonce)
    }
}

/// Epoch and sequence number, as one number.
const EPOCH_1: u64 = 1 << 48;

fn aad(sequence: u64, kind: u8, length: usize) -> Aad<[u8; 13]> {
    let mut aad = [0; 13];
    aad[..8].copy_from_slice(&sequence.to_be_bytes());
    aad[8] = kind;
    aad[9..11].copy_from_slice(&VERSION);
    aad[11..].copy_from_slice(&(length as u16).to_be_bytes());
    Aad::from(aad)
}

fn record_header(kind: u8, version: [u8; 2], sequence: u64, length: usize) -> [u8; RECORD_HEADER] {
    let mut header = [0; RECORD_HEADER];
    header[0] = kind;
    header[1..3].copy_from_slice(&version);
    header[3..11].copy_from_slice(&sequence.to_be_bytes());
    header[11..].copy_from_slice(&(length as u16).to_be_bytes());
    header
}

/// The encrypted records of both directions (epoch 1).
struct Records {
    ours: Half,
    theirs: Half,
    next: u64,
    window: Window,
}

impl Records {
    fn new(params: &Params, client_random: &[u8; 32], server_random: &[u8; 32], client: bool) -> anyhow::Result<Self> {
        let suite = params.suite;
        let size = if suite.aes256 { 32 } else { 16 };
        let mut block = Zeroizing::new([0; 2 * (32 + 4)]);
        let seed = [&server_random[..], &client_random[..]];
        prf(suite.hash().1, &*params.master, b"key expansion", &seed, &mut block[..2 * (size + 4)]);
        let half = |n: usize| {
            let algorithm = if suite.aes256 { &AES_256_GCM } else { &AES_128_GCM };
            let key = UnboundKey::new(algorithm, &block[n * size..(n + 1) * size]);
            let salt = &block[2 * size + 4 * n..][..4];
            key.map(|key| Half { key: LessSafeKey::new(key), salt: salt.try_into().unwrap() })
                .map_err(|_| anyhow::anyhow!("invalid DTLS key"))
        };
        let (ours, theirs) = if client { (half(0)?, half(1)?) } else { (half(1)?, half(0)?) };
        Ok(Self { ours, theirs, next: 0, window: Window::default() })
    }

    /// One record of the two parts.
    fn seal(&mut self, kind: u8, first: &[u8], rest: &[u8]) -> anyhow::Result<Vec<u8>> {
        // Never the same nonce twice.
        ensure!(self.next < EPOCH_1, "DTLS keys used up");
        let sequence = EPOCH_1 | self.next;
        self.next += 1;
        let length = first.len() + rest.len();
        let sealed = EXPLICIT_NONCE + length + TAG;
        ensure!(sealed <= usize::from(u16::MAX), "packet too large");
        let mut record = Vec::with_capacity(RECORD_HEADER + sealed);
        record.extend_from_slice(&record_header(kind, VERSION, sequence, sealed));
        let explicit = sequence.to_be_bytes();
        record.extend_from_slice(&explicit);
        let start = record.len();
        record.extend_from_slice(first);
        record.extend_from_slice(rest);
        let nonce = self.ours.nonce(&explicit);
        let tag = self.ours.key.seal_in_place_separate_tag(nonce, aad(sequence, kind, length), &mut record[start..]);
        record.extend_from_slice(tag.map_err(|_| anyhow::anyhow!("cannot encrypt"))?.as_ref());
        Ok(record)
    }

    /// The content of a record, `None` when it is not authentic, or seen
    /// already.
    fn open<'a>(&mut self, record: Record<'a>) -> Option<&'a [u8]> {
        if record.sequence >> 48 != 1 || record.version != VERSION || record.body.len() < EXPLICIT_NONCE + TAG {
            return None;
        }
        let number = record.sequence & (EPOCH_1 - 1);
        if self.window.seen(number) {
            return None;
        }
        let (explicit, sealed) = record.body.split_at_mut(EXPLICIT_NONCE);
        let aad = aad(record.sequence, record.kind, sealed.len() - TAG);
        let content = self.theirs.key.open_in_place(self.theirs.nonce(explicit), aad, sealed).ok()?;
        self.window.record(number);
        Some(content)
    }
}

/// The last 64 numbers received (RFC 6347, section 4.1.2.6).
#[derive(Default)]
struct Window {
    /// One more than the highest.
    end: u64,
    bits: u64,
}

impl Window {
    fn seen(&self, number: u64) -> bool {
        match self.end.checked_sub(number + 1) {
            None => false,
            Some(age) => age >= 64 || self.bits >> age & 1 == 1,
        }
    }

    fn record(&mut self, number: u64) {
        if number >= self.end {
            let shift = number + 1 - self.end;
            self.bits = if shift < 64 { self.bits << shift | 1 } else { 1 };
            self.end = number + 1;
        } else {
            self.bits |= 1 << (self.end - 1 - number);
        }
    }
}

struct Record<'a> {
    kind: u8,
    version: [u8; 2],
    /// Epoch and number.
    sequence: u64,
    body: &'a mut [u8],
}

/// Takes the next record off a datagram; `None` at its end, or at the
/// first thing that is not one.
fn next_record<'a>(datagram: &mut &'a mut [u8]) -> Option<Record<'a>> {
    let data = std::mem::take(datagram);
    if data.len() < RECORD_HEADER || data[1] != VERSION[0] {
        return None;
    }
    let length = usize::from(u16::from_be_bytes([data[11], data[12]]));
    let (header, rest) = data.split_at_mut(RECORD_HEADER);
    if rest.len() < length {
        return None;
    }
    let (body, rest) = rest.split_at_mut(length);
    *datagram = rest;
    let sequence = u64::from_be_bytes(header[3..11].try_into().unwrap());
    Some(Record { kind: header[0], version: [header[1], header[2]], sequence, body })
}

/// A handshake message, whole: none of ours or of the gateway's is long
/// enough to be cut into fragments.
fn message(kind: u8, sequence: u16, body: &[u8]) -> Vec<u8> {
    let length = (body.len() as u32).to_be_bytes();
    let mut message = vec![kind, length[1], length[2], length[3]];
    message.extend_from_slice(&sequence.to_be_bytes());
    message.extend_from_slice(&[0, 0, 0, length[1], length[2], length[3]]);
    message.extend_from_slice(body);
    message
}

/// The messages of a record: the kind, the body, and all of it for the
/// handshake's hash.
fn messages(mut data: &[u8]) -> Vec<(u8, &[u8], &[u8])> {
    let mut list = Vec::new();
    while data.len() >= HANDSHAKE_HEADER {
        let length = usize::from(data[1]) << 16 | usize::from(data[2]) << 8 | usize::from(data[3]);
        let whole = data[6..9] == [0; 3] && data[9..12] == data[1..4];
        if !whole || data.len() < HANDSHAKE_HEADER + length {
            break;
        }
        let (one, rest) = data.split_at(HANDSHAKE_HEADER + length);
        list.push((one[0], &one[HANDSHAKE_HEADER..], one));
        data = rest;
    }
    list
}

fn client_hello(params: &Params, random: &[u8; 32], cookie: &[u8]) -> Vec<u8> {
    let mut hello = VERSION.to_vec();
    hello.extend_from_slice(random);
    hello.push(params.session_id.len() as u8);
    hello.extend_from_slice(&params.session_id);
    hello.push(cookie.len() as u8);
    hello.extend_from_slice(cookie);
    hello.extend_from_slice(&[0, 2]);
    hello.extend_from_slice(&params.suite.id.to_be_bytes());
    hello.extend_from_slice(&[1, 0]);
    // For servers that check them before they see the session: secure
    // renegotiation (we do none), curves, point format, signatures. Not
    // the extended master secret: the session has none, and a server must
    // not resume it then (RFC 7627).
    const EXTENSIONS: [u8; 37] = [
        0, 35, 0xff, 0x01, 0, 1, 0, // renegotiation_info
        0, 10, 0, 6, 0, 4, 0, 23, 0, 24, // P-256, P-384
        0, 11, 0, 2, 1, 0, // uncompressed
        0, 13, 0, 10, 0, 8, 4, 3, 4, 1, 5, 3, 5, 1, // ECDSA and RSA, SHA-256 and SHA-384
    ];
    hello.extend_from_slice(&EXTENSIONS[..]);
    hello
}

/// The random number of a ServerHello that resumes our session.
fn server_hello(params: &Params, body: &[u8]) -> anyhow::Result<[u8; 32]> {
    let short = "incomplete DTLS ServerHello";
    ensure!(body.get(..2).context(short)? == VERSION, "the gateway chose another version of DTLS");
    let random = body.get(2..34).context(short)?.try_into().unwrap();
    let length = usize::from(*body.get(34).context(short)?);
    let session = body.get(35..35 + length).context(short)?;
    ensure!(session == params.session_id, "the gateway does not resume the DTLS session");
    let suite = body.get(35 + length..37 + length).context(short)?;
    ensure!(suite == params.suite.id.to_be_bytes(), "the gateway chose another DTLS cipher suite");
    Ok(random)
}

fn verify_data(params: &Params, label: &[u8], messages: &[&[u8]]) -> [u8; 12] {
    let (hash, algorithm) = params.suite.hash();
    let mut context = digest::Context::new(hash);
    messages.iter().for_each(|m| context.update(m));
    let mut data = [0; 12];
    prf(algorithm, &*params.master, label, &[context.finish().as_ref()], &mut data);
    data
}

fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0, |all, (x, y)| all | (x ^ y)) == 0
}

/// A DTLS connection with the gateway that is known to carry packets of
/// the tunnel's full size.
pub struct Channel {
    socket: UdpSocket,
    records: Records,
    /// The end of our handshake, sent again when the gateway repeats its
    /// own. Its first record is not encrypted.
    finished: Vec<u8>,
    /// Number of the next record that is not encrypted.
    plain: u64,
    early: VecDeque<Bytes>,
    /// Errors of the socket since the last valid record.
    errors: u32,
}

impl Channel {
    pub async fn open(params: Arc<Params>) -> anyhow::Result<Self> {
        let any: IpAddr = if params.gateway.is_ipv4() { [0, 0, 0, 0].into() } else { [0u16; 8].into() };
        let socket = UdpSocket::bind((any, 0)).await.context("cannot open a UDP socket")?;
        socket.connect(params.gateway).await.context("no way to the gateway over UDP")?;
        let mut channel = Self::handshake(socket, &params).await?;
        channel.probe(params.mtu).await?;
        Ok(channel)
    }

    /// What is not encrypted may come from anyone: what does not fit is
    /// ignored, and only told if nothing better comes.
    async fn handshake(socket: UdpSocket, params: &Params) -> anyhow::Result<Self> {
        let mut client_random = [0; 32];
        random(&mut client_random)?;
        let mut hello = message(CLIENT_HELLO, 0, &client_hello(params, &client_random, &[]));
        let (mut cookies, mut errors) = (0, 0);
        let mut problem = None;
        // Once the ServerHello is there.
        let mut keys: Option<(Records, Vec<u8>)> = None;
        let mut plain = 0;
        let mut buffer = [0; MAX_DATAGRAM];
        for wait in HANDSHAKE_WAITS {
            if let Err(e) = send_plain(&socket, &mut plain, HANDSHAKE, &hello).await {
                problem = Some(e);
            }
            let deadline = Instant::now() + wait;
            while let Ok(received) = timeout_at(deadline, socket.recv(&mut buffer)).await {
                let length = match received {
                    Ok(length) => length,
                    Err(e) => {
                        let e = anyhow::Error::from(e).context("the gateway refuses DTLS");
                        errors += 1;
                        if errors > MAX_ERRORS {
                            return Err(e);
                        }
                        problem = Some(e);
                        continue;
                    }
                };
                let mut datagram = &mut buffer[..length];
                while let Some(record) = next_record(&mut datagram) {
                    let encrypted = record.sequence >> 48 != 0;
                    let kind = record.kind;
                    let content = match &mut keys {
                        Some((records, _)) if encrypted => match records.open(record) {
                            Some(content) => content,
                            None => continue,
                        },
                        // Ahead of the ServerHello: it will come again.
                        None if encrypted => continue,
                        _ => &*record.body,
                    };
                    if kind == ALERT {
                        let alert = content.get(1).copied().unwrap_or_default();
                        let refused = anyhow::anyhow!("the gateway refuses DTLS (alert {alert})");
                        if encrypted {
                            return Err(refused);
                        }
                        problem = Some(refused);
                    }
                    if kind != HANDSHAKE {
                        continue;
                    }
                    let mut installed = None;
                    for (kind, body, whole) in messages(content) {
                        match (kind, &keys) {
                            (HELLO_VERIFY_REQUEST, None) if cookies < MAX_COOKIES && !encrypted => {
                                let length = body.get(2).copied().map_or(0, usize::from);
                                let Some(cookie) = body.get(3..3 + length) else { continue };
                                let again = message(CLIENT_HELLO, 1, &client_hello(params, &client_random, cookie));
                                if again != hello {
                                    hello = again;
                                    cookies += 1;
                                    if let Err(e) = send_plain(&socket, &mut plain, HANDSHAKE, &hello).await {
                                        problem = Some(e);
                                    }
                                }
                            }
                            // The last one counts: an earlier one may be forged.
                            (SERVER_HELLO, _) if !encrypted => match server_hello(params, body) {
                                Ok(server_random) => {
                                    let records = Records::new(params, &client_random, &server_random, true)?;
                                    installed = Some((records, whole.to_vec()));
                                }
                                Err(e) => problem = Some(e),
                            },
                            (FINISHED, Some((_, server_hello))) if encrypted => {
                                let expected = verify_data(params, b"server finished", &[&hello, server_hello]);
                                ensure!(same(body, &expected), "the DTLS handshake was altered");
                                let data = verify_data(params, b"client finished", &[&hello, server_hello, whole]);
                                let finished = message(FINISHED, 1 + u16::from(cookies > 0), &data);
                                let (records, _) = keys.take().expect("matched");
                                let early = VecDeque::new();
                                let mut channel = Self { socket, records, finished, plain, early, errors: 0 };
                                channel.send_finished()?;
                                return Ok(channel);
                            }
                            _ => {}
                        }
                    }
                    if installed.is_some() {
                        keys = installed;
                    }
                }
            }
        }
        Err(problem.unwrap_or_else(|| anyhow::anyhow!("no answer over UDP")))
    }

    fn send_finished(&mut self) -> anyhow::Result<()> {
        let mut datagram = record_header(CHANGE_CIPHER_SPEC, VERSION, self.plain, 1).to_vec();
        self.plain += 1;
        datagram.push(1);
        datagram.extend(self.records.seal(HANDSHAKE, &self.finished, &[])?);
        self.transmit(&datagram);
        Ok(())
    }

    /// Whether packets of full size go through, both ways if the gateway
    /// sends the probe back whole.
    async fn probe(&mut self, mtu: u16) -> anyhow::Result<()> {
        let padding = vec![0; usize::from(mtu)];
        for wait in PROBE_WAITS {
            self.send(cstp::DPD_REQUEST, &padding)?;
            let deadline = Instant::now() + wait;
            while let Ok(received) = timeout_at(deadline, self.recv()).await {
                match received? {
                    (cstp::DPD_RESPONSE, _) => return Ok(()),
                    (cstp::DPD_REQUEST, payload) => self.send(cstp::DPD_RESPONSE, &payload)?,
                    (cstp::DATA, payload) if self.early.len() < MAX_EARLY => self.early.push_back(payload),
                    _ => {}
                }
            }
        }
        bail!("packets of full size do not go through over UDP")
    }

    /// A packet received before the channel was ready.
    pub fn early(&mut self) -> Option<Bytes> {
        self.early.pop_front()
    }

    /// Dropped when it cannot go now, as on any network.
    pub fn send(&mut self, kind: u8, payload: &[u8]) -> anyhow::Result<()> {
        let record = self.records.seal(APPLICATION_DATA, &[kind], payload)?;
        self.transmit(&record);
        Ok(())
    }

    /// Waits for room in the socket's buffer first.
    pub async fn send_data(&mut self, packet: &[u8]) -> anyhow::Result<()> {
        let record = self.records.seal(APPLICATION_DATA, &[cstp::DATA], packet)?;
        if let Err(e) = self.socket.send(&record).await {
            tracing::trace!("UDP packet dropped: {e}");
        }
        Ok(())
    }

    fn transmit(&self, datagram: &[u8]) {
        if let Err(e) = self.socket.try_send(datagram) {
            tracing::trace!("UDP packet dropped: {e}");
        }
    }

    /// The next message: its type, as in the TLS channel, and payload.
    /// Nothing is lost when cancelled.
    pub async fn recv(&mut self) -> anyhow::Result<(u8, Bytes)> {
        let mut buffer = [0; MAX_DATAGRAM];
        loop {
            // A datagram too long for the buffer (on Windows), or a network
            // error that anyone may have caused: probes tell whether the
            // gateway is still there.
            let length = match self.socket.recv(&mut buffer).await {
                Ok(length) => length,
                Err(e) => {
                    self.errors += 1;
                    if self.errors > MAX_ERRORS {
                        return Err(anyhow::Error::from(e).context("UDP error"));
                    }
                    continue;
                }
            };
            // Servers send one record per datagram.
            let Some(record) = next_record(&mut &mut buffer[..length]) else { continue };
            let kind = record.kind;
            let Some(content) = self.records.open(record) else { continue };
            self.errors = 0;
            match kind {
                APPLICATION_DATA => {
                    if let Some((kind, payload)) = content.split_first() {
                        return Ok((*kind, Bytes::copy_from_slice(payload)));
                    }
                }
                // Ours was lost.
                HANDSHAKE if content.first() == Some(&FINISHED) => self.send_finished()?,
                ALERT if content.first() == Some(&2) || content.get(1) == Some(&0) => {
                    bail!("the gateway closed the DTLS channel (alert {})", content.get(1).copied().unwrap_or_default())
                }
                _ => {}
            }
        }
    }

    /// Tells the gateway not to send here any more.
    pub fn close(mut self) {
        if let Ok(record) = self.records.seal(ALERT, &[1, 0], &[]) {
            self.transmit(&record);
        }
    }
}

async fn send_plain(socket: &UdpSocket, number: &mut u64, kind: u8, body: &[u8]) -> anyhow::Result<()> {
    let mut record = record_header(kind, FIRST_VERSION, *number, body.len()).to_vec();
    *number += 1;
    record.extend_from_slice(body);
    socket.send(&record).await.context("cannot send over UDP")?;
    Ok(())
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// How the gateway below behaves.
    #[derive(Clone, Copy, Default)]
    pub struct Gateway {
        /// Datagrams ignored at first.
        pub deaf: usize,
        /// Our first Finished is lost.
        pub lose_finished: bool,
        pub other_session: bool,
        pub wrong_secret: bool,
        /// Larger datagrams are lost.
        pub largest: Option<usize>,
        /// The same once the channel is open.
        pub largest_later: Option<usize>,
        /// Someone else answers first, without the secret.
        pub forged: bool,
        /// Silent after this many packets.
        pub packets: Option<usize>,
    }

    pub fn params(gateway: SocketAddr, suite: Suite) -> Params {
        Params { gateway, suite, session_id: [7; 32], master: Zeroizing::new([9; 48]), mtu: 1350 }
    }

    /// Plays the gateway's side: a cookie, the abbreviated handshake, then
    /// answers probes and sends packets back.
    pub async fn serve(suite: Suite, behaviour: Gateway) -> SocketAddr {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut left = behaviour.packets.unwrap_or(usize::MAX);
            let mut deaf = behaviour.deaf;
            let mut state: Option<(Records, Vec<u8>, Vec<u8>, bool)> = None;
            let mut params = params(address, suite);
            if behaviour.wrong_secret {
                params.master[0] ^= 1;
            }
            let mut buffer = [0; MAX_DATAGRAM];
            let mut probed = false;
            loop {
                let (length, peer) = socket.recv_from(&mut buffer).await.unwrap();
                let lost = |largest: Option<usize>| largest.is_some_and(|l| length > l);
                if deaf > 0 || lost(behaviour.largest) || probed && lost(behaviour.largest_later) {
                    deaf = deaf.saturating_sub(1);
                    continue;
                }
                let mut datagram = &mut buffer[..length];
                while let Some(record) = next_record(&mut datagram) {
                    let (kind, sequence) = (record.kind, record.sequence);
                    if sequence >> 48 == 0 {
                        if kind != HANDSHAKE {
                            continue;
                        }
                        let hello = record.body.to_vec();
                        let (_, body, _) = messages(&hello)[0];
                        assert_eq!(body[35..67], [7; 32], "the session");
                        let mut reply = Vec::new();
                        if behaviour.forged {
                            let mut hello = [&VERSION[..], &[6; 32], &[32], &[7; 32]].concat();
                            hello.extend([&suite.id.to_be_bytes()[..], &[0]].concat());
                            let forged = [
                                (ALERT, vec![2, 40]),
                                (HANDSHAKE, message(HELLO_VERIFY_REQUEST, 0, &[])),
                                (HANDSHAKE, message(SERVER_HELLO, 1, &[1, 2, 3])),
                                (HANDSHAKE, message(SERVER_HELLO, 1, &hello)),
                            ];
                            // The last one only once the cookie is there.
                            for (kind, content) in &forged[..if body[67] == 0 { 3 } else { 4 }] {
                                let header = record_header(*kind, VERSION, 0, content.len());
                                socket.send_to(&[&header[..], content].concat(), peer).await.unwrap();
                            }
                        }
                        if body[67] == 0 {
                            let request = message(HELLO_VERIFY_REQUEST, 0, &[0xfe, 0xff, 3, 1, 2, 3]);
                            reply.extend(record_header(HANDSHAKE, FIRST_VERSION, 0, request.len()));
                            reply.extend(request);
                        } else {
                            assert_eq!(body[67..71], [3, 1, 2, 3]);
                            let mut answer = [&VERSION[..], &[5; 32], &[32]].concat();
                            answer.extend([if behaviour.other_session { 8 } else { 7 }; 32]);
                            answer.extend(suite.id.to_be_bytes());
                            answer.push(0);
                            let answer = message(SERVER_HELLO, 1, &answer);
                            let random = body[2..34].try_into().unwrap();
                            let mut records = Records::new(&params, &random, &[5; 32], false).unwrap();
                            let data = verify_data(&params, b"server finished", &[&hello, &answer]);
                            let finished = message(FINISHED, 2, &data);
                            reply.extend(record_header(HANDSHAKE, VERSION, 1, answer.len()));
                            reply.extend(&answer);
                            reply.extend(record_header(CHANGE_CIPHER_SPEC, VERSION, 2, 1));
                            reply.push(1);
                            reply.extend(records.seal(HANDSHAKE, &finished, &[]).unwrap());
                            let expected =
                                verify_data(&params, b"client finished", &[&hello, &answer, &finished]).to_vec();
                            state = Some((records, finished, expected, false));
                        }
                        socket.send_to(&reply, peer).await.unwrap();
                        continue;
                    }
                    let Some((records, finished, expected, done)) = &mut state else { continue };
                    let Some(content) = records.open(record) else { continue };
                    if kind == HANDSHAKE {
                        assert_eq!(messages(content)[0].1, expected);
                        if behaviour.lose_finished && !*done && sequence == EPOCH_1 {
                            // As a server whose timer ran out.
                            let again = records.seal(HANDSHAKE, finished, &[]).unwrap();
                            socket.send_to(&again, peer).await.unwrap();
                        } else {
                            *done = true;
                        }
                    } else if *done && kind == APPLICATION_DATA && left > 0 {
                        let kind = if content[0] == cstp::DPD_REQUEST { cstp::DPD_RESPONSE } else { content[0] };
                        left -= usize::from(kind == cstp::DATA);
                        probed = true;
                        let answer = records.seal(APPLICATION_DATA, &[kind], &content[1..]).unwrap();
                        socket.send_to(&answer, peer).await.unwrap();
                    }
                }
            }
        });
        address
    }

    async fn open(suite: Suite, behaviour: Gateway) -> anyhow::Result<Channel> {
        Channel::open(Arc::new(params(serve(suite, behaviour).await, suite))).await
    }

    async fn refused(behaviour: Gateway) -> String {
        format!("{:#}", open(SUITES[0], behaviour).await.err().unwrap())
    }

    #[tokio::test]
    async fn packets_both_ways_with_every_suite() {
        for suite in SUITES {
            let mut channel = open(suite, Gateway::default()).await.unwrap();
            for packet in [&b"E1"[..], &[0x45; 1350]] {
                channel.send_data(packet).await.unwrap();
                assert_eq!(channel.recv().await.unwrap(), (cstp::DATA, Bytes::copy_from_slice(packet)));
            }
        }
    }

    #[tokio::test]
    async fn lost_messages_are_sent_again() {
        open(SUITES[0], Gateway { deaf: 1, lose_finished: true, ..Default::default() }).await.unwrap();
    }

    #[tokio::test]
    async fn forged_messages_are_ignored() {
        let started = Instant::now();
        let mut channel = open(SUITES[0], Gateway { forged: true, ..Default::default() }).await.unwrap();
        assert!(started.elapsed() < Duration::from_secs(1), "at the first attempt");
        channel.send_data(b"E1").await.unwrap();
        assert_eq!(channel.recv().await.unwrap(), (cstp::DATA, Bytes::from_static(b"E1")));
    }

    #[tokio::test]
    async fn nobody_listens() {
        let closed = UdpSocket::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
        assert!(Channel::open(Arc::new(params(closed, SUITES[0]))).await.is_err());
    }

    #[tokio::test]
    async fn handshakes_that_fail() {
        let (other, wrong, small, deaf) = tokio::join!(
            refused(Gateway { other_session: true, ..Default::default() }),
            refused(Gateway { wrong_secret: true, ..Default::default() }),
            refused(Gateway { largest: Some(1300), ..Default::default() }),
            refused(Gateway { deaf: 99, ..Default::default() }),
        );
        assert!(other.contains("does not resume"), "{other}");
        assert!(wrong.contains("no answer"), "{wrong}");
        assert!(small.contains("full size"), "{small}");
        assert!(deaf.contains("no answer"), "{deaf}");
    }

    /// The test vector of the TLS working group for P_SHA256.
    #[test]
    fn prf_vector() {
        let hex = |s: &str| hex::decode(s).unwrap();
        let mut out = [0; 100];
        let (secret, seed) = (hex("9bbe436ba940f017b17652849a71db35"), hex("a0ba9f936cda311827a6f796ffd5198c"));
        prf(hmac::HMAC_SHA256, &secret, b"test label", &[&seed], &mut out);
        assert_eq!(
            hex::encode(out),
            "e3f229ba727be17b8d122620557cd453c2aab21d07c3d495329b52d4e61edb5a6b301791e90d35c9c9a46b4e14baf9af0fa0\
             22f7077def17abfd3797c0564bab4fbc91666e9def9b97fce34f796789baa48082d122ee42c5a72e5a5110fff70187347b66"
        );
    }

    #[test]
    fn records_are_taken_once() {
        let params = params("127.0.0.1:1".parse().unwrap(), SUITES[0]);
        let pair = |client| Records::new(&params, &[1; 32], &[2; 32], client).unwrap();
        let (mut client, mut server) = (pair(true), pair(false));
        let sealed: Vec<_> = (0..70).map(|n| client.seal(APPLICATION_DATA, &[0], &[n]).unwrap()).collect();
        let mut open = |record: &[u8]| {
            let mut record = record.to_vec();
            server.open(next_record(&mut &mut record[..]).unwrap()).map(<[u8]>::to_vec)
        };
        assert_eq!(open(&sealed[3]).unwrap(), [0, 3]);
        assert_eq!(open(&sealed[1]).unwrap(), [0, 1], "out of order");
        assert!(open(&sealed[1]).is_none() && open(&sealed[3]).is_none(), "twice");
        for byte in [0, 10, 14, 25, 30] {
            let mut altered = sealed[5].clone();
            altered[byte] ^= 1;
            assert!(open(&altered).is_none(), "byte {byte}");
        }
        assert!(open(&sealed[69]).is_some());
        assert!(open(&sealed[5]).is_none(), "too old");
        assert!(open(&sealed[6]).is_some(), "the oldest of the window");
    }

    #[test]
    fn odd_datagrams_do_not_panic() {
        use rand::{RngCore, SeedableRng};
        let mut rng = rand::rngs::StdRng::seed_from_u64(1);
        let params = params("127.0.0.1:1".parse().unwrap(), SUITES[0]);
        let mut records = Records::new(&params, &[1; 32], &[2; 32], true).unwrap();
        for _ in 0..20_000 {
            let mut data: Vec<u8> = (0..rng.next_u32() % 90).map(|_| rng.next_u32() as u8 & 0x1f).collect();
            let _ = server_hello(&params, &data);
            messages(&data);
            if data.len() > 12 {
                data[1..5].copy_from_slice(&[0xfe, 0xfd, 0, 1]);
                data[11] = 0;
            }
            let mut datagram = &mut data[..];
            while let Some(record) = next_record(&mut datagram) {
                assert!(records.open(record).is_none());
            }
        }
    }
}
