//! Connects to a real AnyConnect gateway with one profile of a profiles
//! file, pings an address through the tunnel, then disconnects: the
//! interoperability check run by `interop/anyconnect/run.sh`.
//!
//! `cargo run -p vpn-anyconnect --example anyconnect-interop -- <profiles.toml> <name> <ip>`
//!
//! Answers come from the environment: `INTEROP_USERNAME`,
//! `INTEROP_PASSWORD`, `INTEROP_OTP`, `INTEROP_GROUP`. `@pki:<file>@` in
//! the profiles is replaced by that file of the `INTEROP_PKI` directory
//! (test certificates). A certificate the profile does not trust is
//! refused, unless `INTEROP_TRUST=1`. Signatures with a client certificate
//! use its PKCS#8 key from that directory, where the app would use the
//! Keychain, after the same checks.
//!
//! `INTEROP_LOGIN=<program>` shows the login page of a gateway that uses
//! SAML and prints the value of its cookie.
//!
//! `INTEROP_DURATION=<seconds>` keeps the tunnel up that long, pinging
//! every second (across new keys or a lost connection); 90% of the pings
//! must be answered. `INTEROP_FLOOD=<count>` then sends that many large
//! pings at once; 95% must be answered. `INTEROP_EXPECT` lists, separated by
//! commas, what the server must have pushed: `full-tunnel`,
//! `route=<network>`, `exclude=<network>`, `dns=<address>`,
//! `domain=<name>`, `mtu=<bytes>`.

use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use async_trait::async_trait;
use bytes::Bytes;
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use vpn_anyconnect::AnyConnectEngine;
use vpn_core::{Engine, PacketIo, ProfileFile, Prompt, Prompter, ProtocolConfig, SessionContext, TunnelSettings};

struct EnvPrompter;

/// The login in a web page, left to the program `INTEROP_LOGIN`: it gets
/// the page's addresses and cookies, and prints the token.
async fn web_login(page: &vpn_core::prompt::LoginPage) -> anyhow::Result<String> {
    let program = std::env::var("INTEROP_LOGIN").context("INTEROP_LOGIN is needed to log in on a web page")?;
    let error = page.error_cookie.as_deref().unwrap_or_default();
    let run = tokio::process::Command::new(program)
        .args([&page.url, &page.end_url, &page.cookie, error])
        .kill_on_drop(true)
        .output();
    let output = run.await?;
    if !output.status.success() {
        bail!("the login page failed: {}", String::from_utf8_lossy(&output.stderr).trim());
    }
    Ok(String::from_utf8(output.stdout)?.trim().to_owned())
}

#[async_trait]
impl Prompter for EnvPrompter {
    async fn ask(&self, prompt: Prompt) -> anyhow::Result<zeroize::Zeroizing<String>> {
        // The test answers, erased like real ones.
        let answer: anyhow::Result<String> = async {
            if let Some(request) = &prompt.sign {
                return sign(request);
            }
            if let Some(certificate) = &prompt.certificate {
                let trusted = std::env::var("INTEROP_TRUST").is_ok_and(|v| v == "1");
                println!("certificate to trust: {}", certificate.sha256);
                return if trusted { Ok(certificate.sha256.clone()) } else { bail!("not trusted") };
            }
            if let Some(page) = &prompt.login {
                return web_login(page).await;
            }
            if !prompt.choices.is_empty() {
                println!("choices: {}", prompt.choices.join(", "));
            }
            let var = match prompt.key.as_str() {
                "username" => "INTEROP_USERNAME",
                "password" => "INTEROP_PASSWORD",
                "otp" => "INTEROP_OTP",
                "group" => "INTEROP_GROUP",
                other => bail!("unexpected question {other:?}: {}", prompt.message),
            };
            std::env::var(var).with_context(|| format!("{var} is not set"))
        }
        .await;
        answer.map(zeroize::Zeroizing::new)
    }

    async fn open_url(&self, _: &str) -> anyhow::Result<()> {
        bail!("no browser")
    }
}

/// Signs with the key of the `client-*.pem` certificate the request names.
/// The engine blocks a worker while it waits for the signature: the
/// runtime must be multi-threaded.
fn sign(request: &vpn_core::SignRequest) -> anyhow::Result<String> {
    use ring::signature::{self, EcdsaKeyPair, RsaKeyPair};
    use vpn_core::SignAlgorithm;
    let data = hex::decode(&request.data)?;
    anyhow::ensure!(
        vpn_core::prompt::is_tls_client_signature_octets(&data),
        "asked to sign something else than a TLS client CertificateVerify"
    );
    let dir = std::env::var("INTEROP_PKI").context("INTEROP_PKI is not set")?;
    let mut key = None;
    for entry in std::fs::read_dir(&dir)? {
        let path = entry?.path();
        if path.extension().is_some_and(|e| e == "sha256")
            && std::fs::read_to_string(&path)?.trim().eq_ignore_ascii_case(&request.certificate)
        {
            key = Some(std::fs::read(path.with_extension("p8")).context("no PKCS#8 key for the certificate")?);
        }
    }
    let key = key.context("unknown client certificate")?;
    let rng = ring::rand::SystemRandom::new();
    let rsa = |padding: &'static dyn signature::RsaEncoding| -> anyhow::Result<Vec<u8>> {
        let pair = RsaKeyPair::from_pkcs8(&key).map_err(|e| anyhow::anyhow!("{e}"))?;
        let mut out = vec![0; pair.public().modulus_len()];
        pair.sign(padding, &rng, &data, &mut out).map_err(|e| anyhow::anyhow!("{e}"))?;
        Ok(out)
    };
    let ecdsa = |alg: &'static signature::EcdsaSigningAlgorithm| -> anyhow::Result<Vec<u8>> {
        let pair = EcdsaKeyPair::from_pkcs8(alg, &key, &rng).map_err(|e| anyhow::anyhow!("{e}"))?;
        Ok(pair.sign(&rng, &data).map_err(|e| anyhow::anyhow!("{e}"))?.as_ref().to_vec())
    };
    let signature = match request.algorithm {
        // TLS 1.2 and 1.3 clients do not sign with SHA-1 any more.
        SignAlgorithm::RsaPkcs1Sha1 => bail!("asked for an RSA SHA-1 signature"),
        SignAlgorithm::RsaPkcs1Sha256 => rsa(&signature::RSA_PKCS1_SHA256)?,
        SignAlgorithm::RsaPkcs1Sha384 => rsa(&signature::RSA_PKCS1_SHA384)?,
        SignAlgorithm::RsaPkcs1Sha512 => rsa(&signature::RSA_PKCS1_SHA512)?,
        SignAlgorithm::RsaPssSha256 => rsa(&signature::RSA_PSS_SHA256)?,
        SignAlgorithm::RsaPssSha384 => rsa(&signature::RSA_PSS_SHA384)?,
        SignAlgorithm::RsaPssSha512 => rsa(&signature::RSA_PSS_SHA512)?,
        SignAlgorithm::EcdsaSha256 => ecdsa(&signature::ECDSA_P256_SHA256_ASN1_SIGNING)?,
        SignAlgorithm::EcdsaSha384 => ecdsa(&signature::ECDSA_P384_SHA384_ASN1_SIGNING)?,
        SignAlgorithm::EcdsaSha512 => {
            let key = rustls::pki_types::PrivateKeyDer::Pkcs8(key.as_slice().into());
            let key = vpn_tls::p521::signing_key(&key).context("not a P-521 key")?;
            let scheme = rustls::SignatureScheme::ECDSA_NISTP521_SHA512;
            key.choose_scheme(&[scheme]).context("no P-521 signature")?.sign(&data)?
        }
        SignAlgorithm::Ed25519 => signature::Ed25519KeyPair::from_pkcs8_maybe_unchecked(&key)
            .map_err(|e| anyhow::anyhow!("{e}"))?
            .sign(&data)
            .as_ref()
            .to_vec(),
    };
    Ok(hex::encode(signature))
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = data.chunks(2).map(|c| u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]))).sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn echo_request(src: Ipv4Addr, dst: Ipv4Addr, seq: u16, padding: usize) -> Vec<u8> {
    let mut icmp = vec![8, 0, 0, 0, 0x4f, 0x54];
    icmp.extend_from_slice(&seq.to_be_bytes());
    icmp.extend_from_slice(b"omnitun interop");
    icmp.resize(icmp.len() + padding, 0x5a);
    let sum = checksum(&icmp);
    icmp[2..4].copy_from_slice(&sum.to_be_bytes());
    let mut ip = vec![0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, 1, 0, 0];
    ip[2..4].copy_from_slice(&((20 + icmp.len()) as u16).to_be_bytes());
    ip.extend_from_slice(&src.octets());
    ip.extend_from_slice(&dst.octets());
    let sum = checksum(&ip);
    ip[10..12].copy_from_slice(&sum.to_be_bytes());
    ip.extend_from_slice(&icmp);
    ip
}

/// The sequence number of an echo reply from `from`.
fn echo_reply(packet: &[u8], from: Ipv4Addr) -> Option<u16> {
    let reply = packet.len() >= 28 && packet[9] == 1 && packet[12..16] == from.octets() && packet[20] == 0;
    reply.then(|| u16::from_be_bytes([packet[26], packet[27]]))
}

fn with_pki(text: &str) -> anyhow::Result<String> {
    let mut out = String::new();
    let mut rest = text;
    while let Some(start) = rest.find("@pki:") {
        let end = rest[start + 5..].find('@').context("unterminated @pki: placeholder")? + start + 5;
        let dir = std::env::var("INTEROP_PKI").context("INTEROP_PKI is not set")?;
        let path = std::path::Path::new(&dir).join(&rest[start + 5..end]);
        out.push_str(&rest[..start]);
        out.push_str(std::fs::read_to_string(&path).with_context(|| format!("cannot read {}", path.display()))?.trim());
        rest = &rest[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

/// What `INTEROP_EXPECT` asks for and the server did not push.
fn missing_settings(settings: &TunnelSettings, expect: &str) -> Vec<String> {
    let mut missing = Vec::new();
    for item in expect.split([',', ' ']).filter(|i| !i.is_empty()) {
        let (kind, value) = item.split_once('=').unwrap_or((item, ""));
        let found = match kind {
            "full-tunnel" => settings.full_tunnel,
            "route" => value.parse().is_ok_and(|net| settings.routes.contains(&net)),
            "exclude" => value.parse().is_ok_and(|net| settings.excluded_routes.contains(&net)),
            "mtu" => value.parse().is_ok_and(|mtu: u16| settings.mtu == mtu),
            "dns" => value.parse().is_ok_and(|ip| settings.dns.servers.contains(&ip)),
            "domain" => settings.dns.domains().any(|d| d.trim_end_matches('.').eq_ignore_ascii_case(value)),
            _ => false,
        };
        if !found {
            missing.push(item.to_string());
        }
    }
    missing
}

/// Pings `target` once a second for `seconds` (or until the first answer
/// when 0, five tries); returns the pings sent and answered.
async fn ping(
    tun_tx: &mpsc::Sender<Bytes>,
    tun_rx: &mut mpsc::Receiver<Bytes>,
    src: Ipv4Addr,
    target: Ipv4Addr,
    seconds: u16,
) -> anyhow::Result<(usize, usize)> {
    let mut answered = BTreeSet::new();
    let count = if seconds == 0 { 5 } else { seconds };
    let mut sent = 0;
    for seq in 1..=count {
        tun_tx.send(Bytes::from(echo_request(src, target, seq, 0))).await?;
        sent += 1;
        let next = Instant::now() + Duration::from_secs(1);
        while let Ok(Some(packet)) = tokio::time::timeout_at(next, tun_rx.recv()).await {
            if let Some(seq) = echo_reply(&packet, target) {
                answered.insert(seq);
            }
        }
        if seconds == 0 && !answered.is_empty() {
            break;
        }
    }
    Ok((sent, answered.len()))
}

/// Sends `count` pings of 1000 bytes and more without waiting; the
/// answers received.
async fn flood(
    tun_tx: &mpsc::Sender<Bytes>,
    tun_rx: &mut mpsc::Receiver<Bytes>,
    src: Ipv4Addr,
    target: Ipv4Addr,
    count: u16,
) -> anyhow::Result<usize> {
    let mut answered = BTreeSet::new();
    let sender = tun_tx.clone();
    let task = tokio::spawn(async move {
        for seq in 0..count {
            if sender.send(Bytes::from(echo_request(src, target, seq, 1000 + usize::from(seq % 200)))).await.is_err() {
                return;
            }
        }
    });
    while let Ok(Some(packet)) = tokio::time::timeout(Duration::from_secs(2), tun_rx.recv()).await {
        if let Some(seq) = echo_reply(&packet, target)
            && packet.len() == 20 + 23 + 1000 + usize::from(seq % 200)
        {
            answered.insert(seq);
        }
        if answered.len() == usize::from(count) {
            break;
        }
    }
    task.abort();
    Ok(answered.len())
}

#[tokio::main(flavor = "multi_thread")]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt().with_env_filter(std::env::var("RUST_LOG").unwrap_or_else(|_| "info".into())).init();
    let args: Vec<String> = std::env::args().collect();
    let [_, file, name, target] = args.as_slice() else {
        bail!("usage: interop <profiles.toml> <name> <ip to ping>");
    };
    let target: Ipv4Addr = target.parse()?;
    let seconds: u16 = std::env::var("INTEROP_DURATION").ok().filter(|s| !s.is_empty()).map_or(Ok(0), |s| s.parse())?;
    let file: ProfileFile = toml::from_str(&with_pki(&std::fs::read_to_string(file)?)?)?;
    let profile = file.profiles.into_iter().find(|p| &p.name == name).with_context(|| format!("no profile {name}"))?;
    profile.validate()?;
    let ProtocolConfig::AnyConnect(anyconnect) = profile.protocol else { bail!("{name} is not an AnyConnect profile") };

    let ctx = SessionContext {
        name: name.clone(),
        prompter: Arc::new(EnvPrompter),
        cancel: CancellationToken::new(),
        stats: Arc::default(),
    };
    let mut engine = AnyConnectEngine::new(anyconnect);
    // A person logs in on a web page.
    let limit = if std::env::var_os("INTEROP_LOGIN").is_some() { 300 } else { 30 };
    let settings =
        tokio::time::timeout(Duration::from_secs(limit), engine.connect(&ctx)).await.context("timeout")??;
    println!(
        "connected: address {}, mtu {}, routes {:?} except {:?}, full tunnel {}, dns {:?}",
        settings.address, settings.mtu, settings.routes, settings.excluded_routes, settings.full_tunnel, settings.dns
    );

    let (to_tun, mut tun_rx) = mpsc::channel(16);
    let (tun_tx, from_tun) = mpsc::channel(16);
    let run_ctx = ctx.clone();
    let runner = tokio::spawn(async move {
        let result = engine.run(&run_ctx, PacketIo { to_tun, from_tun }).await;
        engine.disconnect().await.ok();
        result
    });
    let pings = ping(&tun_tx, &mut tun_rx, settings.address, target, seconds).await;
    if tun_tx.is_closed() {
        runner.await??;
        bail!("the tunnel ended");
    }
    let (sent, answered) = pings?;
    let count: u16 = std::env::var("INTEROP_FLOOD").ok().filter(|s| !s.is_empty()).map_or(Ok(0), |s| s.parse())?;
    if count > 0 {
        let start = Instant::now();
        let received = flood(&tun_tx, &mut tun_rx, settings.address, target, count).await?;
        println!("flood: {received} of {count} answered in {:?}", start.elapsed());
        if received * 100 < usize::from(count) * 95 {
            bail!("only {received} of {count} large pings answered");
        }
    }
    let stats = &ctx.stats;
    let count = |c: &std::sync::atomic::AtomicU64| c.load(std::sync::atomic::Ordering::Relaxed);
    println!("packets sent {}, received {}", count(&stats.tx_packets), count(&stats.rx_packets));
    ctx.cancel.cancel();
    runner.await??;
    let missing = missing_settings(&settings, &std::env::var("INTEROP_EXPECT").unwrap_or_default());
    if !missing.is_empty() {
        bail!("not pushed or not applied: {}", missing.join(", "));
    }
    if answered == 0 || (seconds > 0 && answered * 10 < sent * 9) {
        bail!("{answered} of {sent} pings to {target} answered through the tunnel");
    }
    println!("ping {target} through the tunnel: ok ({answered} of {sent} answered)");
    Ok(())
}
