//! STRAP, Cisco's binding of a session to a key of the client: the public
//! key goes with the login, and the request for the tunnel is signed
//! together with a value of its TLS connection (RFC 9266), so that a stolen
//! session cookie opens nothing. Meraki MX gateways refuse the tunnel
//! without it. As openconnect does it, there being no public
//! description.

use anyhow::Context;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ring::agreement::{ECDH_P256, EphemeralPrivateKey};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use rustls::ProtocolVersion;
use vpn_tls::Stream;
use zeroize::Zeroizing;

/// SubjectPublicKeyInfo of a P-256 key, up to its point.
const P256_SPKI: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce,
    0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// The same key for the whole session, resumed connections included.
pub struct Strap {
    key: EcdsaKeyPair,
    public_der: Vec<u8>,
    dh_public: String,
}

impl Strap {
    /// `None` below TLS 1.3, where the value to sign is one rustls does not
    /// give: a gateway told of a key refuses a tunnel without signature.
    pub fn for_connection(stream: &Stream) -> anyhow::Result<Option<Self>> {
        if stream.get_ref().1.protocol_version() != Some(ProtocolVersion::TLSv1_3) {
            tracing::debug!("no TLS 1.3: the session is not bound to a key (STRAP)");
            return Ok(None);
        }
        Self::generate().map(Some)
    }

    fn generate() -> anyhow::Result<Self> {
        let rng = SystemRandom::new();
        let failed = |_| anyhow::anyhow!("cannot create the session's key");
        let algorithm = &ECDSA_P256_SHA256_ASN1_SIGNING;
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(algorithm, &rng).map_err(failed)?;
        let key = EcdsaKeyPair::from_pkcs8(algorithm, pkcs8.as_ref(), &rng)
            .map_err(|e| anyhow::anyhow!("the session's key: {e}"))?;
        // For a token encrypted to the client, after a login in the system's
        // browser. We offer no such login: announced, as gateways may
        // expect the two together, and never used.
        let dh = EphemeralPrivateKey::generate(&ECDH_P256, &rng).map_err(failed)?;
        let dh_public = STANDARD.encode(spki(dh.compute_public_key().map_err(failed)?.as_ref()));
        Ok(Self { public_der: spki(key.public_key().as_ref()), key, dh_public })
    }

    /// Headers of the login's requests.
    pub fn announcement(&self) -> String {
        format!(
            "X-AnyConnect-STRAP-Pubkey: {}\r\nX-AnyConnect-STRAP-DH-Pubkey: {}\r\n",
            STANDARD.encode(&self.public_der),
            self.dh_public
        )
    }

    /// Headers of the request for the tunnel on `stream`.
    pub fn proof(&self, stream: &Stream) -> anyhow::Result<String> {
        let binding = stream
            .get_ref()
            .1
            .export_keying_material(Zeroizing::new([0u8; 32]), b"EXPORTER-Channel-Binding", None)
            .context("no channel binding for the session's key")?;
        self.sign(&binding)
    }

    fn sign(&self, binding: &[u8; 32]) -> anyhow::Result<String> {
        let message = [binding.as_slice(), &self.public_der].concat();
        let signature = self
            .key
            .sign(&SystemRandom::new(), &message)
            .map_err(|_| anyhow::anyhow!("cannot sign with the session's key"))?;
        Ok(format!(
            "X-AnyConnect-STRAP-Verify: {}\r\nX-AnyConnect-STRAP-Pubkey: {}\r\n",
            STANDARD.encode(signature),
            STANDARD.encode(&self.public_der)
        ))
    }
}

fn spki(point: &[u8]) -> Vec<u8> {
    [&P256_SPKI, point].concat()
}
