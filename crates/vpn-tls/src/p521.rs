//! P-521 (secp521r1), which ring does not have: ECDSA signatures of
//! certificates and TLS handshakes, the client's own, and the TLS key
//! exchange (TLS 1.2 servers use a P-521 certificate only for clients that
//! list the curve).

use std::sync::{Arc, LazyLock};

use p521::NistP521;
use p521::ecdsa::signature::hazmat::{PrehashSigner, PrehashVerifier};
use p521::ecdsa::{Signature, VerifyingKey};
use p521::elliptic_curve::sec1::ToSec1Point;
use p521::pkcs8::DecodePrivateKey;
use p521::{PublicKey, SecretKey};
use ring::digest;
use ring::rand::{SecureRandom, SystemRandom};
use rustls::crypto::{
    ActiveKeyExchange, CryptoProvider, GetRandomFailed, SharedSecret, SupportedKxGroup, WebPkiSupportedAlgorithms,
};
use rustls::pki_types::{
    AlgorithmIdentifier, InvalidSignature, PrivateKeyDer, SignatureVerificationAlgorithm, SubjectPublicKeyInfoDer,
    alg_id,
};
use rustls::sign::{Signer, SigningKey, public_key_to_spki};
use rustls::{Error, NamedGroup, PeerMisbehaved, SignatureAlgorithm, SignatureScheme};
use zeroize::Zeroizing;

/// Bytes of a private key.
const SIZE: usize = 66;

/// ring's algorithms, then P-521: what a server could use before is still
/// preferred.
pub fn provider() -> CryptoProvider {
    static ALGORITHMS: LazyLock<WebPkiSupportedAlgorithms> = LazyLock::new(|| {
        let ring = rustls::crypto::ring::default_provider().signature_verification_algorithms;
        let mut all = ring.all.to_vec();
        all.extend([P521_SHA256, P521_SHA384, P521_SHA512]);
        let mut mapping = ring.mapping.to_vec();
        for (scheme, algorithms) in &mut mapping {
            // TLS 1.2 schemes name the hash, not the curve. TLS 1.3 takes
            // the first algorithm only, still the scheme's own curve.
            let more = match scheme {
                SignatureScheme::ECDSA_NISTP256_SHA256 => P521_SHA256,
                SignatureScheme::ECDSA_NISTP384_SHA384 => P521_SHA384,
                _ => continue,
            };
            *algorithms = Vec::leak([*algorithms, &[more]].concat());
        }
        mapping.push((SignatureScheme::ECDSA_NISTP521_SHA512, &[P521_SHA512]));
        WebPkiSupportedAlgorithms { all: Vec::leak(all), mapping: Vec::leak(mapping) }
    });
    let mut provider = rustls::crypto::ring::default_provider();
    provider.signature_verification_algorithms = *ALGORITHMS;
    provider.kx_groups.push(&Group);
    provider
}

const P521_SHA256: &dyn SignatureVerificationAlgorithm = &Verify { hash: &digest::SHA256, id: alg_id::ECDSA_SHA256 };
const P521_SHA384: &dyn SignatureVerificationAlgorithm = &Verify { hash: &digest::SHA384, id: alg_id::ECDSA_SHA384 };
const P521_SHA512: &dyn SignatureVerificationAlgorithm = &Verify { hash: &digest::SHA512, id: alg_id::ECDSA_SHA512 };

#[derive(Debug)]
struct Verify {
    hash: &'static digest::Algorithm,
    id: AlgorithmIdentifier,
}

impl SignatureVerificationAlgorithm for Verify {
    fn verify_signature(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), InvalidSignature> {
        let key = VerifyingKey::from_sec1_bytes(public_key).map_err(|_| InvalidSignature)?;
        let signature = Signature::from_der(signature).map_err(|_| InvalidSignature)?;
        key.verify_prehash(digest::digest(self.hash, message).as_ref(), &signature).map_err(|_| InvalidSignature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ECDSA_P521
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.id
    }
}

/// The P-521 private key in `der`; `None` for any other.
pub fn signing_key(der: &PrivateKeyDer<'_>) -> Option<Arc<dyn SigningKey>> {
    let key = match der {
        PrivateKeyDer::Pkcs8(der) => SecretKey::from_pkcs8_der(der.secret_pkcs8_der()).ok()?,
        PrivateKeyDer::Sec1(der) => SecretKey::from_sec1_der(der.secret_sec1_der()).ok()?,
        _ => return None,
    };
    Some(Arc::new(Key(Arc::new(key.into()))))
}

#[derive(Clone)]
struct Key(Arc<p521::ecdsa::SigningKey>);

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("P-521 key")
    }
}

impl SigningKey for Key {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered.contains(&SignatureScheme::ECDSA_NISTP521_SHA512).then(|| Box::new(self.clone()) as _)
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        let point = self.0.verifying_key().to_sec1_point(false);
        Some(public_key_to_spki(&alg_id::ECDSA_P521, point.as_bytes()))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }
}

impl Signer for Key {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        // The nonce comes from the key and the message (RFC 6979).
        let signature: Signature = self
            .0
            .sign_prehash(digest::digest(&digest::SHA512, message).as_ref())
            .map_err(|_| Error::General("P-521 signature failed".into()))?;
        Ok(signature.to_der().as_bytes().to_vec())
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_NISTP521_SHA512
    }
}

#[derive(Debug)]
struct Group;

impl SupportedKxGroup for Group {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let mut bytes = Zeroizing::new([0u8; SIZE]);
        let secret = loop {
            SystemRandom::new().fill(bytes.as_mut()).map_err(|_| GetRandomFailed)?;
            // 521 bits; the rare values out of range are drawn again.
            bytes[0] &= 1;
            if let Ok(secret) = SecretKey::from_slice(bytes.as_ref()) {
                break secret;
            }
        };
        let public = secret.public_key().to_sec1_point(false).as_bytes().to_vec();
        Ok(Box::new(Exchange { secret, public }))
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::secp521r1
    }
}

struct Exchange {
    secret: SecretKey,
    public: Vec<u8>,
}

impl ActiveKeyExchange for Exchange {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        // Uncompressed points only (RFC 8446 §4.2.8.2); on the curve.
        let peer = (peer.first() == Some(&4))
            .then(|| PublicKey::from_sec1_bytes(peer).ok())
            .flatten()
            .ok_or(PeerMisbehaved::InvalidKeyShare)?;
        let shared =
            p521::elliptic_curve::ecdh::diffie_hellman::<NistP521>(self.secret.to_nonzero_scalar(), peer.as_affine());
        Ok(SharedSecret::from(shared.raw_secret_bytes().as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.public
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::secp521r1
    }
}

#[cfg(test)]
mod tests {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, UnixTime};

    use super::*;

    const CA: &[u8] = include_bytes!("../tests/data/p521-ca.pem");
    const LEAF: &[u8] = include_bytes!("../tests/data/p521-leaf.pem");
    const KEY: &[u8] = include_bytes!("../tests/data/p521-leaf.key");
    const SEC1: &[u8] = include_bytes!("../tests/data/p521-leaf-sec1.key");
    const SHA256: &[u8] = include_bytes!("../tests/data/p521-leaf-sha256.pem");
    const SHA384: &[u8] = include_bytes!("../tests/data/p521-leaf-sha384.pem");

    fn key(pem: &[u8]) -> Arc<dyn SigningKey> {
        signing_key(&PrivateKeyDer::from_pem_slice(pem).unwrap()).unwrap()
    }

    /// Certificates made by OpenSSL, signed with each hash.
    #[test]
    fn certificates_of_openssl() {
        let ca = CertificateDer::from_pem_slice(CA).unwrap();
        let anchors = [webpki::anchor_from_trusted_cert(&ca).unwrap()];
        let algorithms = provider().signature_verification_algorithms.all;
        let now = UnixTime::since_unix_epoch(std::time::Duration::from_secs(1_800_000_000));
        let verify = |der: &CertificateDer<'_>, algorithms: &[&dyn SignatureVerificationAlgorithm]| {
            webpki::EndEntityCert::try_from(der)
                .unwrap()
                .verify_for_usage(algorithms, &anchors, &[], now, webpki::KeyUsage::client_auth(), None, None)
                .map(|_| ())
        };
        for pem in [LEAF, SHA256, SHA384] {
            let leaf = CertificateDer::from_pem_slice(pem).unwrap();
            verify(&leaf, algorithms).unwrap();
            let ring = rustls::crypto::ring::default_provider().signature_verification_algorithms.all;
            assert!(verify(&leaf, ring).is_err(), "ring has P-521 now: this module can go");
            let mut damaged = leaf.to_vec();
            *damaged.last_mut().unwrap() ^= 1;
            assert!(verify(&damaged.into(), algorithms).is_err());
        }
    }

    #[test]
    fn signatures() {
        for pem in [KEY, SEC1] {
            let key = key(pem);
            assert!(key.choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256]).is_none());
            let signature =
                key.choose_scheme(&[SignatureScheme::ECDSA_NISTP521_SHA512]).unwrap().sign(b"data").unwrap();
            let leaf = CertificateDer::from_pem_slice(LEAF).unwrap();
            let cert = webpki::EndEntityCert::try_from(&leaf).unwrap();
            cert.verify_signature(P521_SHA512, b"data", &signature).unwrap();
            assert!(cert.verify_signature(P521_SHA512, b"other", &signature).is_err());
            assert!(cert.verify_signature(P521_SHA256, b"data", &signature).is_err());
            rustls::sign::CertifiedKey::new(vec![leaf], key).keys_match().unwrap();
        }
        let p256 = rcgen::KeyPair::generate().unwrap();
        assert!(signing_key(&PrivateKeyDer::from_pem_slice(p256.serialize_pem().as_bytes()).unwrap()).is_none());
    }

    #[test]
    fn key_exchange() {
        let (ours, theirs) = (Group.start().unwrap(), Group.start().unwrap());
        let (our_public, their_public) = (ours.pub_key().to_vec(), theirs.pub_key().to_vec());
        assert_eq!(our_public.len(), 1 + 2 * SIZE);
        let shared = ours.complete(&their_public).unwrap();
        assert_eq!(shared.secret_bytes().len(), SIZE);
        assert_eq!(shared.secret_bytes(), theirs.complete(&our_public).unwrap().secret_bytes());
        let mut off_curve = their_public.clone();
        off_curve[SIZE] ^= 1;
        for bad in [&off_curve[..], &their_public[..SIZE], &[0], &[]] {
            assert!(Group.start().unwrap().complete(bad).is_err());
        }
    }

    /// A whole handshake, both sides with P-521 certificates and, in TLS
    /// 1.2 as in 1.3, nothing but P-521.
    #[test]
    fn handshakes() {
        let chain = || vec![CertificateDer::from_pem_slice(LEAF).unwrap()];
        for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
            let mut only = provider();
            only.kx_groups = vec![&Group];
            let only = Arc::new(only);
            let mut roots = rustls::RootCertStore::empty();
            roots.add(CertificateDer::from_pem_slice(CA).unwrap()).unwrap();
            let roots = Arc::new(roots);
            let clients = rustls::server::WebPkiClientVerifier::builder_with_provider(roots.clone(), only.clone())
                .build()
                .unwrap();
            let server = rustls::ServerConfig::builder_with_provider(only)
                .with_protocol_versions(&[version])
                .unwrap()
                .with_client_cert_verifier(clients)
                .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(rustls::sign::CertifiedKey::new(
                    chain(),
                    key(KEY),
                ))));
            let client = rustls::ClientConfig::builder_with_provider(Arc::new(provider()))
                .with_protocol_versions(&[version])
                .unwrap()
                .with_root_certificates(roots)
                .with_client_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(
                    rustls::sign::CertifiedKey::new(chain(), key(KEY)),
                )));
            let mut client =
                rustls::ClientConnection::new(Arc::new(client), "leaf.example".try_into().unwrap()).unwrap();
            let mut server = rustls::ServerConnection::new(Arc::new(server)).unwrap();
            while client.is_handshaking() || server.is_handshaking() {
                let mut wire = Vec::new();
                client.write_tls(&mut wire).unwrap();
                server.read_tls(&mut wire.as_slice()).unwrap();
                server.process_new_packets().unwrap();
                wire.clear();
                server.write_tls(&mut wire).unwrap();
                client.read_tls(&mut wire.as_slice()).unwrap();
                client.process_new_packets().unwrap();
            }
            assert_eq!(server.peer_certificates().unwrap(), chain());
        }
    }
}
