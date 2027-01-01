//! TLS pieces shared by the engines: client certificates whose key stays
//! with the user's client, connections to a gateway with its certificate
//! checked or pinned, the HTTP responses of its portal, and P-521.

mod client_cert;
mod gateway;
pub mod http;
pub mod p521;

pub use client_cert::{RemoteCertificate, SignError};
pub use gateway::{Endpoint, GatewaySettings, Stream, resolve};

/// SHA-256 (hex) of a certificate, as profiles store it.
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(ring::digest::digest(&ring::digest::SHA256, data))
}
