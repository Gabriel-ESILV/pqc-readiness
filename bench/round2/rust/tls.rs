use std::sync::Arc;

use aes_gcm::{Aes128Gcm, Aes256Gcm, KeyInit};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use rsa::pkcs8::DecodePrivateKey;
use rsa::RsaPrivateKey;
use rustls::crypto::aws_lc_rs::kx_group;
use sha1::{Digest, Sha1};

/// Key exchange groups offered to clients, post-quantum first.
pub fn groups() -> Vec<&'static dyn rustls::crypto::SupportedKxGroup> {
    vec![kx_group::X25519MLKEM768, kx_group::X25519, kx_group::SECP256R1] // expect: PQC, ECDH
}

pub fn load_rsa(pem: &str) -> RsaPrivateKey { // expect: RSA
    RsaPrivateKey::from_pkcs8_pem(pem).expect("invalid key") // expect: RSA
}

pub fn sign(key: &SigningKey, msg: &[u8]) -> Signature {
    key.sign(msg)
}

pub fn cipher_legacy(key: &[u8; 16]) -> Aes128Gcm { // expect: AES128
    Aes128Gcm::new(key.into()) // expect: AES128
}

pub fn cipher(key: &[u8; 32]) -> Aes256Gcm {
    Aes256Gcm::new(key.into())
}

pub fn git_object_id(data: &[u8]) -> Vec<u8> {
    let mut hasher = Sha1::new(); // expect: SHA1
    hasher.update(data);
    hasher.finalize().to_vec()
}

pub fn shared(config: Arc<rustls::ServerConfig>) -> Arc<rustls::ServerConfig> {
    config
}

pub const HELP: &str = "Certificates are reloaded every hour without restarting the server";
