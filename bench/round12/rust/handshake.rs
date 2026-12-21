use ring::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::{ClientConfig, RootCertStore};
use sha1::{Digest, Sha1};

/// Prefers the hybrid group and keeps X25519 for servers that do not offer it yet.
pub fn client(roots: RootCertStore) -> ClientConfig {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        kx_group::X25519MLKEM768, // expect: PQC
        kx_group::X25519,         // expect: ECDH
        kx_group::SECP256R1,      // expect: ECDH
    ];
    ClientConfig::builder_with_provider(provider.into())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth()
}

pub fn signer(pkcs8: &[u8]) -> EcdsaKeyPair { // expect: ECDSA
    let rng = ring::rand::SystemRandom::new();
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8, &rng).unwrap() // expect: ECDSA
}

pub fn sha1_fingerprint(der: &[u8]) -> String { // expect: SHA1
    hex::encode(Sha1::digest(der)) // expect: SHA1
}

pub fn describe(groups: &[&str]) -> String {
    format!("negotiated groups, in order of preference: {}", groups.join(", "))
}
