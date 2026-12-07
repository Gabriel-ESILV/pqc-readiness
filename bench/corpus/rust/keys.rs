use md5::{Digest as _, Md5};
use rand::rngs::OsRng;
use ring::{agreement, digest, signature};
use rsa::{Pkcs1v15Sign, RsaPrivateKey, RsaPublicKey};
use sha1::Sha1;

/// Webhook signing key (RSA, legacy partners).
pub fn new_rsa_key() -> RsaPrivateKey { // expect: RSA
    RsaPrivateKey::new(&mut OsRng, 2048).expect("key generation failed") // expect: RSA
}

pub fn public(key: &RsaPrivateKey) -> RsaPublicKey { // expect: RSA
    RsaPublicKey::from(key) // expect: RSA
}

pub fn sign(key: &RsaPrivateKey, hashed: &[u8]) -> Vec<u8> { // expect: RSA
    key.sign(Pkcs1v15Sign::new_unprefixed(), hashed).unwrap() // expect: RSA
}

pub fn ecdsa_keypair(rng: &ring::rand::SystemRandom) -> Vec<u8> {
    signature::EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, rng) // expect: ECDSA
        .unwrap()
        .as_ref()
        .to_vec()
}

pub fn ephemeral(rng: &ring::rand::SystemRandom) -> agreement::EphemeralPrivateKey {
    agreement::EphemeralPrivateKey::generate(&agreement::X25519, rng).unwrap() // expect: ECDH
}

pub fn etag(body: &[u8]) -> String {
    let mut h = Md5::new(); // expect: MD5
    h.update(body);
    format!("{:x}", h.finalize())
}

pub fn legacy_id(s: &str) -> String {
    let mut h = Sha1::new(); // expect: SHA1
    h.update(s.as_bytes());
    format!("{:x}", h.finalize())
}

pub fn digest256(b: &[u8]) -> digest::Digest {
    digest::digest(&digest::SHA256, b)
}

pub fn help() -> &'static str {
    "Keys are generated locally and never leave the server."
}
