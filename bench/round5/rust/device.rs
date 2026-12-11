use ring::signature::{self, EcdsaKeyPair};
use rsa::{Pkcs1v15Sign, RsaPrivateKey};
use sha1::Sha1;

pub fn device_keypair(rng: &ring::rand::SystemRandom) -> EcdsaKeyPair { // expect: ECDSA
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, rng).unwrap(); // expect: ECDSA
    EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), rng).unwrap() // expect: ECDSA
}

pub fn archive_key(bits: usize) -> RsaPrivateKey { // expect: RSA
    RsaPrivateKey::new(&mut rand::thread_rng(), bits).expect("key generation failed") // expect: RSA
}

pub fn sign_legacy(key: &RsaPrivateKey, digest: &[u8]) -> Vec<u8> { // expect: RSA
    key.sign(Pkcs1v15Sign::new::<Sha1>(), digest).unwrap() // expect: RSA, SHA1
}
