use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use rand_core::OsRng;
use rsa::{pkcs1v15::SigningKey as RsaSigningKey, RsaPrivateKey};
use sha1::Sha1;
use sha2::Sha256;

pub fn device_key() -> SigningKey {
    SigningKey::random(&mut OsRng)
}

pub fn sign(key: &SigningKey, msg: &[u8]) -> Signature {
    key.sign(msg)
}

pub fn legacy_key() -> RsaPrivateKey { // expect: RSA
    RsaPrivateKey::new(&mut OsRng, 2048).expect("key generation") // expect: RSA
}

pub fn legacy_signer(key: RsaPrivateKey) -> RsaSigningKey<Sha1> { // expect: RSA, SHA1
    RsaSigningKey::<Sha1>::new(key) // expect: RSA, SHA1
}

pub fn modern_signer(key: RsaPrivateKey) -> RsaSigningKey<Sha256> { // expect: RSA
    RsaSigningKey::<Sha256>::new(key) // expect: RSA
}
