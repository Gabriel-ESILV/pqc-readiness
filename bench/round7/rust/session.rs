use aes_gcm::{Aes128Gcm, KeyInit};
use ring::{rand, signature};

pub fn session_cipher(key: &[u8; 16]) -> Aes128Gcm {  // expect: AES128
    Aes128Gcm::new(key.into())  // expect: AES128
}

pub fn device_keypair() -> signature::EcdsaKeyPair {  // expect: ECDSA
    let rng = rand::SystemRandom::new();
    let pkcs8 = signature::EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();  // expect: ECDSA
    signature::EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap()  // expect: ECDSA
}

pub fn verify_legacy(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    signature::UnparsedPublicKey::new(&signature::RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY, pk)  // expect: RSA, SHA1
        .verify(msg, sig)
        .is_ok()
}
