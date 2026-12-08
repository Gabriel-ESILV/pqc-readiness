use openssl::hash::MessageDigest;
use openssl::pkey::{PKey, Private};
use openssl::rsa::Rsa;
use openssl::sign::Signer;

/// Signs export files for a partner who still requires RSA with SHA-1.
pub fn partner_key() -> PKey<Private> {
    let rsa = Rsa::generate(2048).unwrap(); // expect: RSA
    PKey::from_rsa(rsa).unwrap() // expect: RSA
}

pub fn sign_export(key: &PKey<Private>, data: &[u8]) -> Vec<u8> {
    let mut signer = Signer::new(MessageDigest::sha1(), key).unwrap(); // expect: SHA1
    signer.update(data).unwrap();
    signer.sign_to_vec().unwrap()
}

pub fn digest(data: &[u8]) -> Vec<u8> {
    openssl::hash::hash(MessageDigest::sha256(), data).unwrap().to_vec()
}

pub fn md5_of(data: &[u8]) -> Vec<u8> {
    openssl::hash::hash(MessageDigest::md5(), data).unwrap().to_vec() // expect: MD5
}
