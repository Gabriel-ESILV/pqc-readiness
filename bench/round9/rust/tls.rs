use openssl::hash::MessageDigest;
use openssl::pkey::{PKey, Private};
use openssl::rsa::Rsa;
use openssl::ssl::{SslAcceptor, SslFiletype, SslMethod};

pub fn acceptor(cert: &str, key: &str) -> Result<SslAcceptor, openssl::error::ErrorStack> {
    let mut b = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())?;
    b.set_cipher_list("ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256")?;  // expect: ECDH, AES128
    b.set_groups_list("X25519MLKEM768:X25519")?;  // expect: PQC, ECDH
    b.set_private_key_file(key, SslFiletype::PEM)?;
    b.set_certificate_chain_file(cert)?;
    Ok(b.build())
}

pub fn legacy_key() -> Result<PKey<Private>, openssl::error::ErrorStack> {
    PKey::from_rsa(Rsa::generate(2048)?)  // expect: RSA
}

pub fn digest_for_partner() -> MessageDigest {
    MessageDigest::sha1()  // expect: SHA1
}
