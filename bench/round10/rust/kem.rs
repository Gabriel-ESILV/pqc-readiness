use ml_kem::{kem::Encapsulate, EncodedSizeUser, KemCore, MlKem768};
use rand_core::OsRng;
use x25519_dalek::{EphemeralSecret, PublicKey};

pub fn encapsulate(ek_bytes: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let ek = <MlKem768 as KemCore>::EncapsulationKey::from_bytes(ek_bytes.try_into().unwrap());  // expect: PQC
    let (ct, shared) = ek.encapsulate(&mut OsRng).unwrap();
    (ct.to_vec(), shared.to_vec())
}

pub fn classical(peer: &PublicKey) -> [u8; 32] {
    let secret = EphemeralSecret::random_from_rng(OsRng);
    secret.diffie_hellman(peer).to_bytes()  // expect: DH
}
