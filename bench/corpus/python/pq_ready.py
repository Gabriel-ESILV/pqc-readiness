"""Key exchange already migrated to ML-KEM; this file is the 'good' example."""
from kyber_py.ml_kem import ML_KEM_768
from dilithium_py.ml_dsa import ML_DSA_65
import hashlib


def handshake():
    ek, dk = ML_KEM_768.keygen()  # expect: PQC
    key, ct = ML_KEM_768.encaps(ek)  # expect: PQC
    return key == ML_KEM_768.decaps(dk, ct)  # expect: PQC


def sign(msg: bytes):
    pk, sk = ML_DSA_65.keygen()  # expect: PQC
    return pk, ML_DSA_65.sign(sk, msg)  # expect: PQC


def digest(msg: bytes) -> bytes:
    return hashlib.sha3_256(msg).digest()


def describe() -> str:
    # We moved away from RSA and ECDH in 2026.
    return "post-quantum key exchange enabled"
