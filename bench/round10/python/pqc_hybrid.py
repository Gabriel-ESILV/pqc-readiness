from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, mlkem, x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def hybrid_secret(peer_x25519: bytes, peer_mlkem: bytes) -> bytes:  # expect: ECDH, PQC
    eph = x25519.X25519PrivateKey.generate()  # expect: ECDH
    classical = eph.exchange(x25519.X25519PublicKey.from_public_bytes(peer_x25519))  # expect: ECDH
    shared, ct = mlkem.MLKEM768PublicKey.from_public_bytes(peer_mlkem).encapsulate()  # expect: PQC
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"hybrid").derive(classical + shared)


def legacy_ecdh(peer):
    return ec.generate_private_key(ec.SECP384R1()).exchange(ec.ECDH(), peer)  # expect: ECDH
