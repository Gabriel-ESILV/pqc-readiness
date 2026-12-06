"""Hybrid X25519 + ML-KEM-768 key exchange.

Principle (recommended by ANSSI, used by Chrome and Cloudflare for TLS): the session key
depends on BOTH secrets. An attacker has to break X25519 (classical) AND ML-KEM
(post-quantum) to recover it.
"""
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization
from kyber_py.ml_kem import ML_KEM_768

from .i18n import t

RAW = dict(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)


def _combine(ss_classic: bytes, ss_pq: bytes, transcript: bytes) -> bytes:
    """Combine both secrets with HKDF-SHA256 (bound to the public transcript)."""
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=b"pqc-readiness hybrid v1" + transcript).derive(ss_classic + ss_pq)


class Server:
    def __init__(self):
        self.x_sk = X25519PrivateKey.generate()
        self.ek, self.dk = ML_KEM_768.keygen()

    def public_bundle(self):
        return self.x_sk.public_key().public_bytes(**RAW), self.ek

    def finish(self, client_x_pub: bytes, ciphertext: bytes) -> bytes:
        ss_c = self.x_sk.exchange(X25519PublicKey.from_public_bytes(client_x_pub))
        ss_pq = ML_KEM_768.decaps(self.dk, ciphertext)
        x_pub, ek = self.public_bundle()
        return _combine(ss_c, ss_pq, x_pub + ek + client_x_pub + ciphertext)


def client_handshake(server_x_pub: bytes, server_ek: bytes):
    """Returns (session key, message to send to the server)."""
    x_sk = X25519PrivateKey.generate()
    ss_c = x_sk.exchange(X25519PublicKey.from_public_bytes(server_x_pub))
    ss_pq, ct = ML_KEM_768.encaps(server_ek)
    x_pub = x_sk.public_key().public_bytes(**RAW)
    key = _combine(ss_c, ss_pq, server_x_pub + server_ek + x_pub + ct)
    return key, (x_pub, ct)


def demo():
    server = Server()
    x_pub, ek = server.public_bundle()
    client_key, (cx, ct) = client_handshake(x_pub, ek)
    server_key = server.finish(cx, ct)
    sent = len(x_pub) + len(ek) + len(cx) + len(ct)
    print(t("hy_client", k=client_key.hex()))
    print(t("hy_server", k=server_key.hex()))
    print(t("hy_match", ok=client_key == server_key))
    print(t("hy_bytes", n=sent))
    return client_key == server_key


if __name__ == "__main__":
    demo()
