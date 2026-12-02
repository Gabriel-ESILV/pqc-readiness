"""Demo for the pqc-readiness GitHub Action: a new service signing tokens with RSA and hashing with SHA-1."""
import hashlib

from cryptography.hazmat.primitives.asymmetric import rsa

key = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def fingerprint(data: bytes) -> str:
    return hashlib.sha1(data).hexdigest()


def legacy_checksum(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()
