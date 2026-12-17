import hashlib
import os

from cryptography.hazmat.primitives.asymmetric import ec
import jwt

# Token signing stays classical until pyjwt supports ML-DSA: one ECDSA key instead of RSA + ECDSA.
signing_key = ec.generate_private_key(ec.SECP256R1())


def hash_password(pwd: str) -> bytes:
    salt = os.urandom(16)
    return salt + hashlib.scrypt(pwd.encode(), salt=salt, n=2**15, r=8, p=1, maxmem=64 * 2**20)


def make_token(user):
    return jwt.encode({"sub": user}, signing_key, algorithm="ES256")
