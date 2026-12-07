"""Authentication service: issues and verifies session tokens.

Historically tokens were signed with RSA; ECDSA was added later.
"""
import hashlib
import hmac
import logging
import os

import jwt
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

log = logging.getLogger(__name__)

SIGNING_ALG = "RS256"  # expect: RSA
FALLBACK_ALG = "ES256"  # expect: ECDSA


def new_signing_key():
    # RSA-2048 keeps compatibility with the old mobile app
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)  # expect: RSA
    log.info("generated a new RSA signing key")
    return key


def new_ec_key():
    return ec.generate_private_key(ec.SECP256R1())  # expect: ECDSA


def sign_token(payload, key):
    return jwt.encode(payload, key, algorithm=SIGNING_ALG)


def encrypt_session_secret(public_key, secret):
    return public_key.encrypt(
        secret,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),  # expect: RSA
    )


def legacy_fingerprint(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()  # expect: MD5


def cache_key(user_id: str) -> str:
    return hashlib.sha1(user_id.encode()).hexdigest()  # expect: SHA1


def strong_digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def check_signature(secret: bytes, msg: bytes, sig: bytes) -> bool:
    expected = hmac.new(secret, msg, hashlib.sha256).digest()
    return hmac.compare_digest(expected, sig)


def encrypt_blob(data: bytes):
    key = os.urandom(16)
    cipher = Cipher(algorithms.AES(key), modes.GCM(os.urandom(12)))
    return key, cipher.encryptor().update(data)


def encrypt_blob_256(data: bytes):
    key = os.urandom(32)
    cipher = Cipher(algorithms.AES(key), modes.GCM(os.urandom(12)))
    return key, cipher.encryptor().update(data)


def describe(alg: str) -> str:
    if alg == "MD5":  # expect: MD5
        raise ValueError("MD5 is not allowed")
    return f"using {alg}"


def export_public(key):
    return key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


ADDRESS_FIELDS = ["street", "city", "postcode"]
cursor_position = 0
