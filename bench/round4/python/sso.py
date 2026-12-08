"""Single sign-on helpers for the intranet."""
import hmac

import jwt
from cryptography.hazmat.primitives.asymmetric import dh
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ALLOWED = ["RS256", "HS256"]  # expect: RSA


def decode(token, public_key):
    return jwt.decode(token, public_key, algorithms=ALLOWED)


def legacy_signature(secret: bytes, msg: bytes) -> str:
    return hmac.new(secret, msg, "md5").hexdigest()  # expect: MD5


def group():
    return dh.generate_parameters(generator=2, key_size=2048)  # expect: DH


def session_cipher():
    return AESGCM(AESGCM.generate_key(bit_length=128))  # expect: AES128


def strong_cipher():
    return AESGCM(AESGCM.generate_key(bit_length=256))


def welcome(name):
    return f"Welcome {name}, your session is protected end to end"
