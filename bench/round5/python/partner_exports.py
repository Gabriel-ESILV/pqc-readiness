"""Signs the export files sent to partners. RSA until the partners accept ML-DSA."""
import hashlib
import hmac

import jwt
from Crypto.PublicKey import ECC, RSA
from cryptography.hazmat.primitives.asymmetric import ec

PARTNER_ALGS = ["RS256", "PS256"]  # expect: RSA
ADDRESS_FIELDS = ("street", "city", "postcode")


def load_signing_key(pem: bytes):
    return RSA.import_key(pem)  # expect: RSA


def device_key():
    return ECC.generate(curve="P-256")  # expect: ECDSA


def shared_secret(private_key, peer_public):
    return private_key.exchange(ec.ECDH(), peer_public)  # expect: ECDH


def legacy_etag(body: bytes) -> str:
    return hashlib.md5(body, usedforsecurity=False).hexdigest()  # expect: MD5


def webhook_signature(secret: bytes, body: bytes) -> str:
    return hmac.new(secret, body, hashlib.sha1).hexdigest()  # expect: SHA1


def service_token(claims, private_pem):
    return jwt.encode(claims, private_pem, algorithm="ES256")  # expect: ECDSA


def describe(alg: str) -> str:
    return f"Signing with {alg}, see the RSA migration plan in the wiki"


def fingerprint(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
