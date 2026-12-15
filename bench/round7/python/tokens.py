"""Service tokens. Old tokens were signed with RSA; new ones use ML-DSA."""
import hashlib
import logging

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import mldsa, padding, rsa

log = logging.getLogger(__name__)
LEGACY_KEY_BITS = 2048


def load_legacy_key(pem: bytes) -> rsa.RSAPrivateKey:  # expect: RSA
    return serialization.load_pem_private_key(pem, password=None)


def sign_legacy(key, payload: bytes) -> bytes:
    return key.sign(payload, padding.PKCS1v15(), hashes.SHA1())  # expect: RSA, SHA1


def new_key():
    return mldsa.MLDSA65PrivateKey.generate()  # expect: PQC


def cache_key(user_id: str) -> str:
    return hashlib.blake2b(user_id.encode(), digest_size=16).hexdigest()


def verify_upload(data: bytes, expected: str) -> bool:
    if len(expected) == 32:
        return hashlib.md5(data).hexdigest() == expected  # expect: MD5
    return hashlib.sha256(data).hexdigest() == expected


def describe(alg: str) -> None:
    log.warning("token signed with %s; RSA tokens expire on 1 March", alg)
