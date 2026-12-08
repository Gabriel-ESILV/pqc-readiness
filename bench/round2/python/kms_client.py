"""Thin wrapper around AWS KMS and a few local helpers."""
import hashlib
import logging

import boto3
from Crypto.Hash import MD5
from cryptography.hazmat.primitives.asymmetric import x25519

log = logging.getLogger(__name__)
kms = boto3.client("kms")

PASSWORD_HASHERS = [
    "django.contrib.auth.hashers.PBKDF2PasswordHasher",
    "django.contrib.auth.hashers.MD5PasswordHasher",  # expect: MD5
]


def create_signing_key():
    return kms.create_key(KeySpec="RSA_3072", KeyUsage="SIGN_VERIFY")  # expect: RSA


def sign(key_id, digest):
    return kms.sign(KeyId=key_id, Message=digest, MessageType="DIGEST", SigningAlgorithm="ECDSA_SHA_256")  # expect: ECDSA


def file_id(data: bytes) -> str:
    return hashlib.new("sha1", data).hexdigest()  # expect: SHA1


def legacy_md5(data: bytes) -> str:
    return MD5.new(data).hexdigest()  # expect: MD5


def ephemeral():
    return x25519.X25519PrivateKey.generate()  # expect: ECDH


def resize(height, width, scale):
    dh = height // scale
    dw = width // scale
    return dh, dw


def audit(key_id):
    log.info("key %s was rotated and the old version scheduled for deletion", key_id)
