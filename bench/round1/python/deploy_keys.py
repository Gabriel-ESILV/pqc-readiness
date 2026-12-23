"""Deployment helper: SSH keys for the build agents and signed release manifests."""
import base64
import json
import logging

import paramiko
import nacl.signing
from jose import jwt as jose_jwt
from OpenSSL import crypto as ossl

logger = logging.getLogger("deploy")


def agent_key(path):
    key = paramiko.RSAKey.generate(bits=3072)  # expect: RSA
    key.write_private_key_file(path)
    logger.warning("rotated the rsa key of the build agent")
    return key


def ed_agent_key(path):
    key = paramiko.Ed25519Key.from_private_key_file(path)  # expect: ECDSA
    return key


def connect(host, key):
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    client.connect(host, pkey=key, disabled_algorithms={"pubkeys": ["ssh-rsa"]})  # expect: RSA
    return client


def sign_manifest(manifest: dict, seed: bytes) -> bytes:
    signer = nacl.signing.SigningKey(seed)  # PyNaCl's generic name for an Ed25519 key, expect: ECDSA
    return signer.sign(json.dumps(manifest).encode())


def release_token(claims, private_pem):
    return jose_jwt.encode(claims, private_pem, algorithm="ES384")  # expect: ECDSA


def self_signed():
    k = ossl.PKey()
    k.generate_key(ossl.TYPE_RSA, 2048)  # expect: RSA
    cert = ossl.X509()
    cert.set_pubkey(k)
    cert.sign(k, "sha1")  # expect: SHA1
    return cert


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def notes() -> str:
    return "Ed25519 signatures will be replaced by ML-DSA next quarter"
