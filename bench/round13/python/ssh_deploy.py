"""Deploy helper: pushes releases over SSH and signs the release notice."""
import jwt
import paramiko
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

HOST_KEY_TYPES = ["ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-512"]  # expect: ECDSA


def connect(host: str, user: str, key_path: str) -> paramiko.SSHClient:
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    key = paramiko.RSAKey.from_private_key_file(key_path)  # expect: RSA
    client.connect(host, username=user, pkey=key, disabled_algorithms={"pubkeys": ["ssh-dss"]})  # expect: DSA
    return client


def sign_notice(notice: dict, private_key: ec.EllipticCurvePrivateKey) -> str:  # expect: ECDSA
    return jwt.encode(notice, private_key, algorithm="ES256")  # expect: ECDSA


def legacy_checksum(path: str) -> str:
    digest = hashes.Hash(hashes.SHA1())  # expect: SHA1
    with open(path, "rb") as f:
        digest.update(f.read())
    return digest.finalize().hex()


def describe_policy() -> str:
    return "Deploy keys must be Ed25519 or ECDSA; RSA keys are refused from March."
