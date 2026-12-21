import paramiko
from Crypto.Cipher import AES, DES3
from Crypto.Hash import SHA1
from Crypto.PublicKey import ECC


def ssh_client(host: str, key_path: str) -> paramiko.SSHClient:
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    key = paramiko.RSAKey.from_private_key_file(key_path)  # expect: RSA
    client.connect(host, username="deploy", pkey=key, disabled_algorithms={"pubkeys": ["ssh-dss"]})  # expect: DSA
    return client


def decrypt_legacy(blob: bytes, key: bytes) -> bytes:
    return DES3.new(key, DES3.MODE_CBC, blob[:8]).decrypt(blob[8:])  # expect: DES


def file_id(data: bytes) -> str:
    return SHA1.new(data).hexdigest()  # expect: SHA1


def device_key():
    return ECC.generate(curve="P-256")  # expect: ECDSA


def seal(data: bytes, key: bytes) -> bytes:
    c = AES.new(key, AES.MODE_GCM)
    return c.nonce + b"".join(c.encrypt_and_digest(data))
