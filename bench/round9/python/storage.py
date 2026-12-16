import base64
import hashlib
import hmac
import os

from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

API = "https://storage.acme.example/v2/objects/sha1"
PUBLIC_KEY_FILE = os.environ.get("STORAGE_PUBKEY", "/etc/storage/public.key")


def object_id(data: bytes) -> str:
    return hashlib.sha1(data).hexdigest()  # expect: SHA1


def new_dek() -> bytes:
    return AESGCM.generate_key(bit_length=128)  # expect: AES128


def ephemeral():
    return x25519.X25519PrivateKey.generate()  # expect: ECDH


def sign_url(path: str, secret: bytes) -> str:
    mac = hmac.new(secret, path.encode(), hashlib.md5).digest()  # expect: MD5
    return base64.urlsafe_b64encode(mac).decode()
