import ssl
import socket
from hashlib import md5 as quick_hash
from Crypto.Cipher import DES3, AES
from Crypto.PublicKey import RSA, DSA
from Crypto.Signature import pkcs1_15


def make_context():
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_ciphers("ECDHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-SHA")  # expect: ECDH, AES128, SHA1
    return ctx


def connect(host: str):
    ctx = make_context()
    sock = socket.create_connection((host, 443))
    return ctx.wrap_socket(sock, server_hostname=host)


def etag(body: bytes) -> str:
    return quick_hash(body).hexdigest()  # expect: MD5


def legacy_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    cipher = DES3.new(key, DES3.MODE_CBC, iv)  # expect: DES
    return cipher.decrypt(data)


def modern_decrypt(key: bytes, nonce: bytes, data: bytes, tag: bytes) -> bytes:
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    return cipher.decrypt_and_verify(data, tag)


def load_partner_key(pem: bytes):
    return RSA.import_key(pem)  # expect: RSA


def make_dsa_key():
    return DSA.generate(2048)  # expect: DSA


def verify_partner(pub, h, signature):
    pkcs1_15.new(pub).verify(h, signature)  # expect: RSA


def banner():
    print("Legacy mode: DES and MD5 are disabled on new installs")
