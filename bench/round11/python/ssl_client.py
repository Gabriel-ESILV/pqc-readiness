import hashlib
import ssl

import requests


def legacy_partner_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.set_ciphers("ECDHE-RSA-AES128-SHA:DES-CBC3-SHA")  # expect: ECDH, AES128, SHA1, DES
    ctx.set_ecdh_curve("prime256v1")  # expect: ECDH
    return ctx


def modern_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    return ctx


def download(url: str) -> bytes:
    r = requests.get(url, timeout=10)
    if hashlib.md5(r.content).hexdigest() != r.headers.get("Content-MD5", ""):  # expect: MD5
        raise ValueError("Checksum mismatch: the server still sends an MD5 header")
    return r.content
