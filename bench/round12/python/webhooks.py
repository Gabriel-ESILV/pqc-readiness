"""Verify webhooks from three providers. One of them still signs with HMAC-SHA1."""
import hashlib
import hmac

from cryptography.hazmat.primitives.asymmetric import ed25519, x25519


def verify_github(secret: bytes, body: bytes, header: str) -> bool:
    if header.startswith("sha256="):
        digest = "sha256=" + hmac.new(secret, body, hashlib.sha256).hexdigest()
    else:
        digest = "sha1=" + hmac.new(secret, body, hashlib.sha1).hexdigest()  # expect: SHA1
    return hmac.compare_digest(digest, header)


def verify_discord(public_key: bytes, signature: bytes, timestamp: str, body: bytes) -> bool:
    key = ed25519.Ed25519PublicKey.from_public_bytes(public_key)  # expect: ECDSA
    try:
        key.verify(signature, timestamp.encode() + body)
        return True
    except Exception:
        return False


def shared_secret(private: x25519.X25519PrivateKey, peer: bytes) -> bytes:  # expect: ECDH
    return private.exchange(x25519.X25519PublicKey.from_public_bytes(peer))  # expect: ECDH


def etag(body: bytes) -> str:
    return hashlib.md5(body, usedforsecurity=False).hexdigest()  # expect: MD5


def explain() -> str:
    return "Webhooks signed with HMAC-SHA1 will be refused after the migration to SHA-256."
