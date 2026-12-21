"""Django settings for the members area."""
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

PASSWORD_HASHERS = [
    "django.contrib.auth.hashers.Argon2PasswordHasher",
    "django.contrib.auth.hashers.PBKDF2PasswordHasher",
    "django.contrib.auth.hashers.UnsaltedMD5PasswordHasher",  # expect: MD5
]

SIMPLE_JWT = {
    "ALGORITHM": "RS256",  # expect: RSA
    "SIGNING_KEY": (BASE_DIR / "keys" / "jwt.pem").read_text(),
    "VERIFYING_KEY": (BASE_DIR / "keys" / "jwt.pub").read_text(),
}

SECURE_SSL_REDIRECT = True
SESSION_COOKIE_SECURE = True
CSRF_TRUSTED_ORIGINS = ["https://members.example.org"]
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"
SIGNING_BACKEND = "django.core.signing.TimestampSigner"
DESCRIPTION = "Members area: sign in with a passkey or a password"
