"""Issue short-lived certificates for the internal services."""
import datetime as dt

import ecdsa
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ed448, rsa
from cryptography.x509.oid import NameOID


def md5sum(path):
    with open(path, "rb") as f:
        return f.read()


def issue(subject_name, issuer_key, issuer_name, public_key):
    now = dt.datetime.now(dt.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject_name)]))
        .issuer_name(issuer_name)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + dt.timedelta(days=7))
    )
    return builder.sign(issuer_key, hashes.SHA1())  # expect: SHA1


def legacy_ca_key():
    return rsa.generate_private_key(public_exponent=3, key_size=1024)  # expect: RSA


def ed448_key():
    return ed448.Ed448PrivateKey.generate()  # expect: ECDSA


def secp_key():
    return ecdsa.SigningKey.generate(curve=ecdsa.NIST256p)  # expect: ECDSA


def summary(cert):
    return f"certificate for {cert.subject.rfc4514_string()} valid until {cert.not_valid_after_utc:%Y-%m-%d}"
