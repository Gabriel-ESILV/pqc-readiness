"""Certificates and private keys committed to a repository (generated on the fly: no key is ever committed)."""
import datetime as dt
import json
import os

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID

from pqc.certs import scan_certificates

NOW = dt.datetime(2027, 6, 1, tzinfo=dt.timezone.utc)
DATA = os.path.join(os.path.dirname(__file__), "data")


def make_cert(key, cn, not_after, hash_alg=hashes.SHA256(), ca=False, issuer_key=None):
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    b = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(dt.datetime(2019, 1, 1)).not_valid_after(not_after)
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    return b.sign(issuer_key or key, hash_alg)


pem = lambda c: c.public_bytes(serialization.Encoding.PEM)


@pytest.fixture
def repo(tmp_path):
    # A SHA-1 certificate made once with `openssl req -x509 -newkey rsa:1024 -sha1` (public part only):
    # recent versions of cryptography refuse to sign with SHA-1, rightly.
    old = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    (tmp_path / "certs").mkdir()
    (tmp_path / "certs" / "legacy-ca.crt").write_bytes(open(os.path.join(DATA, "legacy-sha1-ca.crt"), "rb").read())
    eck = ec.generate_private_key(ec.SECP256R1())
    leaf, inter = make_cert(eck, "api.example.com", NOW.replace(tzinfo=None) + dt.timedelta(days=30)), make_cert(eck, "Issuing CA", dt.datetime(2030, 1, 1), ca=True)
    (tmp_path / "certs" / "api-chain.pem").write_bytes(pem(leaf) + pem(inter))
    edk = ed25519.Ed25519PrivateKey.generate()
    (tmp_path / "certs" / "device.der").write_bytes(make_cert(edk, "device-42", dt.datetime(2028, 1, 1), None).public_bytes(serialization.Encoding.DER))
    (tmp_path / "deploy").mkdir()
    (tmp_path / "deploy" / "server.key").write_bytes(eck.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    (tmp_path / "deploy" / "backup.pem").write_bytes(old.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                                       serialization.BestAvailableEncryption(b"secret")))
    (tmp_path / "notes.pem").write_text("not a certificate\n")
    return tmp_path


def test_certificates_are_described(repo):
    items = {(c["file"], c.get("subject")): c for c in scan_certificates(str(repo), NOW)}
    ca = items[("certs/legacy-ca.crt", "Legacy Root CA")]
    assert (ca["key"], ca["key_size"], ca["signature"], ca["ca"], ca["expired"], ca["self_signed"]) == ("RSA", 1024, "sha1WithRSA", True, True, True)
    assert len(ca["issues"]) == 4 and ca["risk"] == "CRITICAL"          # quantum, RSA < 2048, SHA-1, expired
    leaf = items[("certs/api-chain.pem", "api.example.com")]
    assert leaf["key"] == "EC secp256r1" and leaf["signature"] == "ecdsa-with-SHA256" and "in 30 days" in leaf["issues"][-1]
    assert ("certs/api-chain.pem", "Issuing CA") in items                  # every certificate of a bundle
    dev = items[("certs/device.der", "device-42")]
    assert dev["key"] == "Ed25519" and dev["signature"] == "Ed25519" and len(dev["issues"]) == 1


def test_private_keys_are_flagged_never_copied(repo):
    keys = [c for c in scan_certificates(str(repo), NOW) if c["kind"] == "private-key"]
    assert {(k["file"], k["key"]) for k in keys} == {("deploy/server.key", "EC secp256r1"), ("deploy/backup.pem", "?")}
    assert all("private key committed" in k["issues"][0] for k in keys)
    assert "encrypted" in next(k for k in keys if k["file"] == "deploy/backup.pem")["issues"][1]
    secret = open(repo / "deploy" / "server.key").read().splitlines()[1]
    assert secret not in json.dumps(keys)


def test_post_quantum_certificate():
    mldsa = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")
    key = mldsa.MLDSA65PrivateKey.generate()
    cert = make_cert(key, "pq.example.com", dt.datetime(2030, 1, 1), None)
    import tempfile, os
    with tempfile.TemporaryDirectory() as d:
        open(os.path.join(d, "pq.pem"), "wb").write(pem(cert))
        (c,) = scan_certificates(d, NOW)
    assert c["key"] == "ML-DSA-65" and c["signature"] == "ML-DSA-65" and c["risk"] == "INFO"


def test_report_cbom_and_pr_comment(repo, tmp_path):
    from pqc.pr_comment import render
    from pqc.scanner import run
    out = str(tmp_path / "r")
    run(str(repo), out, cbom=True)
    rep = json.load(open(out + ".json"))
    assert len(rep["certificates"]) == 6
    assert "## Certificates and keys in the repository" in open(out + ".md").read()
    bom = json.load(open(out + ".cdx.json"))
    kinds = [c["cryptoProperties"]["assetType"] for c in bom["components"] if c["type"] == "cryptographic-asset"]
    assert kinds.count("certificate") == 4 and kinds.count("related-crypto-material") == 2
    md = render(rep)
    # the full run uses today's date: count what needs action from the report itself
    todo = [c for c in rep["certificates"] if c["kind"] == "private-key" or c["expired"] or len(c["issues"]) > 1]
    assert len(todo) >= 3 and f"Certificates and keys to act on ({len(todo)})" in md     # at least the weak CA and 2 private keys
    try:
        from cyclonedx.schema import SchemaVersion
        from cyclonedx.validation.json import JsonStrictValidator
    except ImportError:
        return
    assert JsonStrictValidator(SchemaVersion.V1_6).validate_str(open(out + ".cdx.json").read()) is None
    run(str(repo), out + "2", certs=False)
    assert json.load(open(out + "2.json"))["certificates"] == []
