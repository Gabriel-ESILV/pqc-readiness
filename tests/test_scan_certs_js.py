"""The certificate check in the page (docs/scan-certs.js) must give what pqc/certs.py gives for the same files: every
certificate's subject, issuer, dates, key, signature, CA flag, risk and messages (English and French), every private
key's type and size, in the same order, and the same Markdown section. Keys and certificates are made on the fly."""
import base64
import datetime as dt
import json
import os
import shutil
import subprocess

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.x509.oid import NameOID

from pqc import certs as C
from pqc.i18n import set_lang

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOCS = os.path.join(ROOT, "docs")
NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(NODE is None, reason="node not installed")
NOW = dt.datetime(2026, 12, 21, 12, 0, tzinfo=dt.timezone.utc)
LOAD = (f"global.self = global; require({json.dumps(os.path.join(DOCS, 'scan-rules.js'))});"
        f"const P = require({json.dumps(os.path.join(DOCS, 'scan-certs.js'))});"
        "const d = JSON.parse(require('fs').readFileSync(0, 'utf8'));"
        "const files = d.files.map((f) => ({rel: f.rel, bytes: new Uint8Array(Buffer.from(f.b64, 'base64'))}));")


def node(body, data):
    return json.loads(subprocess.run([NODE, "-e", LOAD + body], input=json.dumps(data), capture_output=True, text=True,
                                     check=True).stdout)


def name(*attrs):
    return x509.Name([x509.NameAttribute(o, v) for o, v in attrs])


def cert(key, subject, issuer=None, signer=None, algo=hashes.SHA256(), days=(-30, 365), ca=False):
    b = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer or subject).public_key(key.public_key())
         .serial_number(x509.random_serial_number())
         .not_valid_before(NOW + dt.timedelta(days=days[0])).not_valid_after(NOW + dt.timedelta(days=days[1])))
    if ca is not None:
        b = b.add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    return b.sign(signer or key, algo)


PEM = serialization.Encoding.PEM
P8 = serialization.PrivateFormat.PKCS8
TRAD = serialization.PrivateFormat.TraditionalOpenSSL
NOENC = serialization.NoEncryption()


@pytest.fixture(scope="module")
def project(tmp_path_factory):
    root = tmp_path_factory.mktemp("certs")
    r1024, r2048 = rsa.generate_private_key(65537, 1024), rsa.generate_private_key(65537, 2048)
    p256, p384, p521, k1 = (ec.generate_private_key(c) for c in (ec.SECP256R1(), ec.SECP384R1(), ec.SECP521R1(), ec.SECP256K1()))
    e25519, e448, d2048 = ed25519.Ed25519PrivateKey.generate(), ed448.Ed448PrivateKey.generate(), dsa.generate_private_key(2048)
    ca_name = name((NameOID.COUNTRY_NAME, "FR"), (NameOID.ORGANIZATION_NAME, "Banque, \"Test\" + Co"), (NameOID.COMMON_NAME, "Root CA été"))
    ca = cert(p384, ca_name, ca=True, algo=hashes.SHA384(), days=(-400, 3650))
    files = {
        "tls/root.pem": ca.public_bytes(PEM),
        "tls/server.crt": cert(p256, name((NameOID.COMMON_NAME, "api.example.org")), ca_name, p384).public_bytes(PEM)
        + ca.public_bytes(PEM),
        "tls/old.cer": cert(r1024, name((NameOID.COMMON_NAME, "old")), days=(-900, -10), ca=None).public_bytes(serialization.Encoding.DER),
        "tls/soon.pem": cert(r2048, name((NameOID.ORGANIZATION_NAME, " lead and trail "), (NameOID.ORGANIZATIONAL_UNIT_NAME, "#ops;dev<x>")),
                             days=(-300, 20)).public_bytes(PEM),
        "keys/ed.pem": cert(e25519, name((NameOID.COMMON_NAME, "ed")), algo=None).public_bytes(PEM)
        + cert(e448, name((NameOID.COMMON_NAME, "ed448")), algo=None).public_bytes(PEM),
        "keys/k1.pem": cert(k1, name((NameOID.DOMAIN_COMPONENT, "org"), (NameOID.DOMAIN_COMPONENT, "example"))).public_bytes(PEM),
        "keys/p521.crt": cert(p521, name((NameOID.COMMON_NAME, "p521")), algo=hashes.SHA512()).public_bytes(PEM),
        "keys/dsa.pem": cert(d2048, name((NameOID.COMMON_NAME, "dsa")), algo=hashes.SHA256()).public_bytes(PEM),
        "tls/legacy-sha1.crt": open(os.path.join(ROOT, "tests", "data", "legacy-sha1-ca.crt"), "rb").read(),   # SHA-1: no longer signable
        "keys/rsa.key": r2048.private_bytes(PEM, TRAD, NOENC),
        "keys/rsa8.key": r1024.private_bytes(PEM, P8, NOENC),
        "keys/ec.key": p256.private_bytes(PEM, TRAD, NOENC) + p384.private_bytes(PEM, P8, NOENC),
        "keys/dsa.key": d2048.private_bytes(PEM, TRAD, NOENC) + d2048.private_bytes(PEM, P8, NOENC),
        "keys/ed.key": e25519.private_bytes(PEM, P8, NOENC) + e448.private_bytes(PEM, P8, NOENC),
        "keys/enc.key": r2048.private_bytes(PEM, P8, serialization.BestAvailableEncryption(b"pw")),
        "keys/enc-trad.key": r2048.private_bytes(PEM, TRAD, serialization.BestAvailableEncryption(b"pw")),
        "keys/ssh.key": e25519.private_bytes(PEM, serialization.PrivateFormat.OpenSSH, NOENC),
        "keys/README.pem": b"not a certificate\n",
        "keys/broken.pem": b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        "keys/big.pem": b"x" * (C.MAX_BYTES + 1),
        "a.crt": ca.public_bytes(serialization.Encoding.DER),
        "tests/fixture.pem": cert(p256, name((NameOID.COMMON_NAME, "fixture"))).public_bytes(PEM),
        "node_modules/x/ca.pem": ca.public_bytes(PEM),
        "notes.txt": ca.public_bytes(PEM),
    }
    for rel, data in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    payload = [{"rel": rel, "b64": base64.b64encode(data).decode()} for rel, data in files.items()]
    return str(root), payload


@pytest.mark.parametrize("lang", ["en", "fr"])
def test_same_certificates_and_keys_as_pqc_certs(project, lang):
    root, files = project
    set_lang(lang)
    try:
        want = C.scan_certificates(root, now=NOW)
        md = C.to_markdown(want)
    finally:
        set_lang("en")
    got = node("const r = P.scan(files, d.lang, Date.parse(d.now)); console.log(JSON.stringify([r, P.markdown(r, d.lang)]))",
               {"files": files, "lang": lang, "now": NOW.isoformat()})
    assert got[0] == want
    assert got[1] == md
    kinds = {(c["kind"], c["key"]) for c in want}
    assert len(want) >= 20 and ("private-key", "OpenSSH") in kinds and ("certificate", "EC secp521r1") in kinds


def test_samples_shipped_with_the_project():
    for d in ("legacy_bank_app", "legacy_bank_app_migrated"):
        root = os.path.join(ROOT, "samples", d)
        files = []
        for dp, _, fns in os.walk(root):
            for f in fns:
                p = os.path.join(dp, f)
                files.append({"rel": os.path.relpath(p, root).replace(os.sep, "/"), "b64": base64.b64encode(open(p, "rb").read()).decode()})
        got = node("console.log(JSON.stringify(P.scan(files, 'en', Date.parse(d.now))))", {"files": files, "now": NOW.isoformat()})
        assert got == C.scan_certificates(root, now=NOW)


def test_private_key_content_never_reaches_the_report(project):
    _, files = project
    got = node("console.log(JSON.stringify(P.scan(files, 'en', Date.parse(d.now))))", {"files": files, "now": NOW.isoformat()})
    blob = json.dumps(got)
    assert "PRIVATE KEY-----" not in blob and "MII" not in blob


def test_frozen_tables_agree_with_the_installed_cryptography():
    """SIG_NAMES and CURVES are copied from `cryptography` so the page does not depend on its version; when the
    installed version knows them, it must agree."""
    from cryptography.hazmat._oid import _OID_NAMES
    names = {o.dotted_string: n for o, n in _OID_NAMES.items()}
    for o, n in C.SIG_NAMES.items():
        if o in names:
            assert names[o] == n
    for o, (n, size) in C.CURVES.items():
        curve = ec._OID_TO_CURVE.get(x509.ObjectIdentifier(o))
        if curve is not None:
            assert (curve.name, curve.key_size) == (n, size)
