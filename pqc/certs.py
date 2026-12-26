"""Certificates and private keys committed to a repository.

Finds X.509 certificates (.pem, .crt, .cer, .der) and private keys (.pem, .key) and reports, for each
certificate: subject, issuer, validity dates, public key (algorithm and size) and signature algorithm,
with what a quantum computer, or plain age, does to them. A private key is only described (type, size,
file): its content is never copied into the report.

Not counted in the score, like dependencies: a certificate's algorithm is usually chosen by whoever
issues it, not by the code.
"""
import datetime as dt
import os
import re
import warnings

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

from .i18n import pick

EXTS = {".pem", ".crt", ".cer", ".der", ".key"}
SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build", "target", "vendor"}
PEM_BLOCK = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----\r?\n.*?-----END \1-----", re.S)
MAX_BYTES = 1_000_000
SOON_DAYS = 90

# OIDs, so that keys this version of `cryptography` cannot load are still named
PUBKEY_OID = {"1.2.840.113549.1.1.1": "RSA", "1.2.840.10045.2.1": "EC", "1.3.101.112": "Ed25519", "1.3.101.113": "Ed448",
              "1.2.840.10040.4.1": "DSA", "2.16.840.1.101.3.4.3.17": "ML-DSA-44", "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
              "2.16.840.1.101.3.4.3.19": "ML-DSA-87"}
SIG_OID = {"1.2.840.113549.1.1.4": "md5WithRSA", "1.2.840.113549.1.1.5": "sha1WithRSA", "1.2.840.113549.1.1.11": "sha256WithRSA",
           "1.2.840.113549.1.1.12": "sha384WithRSA", "1.2.840.113549.1.1.13": "sha512WithRSA", "1.2.840.113549.1.1.10": "RSASSA-PSS",
           "1.2.840.10045.4.1": "ecdsa-with-SHA1", "1.2.840.10045.4.3.2": "ecdsa-with-SHA256", "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
           "1.2.840.10045.4.3.4": "ecdsa-with-SHA512", "1.3.101.112": "Ed25519", "1.3.101.113": "Ed448",
           "1.2.840.10040.4.3": "dsa-with-SHA1", "2.16.840.1.101.3.4.3.2": "dsa-with-SHA256",
           "2.16.840.1.101.3.4.3.17": "ML-DSA-44", "2.16.840.1.101.3.4.3.18": "ML-DSA-65", "2.16.840.1.101.3.4.3.19": "ML-DSA-87"}

# Signature algorithms named by `cryptography` but not above, and the named curves it loads: frozen here so that the
# page's copy (docs/scan-rules.js) does not depend on the installed version
SIG_NAMES = {"1.2.840.113549.1.1.14": "sha224WithRSAEncryption", "1.2.840.10045.4.3.1": "ecdsa-with-SHA224",
             "2.16.840.1.101.3.4.3.1": "dsa-with-sha224", "1.2.643.2.2.3": "GOST R 34.11-94 with GOST R 34.10-2001",
             "1.2.643.7.1.1.3.2": "GOST R 34.10-2012 with GOST R 34.11-2012 (256 bit)",
             "1.2.643.7.1.1.3.3": "GOST R 34.10-2012 with GOST R 34.11-2012 (512 bit)"}
CURVES = {"1.2.840.10045.3.1.1": ("secp192r1", 192), "1.2.840.10045.3.1.7": ("secp256r1", 256), "1.3.132.0.10": ("secp256k1", 256),
          "1.3.132.0.33": ("secp224r1", 224), "1.3.132.0.34": ("secp384r1", 384), "1.3.132.0.35": ("secp521r1", 521),
          "1.3.36.3.3.2.8.1.1.7": ("brainpoolP256r1", 256), "1.3.36.3.3.2.8.1.1.11": ("brainpoolP384r1", 384),
          "1.3.36.3.3.2.8.1.1.13": ("brainpoolP512r1", 512)}

T = {
    "quantum": ("broken by a quantum computer (Shor): plan ML-DSA certificates when your PKI offers them",
                "cassé par un ordinateur quantique (Shor) : prévoir des certificats ML-DSA quand votre PKI les proposera"),
    "pq": ("post-quantum signature", "signature post-quantique"),
    "weak_rsa": ("RSA under 2048 bits is already breakable without a quantum computer", "un RSA de moins de 2048 bits est déjà cassable sans ordinateur quantique"),
    "weak_sig": ("signed with {s}: a hash already broken without a quantum computer", "signé en {s} : une empreinte déjà cassée sans ordinateur quantique"),
    "expired": ("expired on {d}", "expiré le {d}"),
    "soon": ("expires on {d}, in {n} days", "expire le {d}, dans {n} jours"),
    "private": ("private key committed to the repository: remove it from the history and replace it",
                "clé privée versionnée dans le dépôt : la retirer de l'historique et la remplacer"),
    "encrypted": ("encrypted private key (algorithm not readable without its password)", "clé privée chiffrée (algorithme illisible sans son mot de passe)"),
}
tr = lambda k, **kw: pick(dict(zip(("en", "fr"), T[k]))).format(**kw)


def _key_info(key, oid=None):
    if isinstance(key, rsa.RSAPublicKey) or isinstance(key, rsa.RSAPrivateKey):
        return "RSA", key.key_size
    if isinstance(key, (ec.EllipticCurvePublicKey, ec.EllipticCurvePrivateKey)):
        return f"EC {key.curve.name}", key.curve.key_size
    if isinstance(key, (ed25519.Ed25519PublicKey, ed25519.Ed25519PrivateKey)):
        return "Ed25519", 256
    if isinstance(key, (ed448.Ed448PublicKey, ed448.Ed448PrivateKey)):
        return "Ed448", 456
    if isinstance(key, (dsa.DSAPublicKey, dsa.DSAPrivateKey)):
        return "DSA", key.key_size
    name = type(key).__name__
    m = re.search(r"MLDSA(44|65|87)", name)
    if m:
        return f"ML-DSA-{m.group(1)}", None
    return PUBKEY_OID.get(oid, name), None


def _name(n):
    try:
        cn = n.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
        return cn[0].value if cn else n.rfc4514_string()
    except Exception:
        return ""


def _cert_entry(cert, rel, now):
    try:
        pk_oid = cert.public_key_algorithm_oid.dotted_string
    except Exception:
        pk_oid = None
    try:
        algo, size = _key_info(cert.public_key(), pk_oid)
    except Exception:                     # e.g. an algorithm this version of cryptography cannot load
        algo, size = PUBKEY_OID.get(pk_oid, pk_oid or "?"), None
    sig_oid = cert.signature_algorithm_oid.dotted_string
    sig = SIG_OID.get(sig_oid) or SIG_NAMES.get(sig_oid) or getattr(cert.signature_algorithm_oid, "_name", sig_oid)
    try:
        not_after, not_before = cert.not_valid_after_utc, cert.not_valid_before_utc
    except AttributeError:                # cryptography < 42
        not_after = cert.not_valid_after.replace(tzinfo=dt.timezone.utc)
        not_before = cert.not_valid_before.replace(tzinfo=dt.timezone.utc)
    try:
        is_ca = cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except Exception:
        is_ca = False
    issues, risk = [], "INFO"
    if algo.startswith("ML-DSA"):
        issues.append(tr("pq"))
    else:
        issues.append(tr("quantum")); risk = "CRITICAL"
    if algo == "RSA" and size and size < 2048:
        issues.append(tr("weak_rsa"))
    if re.match(r"(md5|sha1|ecdsa-with-SHA1|dsa-with-SHA1)", sig, re.I):
        issues.append(tr("weak_sig", s=sig))
    days = (not_after - now).days
    if not_after < now:
        issues.append(tr("expired", d=not_after.date().isoformat()))
    elif days <= SOON_DAYS:
        issues.append(tr("soon", d=not_after.date().isoformat(), n=days))
    return {"kind": "certificate", "file": rel, "subject": _name(cert.subject), "issuer": _name(cert.issuer),
            "self_signed": cert.subject == cert.issuer, "ca": bool(is_ca),
            "not_before": not_before.date().isoformat(), "not_after": not_after.date().isoformat(), "expired": not_after < now,
            "key": algo, "key_size": size, "signature": sig, "risk": risk, "issues": issues}


def _private_entry(block, rel):
    label = re.match(rb"-----BEGIN ([A-Z0-9 ]+)-----", block).group(1).decode()
    if "ENCRYPTED" in label:
        return {"kind": "private-key", "file": rel, "key": "?", "key_size": None, "risk": "HIGH", "issues": [tr("private"), tr("encrypted")]}
    try:
        k = serialization.load_pem_private_key(block, password=None)
        algo, size = _key_info(k)
    except Exception:
        algo, size = {"RSA PRIVATE KEY": "RSA", "EC PRIVATE KEY": "EC", "DSA PRIVATE KEY": "DSA",
                      "OPENSSH PRIVATE KEY": "OpenSSH"}.get(label, "?"), None
    return {"kind": "private-key", "file": rel, "key": algo, "key_size": size, "risk": "HIGH", "issues": [tr("private")]}


def read_file(path, rel, now):
    data = open(path, "rb").read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        return []
    out = []
    blocks = list(PEM_BLOCK.finditer(data))
    for m in blocks:
        label = m.group(1).decode()
        if label in ("CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE"):
            try:
                out.append(_cert_entry(x509.load_pem_x509_certificate(m.group(0).replace(b"TRUSTED ", b"").replace(b"X509 ", b"")), rel, now))
            except Exception:
                pass
        elif label.endswith("PRIVATE KEY"):
            out.append(_private_entry(m.group(0), rel))
    if not blocks and data[:1] == b"\x30":          # DER
        try:
            out.append(_cert_entry(x509.load_der_x509_certificate(data), rel, now))
        except Exception:
            pass
    return out


def scan_certificates(root, now=None):
    now = now or dt.datetime.now(dt.timezone.utc)
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fn in sorted(filenames):
            if os.path.splitext(fn)[1].lower() not in EXTS:
                continue
            path = os.path.join(dirpath, fn)
            try:
                with warnings.catch_warnings():              # a certificate out of the ordinary (an old test root) is for the report, not for the terminal
                    warnings.simplefilter("ignore")
                    out += read_file(path, os.path.relpath(path, root).replace(os.sep, "/"), now)
            except OSError:
                continue
    return out


MD = {   # the Markdown report's section (also exported to docs/scan-rules.js for the in-page project scan)
    "head": {"en": "\n## Certificates and keys in the repository\n\nX.509 certificates and private keys found in the files (private keys are described, never copied). Not counted in the score.\n",
             "fr": "\n## Certificats et clés dans le dépôt\n\nCertificats X.509 et clés privées trouvés dans les fichiers (les clés privées sont décrites, jamais copiées). Non comptés dans le score.\n"},
    "cols": {"en": "| File | Subject | Key | Signature | Valid until | To know |", "fr": "| Fichier | Sujet | Clé | Signature | Valide jusqu'au | À savoir |"},
    "sep": {"en": "; ", "fr": " ; "},
    "private": {"en": "private key", "fr": "clé privée"},
}


def to_markdown(items):
    if not items:
        return ""
    rows = [pick(MD["head"]), pick(MD["cols"]), "|---|---|---|---|---|---|"]
    sep = pick(MD["sep"])
    for c in items:
        key = c["key"] + (f" {c['key_size']}" if c.get("key_size") and c["key"] in ("RSA", "DSA") else "")
        if c["kind"] == "certificate":
            subj = c["subject"].replace("|", "/") + (" (CA)" if c["ca"] else "")
            rows.append(f"| `{c['file']}` | {subj} | {key} | {c['signature']} | {c['not_after']} | {sep.join(c['issues'])} |")
        else:
            rows.append(f"| `{c['file']}` | 🔑 {pick(MD['private'])} | {key} | — | — | **{sep.join(c['issues'])}** |")
    return "\n".join(rows) + "\n"


def cbom_components(items):
    """CycloneDX 1.6: certificates as cryptographic assets of type certificate, private keys as related crypto material."""
    comps = []
    for i, c in enumerate(items):
        ref = f"crypto/{c['kind']}/{c['file']}#{i}"
        if c["kind"] == "certificate":
            comps.append({"type": "cryptographic-asset", "bom-ref": ref, "name": c["subject"] or c["file"],
                          "cryptoProperties": {"assetType": "certificate", "certificateProperties": {
                              "subjectName": c["subject"], "issuerName": c["issuer"],
                              "notValidBefore": c["not_before"] + "T00:00:00Z", "notValidAfter": c["not_after"] + "T00:00:00Z",
                              "certificateFormat": "X.509"}},
                          "evidence": {"occurrences": [{"location": c["file"]}]},
                          "properties": [{"name": "pqc-readiness:public-key", "value": c["key"] + (f" {c['key_size']}" if c.get("key_size") else "")},
                                         {"name": "pqc-readiness:signature-algorithm", "value": c["signature"]},
                                         {"name": "pqc-readiness:risk", "value": c["risk"]}]})
        else:
            props = {"type": "private-key"}
            if c.get("key_size"):
                props["size"] = c["key_size"]
            comps.append({"type": "cryptographic-asset", "bom-ref": ref, "name": f"private key ({c['key']})",
                          "cryptoProperties": {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": props},
                          "evidence": {"occurrences": [{"location": c["file"]}]},
                          "properties": [{"name": "pqc-readiness:risk", "value": c["risk"]}]})
    return comps
