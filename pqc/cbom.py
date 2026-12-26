"""Export the scan as a CycloneDX 1.6 CBOM (Cryptography Bill of Materials).

CycloneDX 1.6 (2024) added `cryptographic-asset` components: the format regulators and large
organisations ask for when they inventory cryptography before a post-quantum migration.
Each distinct algorithm found by `pqc scan` becomes one component with:
  - cryptoProperties.assetType = "algorithm", the primitive (pke, signature, key-agree, hash,
    block-cipher, kem) and the crypto functions;
  - nistQuantumSecurityLevel: 0 for algorithms broken by a quantum computer (RSA, ECC, DH) or
    already broken classically (MD5, MD4, SHA-1, DES, RC4, Blowfish), 1 for AES-128, the FIPS level for ML-KEM / ML-DSA
    when the parameter set is visible;
  - evidence.occurrences: every file and line where it is used;
  - properties: pqc-readiness risk level and migration advice.

Usage: pqc scan <folder> --cbom      -> <out>.cdx.json
"""
import datetime as dt
import json
import re
import uuid

from .certs import cbom_components as cert_components
from .deps import cbom_components
from .ignore import rows as ignored_rows


TOOL_VERSION = "0.7.0"

# rule id -> (component name, primitive, crypto functions, NIST quantum security level, OID)
PROFILE = {
    "RSA": ("RSA", "pke", ["encrypt", "decrypt", "sign", "verify", "keygen"], 0, "1.2.840.113549.1.1.1"),
    "ECDH": ("ECDH", "key-agree", ["keygen", "keyderive"], 0, None),
    "DH": ("DH", "key-agree", ["keygen", "keyderive"], 0, "1.2.840.113549.1.3.1"),
    "ECDSA": ("ECDSA", "signature", ["sign", "verify", "keygen"], 0, "1.2.840.10045.4"),
    "DSA": ("DSA", "signature", ["sign", "verify", "keygen"], 0, "1.2.840.10040.4.1"),
    "MD5": ("MD5", "hash", ["digest"], 0, "1.2.840.113549.2.5"),
    "SHA1": ("SHA-1", "hash", ["digest"], 0, "1.3.14.3.2.26"),
    "DES": ("3DES", "block-cipher", ["encrypt", "decrypt"], 0, "1.2.840.113549.3.7"),
    "RC4": ("RC4", "stream-cipher", ["encrypt", "decrypt"], 0, "1.2.840.113549.3.4"),
    "MD4": ("MD4", "hash", ["digest"], 0, "1.2.840.113549.2.4"),
    "BLOWFISH": ("Blowfish", "block-cipher", ["encrypt", "decrypt"], 0, "1.3.6.1.4.1.3029.1.1.2"),       # Blowfish-CBC as cryptlib registered it; older releases of OpenSSL say 3029.1.2
    "AES128": ("AES-128", "block-cipher", ["encrypt", "decrypt"], 1, "2.16.840.1.101.3.4.1"),
}
PQC_LEVELS = {"512": 1, "768": 3, "1024": 5, "44": 2, "65": 3, "87": 5}


def _pqc_profile(snippets):
    """ML-KEM / ML-DSA / SLH-DSA: primitive and level from the code itself when visible."""
    text = " ".join(snippets)
    kem = re.search(r"ML[-_]?KEM|Kyber", text, re.I)
    m = re.search(r"(?:ML[-_]?KEM|Kyber|ML[-_]?DSA|Dilithium)[-_ ]?(512|768|1024|44|65|87)", text, re.I)
    level = PQC_LEVELS.get(m.group(1)) if m else None
    if kem:
        name = f"ML-KEM-{m.group(1)}" if m and m.group(1) in ("512", "768", "1024") else "ML-KEM"
        return name, "kem", ["keygen", "encapsulate", "decapsulate"], level, None
    if re.search(r"SLH[-_]?DSA|SPHINCS", text, re.I):
        return "SLH-DSA", "signature", ["sign", "verify", "keygen"], None, None
    name = f"ML-DSA-{m.group(1)}" if m and m.group(1) in ("44", "65", "87") else "ML-DSA"
    return name, "signature", ["sign", "verify", "keygen"], level, None


def build(target, findings, score, grade, dependencies=(), certificates=(), ignored=None, share=None, partial=False):
    groups = {}
    for f in findings:
        groups.setdefault(f["rule"], []).append(f)
    components = []
    for rule, fs in sorted(groups.items()):
        if rule == "PQC":
            name, prim, funcs, level, oid = _pqc_profile([f.get("snippet", "") for f in fs])
        else:
            name, prim, funcs, level, oid = PROFILE[rule]
        algo = {"primitive": prim, "cryptoFunctions": funcs}
        if level is not None:
            algo["nistQuantumSecurityLevel"] = level
        crypto = {"assetType": "algorithm", "algorithmProperties": algo}
        if oid:
            crypto["oid"] = oid
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": f"crypto/algorithm/{name.lower()}",
            "name": name,
            "cryptoProperties": crypto,
            "evidence": {"occurrences": [
                {"location": f["file"], "line": int(f["line"]), "additionalContext": f.get("snippet", "")[:200]} for f in fs]},
            "properties": [
                {"name": "pqc-readiness:risk", "value": fs[0]["risk"]},
                {"name": "pqc-readiness:threat", "value": fs[0]["threat"]},
                {"name": "pqc-readiness:recommendation", "value": fs[0]["recommendation"]},
                {"name": "pqc-readiness:occurrences", "value": str(len(fs))},
            ],
        })
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
            "tools": {"components": [{"type": "application", "name": "pqc-readiness", "version": TOOL_VERSION,
                                      "externalReferences": [{"type": "vcs", "url": "https://github.com/Gabriel-ESILV/pqc-readiness"}]}]},
            "component": {"type": "application", "bom-ref": "target", "name": str(target)},
            "properties": ([] if score is None else [{"name": "pqc-readiness:score", "value": str(score)}, {"name": "pqc-readiness:grade", "value": grade}])
                          + ([] if share is None or score is None else [{"name": "pqc-readiness:read-share", "value": str(share)}])
                          # what the project asked to leave out of this inventory, with its reason
                          + [{"name": "pqc-readiness:ignored", "value": f"{label} ({n})" + (f": {reason}" if reason else "")} for label, n, reason in ignored_rows(ignored or {})],
        },
        "components": components + (cbom_components(dependencies) if dependencies else [])
                      + (cert_components(certificates) if certificates else []),
        # an inventory of less than half of the code says so where the format provides for it
        **({"compositions": [{"aggregate": "incomplete", "assemblies": ["target"]}]} if partial else {}),
    }


def write(path, target, findings, score, grade, dependencies=(), certificates=(), ignored=None, share=None, partial=False):
    bom = build(target, findings, score, grade, dependencies, certificates, ignored, share, partial)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(bom, f, ensure_ascii=False, indent=2)
    return bom
