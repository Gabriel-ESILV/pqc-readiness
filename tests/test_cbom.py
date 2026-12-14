"""CycloneDX 1.6 CBOM export: valid against the official schema, one component per algorithm."""
import json

import pytest

from pqc import cbom
from pqc.scanner import run


def test_cbom_is_valid_cyclonedx_1_6(tmp_path):
    run("samples/legacy_bank_app", str(tmp_path / "rep"), cbom=True)
    txt = (tmp_path / "rep.cdx.json").read_text()
    bom = json.loads(txt)
    assert bom["specVersion"] == "1.6"
    # The demo also has dependency manifests and a certificate: library/platform components sit beside the algorithms.
    assert {c["type"] for c in bom["components"]} <= {"cryptographic-asset", "library", "platform"}
    assert {"cryptography", "java"} <= {c["name"] for c in bom["components"] if c["type"] != "cryptographic-asset"}
    names = {c["name"] for c in bom["components"] if c["type"] == "cryptographic-asset"}
    assert {"RSA", "ECDSA", "MD5"} <= names
    rsa = next(c for c in bom["components"] if c["name"] == "RSA")
    assert rsa["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 0
    try:
        from cyclonedx.schema import SchemaVersion
        from cyclonedx.validation.json import JsonStrictValidator
    except ImportError:
        pytest.skip("cyclonedx-python-lib not installed")
    assert JsonStrictValidator(SchemaVersion.V1_6).validate_str(txt) is None


def test_post_quantum_algorithms_get_their_level():
    f = [{"rule": "PQC", "file": "a.py", "line": 3, "snippet": "kem = ML_KEM_768.keygen()", "risk": "INFO", "threat": "", "recommendation": ""}]
    c = cbom.build("x", f, 100, "A")["components"][0]
    assert c["name"] == "ML-KEM-768" and c["cryptoProperties"]["algorithmProperties"] == {
        "primitive": "kem", "cryptoFunctions": ["keygen", "encapsulate", "decapsulate"], "nistQuantumSecurityLevel": 3}


def test_pr_comment_lists_algorithms_and_marker(tmp_path):
    from pqc.pr_comment import MARKER, render
    run("samples/legacy_bank_app", str(tmp_path / "rep"))
    md = render(json.load(open(tmp_path / "rep.json")), "pqc-cbom")
    assert md.startswith(MARKER) and "grade F" in md and "| RSA |" in md and "ML-DSA-65" in md
