"""pqc scan --sarif: valid SARIF 2.1.0 (official schema), the right alerts, stable fingerprints."""
import json
import os

import jsonschema

from pqc.sarif import to_sarif
from pqc.scanner import scan

SCHEMA = json.load(open(os.path.join(os.path.dirname(__file__), "data", "sarif-schema-2.1.0.json"), encoding="utf-8"))


def _write(tmp_path, name, text):
    p = tmp_path / "src" / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    return p


def test_valid_and_complete(tmp_path, monkeypatch):
    _write(tmp_path, "a.py", "import hashlib\nfrom kyber_py.ml_kem import ML_KEM_768\n"
                             "h = hashlib.md5(b'x')\nk = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
                             "ek, dk = ML_KEM_768.keygen()\n")
    monkeypatch.chdir(tmp_path)                      # like a workflow: run from the repository root
    _, findings = scan("src")
    doc = to_sarif("src", findings)
    jsonschema.validate(doc, SCHEMA)
    res = doc["runs"][0]["results"]
    assert {r["ruleId"] for r in res} == {"MD5", "RSA"}               # the PQC finding is not an alert
    assert all(r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "src/a.py" for r in res)
    lv = {r["ruleId"]: r["level"] for r in res}
    assert lv == {"RSA": "error", "MD5": "warning"}
    rules = {r["id"]: r for r in doc["runs"][0]["tool"]["driver"]["rules"]}
    assert rules["RSA"]["properties"]["security-severity"] == "9.0" and "PQC" not in rules
    assert all(doc["runs"][0]["tool"]["driver"]["rules"][r["ruleIndex"]]["id"] == r["ruleId"] for r in res)


def test_fingerprint_survives_moved_lines(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    _write(tmp_path, "b.py", "import hashlib\nh = hashlib.sha1(b'x')\n")
    fp1 = to_sarif("src", scan("src")[1])["runs"][0]["results"][0]["partialFingerprints"]
    _write(tmp_path, "b.py", "import hashlib\n\n\n# moved down\nh = hashlib.sha1(b'x')\n")
    r2 = to_sarif("src", scan("src")[1])["runs"][0]["results"][0]
    assert r2["partialFingerprints"] == fp1 and r2["locations"][0]["physicalLocation"]["region"]["startLine"] == 5


def test_sample_app_is_valid():
    jsonschema.validate(to_sarif("samples", scan("samples")[1]), SCHEMA)
