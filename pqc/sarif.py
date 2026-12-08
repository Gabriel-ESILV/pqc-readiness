"""SARIF 2.1.0 export, the format GitHub code scanning reads.

    pqc scan path/to/project --out report --sarif      ->  report.sarif

Uploaded with github/codeql-action/upload-sarif (the pqc-readiness Action does it with
`code-scanning: true`), every quantum-vulnerable use shows up in the repository's Security tab
and as an annotation on the changed lines of a pull request.

- CRITICAL findings (broken by Shor) are errors, HIGH and MEDIUM ones warnings; each rule carries
  a `security-severity` so GitHub can rank them.
- INFO findings (post-quantum algorithms already in place) are not alerts: they stay in the JSON
  report and the CBOM.
- Locations are relative to the current directory (the repository root in a workflow), so the
  scanned folder can be a sub-folder.
- Each result has a fingerprint built from the rule, the file and the code of the line, so an alert
  keeps its identity when the code around it moves.
"""
import hashlib
import json
import os

from . import __version__
from .rules import RULES, CRITICAL, HIGH, MEDIUM, INFO

LEVEL = {CRITICAL: "error", HIGH: "warning", MEDIUM: "warning"}
SEVERITY = {CRITICAL: "9.0", HIGH: "7.0", MEDIUM: "4.0"}   # GitHub: >= 9 critical, >= 7 high, >= 4 medium
SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFO_URI = "https://github.com/Gabriel-ESILV/pqc-readiness"


def _rule(r):
    return {
        "id": r.id,
        "name": r.id.title().replace("_", ""),
        "shortDescription": {"text": f"Quantum-vulnerable cryptography: {r.algorithm}" if r.risk == CRITICAL
                             else f"Weak cryptography: {r.algorithm}"},
        "fullDescription": {"text": r.threat},
        "help": {"text": f"{r.threat}. Migration: {r.recommendation}",
                 "markdown": f"**Threat:** {r.threat}\n\n**Migration:** {r.recommendation}\n\n"
                             f"Standards: NIST FIPS 203 (ML-KEM), 204 (ML-DSA), 205 (SLH-DSA)."},
        "defaultConfiguration": {"level": LEVEL[r.risk]},
        "helpUri": INFO_URI,
        "properties": {"tags": ["security", "cryptography", "post-quantum"], "security-severity": SEVERITY[r.risk],
                       "precision": "high"},
    }


def _uri(scan_root, rel):
    path = os.path.relpath(os.path.join(scan_root, rel))
    return path.replace(os.sep, "/")


def to_sarif(scan_root, findings):
    rules = [r for r in RULES if r.risk != INFO]
    index = {r.id: i for i, r in enumerate(rules)}
    results = []
    for f in findings:
        if f["risk"] == INFO or f["rule"] not in index:
            continue
        uri = _uri(scan_root, f["file"])
        fp = hashlib.sha256(f"{f['rule']}|{uri}|{' '.join(f['snippet'].split())}".encode()).hexdigest()[:32]
        results.append({
            "ruleId": f["rule"],
            "ruleIndex": index[f["rule"]],
            "level": LEVEL[f["risk"]],
            "message": {"text": f"{f['algorithm']} is used here. {f['threat']}. Migration: {f['recommendation']}"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": uri, "uriBaseId": "%SRCROOT%"},
                "region": {"startLine": f["line"], "snippet": {"text": f["snippet"]}},
            }}],
            "partialFingerprints": {"pqcReadiness/v1": fp},
        })
    return {
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "pqc-readiness", "version": __version__, "semanticVersion": __version__,
                                "informationUri": INFO_URI, "rules": [_rule(r) for r in rules]}},
            "automationDetails": {"id": "pqc-readiness/"},
            "results": results,
            "columnKind": "utf16CodeUnits",
        }],
    }


def write(path, scan_root, findings):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(to_sarif(scan_root, findings), f, indent=1, ensure_ascii=False)
