import os
from pqc.scanner import scan, scan_file, readiness_score, grade
from pqc.hybrid import demo

SAMPLE = os.path.join(os.path.dirname(__file__), "..", "samples", "legacy_bank_app")


def _scan_code(tmp_path, name, code):
    (tmp_path / name).write_text(code)
    return scan_file(str(tmp_path / name), str(tmp_path))


def test_scanner_detects_vulnerable_algos():
    n, findings = scan(SAMPLE)
    rules = {f["rule"] for f in findings}
    assert n == 3
    assert {"RSA", "ECDSA", "MD5", "DES", "SHA1", "ECDH", "AES128"} <= rules
    assert readiness_score(findings) < 20 and grade(readiness_score(findings)) == "F"


def test_python_imports_and_comments_are_ignored(tmp_path):
    f = _scan_code(tmp_path, "a.py",
                   "from cryptography.hazmat.primitives.asymmetric import rsa, ec\n"
                   "# autrefois : rsa.generate_private_key(...)\n"
                   '"""Docstring qui parle de RSA et de MD5."""\n'
                   "x = 1\n")
    assert f == []


def test_python_aliases_are_resolved(tmp_path):
    f = _scan_code(tmp_path, "a.py", "from hashlib import md5 as h\nh(b'x')\nimport hashlib\nhashlib.new('sha1')\n")
    assert [(x["rule"], x["line"]) for x in f] == [("MD5", 2), ("SHA1", 4)]


def test_one_finding_per_line_and_family(tmp_path):
    f = _scan_code(tmp_path, "s.js", "const ecdh = crypto.createECDH('prime256v1');\n")
    assert [x["rule"] for x in f] == ["ECDH"]          # plus de doublon ECDH + ECDSA
    f = _scan_code(tmp_path, "P.java", 'Signature s = Signature.getInstance("SHA1withRSA");\n')
    assert sorted(x["rule"] for x in f) == ["RSA", "SHA1"]   # familles différentes : 2 constats légitimes


def test_js_comments_and_suppression(tmp_path):
    f = _scan_code(tmp_path, "s.js",
                   "// on utilisait RSA ici\n"
                   "/* bloc\n md5 \n*/\n"
                   "const alg = 'legacy//RSA';\n"   # '//' inside a string is not a comment (a URL would now be masked as a route)
                   "const k = crypto.createHash('md5'); // pqc: ignore (checksum non sécuritaire)\n")
    assert [x["rule"] for x in f] == ["RSA"]           # seul le RSA dans la chaîne est vu (comportement regex assumé)


def test_score_does_not_depend_on_project_size():
    one = [{"rule": "RSA", "risk": "CRITICAL"}]
    many = one * 500
    assert readiness_score(one) == 80
    assert 60 <= readiness_score(many) < 80           # usage massif = pénalité au plus x2, pas x500


def test_clean_code_scores_100(tmp_path):
    (tmp_path / "ok.py").write_text("from kyber_py.ml_kem import ML_KEM_768\nML_KEM_768.keygen()\n")
    _, findings = scan(str(tmp_path))
    assert readiness_score(findings) == 100
    assert [f["rule"] for f in findings] == ["PQC"]   # inventorié, non pénalisé


def test_hybrid_key_agreement():
    assert demo()


def test_dashboard_embeds_reports():
    from pqc.dashboard import build
    _, findings = scan(SAMPLE)
    html = build({"target": "x", "files_scanned": 3, "score": 1, "findings": findings},
                 [{"target": "a:443", "score": 80, "pq_probe": {"supported": True, "detail": "</script>"},
                   "config": {}, "findings": []}])
    assert "/*__DATA__*/null" not in html
    assert "\\u003c/script>" in html          # pas d'injection possible via les données
