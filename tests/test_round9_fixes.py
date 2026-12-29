"""Round 9 fixes: Node generateKeyPair("ec" | "dh"), URLs and route paths in strings are not uses."""
from pqc.rules import route_like
from pqc.scanner import scan_file


def _rules(tmp_path, name, text):
    (tmp_path / name).write_text(text)
    return sorted((f["line"], f["rule"]) for f in scan_file(str(tmp_path / name), str(tmp_path)))


def test_node_key_types(tmp_path):
    got = _rules(tmp_path, "k.js", 'const a = crypto.generateKeyPairSync("ec", { namedCurve: "P-384" });\n'
                                   "crypto.generateKeyPair('dh', { group: 'modp14' }, cb);\nconst second = 3;\n")
    assert got == [(1, "ECDSA"), (2, "DH")]


def test_routes_are_not_uses(tmp_path):
    got = _rules(tmp_path, "r.ts", 'app.get("/admin/audit/md5-usage", audit);\nfetch("https://api.example/v1/rsa/keys");\n'
                                   'const f = "/etc/ssh/ssh_host_rsa_key";\nconst t = "RSA/ECB/PKCS1Padding";\n')
    assert got == [(3, "RSA"), (4, "RSA")]
    (tmp_path / "r.py").write_text('URL = "/admin/audit/md5-usage"\nALG = "SHA1withRSA"\n')
    assert sorted((f["line"], f["rule"]) for f in scan_file(str(tmp_path / "r.py"), str(tmp_path))) == [(2, "RSA"), (2, "SHA1")]


def test_route_like():
    assert route_like("/admin/keys/rsa/rotate") and route_like("https://x.example/md5")
    for s in ("/run/keys/id_rsa", "certs/rsa.pem", "RSA/ECB/PKCS1Padding", "/", "/etc/app/jwt.key"):
        assert not route_like(s), s
