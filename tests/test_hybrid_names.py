"""Post-quantum names are not classical findings: ML-DSA / SLH-DSA are not DSA, and the standard hybrid group names
(X25519MLKEM768, SecP256r1MLKEM768, mlkem768x25519-sha256, sntrup761x25519) are not plain X25519 / P-256.
A line that also offers the classical group alone keeps its finding. Found while building the before/after demo."""
from pqc.scanner import scan_file

CASES = [
    ("tls.createSecureContext({ ecdhCurve: 'X25519MLKEM768' });", ["PQC"]),
    ("tls.createSecureContext({ ecdhCurve: 'X25519MLKEM768:X25519' });", ["ECDH", "PQC"]),
    ('const groups = "SecP256r1MLKEM768:SecP384r1MLKEM1024";', ["PQC"]),
    ('const kex = ["mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com"];', ["PQC"]),
    ('const s = Signature.getInstance("ML-DSA-65", "BC");', ["PQC"]),
    ('const t = Signature.getInstance("SLH-DSA-SHA2-128s");', ["PQC"]),
    ('const u = Signature.getInstance("SHA256withDSA");', ["DSA"]),
    ('const v = KeyPairGenerator.getInstance("DSA");', ["DSA"]),
    ('const w = "X25519:secp256r1";', ["ECDH"]),
]


def test_hybrid_and_pqc_names(tmp_path):
    (tmp_path / "h.js").write_text("\n".join(c for c, _ in CASES) + "\n")
    got = {}
    for f in scan_file(str(tmp_path / "h.js"), str(tmp_path)):
        got.setdefault(f["line"], []).append(f["rule"])
    for i, (code, want) in enumerate(CASES, 1):
        assert sorted(got.get(i, [])) == sorted(want), code
