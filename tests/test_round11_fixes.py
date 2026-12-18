"""Round 11 fixes (round-10 errors, post-quantum code): classical names that hybrid code still carries, parameters
named after the primitive, camelCase ecdh..., and hybrid names written with underscores."""
from pqc.scanner import scan_file


def _rules(tmp_path, name, text):
    (tmp_path / name).write_text(text)
    return sorted((f["line"], f["rule"]) for f in scan_file(str(tmp_path / name), str(tmp_path)))


def test_classical_names(tmp_path):
    got = _rules(tmp_path, "c.yaml", 'jwt_alg: "EdDSA"\ndh_group: ffdhe2048\nkem: DHKEM\ncurve: ec_paramgen_curve:P-384\nname: "edDSAish"\n')
    assert got == [(1, "ECDSA"), (2, "DH"), (3, "DH"), (4, "ECDSA")]


def test_hybrid_with_underscores_and_camel_case(tmp_path):
    got = _rules(tmp_path, "h.go", "g := Group_Params::HYBRID_X25519_ML_KEM_768\nsum := hash(ecdhShared)\nx := ecdhe\ny := ecdhOrNot\n")
    assert got == [(1, "PQC"), (2, "ECDH"), (3, "ECDH"), (4, "ECDH")]   # variables named after ECDH count (corpus rules)


def test_python_parameters(tmp_path):
    got = _rules(tmp_path, "p.py", "def f(\n    peer_x25519: bytes,\n    peer_mlkem: bytes,\n    rsa_key=None,\n    count=0,\n):\n    return 1\n")
    assert got == [(2, "ECDH"), (3, "PQC"), (4, "RSA")]
