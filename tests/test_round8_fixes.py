"""Round 8 fixes: the round-7 misses (Java/Kotlin "XDH", Python post-quantum class names without underscore)."""
from pqc.scanner import scan_file


def _rules(tmp_path, name, text):
    (tmp_path / name).write_text(text)
    return sorted((f["line"], f["rule"]) for f in scan_file(str(tmp_path / name), str(tmp_path)))


def test_xdh_name(tmp_path):
    got = _rules(tmp_path, "K.java", 'var g = KeyPairGenerator.getInstance("XDH");\nvar a = KeyAgreement.getInstance(\'XDH\');\nString xdhNote = "see XDH spec";\n')
    assert got == [(1, "ECDH"), (2, "ECDH")]


def test_python_pqc_without_underscore(tmp_path):
    got = _rules(tmp_path, "k.py", "from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem\n\n"
                                   "def f():\n    a = mldsa.MLDSA65PrivateKey.generate()\n    return mlkem.MLKEM768PrivateKey.generate(), a\n")
    assert got == [(4, "PQC"), (5, "PQC")]
