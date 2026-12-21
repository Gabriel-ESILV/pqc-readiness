"""Round 14 fixes (the round-13 errors): the SSH name of DSA keys, PHP's OPENSSL_KEYTYPE_EC, and pyca's
EllipticCurve…Key types in Python signatures."""
from pqc.scanner import scan_file


def _rules(tmp_path, name, text):
    (tmp_path / name).write_text(text)
    return sorted((f["line"], f["rule"]) for f in scan_file(str(tmp_path / name), str(tmp_path)))


def test_ssh_dss(tmp_path):
    got = _rules(tmp_path, "c.py", 'client.connect(h, disabled_algorithms={"pubkeys": ["ssh-dss"]})\nx = "ssh-dssx"\nhost_dss = 1\n')
    assert got == [(1, "DSA")]


def test_php_ec_key_type(tmp_path):
    got = _rules(tmp_path, "k.php", "<?php\n$k = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC]);\n$t = OPENSSL_KEYTYPE_ECX;\n")
    assert got == [(2, "ECDSA")]


def test_pyca_elliptic_curve_types(tmp_path):
    got = _rules(tmp_path, "s.py", "from cryptography.hazmat.primitives.asymmetric import ec\n"
                 "def sign(n: dict, key: ec.EllipticCurvePrivateKey) -> str:\n    return n\n"
                 "def check(pub: ec.EllipticCurvePublicKey) -> bool:\n    return True\n")
    assert got == [(2, "ECDSA"), (4, "ECDSA")]
