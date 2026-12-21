"""Round 13 fixes (the round-12 errors): Bouncy Castle's lightweight EC classes, the "EC" key type of OpenSSL 3,
a hash called inside an interpolated URL, and a bare PKCS1 (a key format) no longer taken for a use of RSA."""
from pqc.scanner import scan_file


def _rules(tmp_path, name, text):
    (tmp_path / name).write_text(text)
    return sorted((f["line"], f["rule"]) for f in scan_file(str(tmp_path / name), str(tmp_path)))


def test_bouncy_castle_ec_classes(tmp_path):
    got = _rules(tmp_path, "B.java", "X9ECParameters spec = ECNamedCurveTable.getByName(c);\n"
                 "ECKeyPairGenerator gen = new ECKeyPairGenerator();\ngen.init(new ECKeyGenerationParameters(d, r));\n"
                 "ECDSASigner s = new ECDSASigner();\nECGenericThing x = y;\nint ECHO = 1;\n")
    assert got == [(1, "ECDSA"), (2, "ECDSA"), (3, "ECDSA"), (4, "ECDSA")]


def test_openssl3_ec_key_type(tmp_path):
    got = _rules(tmp_path, "k.c", 'k = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");\n'
                 'c = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);\nconst char *country = "EC";\n')
    assert got == [(1, "ECDSA"), (2, "ECDSA")]


def test_interpolation_inside_a_url_is_code(tmp_path):
    got = _rules(tmp_path, "g.rb", '"https://www.gravatar.com/avatar/#{Digest::MD5.hexdigest(e)}"\n'
                 '"https://example.org/md5-check/#{user.id}"\nlog.info("signed for #{user.name} with the new key")\n')
    assert got == [(1, "MD5")]


def test_bare_pkcs1_is_a_format(tmp_path):
    got = _rules(tmp_path, "c.yaml", "privateKey:\n  encoding: PKCS1\n  format: PKCS#1\n")
    assert got == []
    got = _rules(tmp_path, "p.go", "k, err := x509.ParsePKCS1PrivateKey(der)\nc := \"RSA/ECB/PKCS1Padding\"\n")
    assert got == [(1, "RSA"), (2, "RSA")]
