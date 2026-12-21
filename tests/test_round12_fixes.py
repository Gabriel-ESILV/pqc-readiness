"""Round 12 fixes (the round-11 error): Ruby names elliptic-curve and Diffie-Hellman keys by their OpenSSL class,
`OpenSSL::PKey::EC` and `OpenSSL::PKey::DH`, or by a string passed to `OpenSSL::PKey.generate_key`."""
from pqc.scanner import scan_file


def _rules(tmp_path, name, text):
    (tmp_path / name).write_text(text)
    return sorted((f["line"], f["rule"]) for f in scan_file(str(tmp_path / name), str(tmp_path)))


def test_ruby_openssl_classes(tmp_path):
    got = _rules(tmp_path, "k.rb", "k = OpenSSL::PKey::EC.generate('prime256v1')\ng = OpenSSL::PKey::EC::Group.new(c)\n"
                 "dh = OpenSSL::PKey::DH.new(2048)\nk = OpenSSL::PKey.generate_key(\"EC\", ec_paramgen_curve: c)\n"
                 "p = OpenSSL::PKey.generate_parameters(\"DH\", opts)\n")
    assert got == [(1, "ECDSA"), (2, "ECDSA"), (3, "DH"), (4, "ECDSA"), (5, "DH")]


def test_no_match_without_the_class(tmp_path):
    got = _rules(tmp_path, "n.rb", "class ECHO; end\ne = PKey::ECC\nlog.info('could not load the OpenSSL::PKey::EC key')\n"
                 "# OpenSSL::PKey::EC.generate\nrequire 'openssl'\nx = generate_key('ec_point')\n")
    assert got == []
