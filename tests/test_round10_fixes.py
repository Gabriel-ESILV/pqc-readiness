"""Round 10 fixes (round-9 errors): addresses are not uses even without quotes, nor the path of an nginx / Apache
`location`; Crypto++ DES_EDE3 and OpenSSL's EVP_des_* are DES. Key files and real uses on the same lines still count."""
from pqc.scanner import scan_file


def _rules(tmp_path, name, text):
    (tmp_path / name).write_text(text)
    return sorted((f["line"], f["rule"]) for f in scan_file(str(tmp_path / name), str(tmp_path)))


def test_unquoted_addresses(tmp_path):
    assert _rules(tmp_path, ".env", "DOCS_URL=https://docs.acme.example/security/md5-removal\nWEBHOOK_SIGNATURE=hmac-sha1\n"
                                    "LDAP=ldaps://dir.acme.example/ou=rsa-keys\n") == [(2, "SHA1")]
    assert _rules(tmp_path, "site.conf", "location = /legacy/md5-check { return 410; }\nlocation ~* /rsa/ { proxy_pass http://b/rsa; }\n"
                                         "ssl_ciphers DES-CBC3-SHA;\nssl_certificate_key /etc/nginx/rsa.key;\n") == [(3, "DES"), (3, "SHA1"), (4, "RSA")]


def test_des_names(tmp_path):
    got = _rules(tmp_path, "d.cpp", "CryptoPP::CBC_Mode<CryptoPP::DES_EDE3>::Encryption e;\nconst EVP_CIPHER *c = EVP_des_ede3_cbc();\n"
                                    "const EVP_CIPHER *d = EVP_des_cbc();\nint des_count = 0;\n")
    assert got == [(1, "DES"), (2, "DES"), (3, "DES")]
