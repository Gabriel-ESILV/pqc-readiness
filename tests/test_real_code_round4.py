"""Errors measured on 26 more projects (bench/real_code, round 4), and the names the wider pattern of the benchmark did not know either:
Diffie-Hellman written DH, OpenSSL's EC_KEY, NaCl's crypto_box, .NET's ECDsa (bench/api.py)."""
import pytest

from pqc.rules import EVERY_NEEDLE, matching, may_match, needles_in
from pqc.scanner import is_test, scan_file


def _rules(tmp_path, name, text):
    (tmp_path / name).write_text(text, encoding="utf-8")
    return sorted((f["line"], f["rule"]) for f in scan_file(str(tmp_path / name), str(tmp_path)))


def _hits(tmp_path, name, text):
    return [r for _, r in _rules(tmp_path, name, text)]


# ---------------------------------------------------------------- names
@pytest.mark.parametrize("code, rule", [
    ("DH *dh = DH_new();", "DH"), ("SSL_CTX_set_tmp_dh(ctx, dh);", "DH"), ("SSL_CTX_set_options(ctx, SSL_OP_SINGLE_DH_USE);", "DH"), ("case EVP_PKEY_DH:", "DH"),
    ('KeyPairGenerator.getInstance("DH")', "DH"), ("DHPublicKey pub = k;", "DH"), ("choices=DHGroupChoices,", "DH"), ("maxDhBits: Int", "DH"), ("let k = Dh::params_from_pem(p);", "DH"),
    ("return new DiffieHellmanGroup(name);", "DH"), ("op_node_diffie_hellman(a, b)", "DH"), ("NID_ffdhe2048", "DH"), ("ElGamalEngine e;", "DH"), ("elgamal.encrypt(m)", "DH"),
    ("EC_KEY *k = EC_KEY_new_by_curve_name(nid);", "ECDSA"), ("EC_GROUP_free(g);", "ECDSA"), ("EC_POINTs_mul(g, r);", "ECDSA"), ("let k = EcKey::generate(&group)?;", "ECDSA"),
    ("algorithm: EcKeyImportParams,", "ECDSA"), ("generate_ec_privkey(keysize=256)", "ECDSA"), ("case TPM2_ALG_ECC:", "ECDSA"), ("TPM2_ECC_CURVE curve;", "ECDSA"), ("wc_ecc_make_key(r, 32, k);", "ECDSA"),
    ("ecc_curve_id = 3;", "ECDSA"), ('return "ECC";', "ECDSA"), ("cert.GetECDsaPrivateKey()", "ECDSA"), ("new ECDsaCng(256)", "ECDSA"), ("KeyAlgo.ECDSA256", "ECDSA"), ("Schnorr.sign(m)", "ECDSA"),
    ("sodium_crypto_sign_detached($m, $sk)", "ECDSA"), ("nacl.sign.detached(m, sk)", "ECDSA"), ("BCRYPT_ECCPUBLIC_BLOB", "ECDSA"), ("mbedtls_ecp_group_load(g, id);", "ECDSA"),
    ("sodium_crypto_box_seal($m, $pk)", "ECDH"), ("nacl.box.keyPair()", "ECDH"), ("CKM_ECDH1_DERIVE", "ECDH"), ("KeyExchange.EECDH,", "ECDH"), ("kSecKeyAlgorithmECIESEncryptionStandardX963SHA256AESGCM", "ECDH"),
    ("jose.JWKRSA(key=k)", "RSA"), ("KeyExchange.RSAPSK,", "RSA"), ('{ "RSA1_5", 1 }', "RSA"), ("new PSSParameterSpec(32)", "RSA"), ("tls.PSSWithSHA256", "RSA"), ("openssl_public_encrypt($d, $o, $k)", "RSA"),
    ("crypto.privateDecrypt(key, buf)", "RSA"), ("InvalidDsaPrivateKey,", "DSA"), ("getDeterministicDsaSigning()", "DSA"),
    ("f.hasOCMD5 = true", "MD5"), ("SASL_DIGESTMD5,", "MD5"), ("files.erase(pmd5);", "MD5"), ("if f.hasOCSHA1 {", "SHA1"), ("wc_ShaUpdate(&h, d, n);", "SHA1"),
    ("calculateDES(k, c)", "DES"), ("DesEde3Cbc(Box::new(e))", "DES"), ("CALG_DESX", "DES"), ("#define AES_KEY_128_LENGTH 16", "AES128"), (".keyBits.aes = 128,", "AES128"),
    ("aesKeyLength: 128,", "AES128"), ("AES_set_encrypt_key(key, 128, &k);", "AES128"), ('alg: "A128GCM",', "AES128"), ("'ECDH-ES+A128KW',", "AES128")])
def test_names_the_libraries_use(code, rule):
    assert rule in matching(code), code


@pytest.mark.parametrize("code", [
    "fSA, rSA, err := programSA(a, b)", "rSA.Aead = x",                                                       # an IPsec security association
    "DHCPServer s;", "dht.find(node)", "displayName: 'DHL'", "TPMI_DH_PERSISTENT handle;", "'11' => 'DH',",   # a data handle of the TPM, a region
    "while ($f = readdir($dh)) {", "dh.mu.Lock()", "float dh = h1 - h0;", "ctx.drawImage(i, 0, 0, dw, dh)", "dh_install foo",
    'x = "Multi-bit ECC"', "nand_ecc_errors++;", '"ecc": {', 'git submodule add ./sm2 sm1', '[submodule "sm2"]', 'ext is ".mqv"',
    'enable_irsa = true  // IRSA', "new CQRSApiValidator()", "throw new ERR_CRYPTO_SIGN_KEY_REQUIRED();", "cmd5 := git.NewCommand()", "return EC_KEY_NOT_FOUND;",
    '"smith,johnson,schnorr,miller"', '"elgamal",', "dsa_pointer dp;", "DsaPointerIsValid(dp)", "Dsa::Notice.new(x)", '"name": "filippo.io/edwards25519",'])
def test_the_same_letters_with_another_meaning(code):
    assert matching(code) == [], code


def test_post_quantum_names_are_not_dsa():
    for code in ("InvalidMlDsaKey", "MlDsaSignature::new()", "SlhDsaKey", "CompositeMLDsa.SignData(d)", "mlDsaVerify(m)", "MLDsaPublicKey"):
        assert matching(code) == ["PQC"], code


# ---------------------------------------------------------------- filters
def test_a_function_is_not_used_where_it_is_announced(tmp_path):
    h = ("int hex2bin_sha1(const char *hex, unsigned char **bin);\nvoid *Curl_MD5_init(void);\nString md5_text() const;\nvoid MD5_Init(MD5_CTX *ctx);\nextern void pg_md5_init(pg_md5_ctx *ctx);\n"
         "    return md5(text);\n    else sha1(a, b);\n    Hash h = md5(a, b);\n    SHA1Hash sha1(buf, len);\n")
    assert _rules(tmp_path, "a.h", h) == [(4, "MD5"), (5, "MD5"), (6, "MD5"), (7, "SHA1"), (8, "MD5"), (9, "SHA1")]
    m = "- (NSString *)sha1:(NSString *)text {\n+ (NSData *)md5WithData:(NSData *)data;\n- (NSString *)digest:(NSString *)md5 {\n    return [self sha1:text];\n"
    assert _rules(tmp_path, "a.m", m) == [(3, "MD5"), (4, "SHA1")]
    assert _rules(tmp_path, "I.java", "interface H {\n  String md5(String text);\n  byte[] x = sha1(text);\n}\n") == [(3, "SHA1")]


def test_the_name_of_a_terraform_resource(tmp_path):
    tf = ('resource "azurerm_disk_encryption_set" "des" {\n  name = "x"\n}\nresource "tls_private_key" "rsa" {\n  algorithm = "RSA"\n}\n')
    assert _rules(tmp_path, "a.tf", tf) == [(5, "RSA")]


def test_text_shown_to_people(tmp_path):
    js = ("  displayName: 'MD5 Hash',\n  description: 'Rivest, Shamir, Adleman key (RSA)',\n  name: 'RSA 2048',\n  value: 'RSA_2048',\n  name: 'ECDSA', hash: h,\n"
          "  name: 'RS256',\n  alg: 'none',\n  label: md5(text),\n  description: `${sha1(x)}`,\n")
    assert _rules(tmp_path, "a.ts", js) == [(4, "RSA"), (5, "ECDSA"), (6, "RSA"), (8, "MD5"), (9, "SHA1")]
    go = 'Usage: "Checksum algorithm (default/md5)",\nHelp: `Don\'t store MD5 checksum with object metadata.\nLong: `Produces an sha1sum file for all the objects in the path.  This\nx := `md5\n'
    assert _rules(tmp_path, "a.go", go) == [(4, "MD5")]
    api = '{\n  "description": "* `hmac-md5` - MD5 HMAC\\n* `3des-cbc` - 3DES",\n  "enum": ["hmac-md5"],\n  "title": "RSA", "alg": "RS256"\n}\n'
    assert _rules(tmp_path, "openapi.json", api) == [(3, "MD5"), (4, "RSA")]
    assert _rules(tmp_path, "a.yml", "description: MD5 checksum\ntitle: RSA\nalg: RS256\n") == [(3, "RSA")]
    assert _rules(tmp_path, "sum.json", '{\n  "description": "md5:9e107d9d372bb6826bd81d3542a419d6"\n}\n') == [(2, "MD5")]          # a checksum of the text, not a text


def test_the_address_of_a_module(tmp_path):
    j = '{\n  "name": "github.com/x448/float16",\n  "path": "golang.org/x/crypto/md5",\n  "cipher": "RSA/ECB/PKCS1Padding",\n  "key": "certs.example/rsa.pem"\n}\n'
    assert _rules(tmp_path, "licenses.json", j) == [(4, "RSA"), (5, "RSA")]


def test_the_usage_of_a_command(tmp_path):
    c = 'printf("  [--keyform keyform] [--tls-engine-kpass-sha1]]\\n");\nputs("usage: x [--no-name | --sha1-name]");\nrun("openssl dgst -md5 file");\n'
    assert _rules(tmp_path, "a.c", c) == [(3, "MD5")]


def test_a_variable_named_after_the_initials_of_its_type(tmp_path):
    cpp = "DisplayServerAndroid *dsa = DisplayServerAndroid::get_singleton();\nif (dsa) {\n  dsa->reset_window();\n}\nEVP_PKEY_DSA;\n"
    assert _rules(tmp_path, "a.cpp", cpp) == [(5, "DSA")]
    assert _hits(tmp_path, "b.ts", "function f(des: DiskEncryptionSet) {\n  des.create();\n}\n") == []
    assert _rules(tmp_path, "c.cpp", "KeyPair *dsa = f();\nsign(dsa);\n") == [(1, "DSA"), (2, "DSA")]           # not the initials of KeyPair


def test_two_letters_in_a_minified_file(tmp_path):
    line = "var DH,FH;DH=1,FH=2;" + "a=b;" * 400
    assert _hits(tmp_path, "x.js", line + "\n") == [] and _hits(tmp_path, "y.js", "var DH = lib.DH;\n") == ["DH"]


def test_the_name_of_a_python_argument(tmp_path):
    assert _rules(tmp_path, "a.py", "Attachment(\n    name=n,\n    md5=tag,\n)\nf(size=2)\n") == [(3, "MD5")]
    assert _rules(tmp_path, "b.py", "from cryptography.hazmat.primitives.asymmetric import ec\nk = ec.derive_private_key(v, c)\nfrom Crypto.PublicKey import ECC\nk = ECC.import_key(p)\n") == [(2, "ECDSA"), (4, "ECDSA")]


def test_other_names_of_test_files():
    for rel in ("e2e/oauth.e2e-spec.ts", "src/a.unit-test.js", "web/zulip_test.ts", "app/tests.py", "src/tests.rs", "src/mod_test.rs"):
        assert is_test(rel), rel
    for rel in ("src/latest.ts", "src/contest.py", "src/attest.rs", "admin/advanced-test.js", "src/spec.ts", "quicktests.py"):
        assert not is_test(rel), rel


# ---------------------------------------------------------------- speed: the literal parts are looked for once per file
def test_literal_parts_of_a_file(tmp_path):
    assert needles_in("nothing here") == () and set(needles_in("RSA_new()\nmd5(x)")) == {"rsa", "md5"}
    assert not may_match("rsa", ("md5",)) and may_match("RSA", ("rsa",)) and may_match("x = SHA1(y)")
    assert not any(a != b and a in b for a in EVERY_NEEDLE for b in EVERY_NEEDLE)               # none that another one makes useless
    # lines that hold none of them are skipped, except where they open a comment or an import over several lines
    assert _rules(tmp_path, "a.c", "x = 1; /* a comment\nmd5(x);\nend */ y = sha1(z);\n") == [(3, "SHA1")]
    assert _rules(tmp_path, "a.rs", "use crate::{\n    a, b,\n    md5,\n};\nlet k = md5(b);\n") == [(5, "MD5")]
    assert _rules(tmp_path, "a.go", 'import (\n\t"fmt"\n\t"crypto/md5"\n)\nx := md5.New()\n') == [(5, "MD5")]
