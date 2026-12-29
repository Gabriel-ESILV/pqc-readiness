"""Errors measured on 26 ordinary projects drawn at random (bench/real_code, round 9): what ruled an algorithm out or spoke of something else, and the names that were missing."""
import json
import os
import re
import shutil
import subprocess
import sys

import pytest

from pqc import rules
from pqc.scanner import MAX_READ, iter_files, left_out, scan_file, why_left_out

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NODE = shutil.which("node")

CASES = [
    # a list that rules algorithms out, as the comment above it says (Apache's httpd: the suites that HTTP/2 forbids)
    ("h2_protocol.c", "/*\n * Black Listed Ciphers from RFC 7540 Appendix A\n *\n */\nstatic const char *const RFC7540_names[] = {\n    /* ciphers with NULL encryption */\n    \"NULL-MD5\",      /* TLS_NULL_WITH_NULL_NULL */\n    /* same */       /* TLS_RSA_WITH_NULL_MD5 */\n"
                      "    \"EXP-RC4-MD5\",\n\n    \"DES-CBC3-SHA\",  /* TLS_RSA_WITH_3DES_EDE_CBC_SHA */\n};\nconst char *used = \"RC4-MD5\";\n", [(13, "MD5"), (13, "RC4")]),
    ("bad.go", "// Cipher suites. The forbidden ciphers of RFC 7540:\nvar http2 = []string{\n\t\"TLS_RSA_WITH_RC4_128_MD5\", // x\n}\nvar old = []string{\n\t\"TLS_RSA_WITH_RC4_128_MD5\",\n}\n", [(6, "RSA"), (6, "MD5"), (6, "RC4")]),
    # …not a list of those that are left
    ("good.go", "// None of the forbidden ciphers of RFC 7540:\nvar suites = []string{\n\t\"TLS_RSA_WITH_AES_128_CBC_SHA\",\n}\n// Avoid weak ciphers\nvar more = []string{\n\t\"DES-CBC3-SHA\",\n}\n", [(3, "RSA"), (3, "SHA1"), (3, "AES128"), (7, "SHA1"), (7, "DES")]),
    # EC is an error code
    ("MumblePlugin.h", "enum Mumble_ErrorCode {\n\tMUMBLE_EC_GENERIC_ERROR = -1,\n\tMUMBLE_EC_OK = 0,\n\tMUMBLE_EC_POINTER_NOT_FOUND,\n\tMUMBLE_EC_INVALID_SAMPLE,\n};\ncase MUMBLE_EC_DATA_TOO_BIG:\n", []),
    ("engine.c", "EC_KEY *key = EC_KEY_new();\nreturn ENGINE_METHOD_EC;\nreturn X_EC_INVALID_KEY;\n#ifdef HAVE_ECC\n", [(1, "ECDSA"), (2, "ECDSA"), (4, "ECDSA")]),
    ("memory.c", "#define DDR_HAVE_ECC 1\n", []),
    # the id of an object of Git: its type says it, or its neighbour, or the function that compares it
    ("describe.c", "struct commit_name {\n\tgit_oid sha1;\n};\nif (git_tag_lookup(&t, repo, &e->sha1) < 0)\ngit_oid_cpy(&e->sha1, sha1);\nchar *format = \"sha1\";\nh = sha1(x);\n", [(6, "SHA1"), (7, "SHA1")]),
    ("oid.h", "GIT_INLINE(int) git_oid_raw_cmp(\n\tconst unsigned char *sha1,\n\tconst unsigned char *sha2,\n\tsize_t size)\n{\n\treturn memcmp(sha1, sha2, size);\n", []),
    ("midx.c", "return git_oid_cmp(&a->sha1, &b->sha1);\nx = e->sha1;\ngit_hash_buf(hash, data, size, GIT_HASH_ALGORITHM_SHA1);\n", [(3, "SHA1")]),
    ("smart.h", "#define GIT_CAP_WANT_TIP_SHA1 \"allow-tip-sha1-in-want\"\nif (t->caps.want_reachable_sha1)\n", []),
    # what is written for people: a sentence, the help of an option, what a function says of another, an error message
    ("htpasswd.c", "\"MD5 algorithm.\" NL,\n\"Automatically using MD5 format.\" NL);\n\"apr_MD5InitEBCDIC() failed\");\nfprintf(stderr, \"apr_SHA1InitEBCDIC()->%d\\n\", rv);\nset_errmsg(ntlm, \"DES encryption failed\");\nx = \"MD5\";\nrun(\"md5 x.\");\n", [(6, "MD5"), (7, "MD5")]),
    ("Jwks.cs", "sb.AppendLine(\"  --alg <alg>               Algorithm: RS256, RS384 (default: RS256)\");\nRun(\"--alg RS256\");\n", [(2, "RSA")]),
    ("key.sh", "echo \"==> Generating Ed25519 signing key for: ${NAME} <${MAIL}>\"\nx=\"(a) => rsa\"\n", [(2, "RSA")]),
    ("map.ts", "return { message: intl.getMessage('tls_setup_error_ecdh_key') };\nf('ecdh_key');\n", [(2, "ECDH")]),
    ("Texts.java", "public static String wizard_error_md5_title;\npublic static String md5 = \"x\";\nshow(UIConnectionMessages.wizard_error_md5_title);\nMessages.MD5.digest();\n", [(2, "MD5"), (4, "MD5")]),
    ("info.rs", "let info = format!(\"version: {VERSION}\\ncommit:  {SHA}\");\nlet h = \"{SHA}\" + digest;\n", [(2, "SHA1")]),
    # the functions of a language, sorted, in a list; columns are not
    ("Dialect.java", "\"LOG\", \"LOWER\", \"LPAD\", \"LTRIM\", \"MAX\", \"MD5\", \"MEDIAN\",\n\"MD5\", \"MEAN\", \"MEDIAN\", \"MIN\",\ncolumns(\"name\", \"length\", \"md5\", \"sha1\", \"year\");\n\"max\",\n\"md5\",\n\"min\",\n\"mod\",\n", [(3, "MD5"), (3, "SHA1")]),
    ("mode.js", "var words = /ltrim|make_set|max|md5|microsecond|mid/;\nvar f = md5(max, min, mid);\n", [(2, "MD5")]),
    # the names of letters, of sites, of a type where it is defined, a file that is included
    ("names.h", "\"VAI SYLLABLE DHE\",\n\"ELBASAN LETTER DHE\",\nx = DHE-RSA;\n\"OCTOPUS\",\n\"BLOWFISH\",\n", [(3, "RSA")]),
    ("trackers.json", "{\n  \"dsa.csdata1.com\": \"radial\",\n  \"rule\": \"nationwide\\\\.com\\\\/static\\\\/js\\\\/rsa-plus-hashtable\\\\.js\",\n  \"kex\": \"curve25519-sha256@libssh.org\",\n  \"key\": \"id_rsa.org\"\n}\n", [(4, "ECDH"), (5, "RSA")]),
    ("crypt.h", "typedef unsigned char DES_cblock[8];\n# include <openssl/md4.h>\n#\tinclude <QtNetwork/QSslDiffieHellmanParameters>\nDES_cblock key;\nextern void des2key(unsigned char *, short);\n", [(4, "DES")]),
    ("NSString+MD5.m", "@implementation NSString (MD5)\n@interface NSString (MD5)\n@implementation RSAUtil\nCC_MD5(a, b, c);\n", [(4, "MD5")]),
    ("Data.m", "unsigned char iv[kCCBlockSizeAES128];\nrange = NSMakeRange(0, kCCKeySizeAES128);\n", [(2, "AES128")]),
    ("types.py", "from typing import NewType\nDHParams = NewType(\"DHParams\", bytes)\ndef load(x) -> DHParams: ...\n", [(3, "DH")]),
    # an archive after the code, not the same word in ordinary code
    ("tool.php", "<?php\n$a = md5_file(__FILE__);\n__HALT_COMPILER(); ?>\nsha1(\"x\") \"dh\"\0\n", [(2, "MD5")]),
    ("Compiler.php", "<?php\n$stub = \"__HALT_COMPILER();\";\n$a = md5($b);\n", [(3, "MD5")]),
    # ---- what was missing
    ("ssl_engine_init.c", "#ifdef HAVE_SRP\nif (mctx->srp_vfile != NULL) {\nerr = SRP_VBASE_init(mctx->srp_vbase, mctx->srp_vfile);\nif (err != SRP_NO_ERROR) {\nSSL_CTX_set_srp_cb_arg(mctx->ssl_ctx, mctx);\n#if !defined(OPENSSL_NO_SRP)\nSRP_user_pwd *u;\nstrcEQ(var, \"SRP_USER\")\nx = SRP_POLICY;\n#if USE_SRP\n",
     [(n, "DH") for n in range(1, 9)]),
    ("md_crypt.c", "nid = NID_secp384r1;\nspec->params.ec.curve = NULL;\nif (s->params.ec->group) {\nx = shape.ec.width;\n", [(1, "ECDSA"), (2, "ECDSA"), (3, "ECDSA")]),
    ("sha.h", "#if defined(GIT_SHA1_OPENSSL) || defined(GIT_SHA256_OPENSSL)\n#ifdef GIT_SHA1_COMMON_CRYPTO\nputs(GIT_SHA1_SHORT);\n", [(1, "SHA1"), (2, "SHA1")]),
    ("ntlm.c", "des_key_from_password(&key1, k, n);\ndes_keys_from_lm_hash(key, h);\ndeskey(key, EN0);\nD3des(in, out);\nx = msdes.deskey;\ndestkey(a);\nsources = \"utils/msdes/d3des.h utils/msdes/spr.h\";\n", [(n, "DES") for n in range(1, 6)]),
    ("Server.cpp", "#if defined(USE_QSSLDIFFIEHELLMANPARAMETERS)\n#define AES_KEY_SIZE_BITS 128\n#define AES_BLOCK_BITS 128\n", [(1, "DH"), (2, "AES128")]),
    ("Tunnel.kt", "putLong(KEY_WG_PRIVATE_KEY_LAST_UPDATE, value)\nval k = wgPublicKey\nprivate fun RsaJwk.toStoredKey(kid: String) = kid\nfun String.md5(): String = x\nfun <T> List<T>.sha1(): String = md5(x)\n", [(1, "ECDH"), (2, "ECDH"), (3, "RSA"), (5, "MD5")]),
    ("vpn.sh", "wg genkey | tee private | wg pubkey > public\nexport WIREGUARD_PRIVATE_KEY=x\nwg genpsk > shared\nsed -ri -e 's/(host all all 0.0.0.0\\/0 )(trust)/\\1md5/' pg_hba.conf\n", [(1, "ECDH"), (2, "ECDH"), (4, "MD5")]),
    ("gpg.sh", "Key-Curve: ed25519\nSubkey-Curve: cv25519\n", [(1, "ECDSA"), (2, "ECDH")]),
    ("Algo.php", "X::CONTENT_ENCRYPTION_ALGO_A128_HS256,\n", [(1, "AES128")]),
    ("Pem.java", "if (hasHeader(prefix, PKCS1_PRIVATE_KEY_HEADER)) {\nx = PKCS1;\n", [(1, "RSA")]),
    # Python: the header of a file of parameters, an algorithm in the middle of a header, bytes, the name of a curve
    ("certs.py", "DEFAULT = b\"\"\"\n-----BEGIN DH PARAMETERS-----\nMII=\n\"\"\"\ndef pem(der, kind='DH PARAMETERS'): ...\ns = f'Digest realm=\"{r}\", algorithm=\"MD5\", qop=\"auth\"'\nkind = b\"ssh-rsa\"\nt = 'the algorithm= is missing'\n", [(2, "DH"), (5, "DH"), (6, "MD5"), (7, "RSA")]),
    ("names.py", "from cryptography.hazmat.primitives.asymmetric import ec\nif isinstance(key, ec.EllipticCurvePublicKey):\n    return key.curve.name\n", [(2, "ECDSA"), (3, "ECDSA")]),
    ("wire.py", "import mitmproxy_rs\nk = mitmproxy_rs.wireguard.genkey()\np = mitmproxy_rs.wireguard.pubkey(k)\nd = msdes.des(x)\n", [(2, "ECDH"), (3, "ECDH"), (4, "DES")]),
]


@pytest.mark.parametrize("name, text, expected", CASES, ids=[c[0] for c in CASES])
def test_errors_of_round_9(tmp_path, name, text, expected):
    (tmp_path / name).write_text(text, encoding="utf-8")
    assert sorted((f["line"], f["rule"]) for f in scan_file(str(tmp_path / name), str(tmp_path))) == sorted(expected)


def _node(script, data, *files):
    load = "global.self = global; require(process.argv[1]); global.PQCIgnore = require(process.argv[2]); const E = require(process.argv[3]); const d = JSON.parse(require('fs').readFileSync(0, 'utf8'));"
    return json.loads(subprocess.run([NODE, "-e", load + script] + [os.path.join(ROOT, "docs", f"scan-{x}.js") for x in ("rules", "ignore", "engine")], input=json.dumps(data), capture_output=True, text=True, check=True).stdout)


@pytest.mark.skipif(NODE is None, reason="node not installed")
def test_the_page_agrees():
    cases = [c for c in CASES if not c[0].endswith(".py")]
    for c, got in zip(cases, _node("console.log(JSON.stringify(d.map(([n, t]) => E.scanText(t, n).map((f) => [f.line, f.rule]))));", [c[:2] for c in cases])):
        assert sorted(got) == sorted(list(x) for x in c[2]), c[0]


TRANSLATIONS = ["client_v2/src/__locales/de.json", "src/org/x/ui/internal/MySQLUIMessages_ko.properties", "src/PostgresResources_pl.properties", "src/UIConnectionMessages.properties", "x/config_pt_BR.properties", "x/index_ja.properties", "bundle_fr.properties"]
SETTINGS = ["conf/application.properties", "conf/keys_rsa.properties", "src/resources.properties", "x/server_test.properties", "locale.py", "src/locales.ts", "client/__mocks__/de.json"]


def test_translations_are_left_out_wherever_they_are():
    assert [why_left_out(x) for x in TRANSLATIONS] == ["translations"] * len(TRANSLATIONS) and [why_left_out(x) for x in SETTINGS] == [None] * len(SETTINGS)
    if NODE:
        assert _node("console.log(JSON.stringify(d.map((x) => E.whyLeftOut(x, false))));", TRANSLATIONS + SETTINGS) == ["translations"] * len(TRANSLATIONS) + [None] * len(SETTINGS)


def test_a_file_too_large_to_be_code_is_not_read_and_the_report_says_so(tmp_path):
    (tmp_path / "data").mkdir()
    (tmp_path / "a.js").write_text("md5(x);\n")
    (tmp_path / "data" / "set.json").write_text('{"alg": "RS256"}\n' * (MAX_READ // 16))
    assert (tmp_path / "data" / "set.json").stat().st_size > MAX_READ
    assert [os.path.basename(x) for x in iter_files(str(tmp_path))] == ["a.js"] and left_out(str(tmp_path)) == {"large": ["data/set.json"]}
    for lang, said in (("en", "1 file of more than 20 MB, data or generated (data/set.json)"), ("fr", "1 fichier de plus de 20 Mo, des données ou du code généré (data/set.json)")):
        out = subprocess.run([sys.executable, "-m", "pqc.scanner", str(tmp_path), "--out", str(tmp_path / "r"), "--lang", lang], cwd=ROOT, capture_output=True, text=True, check=True).stdout
        assert said in out and json.loads((tmp_path / "r.json").read_text())["left_out"] == {"large": ["data/set.json"]}


def test_a_very_long_line_gives_the_same_result():
    """On a line of a megabyte, a rule is only tried around its literal parts."""
    noise = "var a=function(b,c){return b[c]+curve(1)};" * 200
    for text in ("x=createHash('md5')", "'RS256'", "\"ECDHE-RSA-AES128-SHA\"", "crypto_box(a)", "\"blowfish\"␞", "generateKeyPairSync('ec')", "nothing"):
        long = f"{noise};{text};{noise}"
        assert len(long) > rules.LONG and rules.matching(long) == [r.id for r in rules.RULES if r.pattern.search(long)] == rules.matching(text)


@pytest.mark.skipif(NODE is None, reason="node not installed")
def test_the_page_reads_a_very_long_line_the_same_way(tmp_path):
    noise = "var a=function(b,c){return b[c]+curve(1)};" * 200
    texts = [noise + x + noise for x in ("x=createHash('md5')", "alg='RS256'", "s='ECDHE-RSA-AES128-SHA'", "crypto_box(a)", "cipher='blowfish'", "nothing", "l=['LTRIM','MAX','MD5','MEDIAN']")]
    want = []
    for t in texts:
        (tmp_path / "a.js").write_text(t)
        want.append([f["rule"] for f in scan_file(str(tmp_path / "a.js"), str(tmp_path))])
    assert want == _node("console.log(JSON.stringify(d.map((t) => E.scanText(t, 'a.js').map((f) => f.rule))));", texts) == [["MD5"], ["RSA"], ["RSA", "SHA1", "AES128"], ["ECDH"], ["BLOWFISH"], [], []]


def test_a_list_announced_by_a_comment_takes_no_time_on_a_file_without_one():
    import time
    text = ("/* " + "* " * 400 + "ciphers */\n" + "// not the ciphers\n") * 300
    start = time.perf_counter()
    assert rules.without_lists(text) == text and time.perf_counter() - start < 2
    assert re.search(rules.LISTED, "// The forbidden ciphers\nx = [\n 'rc4',\n]")
