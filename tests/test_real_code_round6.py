"""Errors measured on RC4, MD4 and Blowfish in 26 projects (bench/real_code, round 6). Most of their causes concern every algorithm."""
import json
import os
import shutil
import subprocess

import pytest

from pqc.scanner import scan_file

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NODE = shutil.which("node")


def _rules(tmp_path, name, text):
    (tmp_path / name).write_text(text, encoding="utf-8")
    return [(f["line"], f["rule"]) for f in scan_file(str(tmp_path / name), str(tmp_path))]


CASES = [
    # the guard of a header is named after the file
    ("a.h", "#ifndef __KRB5_RSA_MD4_H__\n#define __KRB5_RSA_MD4_H__\n#define MD4_DIGEST_LENGTH 16\n#ifndef PL_RC4_HH\n#endif\n#ifdef HAVE_RC4\n", [(3, "MD4"), (6, "RC4")]),
    # a function where it is defined, its type on the line above
    ("b.cpp", "void\nQPDFCrypto_openssl::RC4_finalize()\n{\n    RC4::process(key, data);\n}\nRC4::RC4(unsigned char const* key_data, int key_len) :\n    rc4(reinterpret_cast<unsigned char const*>(key.data()))\n{\n}\n"
              "Pl_RC4::~Pl_RC4()\n{\n}\nEncryption::compute_O_rc4_key(\n    std::string const& user)\n", [(4, "RC4"), (7, "RC4")]),
    ("c.cpp", "class RC4Loader\n{\n    ~RC4Loader();\n    void\n    RC4_init(const unsigned char* key_data, int key_len) override\n    {\n        x = RC4_new(a, b);\n    }\n    ~Pl_RC4() final = default;\n", [(7, "RC4")]),
    ("d.c", "static krb5_error_code\nk5_md5_hash(const krb5_crypto_iov *data, size_t num_data, krb5_data *output)\n{\n  md5_init(&ctx);\n}\nkrb5int_MD4Init (krb5_MD4_CTX *mdContext)\n"
            "kg_arcfour_docrypt (const krb5_keyblock *keyblock, int usage,\n", [(4, "MD5"), (6, "MD4")]),
    ("e.java", "class RC4Cipher\n{\n    RC4Cipher()\n    {\n    }\n    static Cipher get() { return new RC4Cipher(); }\n    if (isRC4(a))\n    {\n", [(6, "RC4"), (7, "RC4")]),
    ("f.c", "secp256k1(714),\nMD5_BLOCK(ctx, p, 16)\n", [(1, "ECDSA"), (2, "MD5")]),                # constants and macros in the first column
    # what one module hands on from another
    ("g.ts", "export { md4 } from './md4';\nexport * from './sha1';\nexport type { RSAKey } from './rsa';\nexport const h = md4(x);\n", [(4, "MD4")]),
    # 32 bytes of base64
    ("h.json", '{\n"a": "7ZOkMd4Tgbp/bzg+ZmbdFFvj9TUrExRcz65yXDqLza8",\n"b": "rc4QaO8MDOFH+14HnouFgFFcvMGYh1EXSJMYExU/LOA=",\n"c": "org/bouncycastle/crypto/engines/RC4Engine",\n"d": "PBEWithSHA1And128BitRC4"\n}\n',
     [(4, "RC4"), (5, "SHA1"), (5, "RC4")]),
    # the description of a table, not the names next to it
    ("i.c", 'P p = {\n\t.name = "md4",\n\t.desc = "MD4 hash",\n\t.help = "RC4",\n\t.implements = "rc2,rc4",\n};\n', [(2, "MD4"), (5, "RC4")]),
    # bcrypt is built on Blowfish; the fish has a name in capitals too
    ("j.java", "private static final int BLOWFISH_NUM_ROUNDS = 16;\nfor (i = 0; i <= BLOWFISH_NUM_ROUNDS - 2;) {\n", []),
    ("k.json", '[{\n"name": "BLOWFISH",\n"unified": "1F421",\n"short_name": "blowfish"\n}]\n', []),
    # Blowfish at the end of a name, as a type, alone in quotes where the file speaks of ciphers
    ("l.c", 'struct blowfish_state *st = get_st (ms);\nRMutaPlugin r_muta_plugin_blowfish = {\n\t.name = "blowfish",\n\t.type = R_CIPHER,\n};\nif (!(blowfish = av_blowfish_alloc()))\n',
     [(1, "BLOWFISH"), (2, "BLOWFISH"), (3, "BLOWFISH"), (6, "BLOWFISH")]),
    ("m.c", 'const char *fish[] = {\n\t"blowfish",\n};\n', []),
    ("n.c", "/* the same with libcrypto */\nBF_set_key(&key, 16, k);\n", [(2, "BLOWFISH")]),
    ("o.c", "struct AVRC4 key_in;\nCRC4(state->check, hold);\nLD_UB4(src, stride, src1, src2, src3, src4);\nint SRC4 = 1;\n", [(1, "RC4")]),
    ("p.py", "TABLE = {'blowfish': 1}\ndef decrypt(c):\n    return 1\n", [(1, "BLOWFISH")]),
    ("q.py", "TABLE = {'blowfish': 1}\n", []),
]


@pytest.mark.parametrize("name, text, expected", CASES, ids=[c[0] for c in CASES])
def test_errors_of_round_6(tmp_path, name, text, expected):
    assert _rules(tmp_path, name, text) == expected


@pytest.mark.skipif(NODE is None, reason="node not installed")
def test_the_page_agrees():
    script = ("global.self = global; require(process.argv[1]); global.PQCIgnore = require(process.argv[2]); const E = require(process.argv[3]);"
              "console.log(JSON.stringify(JSON.parse(require('fs').readFileSync(0, 'utf8')).map(([n, t]) => E.scanText(t, n).map((f) => [f.line, f.rule]))));")
    cases = [c for c in CASES if not c[0].endswith(".py")]
    got = json.loads(subprocess.run([NODE, "-e", script] + [os.path.join(ROOT, "docs", f"scan-{n}.js") for n in ("rules", "ignore", "engine")],
                                    input=json.dumps([c[:2] for c in cases]), capture_output=True, text=True, check=True).stdout)
    for (name, _, expected), hits in zip(cases, got):
        assert [tuple(h) for h in hits] == expected, name
