"""RC4, MD4 and Blowfish, their many namesakes, and the lists that say what is forbidden."""
import json
import os
import shutil
import subprocess

import pytest

from pqc.ignore import entry
from pqc.pr_comment import render
from pqc.rules import RULES_BY_ID, matching
from pqc.scanner import readiness_score, run, scan_file

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NODE = shutil.which("node")


def _rules(tmp_path, name, text):
    (tmp_path / name).write_text(text, encoding="utf-8")
    return [(f["line"], f["rule"]) for f in scan_file(str(tmp_path / name), str(tmp_path))]


# One line of code per case: file name, line, rules expected
LINES = [
    ("a.c", "RC4_set_key(&k, 16, d);", ["RC4"]), ("a.c", "ctx = EVP_rc4();", ["RC4"]), ("a.c", "case CALG_RC4:", ["RC4"]), ("a.c", "wc_Arc4SetKey(a, k, n);", ["RC4"]),
    ("a.c", "tr_arc4 x;", ["RC4"]), ("a.c", 't = crypto_alloc("ecb(arc4)");', ["RC4"]), ("a.c", "nettle_arcfour128_set_key(&c, k);", ["RC4"]),
    ("a.java", 'Cipher.getInstance("ARCFOUR");', ["RC4"]), ("a.java", 'f("PBEWITHSHA1ANDRC4_128");', ["SHA1", "RC4"]), ("a.java", 'f("TLS_RSA_WITH_RC4_128_SHA");', ["RSA", "SHA1", "RC4"]),
    ("a.js", "CryptoJS.RC4.encrypt(x, k)", ["RC4"]), ("a.js", "if (isRC4Encrypted) {}", ["RC4"]), ("a.go", "c, _ := rc4.NewCipher(k)", ["RC4"]), ("a.rs", "let c = Rc4::new(k);", ["RC4"]),
    ("a.cs", "var c = new Arc4Cipher(k);", ["RC4"]), ("a.cs", "t = EncryptionType.Rc4;", ["RC4"]), ("a.swift", "x(kCCAlgorithmRC4)", ["RC4"]), ("a.sh", "openssl enc -rc4 -in a", ["RC4"]),
    ("a.c", "EVP_md4();", ["MD4"]), ("a.c", "MD4_Init(&c);", ["MD4"]), ("a.c", "MD4_CTX c;", ["MD4"]), ("a.js", "crypto.createHash('md4')", ["MD4"]), ("a.go", "h := md4.New()", ["MD4"]),
    ("a.java", 'MessageDigest.getInstance("MD4");', ["MD4"]), ("a.rs", "type T = ::md4::Md4;", ["MD4"]), ("a.c", "ntlm_hmacmd4(k);", ["MD4"]),
    ("a.c", "c = EVP_bf_cbc();", ["BLOWFISH"]), ("a.c", "BF_set_key(&k, 16, d);", ["BLOWFISH"]), ("a.php", "mcrypt_encrypt(MCRYPT_BLOWFISH, $k, $d);", ["BLOWFISH"]),
    ("a.java", 'Cipher.getInstance("Blowfish/CBC/PKCS5Padding");', ["BLOWFISH"]), ("a.go", "blowfish.NewCipher(k)", ["BLOWFISH"]), ("a.js", "const c = ['aes', 'blowfish', 'des'];", ["BLOWFISH"]),
    ("a.js", "createCipheriv('bf-cbc', k, v)", ["BLOWFISH"]), ("a.conf", "cipher BF-CBC", ["BLOWFISH"]), ("a.sh", "openssl enc -bf -in a", ["BLOWFISH"]), ("a.rs", "Cipher::bf_cbc();", ["BLOWFISH"]),
    ("a.swift", "x(kCCAlgorithmBlowfish)", ["BLOWFISH"]), ("a.c", 't = "cbc(blowfish)";', ["BLOWFISH"]),
    # names learned from the interfaces of the libraries (bench/api_names/names4.json)
    ("a.go", "c = append(c, ssh.InsecureCipherRC4128)", ["RC4"]), ("a.cpp", "CryptoPP::MARC4 c;", ["RC4"]), ("a.rb", "c = OpenSSL::Cipher::BF.new", ["BLOWFISH"]),
    ("a.js", "if (a === enums.symmetric.blowfish) {}", ["BLOWFISH"]), ("a.conf", "proposals = blowfish-md5", ["MD5", "BLOWFISH"]), ("a.conf", "esp = blowfish256-sha1", ["SHA1", "BLOWFISH"]),
    ("a.php", "openMcrypt('blowfish-compat');", ["BLOWFISH"]), ("a.c", "blowfish128_set_key(&c, k);", ["BLOWFISH"]),
    ("a.java", "MarcReader r = new Marc4jReader();", []), ("a.rb", "Marshal::BF = 1", []), ("a.yaml", "- blowfish # the fish", []),
    # what looks like them
    ("a.c", "x = arc4random();", []), ("a.c", "#if HAVE_ARC4RANDOM", []), ("a.c", "arc4random_buf(p, n);", []), ("a.swift", "let d = 24 + arc4random_uniform(24)", []),
    ("a.js", "v = '2.5.0-rc4';", []), ("a.php", "new Updates_2_5_0_rc4();", []), ("a.yaml", "image: app:v5rc4", []), ("a.ts", "renderC4(model);", []), ("a.js", "f(src4)", []),
    ("a.php", "$x = ['FR-RC4' => 1, 'ES-MD4' => 2];", []), ("a.swift", "let c = SIMD4(0.0, 1.0, 2.0, 3.0)", []), ("a.c", "md4c_html(x);", []), ("a.c", "#if MD4C_VERSION > 1", []),
    ("a.html", '<div class="col-md-4 mb-3">', []), ("a.js", "f('xs12 sm6 md4')", []),
    ("a.c", "if (CRYPT_BLOWFISH == 1) {}", []), ("a.php", "crypt($p, $this->gensalt_blowfish($r));", []), ("a.php", "$cfg['blowfish_secret'] = $s;", []), ("a.c", "Vapor_Blowfish_expand0state(&s);", []),
    # what a list rules out
    ("a.conf", "ssl_ciphers HIGH:!aNULL:!MD5;", []), ("a.conf", "ssl_ciphers HIGH:!aNULL:!RC4:!3DES:!kRSA;", []), ("a.conf", "ssl_ciphers HIGH:RC4-SHA:!MD5;", ["SHA1", "RC4"]),
    ("a.conf", "ssl_ciphers ALL:!ADH:RC4+RSA:+HIGH;", ["RSA", "RC4"]), ("a.c", '#define L "NORMAL:-ARCFOUR-128:+3DES-CBC"', ["DES"]), ("sshd_config", "Ciphers -arcfour*,3des-cbc", []),
    ("sshd_config", "Ciphers +3des-cbc,arcfour256", ["DES", "RC4"]), ("a.properties", "jdk.tls.disabledAlgorithms=SSLv3, RC4, DES, MD5withRSA", []),
    ("a.java", 'Security.setProperty("jdk.tls.disabledAlgorithms", "SSLv3, RC4, DES");', []), ("a.java", 'f.setExcludeCipherSuites("SSL_RSA_WITH_RC4_128_MD5");', []),
    ("a.ps1", 'Disable-TlsCipherSuite -Name "TLS_RSA_WITH_RC4_128_SHA"', []), ("a.cpp", 'const QStringList badCiphers {u"idea"_s, u"rc4"_s};', []), ("a.rb", "WEAK_HASHES = %w[md5 sha1]", []),
    ("a.ts", "if (insecureAlgorithms.includes('md5')) {}", []), ("a.php", "'cipher_blacklist' => ['rc4', 'des-cbc'],", []),
    ("a.java", 'allowWeakCiphers("RC4");', ["RC4"]), ("a.js", "enableInsecureHashes = ['md5'];", ["MD5"]), ("a.js", "if (!RC4) {}", ["RC4"]), ("a.js", "const ok = !md5(x);", ["MD5"]),
]
FILES = [
    # a list over several lines ends with its last name
    ("l.kt", 'private val BLACKLISTED_CIPHERS = arrayOf(\n    "SSL_RSA_WITH_DES_CBC_SHA",\n    // the oldest\n\n    "SSL_RSA_WITH_RC4_128_MD5" // broken\n)\nval used = "SSL_RSA_WITH_RC4_128_MD5"\n',
     [(7, "RSA"), (7, "MD5"), (7, "RC4")]),
    ("l.ts", "const unsupportedAlgorithms = [\n\t'RSA-MD4',\n\t'md4',\n];\nconst h = createHash('md4');\n", [(5, "MD4")]),
    ("l.yaml", "excluded_ciphers:\n  - RC4\n  - DES-CBC3-SHA\nciphers:\n  - DES-CBC3-SHA\n", [(5, "SHA1"), (5, "DES")]),
    ("l.properties", "jdk.tls.disabledAlgorithms=SSLv3, \\\n    RC4, DES, \\\n    MD5withRSA\nssl.ciphers=RC4-SHA\n", [(4, "SHA1"), (4, "RC4")]),
    ("l.go", "var insecureCiphers = map[uint16]bool{\n\ttls.TLS_RSA_WITH_RC4_128_SHA: true,\n}\nvar c = tls.TLS_RSA_WITH_RC4_128_SHA\n", [(4, "RSA"), (4, "SHA1"), (4, "RC4")]),
    ("l.ps1", "$insecureCiphers = @(\n  'DES 56/56',\n  'RC4 128/128'\n)\n$c = 'RC4 128/128'\n", [(5, "RC4")]),
    ("l.c", '#define WEAK_CIPHERS "RC4:" \\\n   "DES-CBC-SHA"\nset("DES-CBC-SHA");\n', [(3, "SHA1"), (3, "DES")]),
    ("l.js", "weakCiphers(\n  a\n);\nconst c = 'RC4-SHA';\n", [(4, "SHA1"), (4, "RC4")]),
    # rc4 after rc3 is a number, md4 after md3 a column
    ("n.c", "int rc3 = b();\nint rc4 = c();\nrc4_init(&s);\n", [(3, "RC4")]),
    ("n.js", "const sizes = { md3: 3, md4: 4 };\n", []),
    # the fish: an emoji among its fellows, bcrypt in a file about passwords, a cipher elsewhere
    ("f.json", '{\n "🐡": "blowfish",\n "🐙": "octopus"\n}\n', []),
    ("f.php", "<?php\n$m = ['blowfish' => 'cipher', 'bcrypt' => 1];\n", []),
    ("f.c", 'p = "$2a$";\nBF_set_key(key, data.expanded_key);\nc = EVP_bf_cbc();\n', [(3, "BLOWFISH")]),
    ("p1.py", "from Crypto.Cipher import ARC4, Blowfish\nfrom Crypto.Hash import MD4\na = ARC4.new(k)\nb = Blowfish.new(k)\nc = MD4.new(d)\n", [(3, "RC4"), (4, "BLOWFISH"), (5, "MD4")]),
    ("p2.py", "import hashlib\nfrom cryptography.hazmat.decrepit.ciphers.algorithms import ARC4\nh = hashlib.new('md4', b)\nc = ARC4(k)\nx = algorithms.Blowfish(k)\n", [(3, "MD4"), (4, "RC4"), (5, "BLOWFISH")]),
    ("p3.py", "__version__ = '2.0rc4'\nrc3 = f()\nrc4 = g()\nE = {'blowfish': 'x', 'octopus': 'y'}\nCODE = 'FR-RC4'\n", []),
    ("p4.py", "ALGS = ['aes', 'blowfish']\nOLD = 'arcfour256'\n", [(1, "BLOWFISH"), (2, "RC4")]),
    ("p5.py", "WEAK_CIPHERS = ['RC4',\n  'DES-CBC3-SHA']\nc.connect(h, disabled_algorithms={'pubkeys': ['ssh-rsa']})\nself.excluded_hashes.add('md5')\nX = {'disabled_ciphers': ['RC4'], 'ciphers': ['RC4-MD5']}\n"
              "s.set_ciphers('HIGH:!aNULL:!RC4')\n", [(5, "MD5"), (5, "RC4")]),
]


@pytest.mark.parametrize("name, line, expected", LINES, ids=[x[1][:48] for x in LINES])
def test_one_line(tmp_path, name, line, expected):
    assert sorted(r for _, r in _rules(tmp_path, name, line + "\n")) == sorted(expected)


@pytest.mark.parametrize("name, text, expected", FILES, ids=[f[0] for f in FILES])
def test_one_file(tmp_path, name, text, expected):
    assert sorted(_rules(tmp_path, name, text)) == sorted(expected)


@pytest.mark.skipif(NODE is None, reason="node not installed")
def test_the_page_agrees():
    script = ("global.self = global; require(process.argv[1]); global.PQCIgnore = require(process.argv[2]); const E = require(process.argv[3]);"
              "console.log(JSON.stringify(JSON.parse(require('fs').readFileSync(0, 'utf8')).map(([n, t]) => E.scanText(t, n).map((f) => [f.line, f.rule]))));")
    cases = [(n, t + "\n", [(1, r) for r in e]) for n, t, e in LINES] + [f for f in FILES if not f[0].endswith(".py")]
    got = json.loads(subprocess.run([NODE, "-e", script] + [os.path.join(ROOT, "docs", f"scan-{n}.js") for n in ("rules", "ignore", "engine")],
                                    input=json.dumps([c[:2] for c in cases]), capture_output=True, text=True, check=True).stdout)
    for (name, text, expected), hits in zip(cases, got):
        assert sorted(map(tuple, hits)) == sorted(expected), (name, text)


def test_a_word_to_ignore_leaves_the_cipher_suites():
    """rc4 as a word of the project (a release candidate, a place): RC4-MD5 and arcfour128 stay counted. The same for a fish."""
    for word, name, stays in (("rc4", "rc4", False), ("rc4", "RC4-MD5", True), ("rc4", "RC4_128", True), ("rc4", "TLS_RSA_WITH_RC4_128_SHA", True), ("md4", "md4", False), ("md4", "HMAC-MD4", True),
                              ("blowfish", "blowfish(", False), ("blowfish", "blowfish-cbc", True), ("bf", "bf-cbc", True)):
        assert bool({"RC4", "MD4", "BLOWFISH"} & set(matching(entry(word).mask(name)))) == stays, (word, name)


def test_the_inventory_names_them(tmp_path):
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "a.js").write_text("const a = createCipheriv('rc4', k);\nconst b = createCipheriv('bf-cbc', k, v);\nconst c = createHash('md4');\n")
    run(str(tmp_path / "app"), str(tmp_path / "rep"), cbom=True)
    text = (tmp_path / "rep.cdx.json").read_text()
    parts = {c["name"]: c["cryptoProperties"] for c in json.loads(text)["components"]}
    assert {n: (p["algorithmProperties"]["primitive"], p["oid"]) for n, p in parts.items()} == {
        "RC4": ("stream-cipher", "1.2.840.113549.3.4"), "Blowfish": ("block-cipher", "1.3.6.1.4.1.3029.1.1.2"), "MD4": ("hash", "1.2.840.113549.2.4")}
    comment = render(json.load(open(tmp_path / "rep.json")), "x")
    assert all(f"| {n} |" in comment for n in parts)
    validation = pytest.importorskip("cyclonedx.validation.json")
    from cyclonedx.schema import SchemaVersion
    assert validation.JsonStrictValidator(SchemaVersion.V1_6).validate_str(text) is None


def test_they_weigh_like_the_other_broken_ones():
    finding = lambda rule: [{"rule": rule, "risk": "HIGH"}]
    assert {RULES_BY_ID[r].risk for r in ("RC4", "MD4", "BLOWFISH", "MD5", "SHA1", "DES")} == {"HIGH"}
    assert len({readiness_score(finding(r)) for r in ("RC4", "MD4", "BLOWFISH", "DES")}) == 1
