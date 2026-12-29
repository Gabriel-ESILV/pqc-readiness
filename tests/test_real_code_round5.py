"""Errors measured on the Vue, Svelte and PowerShell files of 26 projects (bench/real_code, round 5)."""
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


JWK = "$q = $crv.CreatePoint($x, $y)\nif ('EC' -eq $Jwk.kty) {\n  $k = $f.New('EC', $q, $crvOid)\n}\n"
CASES = [
    # the texts of the interface, wherever they are on the line
    ("a.ts", "const t = [{ label: 'ECC', value: loadEcc(item.ecc) }];\n", []),                                    # the memory of a graphics card
    ("b.ts", "const o = [{ label: 'RSA', value: 'rsa' }, { title: \"SHA-1\", id: 3 }];\n", [(1, "RSA")]),
    ("c.ts", "const f = {\n  keyPlaceholder: \"ex: /Users/bob/.ssh/id_rsa.pub\",\n  keyFile: \"/Users/bob/.ssh/id_rsa.pub\",\n};\n", [(3, "RSA")]),
    ("d.ts", "x = [\n  I18N_FORM_AUTHENTICATION_CRAM_MD5,\n  AUTHENTICATION_CRAM_MD5,\n];\n", [(3, "MD5")]),
    ("e.vue", "<template>\n<a :label=\"`${t('key')} (MD5)`\" />\n<a :label=\"`${md5(key)} (SHA-1)`\" />\n<a :title=\"'RSA'\" :value=\"'RSA'\" />\n</template>\n", [(3, "MD5"), (4, "RSA")]),
    # what an error carries, and what a script asks before it acts
    ("f.ps1", "throw \"Invalid RSA JWK. Missing '$_' parameter.\"\nif ($PSCmdlet.ShouldProcess(\"Generating RSA request\")) { $ecdsa.Sign($d) }\n", [(2, "ECDSA")]),
    ("g.js", "throw new Error('Unsupported algorithm: RSA-OAEP');\nthrow new CapabilityError('AUTH CRAM-MD5');\nif (error) { h = 'HIGH +MD5'; }\n", [(2, "MD5"), (3, "MD5")]),
    # a revision of git, in its own words
    ("h.ts", "const s = params.extended_sha1 || '';\nconst h = params.file_sha1;\n", [(2, "SHA1")]),
    # "EC": the keys of elliptic curves when the file speaks of them, Ecuador otherwise
    ("i.ps1", JWK, [(1, "ECDSA"), (2, "ECDSA"), (3, "ECDSA")]),
    ("j.java", "KeyFactory f = keyFactory(\"EC\");\nif (\"EC\".equalsIgnoreCase(algorithm)) {}\nString country = \"EC\";\n", [(1, "ECDSA"), (2, "ECDSA")]),
    ("k.ts", "export const COUNTRIES = {\n  EC: 'Ecuador',\n  codes: ['DZ', 'EC', 'EE'],\n};\n", []),
    ("l.php", "<?php\n$iso = ['DZ' => 'DZA', 'EC' => 'ECU', 'ZA' => 'RSA2'];\n", []),
    ("m.py", "def alg(jwk):\n    return 'ES256' if jwk['kty'] == 'EC' else None\n", [(2, "ECDSA")]),
    ("n.py", "CODES = {'EC': 'Ecuador'}\n", []),
    # the other names of X9.62 and Bouncy Castle's package, the folder where Windows keeps its RSA keys
    ("o.ps1", "$p = [Org.BouncyCastle.Asn1.X9.X962Parameters]::new($k)\n$m = [Org.BouncyCastle.Math.EC.Multiplier.FixedPointCombMultiplier]::new()\n", [(1, "ECDSA"), (2, "ECDSA")]),
    ("p.ps1", "$d = $env:ProgramData + \"\\Microsoft\\Crypto\\RSA\\MachineKeys\\\"\n$e = $env:ProgramData + \"\\Microsoft\\Crypto\\Keys\\\"\n", [(1, "RSA")]),
]


@pytest.mark.parametrize("name, text, expected", CASES, ids=[c[0] for c in CASES])
def test_errors_of_round_5(tmp_path, name, text, expected):
    assert _rules(tmp_path, name, text) == expected


@pytest.mark.skipif(NODE is None, reason="node not installed")
def test_the_page_agrees():
    script = ("global.self = global; require(process.argv[1]); global.PQCIgnore = require(process.argv[2]); const E = require(process.argv[3]);"
              "console.log(JSON.stringify(JSON.parse(require('fs').readFileSync(0, 'utf8')).map(([n, t]) => E.scanText(t, n).map((f) => [f.line, f.rule]))));")
    cases = [c for c in CASES if not c[0].endswith(".py")]
    got = json.loads(subprocess.run([NODE, "-e", script] + [os.path.join(ROOT, "docs", f"scan-{n}.js") for n in ("rules", "ignore", "engine")],
                                    input=json.dumps([c[:2] for c in cases]), capture_output=True, text=True, check=True).stdout)
    assert got == [[list(x) for x in c[2]] for c in cases]


@pytest.mark.skipif(NODE is None, reason="node not installed")
def test_the_page_offers_ec_as_a_word_to_ignore():
    script = ("global.self = global; require(process.argv[1]); global.PQCIgnore = require(process.argv[2]); const E = require(process.argv[3]);"
              "const [f] = E.readText('KeyFactory f = keyFactory(\"EC\");', 'a.java'); console.log(E.wordFor('ECDSA', f.code), f.raw);")
    out = subprocess.run([NODE, "-e", script] + [os.path.join(ROOT, "docs", f"scan-{n}.js") for n in ("rules", "ignore", "engine")], capture_output=True, text=True, check=True).stdout
    assert out == 'ec KeyFactory f = keyFactory("EC");\n'
