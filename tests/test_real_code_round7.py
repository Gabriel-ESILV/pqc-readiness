"""Errors measured on the HTML pages of 26 projects (bench/real_code, round 7), and what the other lines of these pages showed."""
import json
import os
import shutil
import subprocess

import pytest

from pqc.scanner import iter_files, left_out, scan_file

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NODE = shutil.which("node")


def _rules(tmp_path, name, text):
    (tmp_path / name).write_text(text, encoding="utf-8")
    return [(f["line"], f["rule"]) for f in scan_file(str(tmp_path / name), str(tmp_path))]


CASES = [
    # a tool named after RSA, and the size of its keys
    ("a.html", "<input name=\"EasyRSAReqCity\" value=\"{{ .EasyRSA.EasyRSAReqCity }}\">\n<form action=\"{{ urlfor \"EasyRSAController.Post\" }}\">\n<input value=\"{{ .EasyRSAKeySize }}\">\n", [(3, "RSA")]),
    ("a.sh", "cp -r /usr/share/easy-rsa /etc/openvpn\nEASYRSA_REQ_CITY=Kyiv\nopenssl genrsa 2048\n", [(3, "RSA")]),
    ("a.py", "path = '/usr/share/easy-rsa'\nconfig = EasyRSAConfig(path)\nsize = conf.EasyRSAKeySize\n", [(3, "RSA")]),
    # an address is a text, what it is made with is not
    ("b.html", "<a href=\"{% url 'report' checksum=file.md5 %}\">x</a>\n<a href=\"{% url 'md5' key.id %}\">x</a>\n<a href=\"{% url 'report' sha1 %}\">x</a>\n", [(1, "MD5"), (3, "SHA1")]),
    ("c.html", "{% include \"rsa.html\" with alg=key.sha1 %}\n{% include rsa.html key=id %}\n{% trans \"RSA\" %}{% tab title=\"RSA\" %}\n{% block rsa %}{% endblock %}\n", [(1, "SHA1")]),
    # what a script writes on the page, the place of an element, the address of a request
    ("d.js", "cell.title = \"MD5\";\nif (x.title == \"MD5\") y();\n", [(2, "MD5")]),
    ("e.js", "$(\"#md5token\").load('crypto/hashing/md5');\n$('.rsa-key').show();\nfetch(\"api/keys/rsa\");\nload('RS256');\nconst c = Cipher.load(\"RSA\");\n", [(4, "RSA"), (5, "RSA")]),
    # the fifth of a series
    ("f.js", "const gmd3 = dump(1);\nconst gmd4 = dump(2);\nconst gmd5 = dump(3);\nadd(gmd5);\n", []),
    ("g.js", "add(gmd5);\n", [(1, "MD5")]),
    ("h.js", "const theme = md3;\nconst h = md5(x);\n", [(2, "MD5")]),                      # Material Design 3 is not a series
    # another name of ECDSA, and the names of signatures after a small letter
    ("i.html", "<OPTION VALUE=\"SHA256withEC\">x</OPTION>\n<option value=\"SHA1withEC\"></option>\n", [(1, "ECDSA"), (2, "ECDSA"), (2, "SHA1")]),
    ("j.js", "const options = { algES256: true, algRS256: true };\nif (algES512) x();\nconst a = cipherAES256;\nconst b = withECMA;\nalgorithms.push('es256');\nconst c = [\"rs256\"], d = 'des256', e = es256;\n", [(1, "RSA"), (2, "ECDSA"), (5, "ECDSA"), (6, "RSA")]),
]


@pytest.mark.parametrize("name, text, expected", CASES, ids=[c[0] for c in CASES])
def test_errors_of_round_7(tmp_path, name, text, expected):
    assert _rules(tmp_path, name, text) == expected


@pytest.mark.skipif(NODE is None, reason="node not installed")
def test_the_page_agrees():
    script = ("global.self = global; require(process.argv[1]); global.PQCIgnore = require(process.argv[2]); const E = require(process.argv[3]);"
              "console.log(JSON.stringify(JSON.parse(require('fs').readFileSync(0, 'utf8')).map(([n, t]) => E.scanText(t, n).map((f) => [f.line, f.rule]))));")
    cases = [c for c in CASES if not c[0].endswith(".py")]
    out = subprocess.run([NODE, "-e", script] + [os.path.join(ROOT, "docs", f"scan-{x}.js") for x in ("rules", "ignore", "engine")],
                         input=json.dumps([c[:2] for c in cases]), capture_output=True, text=True, check=True).stdout
    assert json.loads(out) == [[list(x) for x in c[2]] for c in cases]


def test_type_declarations_are_not_code(tmp_path):
    """561 of the first 569 findings in Node-RED were its copy of the types of Node's crypto module."""
    for name in ("crypto.d.ts", "crypto.d.cts", "a.d.mts", "d.ts", "a.dd.ts", "sha1.ts"):
        (tmp_path / name).write_text("const RSA_PKCS1_PADDING: number;\n")
    assert sorted(os.path.basename(p) for p in iter_files(str(tmp_path))) == ["a.dd.ts", "d.ts", "sha1.ts"]
    if NODE:
        script = ("global.self = global; require(process.argv[1]); global.PQCIgnore = require(process.argv[2]); const E = require(process.argv[3]);"
                  "console.log(JSON.stringify(['crypto.d.ts', 'crypto.d.cts', 'a.D.mts', 'd.ts', 'a.dd.ts', 'sha1.ts'].map((n) => E.readable(n))));")
        out = subprocess.run([NODE, "-e", script] + [os.path.join(ROOT, "docs", f"scan-{x}.js") for x in ("rules", "ignore", "engine")], capture_output=True, text=True, check=True).stdout
        assert json.loads(out) == [False, False, False, True, True, True]


def test_a_node_modules_the_project_keeps_is_its_own(tmp_path):
    """Node-RED's code lives in packages/node_modules, which its .gitignore brings back: no file of it was read."""
    for rel in ("node_modules/a/i.js", "packages/node_modules/@me/core/i.js", "packages/node_modules/@me/core/node_modules/b/i.js", "packages/node_modules/@me/core/public/x.js", "src/i.js"):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text("crypto.createHash('md5');\n")
    (tmp_path / ".gitignore").write_text("node_modules\npublic\n!packages/node_modules\n!.git\n")
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "a.js").write_text("md5(x)\n")
    paths = [os.path.relpath(os.path.join(d, f), tmp_path).replace(os.sep, "/") for d, _, fs in os.walk(tmp_path) for f in fs]
    read = lambda **more: sorted(os.path.relpath(p, tmp_path).replace(os.sep, "/") for p in iter_files(str(tmp_path), **more))
    want = ["packages/node_modules/@me/core/i.js", "src/i.js"]
    assert read() == want and read(all_folders=True) == [want[0], "packages/node_modules/@me/core/public/x.js", want[1]]
    assert left_out(str(tmp_path)) == {"folders": ["packages/node_modules/@me/core/public"]}
    if NODE:
        script = ("global.self = global; const D = process.argv[1]; require(D + '/scan-rules.js'); global.PQCIgnore = require(D + '/scan-ignore.js'); global.PQCScan = require(D + '/scan-engine.js'); const P = require(D + '/scan-project.js');"
                  "const d = JSON.parse(require('fs').readFileSync(0, 'utf8')), f = P.folders([{ rel: '.gitignore', text: d.g }]);"
                  "console.log(JSON.stringify([d.p.filter((p) => P.keep(p, false, f)).sort(), P.leftOut(d.p, false, f), ['node_modules', 'packages/node_modules', '.git'].map((x) => P.enter(x.split('/').pop(), x, f))]));")
        got = json.loads(subprocess.run([NODE, "-e", script, os.path.join(ROOT, "docs")], input=json.dumps({"p": paths, "g": (tmp_path / ".gitignore").read_text()}), capture_output=True, text=True, check=True).stdout)
        assert got == [want, left_out(str(tmp_path)), [False, True, False]]
    # copies of the dependencies, kept on purpose: still not read
    for text in ("!node_modules\n", "node_modules\n!node_modules/\n", "*.log\n!/node_modules\n", "!**/node_modules\n"):
        (tmp_path / ".gitignore").write_text(text)
        assert read() == ["src/i.js"], text
