"""The in-browser scanner (docs/scan-rules.js + docs/scan-engine.js) must give exactly the Python scanner's
line-by-line findings on every corpus file, and scan-rules.js must be regenerated whenever the rules change."""
import glob
import json
import os
import re
import shutil
import subprocess
import sys

import pytest

from pqc import rules as R
from pqc import scanner as S

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NODE = shutil.which("node")
sys.path.insert(0, os.path.join(ROOT, "tools"))
import export_rules  # noqa: E402

FILES = sorted(p for p in glob.glob(os.path.join(ROOT, "bench", "**", "*"), recursive=True) + glob.glob(os.path.join(ROOT, "samples", "**", "*"), recursive=True)
               if os.path.isfile(p) and S.file_kind(p) in S.EXTENSIONS)

IGNORE = "global.PQCIgnore = require(" + json.dumps(os.path.join(ROOT, "docs", "scan-ignore.js")) + ");"
RUN = """
global.self = global; require(process.argv[1]); """ + IGNORE + """ const E = require(process.argv[2]);
const files = JSON.parse(require("fs").readFileSync(0, "utf8")); const out = {};
for (const f of files) out[f] = E.scanText(require("fs").readFileSync(f, "utf8"), f).map((x) => [x.rule, x.line]);
console.log(JSON.stringify(out));
"""


def test_generated_rules_are_up_to_date():
    assert open(export_rules.OUT, encoding="utf-8").read() == export_rules.build(), "run: python tools/export_rules.py"


@pytest.mark.skipif(NODE is None, reason="node not installed")
def test_rewritten_patterns_match_like_python():
    """Every rule and filter, rewritten without the i flag, decides like the Python pattern on every corpus line."""
    lines = sorted({ln for f in FILES for ln in open(f, encoding="utf-8", errors="ignore").read().splitlines()})
    lines += ["RSA", "rsa", "Rsa", "ecdsaKey", "EcdsaKey", "ECDSAKEY", "SHA1withRSA", "md5", "MD5", "Md5", "DES_EDE3", "des-ede3"]
    pats = {r.id: r.pattern for r in R.RULES}
    pats.update({k: getattr(S, k) for k in ("IMPORT_LINE", "PROSE_WORD", "STRING_LIT", "DECL_NAME", "SUPPRESS", "DOCKER_FROM", "DOCKER_STAGE", "URL", "LOCATION")})
    pats.update({"ROUTE": R.ROUTE, "KEY_FILE": R.KEY_FILE})
    js_src = {k: export_rules.js(p) for k, p in pats.items()}
    script = ("const d = JSON.parse(require('fs').readFileSync(0, 'utf8')); const o = {};"
              "for (const [k, s] of Object.entries(d.p)) { const r = new RegExp(s); o[k] = d.l.map((x) => r.test(x)); }"
              "console.log(JSON.stringify(o));")
    got = json.loads(subprocess.run([NODE, "-e", script], input=json.dumps({"p": js_src, "l": lines}), capture_output=True, text=True, check=True).stdout)
    for k, p in pats.items():
        want = [bool(p.search(x)) for x in lines]
        diff = [x for x, a, b in zip(lines, want, got[k]) if a != b]
        assert not diff, (k, diff[:5])


@pytest.mark.skipif(NODE is None, reason="node not installed")
def test_browser_scanner_equals_python_line_pass():
    got = json.loads(subprocess.run([NODE, "-e", RUN, os.path.join(ROOT, "docs", "scan-rules.js"), os.path.join(ROOT, "docs", "scan-engine.js")],
                                    input=json.dumps(FILES), capture_output=True, text=True, check=True).stdout)
    assert len(FILES) > 100
    for f in FILES:
        lines = open(f, encoding="utf-8", errors="ignore").read().splitlines()
        want = [list(h) for h in S.settle(S.regex_hits(lines, S.file_kind(f)), lines)[0]]
        assert got[f] == want, (os.path.relpath(f, ROOT), [h for h in want if h not in got[f]][:4], [h for h in got[f] if h not in want][:4])


@pytest.mark.skipif(NODE is None, reason="node not installed")
def test_browser_score_equals_python():
    from pqc.scanner import grade, readiness_score
    cases = [[], [("RSA", "CRITICAL")], [("RSA", "CRITICAL")] * 64, [("MD5", "HIGH")] * 3 + [("AES128", "MEDIUM")] * 5 + [("PQC", "INFO")] * 2,
             [("SHA1", "HIGH")] * 7 + [("DES", "HIGH")] + [("ECDSA", "CRITICAL")] * 11, [("AES128", "MEDIUM")] * 9]
    script = ("global.self = global; require(process.argv[1]); " + IGNORE + " const E = require(process.argv[2]);"
              "const c = JSON.parse(require('fs').readFileSync(0, 'utf8'));"
              "console.log(JSON.stringify(c.map((x) => E.score(x.map(([rule, risk]) => ({ rule, risk }))))));")
    got = json.loads(subprocess.run([NODE, "-e", script, os.path.join(ROOT, "docs", "scan-rules.js"), os.path.join(ROOT, "docs", "scan-engine.js")],
                                    input=json.dumps(cases), capture_output=True, text=True, check=True).stdout)
    for c, g in zip(cases, got):
        f = [{"rule": r, "risk": k} for r, k in c]
        assert (g["score"], g["grade"]) == (readiness_score(f), grade(readiness_score(f))), c


@pytest.mark.skipif(NODE is None, reason="node not installed")
def test_old_browser_is_detected_not_crashed():
    """Without regex look-behind (Safari < 16.4), the engine compiles nothing and says so: the page shows a message."""
    script = ("global.self = global; require(process.argv[1]); const R = RegExp;"
              "global.RegExp = function (s, f) { if (/\\(\\?<[=!]/.test(String(s)) || /d/.test(f || '')) throw new SyntaxError('old'); return new R(s, f); };"
              + IGNORE + "const E = require(process.argv[2]); console.log(JSON.stringify([E.supported, E.scanText('rsa.generate_private_key()', 'a.py')]));")
    out = subprocess.run([NODE, "-e", script, os.path.join(ROOT, "docs", "scan-rules.js"), os.path.join(ROOT, "docs", "scan-engine.js")],
                         capture_output=True, text=True, check=True).stdout
    assert json.loads(out) == [False, []]
    assert "too old for the in-page scanner" in open(os.path.join(ROOT, "docs", "index.html")).read()
    assert "trop ancien pour le scanner" in open(os.path.join(ROOT, "docs", "fr", "index.html")).read()


@pytest.mark.parametrize("page, text", [("index.html", r"for (\d+) languages and configuration files to choose from"), ("fr/index.html", r"pour (\d+) langages et fichiers de configuration au choix")])
def test_the_menu_of_languages(page, text):
    """The number written above the menu is the number of its entries, and each entry has a file name the scanner reads."""
    html = open(os.path.join(ROOT, "docs", page), encoding="utf-8").read()
    menu = re.findall(r'<option value="(\w+)">', re.search(r'<select id="lang".*?</select>', html, re.S).group(0))
    names = dict(re.findall(r'(\w+): "([^"]+)"', re.search(r"const FILES = \{(.*?)\};", html, re.S).group(1)))
    assert int(re.search(text, html).group(1)) == len(menu) and set(menu) == set(names)
    assert not [n for n in names.values() if S.file_kind(n) not in S.EXTENSIONS]


def test_an_old_browser_can_load_every_file():
    """A regex literal with a look-behind is a syntax error before Safari 16.4: the whole file would be lost, and with it the message that says so.
    Built from a string, the regex only fails where it is used."""
    for path in glob.glob(os.path.join(ROOT, "docs", "*.js")):
        if path.endswith("scan-rules.js"):                 # strings only
            continue
        for n, line in enumerate(open(path, encoding="utf-8"), 1):
            if re.search(r"\(\?<[=!]", line.split("//")[0]):
                assert "RegExp(" in line, (os.path.basename(path), n, line.strip()[:120])
