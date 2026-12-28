"""The dashboard and the CBOM made in the page (docs/scan-export.js) must be the ones the command-line tool writes."""
import json
import os
import re
import shutil
import subprocess

import pytest

from pqc import cbom, dashboard
from pqc.i18n import set_lang
from pqc.scanner import run

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOCS = os.path.join(ROOT, "docs")
NODE = shutil.which("node")
needs_node = pytest.mark.skipif(NODE is None, reason="node not installed")
LOAD = (f"global.self = global; require({json.dumps(os.path.join(DOCS, 'scan-rules.js'))}); global.PQCIgnore = require({json.dumps(os.path.join(DOCS, 'scan-ignore.js'))}); const X = require({json.dumps(os.path.join(DOCS, 'scan-export.js'))});"
        "const fs = require('fs'), d = JSON.parse(fs.readFileSync(0, 'utf8'));")


def node(body, data):
    return subprocess.run([NODE, "-e", LOAD + body], input=json.dumps(data), capture_output=True, text=True, check=True).stdout


def _split(page):
    m = re.search(r"const DATA = (\{.*?\});\n", page, re.S)
    return json.loads(m.group(1)), page[:m.start(1)] + page[m.end(1):]


def _reports(tmp_path):
    """The two demo apps, the dependency demo, a project full of text that could break a page and one of which only a small part is read."""
    out = []
    bad = tmp_path / "bad"
    bad.mkdir()
    (bad / "a.js").write_text("const h = md5('<!--<script>'); // $& $1 $`\nconst k = createHash('md5').update('</script><img src=x onerror=alert(1)>');\nkem = ml_kem_768.keygen();\n"
                              "const c = createCipheriv('rc4', k); createCipheriv('bf-cbc', k);\nconst d = createHash('md4');\n")
    (bad / "package.json").write_text('{"dependencies": {"<b>node-rsa</b>": "1.0.0", "node-rsa": "^1.1.1", "@noble/post-quantum": "0.2.0"}}\n')
    (tmp_path / "part").mkdir()
    (tmp_path / "part" / "main.ex").write_text("digest = :crypto.hash(:md5, b)\n" * 20), (tmp_path / "part" / "ci.yml").write_text("hash: md5\n")
    for i, src in enumerate(("samples/legacy_bank_app", "samples/legacy_bank_app_migrated", "samples/dependencies_demo", str(bad), str(tmp_path / "part"))):
        run(os.path.join(ROOT, src), str(tmp_path / f"r{i}"))
        out.append(json.load(open(tmp_path / f"r{i}.json", encoding="utf-8")))
    return out


def test_the_page_uses_the_tool_s_template():
    assert open(os.path.join(DOCS, "dashboard-template.html"), encoding="utf-8").read() == open(dashboard.TEMPLATE_PATH, encoding="utf-8").read()
    for page, pre in (("index.html", ""), ("fr/index.html", "../")):
        html = open(os.path.join(DOCS, page), encoding="utf-8").read()
        order = [html.index(f'<script src="{pre}{f}"') for f in ("scan-rules.js", "scan-ignore.js", "scan-engine.js", "scan-project.js", "scan-export.js", "scan-project-ui.js")]
        assert order == sorted(order) and 'id="pDash"' in html and 'id="pCbom"' in html


@needs_node
@pytest.mark.parametrize("lang", ["en", "fr"])
def test_same_dashboard_as_the_tool(lang, tmp_path):
    set_lang(lang)
    try:
        for rep in _reports(tmp_path):
            got = node(f"process.stdout.write(X.dashboard(fs.readFileSync({json.dumps(dashboard.TEMPLATE_PATH)}, 'utf8'), d.r, d.l, '2026-12-23 18:00'))", {"r": rep, "l": lang})
            data, page = _split(got)
            want, rest = _split(dashboard.build(rep, generated="2026-12-23 18:00"))
            assert data == want and page == rest
            line = next(l for l in got.splitlines() if l.startswith("const DATA = "))
            assert "<" not in line and "__" not in got[:2000].split("<style>")[0]
    finally:
        set_lang("en")


@needs_node
def test_same_cbom_as_the_tool(tmp_path):
    seen = set()
    for rep in _reports(tmp_path):
        got = json.loads(node("console.log(JSON.stringify(X.cbom(d, new Date(Date.UTC(2026, 11, 23, 18, 0, 5, 123)))))", rep))
        want = cbom.build(rep["target"], rep["findings"], rep["score"], rep["grade"], rep["dependencies"], rep["certificates"], None, rep["read_share"], rep["partial"])
        assert re.fullmatch(r"urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", got["serialNumber"])
        assert got["metadata"]["timestamp"] == "2026-12-23T18:00:05Z"
        for b in (got, want):
            b.pop("serialNumber"), b["metadata"].pop("timestamp")
        assert got == want
        seen |= {c["type"] for c in got["components"]} | {c["name"] for c in got["components"]} | {c["aggregate"] for c in got.get("compositions", [])}
    assert {"cryptographic-asset", "library", "platform", "RSA", "ML-KEM-768", "incomplete"} <= seen


@needs_node
def test_cbom_is_valid_and_copes_with_no_score():
    rep = {"target": "x", "score": None, "grade": None, "findings": [], "dependencies": [],
           "certificates": [{"kind": "certificate", "file": "a.pem", "subject": "", "issuer": "CN=x", "not_before": "2026-01-01", "not_after": "2027-01-01", "key": "RSA", "key_size": 2048, "signature": "SHA256withRSA", "risk": "CRITICAL"},
                            {"kind": "private-key", "file": "k.pem", "key": "?", "key_size": None, "risk": "HIGH"}]}
    got = node("console.log(JSON.stringify(X.cbom(d)))", rep)
    bom = json.loads(got)
    assert bom["metadata"]["properties"] == [] and [c["name"] for c in bom["components"]] == ["a.pem", "private key (?)"]
    try:
        from cyclonedx.schema import SchemaVersion
        from cyclonedx.validation.json import JsonStrictValidator
    except ImportError:
        pytest.skip("cyclonedx-python-lib not installed")
    assert JsonStrictValidator(SchemaVersion.V1_6).validate_str(got) is None


@needs_node
def test_uuid_without_randomuuid():
    """Pages served over http have no crypto.randomUUID()."""
    out = node("Object.defineProperty(globalThis, 'crypto', { value: { getRandomValues: (b) => require('crypto').webcrypto.getRandomValues(b) }, configurable: true });"
               "console.log(X.cbom(d).serialNumber)", {"target": "x", "score": None, "grade": None, "findings": []}).strip()
    assert re.fullmatch(r"urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", out)
