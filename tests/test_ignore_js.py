"""The page reads pqc-ignore.txt like the tool: same entries, same masked code, same findings taken out, same report."""
import json
import os
import re
import shutil
import subprocess

import pytest

from pqc import cbom, ignore as I, scanner as S
from pqc.i18n import set_lang
from test_ignore import KEPT, LIST, MASKED, PATHS, project, report  # noqa: F401  (project is a fixture)
from test_scan_js import FILES, ROOT

NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(NODE is None, reason="node not installed")
DOCS = os.path.join(ROOT, "docs")
LOAD = ("global.self = global; const fs = require('fs'), D = " + json.dumps(DOCS + os.sep) + "; require(D + 'scan-rules.js');"
        "const I = global.PQCIgnore = require(D + 'scan-ignore.js'), E = global.PQCScan = require(D + 'scan-engine.js');"
        "global.PQCDeps = require(D + 'scan-deps.js'); global.PQCCerts = require(D + 'scan-certs.js');"
        "const P = require(D + 'scan-project.js'), X = require(D + 'scan-export.js'), d = JSON.parse(fs.readFileSync(0, 'utf8'));")
WORDS = "dsa: a\nrsa in bench/: b\nsha1: c\nmd5 in samples/: d\ndes: e\n* in **/config/: f\necdsa: g\naes: h\nx25519: i\n"


def node(body, data):
    return json.loads(subprocess.run([NODE, "-e", LOAD + body], input=json.dumps(data), capture_output=True, text=True, check=True).stdout)


def test_same_entries():
    for text in (LIST, "", "\r\n", "a\r\nb : c\r\n", "x in a:b\nx in a b/ : c # d\nx #y\nx # y: z\nx y\n é: a\nx in\tdir/:r\n", "dsa\x1b[2J: x\x07\nmd5\x00: y\x9f\n", WORDS):
        entries, wrong = I.parse(text)
        assert node("const p = I.parse(d); console.log(JSON.stringify([p.entries.map((e) => [e.word, e.where, e.reason, e.label]), p.wrong]))", text) \
            == [[[e.word, e.where, e.reason, e.label] for e in entries], [list(w) for w in wrong]], text


def test_same_masked_code():
    codes = [c for m in MASKED.values() for c in m] + [c for m in KEPT.values() for c in m]
    words = sorted(set(MASKED) | set(KEPT) | {"git", "c++", "x.y"})
    for f in FILES[::7]:
        codes += [line for line in open(f, encoding="utf-8", errors="ignore").read().splitlines() if len(line) < 400][:200]
    got = node("console.log(JSON.stringify(d[0].map((w) => d[1].map((c) => I.mask(I.entry(w), c)))))", [words, codes])
    for w, masked in zip(words, got):
        e = I.entry(w)
        assert masked == [e.mask(c) for c in codes], w


def test_same_paths():
    rels = sorted({p for yes, no in PATHS.values() for p in yes + no})
    got = node("console.log(JSON.stringify(d[0].map((w) => d[1].filter((r) => I.at([I.entry('x', w)], r).length))))", [list(PATHS), rels])
    assert got == [[r for r in rels if I.entry("x", w).path_rx.fullmatch(r)] for w in PATHS]


def test_same_findings_taken_out():
    """Every corpus file, with a list that touches most algorithms."""
    entries = I.Ignore("x", tuple(I.parse(WORDS)[0]))
    names = [os.path.relpath(f, ROOT).replace(os.sep, "/") for f in FILES]
    got = node("const l = I.parse(d.words).entries; console.log(JSON.stringify(d.names.map((n) => { const r = E.settle(E.readText(fs.readFileSync(d.root + '/' + n, 'utf8'), n), I.at(l, n));"
               "return [r.kept.map((x) => [x.rule, x.line]), r.ignored.map((x) => [x.rule, x.line, x.ignored_by])]; })))", {"words": WORDS, "names": names, "root": ROOT})
    out = 0
    for f, name, (kept, ignored) in zip(FILES, names, got):
        lines = open(f, encoding="utf-8", errors="ignore").read().splitlines()
        want = S.settle(S.regex_hits(lines, S.file_kind(f), entries.at(name)), lines)
        assert ([tuple(x) for x in kept], [tuple(x) for x in ignored]) == want, name
        out += len(ignored)
    assert out > 100


def test_a_proposed_word_takes_the_finding_out():
    """The page offers, for each finding, the word to ignore: it must work, and leave the rest of the line alone."""
    got = node("""const all = []; for (const f of d) for (const x of E.readText(fs.readFileSync(f, 'utf8'), f)) for (const h of E.settle([x]).kept) {
        const w = E.wordFor(h.rule, x.code), after = w && E.settle([x], [I.entry(w)]);
        all.push([w, w ? after.kept.some((y) => y.rule === h.rule) : null, h.rule, x.code.trim().slice(0, 100)]); }
        console.log(JSON.stringify(all));""", FILES)
    assert len(got) > 900 and not [x for x in got if x[1]]
    assert sum(bool(x[0]) for x in got) > 0.85 * len(got)          # the others hold several names, cipher lists mostly
    assert all(I.ENTRY.fullmatch(x[0]) for x in got if x[0])


def test_the_word_proposed_for_a_name_in_quotes():
    """The curve P-256 without its quotes, a Rust crate without its colons; nothing for "EC", which is also a country."""
    lines = {'"crv": "P-256",': "p-256", "let k = k256::SecretKey::random(&mut r);": "k256", "padding: 'OAEP-SHA1',": "oaep", '"kty": "EC",': None}
    got = node("console.log(JSON.stringify(d.map((l) => { const [x] = E.readText(l, 'a.js'); const [h] = E.settle([x]).kept; return E.wordFor(h.rule, x.code); })))", list(lines))
    assert got == list(lines.values())


@pytest.mark.parametrize("lang", ["en", "fr"])
def test_same_report(lang, project, tmp_path):  # noqa: F811
    set_lang(lang)
    try:
        os.remove(os.path.join(project, "tool.py")), os.remove(os.path.join(project, "keys.py"))       # the page reads Python line by line
        rep, md = report(project, tmp_path / "r", cbom=True)
        files = [{"rel": r, "text": open(os.path.join(project, r), encoding="utf-8").read(), "size": os.path.getsize(os.path.join(project, r))} for r in ("area.c", "bin/release.sh", "docs/api.yaml")]
        got, text, props, again = node(
            "const list = { file: I.NAME, ...I.parse(d.list) }, read = d.files.map(P.read);"
            "const r = P.report(d.target, d.files, d.lang, [], [], {}, {}, undefined, list);"
            "console.log(JSON.stringify([r, P.markdown({ ...r, target: 'p' }, d.lang, d.date), X.cbom(r).metadata.properties, { ...P.judge(read, d.lang, list) }]))",
            {"files": files, "list": open(os.path.join(project, I.NAME), encoding="utf-8").read(), "lang": lang, "target": project, "date": S.date.today().isoformat()})
        assert got == rep and text == md and "e.vil" in md
        assert props == json.load(open(tmp_path / "r.cdx.json", encoding="utf-8"))["metadata"]["properties"] and len(props) == 8
        assert again == {k: rep[k] for k in ("score", "grade", "ignored", "findings")}                   # settled again from what was read once
        assert cbom.build("x", [], None, None, ignored=rep["ignored"])["metadata"]["properties"] == props[3:]
    finally:
        set_lang("en")


def test_words_offered_by_the_page(project):  # noqa: F811
    text = open(os.path.join(project, "area.c"), encoding="utf-8").read() * 2
    got = node("const f = [P.read({ rel: 'area.c', text: d })]; console.log(JSON.stringify([P.words(f, null), P.words(f, I.parse('dsa: x'))]))", text)
    assert got == [[["dsa", 2], ["eddsa_sign", 2], ["rsa_generate", 2], ["sha1", 2]], [["eddsa_sign", 2], ["rsa_generate", 2], ["sha1", 2]]]


def test_the_page_has_the_list():
    for page in ("index.html", "fr/index.html"):
        html = open(os.path.join(DOCS, page), encoding="utf-8").read()
        ids = set(re.findall(r'id="(\w+)"', html))
        assert {"pIgnore", "pWords", "pList", "pIgnMsg", "pSeen", "pSeenH", "pSeenList", "pIgnSave"} <= ids and html.count(I.NAME) >= 1


def test_the_page_leaves_earlier_reports_out(tmp_path):
    texts = ['{\n  "target": "a\\"b",\n  "files_scanned": 3, "findings": [{"rule": "RSA"}]}', '\ufeff{"bomFormat": "CycloneDX", "x": "RSA"}',
             '[\n  {\n    "target": "x.fr:443",\n    "score": 60, "config": {"cert_key": "RSA"}}]', '{\n "score": [\n  1,\n  2\n ],\n "grade": ["F", "F"], "findings": {"added": [{"rule": "RSA"}]}}',
             '{"$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",\n "bomFormat" : "CycloneDX", "x": "RSA"}', '{"target": "RSA", "alg": "RS256"}', '{"a": {"b": "RSA"}, "bomFormat": "CycloneDX"}']
    want = []
    for i, text in enumerate(texts):
        (tmp_path / f"{i}.json").write_text(text, encoding="utf-8")
        want.append(len(S.scan_file(str(tmp_path / f"{i}.json"), str(tmp_path))))
    assert node("console.log(JSON.stringify(d.map((t) => E.scanText(t, 'x.json').length)))", texts) == want == [0, 0, 0, 0, 0, 1, 1]
