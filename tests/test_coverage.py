"""The share of a project's code that was read (pqc/coverage.py): what counts, what the reports say of the rest, and the same answers in the page."""
import csv
import json
import os
import random
import shutil
import subprocess

import pytest

from pqc import cbom, coverage as C, dashboard, diff, hook, pr_comment, scanner as S
from pqc.i18n import set_lang

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOCS = os.path.join(ROOT, "docs")
NODE = shutil.which("node")
needs_node = pytest.mark.skipif(NODE is None, reason="node not installed")
LOAD = ("global.self = global; const D = process.argv[1] + '/scan-'; require(D + 'rules.js'); global.PQCIgnore = require(D + 'ignore.js'); const E = global.PQCScan = require(D + 'engine.js');"
        "global.PQCDeps = require(D + 'deps.js'); global.PQCCerts = require(D + 'certs.js'); const P = require(D + 'project.js'), fs = require('fs'), d = JSON.parse(fs.readFileSync(0, 'utf8'));")
# What docs/scan-project-ui.js does with a folder, reading the disk instead of the File API
PAGE = """
const walk = (dir, pre = '') => fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => e.isDirectory() ? (e.name === '.git' ? [] : walk(dir + '/' + e.name, pre + e.name + '/')) : fs.existsSync(dir + '/' + e.name) && fs.statSync(dir + '/' + e.name).isFile() ? [{ rel: pre + e.name, size: fs.statSync(dir + '/' + e.name).size }] : []);
const bytes = (b) => b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength);
function page(root, tests, scan) {
  const items = walk(root), load = (rel) => P.decode(bytes(fs.readFileSync(root + '/' + rel)));
  const known = P.folders(items.filter((x) => x.rel === '.gitignore' || x.rel.endsWith('/.gitignore')).map((x) => ({ rel: x.rel, text: load(x.rel) })));
  for (const x of items) if (x.size && P.nameless(x.rel, tests, known)) { const k = P.scriptKind(P.decode(bytes(fs.readFileSync(root + '/' + x.rel).subarray(0, P.HEAD)))); if (k) known.kinds.set(x.rel, k); }
  const kept = items.filter((x) => P.keep(x.rel, tests, known)), left = P.leftOut(items.map((x) => x.rel), tests, known), { unread, weight } = P.unreadFiles(items, tests, known);
  if (scan) return P.report('p', kept.map((x) => P.read({ rel: x.rel, size: x.size, kind: P.kindOf(x.rel, known), text: load(x.rel) })), 'en', [], [], { unread, weight }, left);
  const code = kept.reduce((n, x) => n + P.readWeight(x.size, P.kindOf(x.rel, known), load(x.rel)), 0);
  return { files: kept.map((x) => x.rel).sort(), unread, left, code, weight, ...P.share(code, weight, left) };
}
"""


def node(body, data):
    return json.loads(subprocess.run([NODE, "-e", LOAD + PAGE + body, DOCS], input=json.dumps(data), capture_output=True, text=True, check=True).stdout)


def tool(root, tests=False):
    """The same, from the tool."""
    files, code = [], 0
    for p in S.iter_files(root, tests):
        files.append(os.path.relpath(p, root).replace(os.sep, "/"))
        code += S._read(p, root, S.Ignore())[2]
    (unread, weight), left = S.unread_files(root, tests), S.left_out(root, tests)
    part, partial = C.share(code, weight, left)
    return {"files": sorted(files), "unread": unread, "left": left, "code": code, "weight": weight, "read_share": part, "partial": partial}


def make(root, files):
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(text) if isinstance(text, bytes) else p.write_text(text, encoding="utf-8")
    return str(root)


# ---------------------------------------------------------------- languages
def test_a_language_is_read_or_named_not_both():
    assert not set(C.UNREAD) & (S.EXTENSIONS | set(S.ALIASES)) and all(e == e.lower() and e.startswith(".") for e in C.UNREAD)
    assert C.MOSTLY_TEXT <= set(C.UNREAD.values())
    assert all(k in S.EXTENSIONS or k in C.UNREAD for k in C.RUNS.values()) and set(S.ALIASES.values()) <= S.EXTENSIONS
    # extensions that several languages share, or that nearly every project has for its build, are not named
    assert not {".v", ".d", ".m", ".bat", ".cmd", ".y", ".l", ".mk", ".cmake", ".md", ".css", ".xml", ".txt"} & set(C.UNREAD)


SCRIPTS = {
    "#!/bin/sh": ".sh", "#!/bin/bash -e": ".sh", "#! /bin/dash": ".sh", "#!/usr/bin/env zsh": ".zsh", "#!/usr/bin/env python3": ".py", "#!/usr/bin/python3.12 -u": ".py",
    "#!/usr/bin/env -S python3 -u": ".py", "#!/usr/bin/env -S uv run --script": ".py", "#!/usr/bin/env node": ".js", "#!/usr/bin/env -S deno run -A": ".ts", "#!/usr/bin/ruby2.7": ".rb",
    "#!/usr/bin/env php": ".php", "#!/usr/bin/pwsh": ".ps1", "#!/usr/bin/with-contenv bashio": ".sh", "#!/sbin/openrc-run": ".sh", "#!/usr/bin/env FOO=1 bash": ".sh",
    "#!/usr/bin/perl -w": ".pl", "#!/usr/bin/tclsh8.6": ".tcl", "#!/usr/bin/env Rscript": ".r", "#!/usr/bin/awk -f": ".awk", "#!/usr/bin/env lua5.4": ".lua",
    # gitk, automake: a shell that hands the file over to another program
    '#!/bin/sh\n# Tcl ignores the next line -*- tcl -*- \\\nexec wish "$0" -- "$@"\n': ".tcl", "#!/bin/sh\n#! -*-perl-*-\neval 'exec perl -x -wS $0 ${1+\"$@\"}'\n  if 0;\n": ".pl",
    "#!/bin/sh\n'''exec' /opt/python3 \"$0\" \"$@\"\n' '''\n": ".py", '#!/bin/sh\n"exec" "python3" "$0" "$@"\n': ".py",
    # …and those that only start one, or start themselves again
    '#!/bin/sh\nexec python3 "$(dirname "$0")/main.py" "$@"\n': ".sh", '#!/bin/sh\nexec sudo "$0" "$@"\n': ".sh", '#!/bin/bash\nexec bash "$0" --again\n': ".sh",
    "#!/usr/bin/make -f": "", "#!/usr/bin/env r2": "", "#!@PERL@": "", "#!": "", "MIT License\n": "", "": "", "\n#!/bin/sh\n": "", "# !/bin/sh": "",
}


def test_scripts_without_an_extension(tmp_path):
    assert {k: C.script_kind(k) for k in SCRIPTS} == SCRIPTS
    if NODE:
        assert node("console.log(JSON.stringify(d.map(P.scriptKind)))", list(SCRIPTS)) == list(SCRIPTS.values())


def test_a_script_without_an_extension_is_read(tmp_path):
    """easy-rsa is one script without an extension that creates RSA keys: it got 100/100 (A), and the report did not say that the script had not been read."""
    root = make(tmp_path / "p", {
        "easyrsa3/easyrsa": "#!/bin/sh\n# makes an RSA key\nopenssl genpkey -algorithm RSA -out key.pem\n", "bin/sign": "#!/usr/bin/env python3\n'''RSA'''\nimport hashlib\nhashlib.md5(b'x')\n",
        "bin/hash.cgi": "#!/usr/bin/ruby\nputs Digest::MD5.hexdigest(x)\n", "bin/old": "#!/usr/bin/perl\nuse Digest::MD5;\n", "bin/old.cgi": "#!/usr/bin/perl\nuse Digest::MD5;\n",
        "LICENSE": "RSA Data Security, Inc. MD5 Message-Digest Algorithm\n", "Makefile": "all:\n\topenssl genrsa 2048\n", "tests/run": "#!/bin/sh\nopenssl genrsa 2048\n",
        "bin/empty": "", "bin/tool": b"\x7fELF\x02\x01" + b"\x00" * 90, "vendor/x/run": "#!/bin/sh\nopenssl genrsa 2048\n"})
    n, found = S.scan(root)
    assert n == 3 and [(f["file"].replace(os.sep, "/"), f["line"], f["rule"]) for f in found] == [("easyrsa3/easyrsa", 3, "RSA"), ("bin/hash.cgi", 2, "MD5"), ("bin/sign", 4, "MD5")]
    assert S.unread_code(root) == {"Perl": 2}
    if NODE:
        rep = node("console.log(JSON.stringify(page(d, false, true)))", root)
        assert rep["files_scanned"] == 3 and rep["unread"] == {"Perl": 2} and sorted((f["file"], f["line"], f["rule"]) for f in rep["findings"]) == [("bin/hash.cgi", 2, "MD5"), ("bin/sign", 4, "MD5"), ("easyrsa3/easyrsa", 3, "RSA")]
    # the pre-commit hook reads them too
    where = os.getcwd()
    try:
        os.chdir(root)
        assert [x[:2] for x in hook.check(["easyrsa3/easyrsa", "bin/old", "LICENSE", "Makefile"], whole=True)[0]] == [("easyrsa3/easyrsa", 3)]
    finally:
        os.chdir(where)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no named pipe here")
def test_a_pipe_or_a_broken_link_does_not_block_the_scan(tmp_path):
    make(tmp_path / "p", {"a.py": "x = 1\n"})
    os.mkfifo(tmp_path / "p" / "pipe")
    os.symlink("nowhere", tmp_path / "p" / "run")
    os.symlink("nowhere.ex", tmp_path / "p" / "b.ex")
    assert S.scan(str(tmp_path / "p")) == (1, []) and S.unread_files(str(tmp_path / "p")) == ({"Elixir": 1}, 1)


def test_other_names_of_the_same_languages(tmp_path):
    root = make(tmp_path / "p", {"lib/tasks/keys.rake": "key = OpenSSL::PKey::RSA.new(2048)\n", "app/View.phtml": "<?= md5($email) ?>\n", "src/node.ino": "MD5_Init(&ctx);\n", "src/hash.ipp": "MD5_Init(&ctx);\n",
                                 "Pod.podspec": "s.source = { :sha1 => 'b71cfce9f48d944ede5bbdf2262915ec1e5d335f' }\n", "bin/x.ksh": "openssl genrsa 2048\n"})
    n, found = S.scan(root)
    assert n == 6 and len({f["file"] for f in found}) == 6 and S.unread_code(root) == {}


def test_debhelper_is_not_diffie_hellman(tmp_path):
    make(tmp_path / "p", {"build.sh": 'DH_MISSING="--fail-missing" \\\nexport DH_VERBOSE=1\nDH_generate_key(dh);\nDH_COMPUTE=1\n'})
    assert [f["line"] for f in S.scan(str(tmp_path / "p"))[1]] == [3, 4]


# ---------------------------------------------------------------- the share
def test_what_files_count_for(tmp_path):
    w, long = C.read_weight, "x = 1;" * 40
    assert w(500, ".py", "") == 500 and w(500, ".json", "") == 0 and w(300_000, ".c", "") == C.CAP and w(C.MAX_BYTES + 1, ".c", "") == 0 and w(C.MAX_BYTES, ".c", "") == C.CAP
    assert w(len(long), ".js", long) == 0 and w(len(long), ".py", long) == len(long) and w(6 * 40, ".js", "x = 1;\n" * 40) == 240       # minified code
    page = "<html><body>RSA and MD5\n<script>abc</script><SCRIPT src='x'>de</SCRIPT></body> <script>never closed"
    assert w(len(page), ".html", page) == 5 and w(9, ".html", "<p>text</p>") == 0 and w(9, ".html", "<script src") == 0
    u = C.unread_weight
    assert u(500, "Elixir") == 500 and u(500, "ERB") == 125 and u(10 ** 9, "SQL") == C.CAP // 4 and u(10 ** 9, "Elixir") == C.CAP and u(3, "SQL") == u(0, "Elixir") == 1
    assert C.share(10, 0, {}) == (1.0, False) and C.share(1, 1, {}) == (0.5, False) and C.share(4999, 5001, {}) == (0.499, True) and C.share(0, 7, {}) == (0.0, True) and C.share(10 ** 6, 1, {}) == (0.999, False)
    # nothing to weigh: no code at all, or none but in what was left out
    assert C.share(0, 0, {}) == (None, False) == C.share(0, 0, {"translations": 3}) and all(C.share(0, 0, {k: 1}) == (None, True) for k in ("tests", "vendored", "folders", "packages"))
    texts = {0.0: ("less than 1%", "moins de 1\u00a0%"), 0.009: ("less than 1%", "moins de 1\u00a0%"), 0.01: ("1%", "1\u00a0%"), 0.167: ("16%", "16\u00a0%"), 0.499: ("49%", "49\u00a0%"), 0.29: ("29%", "29\u00a0%"),
             0.999: ("99%", "99\u00a0%"), 1.0: ("100%", "100\u00a0%")}
    assert {k: tuple(C.share_text(k, l) for l in ("en", "fr")) for k in texts} == texts


PHOENIX = {"lib/bank/hash.ex": "digest = :crypto.hash(:md5, data)\n" * 100, "lib/bank/keys.ex": "defmodule Keys do\n" * 60, "jobs/project.clj": "(defproject x)\n", "config/app.yaml": "name: bank\n",
           "assets/main.ts": "export const main = () => start();\n", "assets/data.json": '{"a": 1}\n' * 5000, "test/hash_test.exs": "ExUnit.start()\n"}


@pytest.mark.parametrize("lang", ["en", "fr"])
def test_a_small_part_read_is_said_everywhere(tmp_path, capsys, lang):
    root = make(tmp_path / "bank", PHOENIX)
    set_lang(lang)
    try:
        S.run(root, str(tmp_path / "r"), cbom=True)
        said, md = capsys.readouterr().out, open(tmp_path / "r.md", encoding="utf-8").read()
        rep = json.load(open(tmp_path / "r.json", encoding="utf-8"))
        assert rep["score"] == 100 and rep["grade"] == "A" and rep["partial"] is True and 0 < rep["read_share"] < 0.02 and rep["unread"] == {"Elixir": 2, "Clojure": 1}
        score, first, rest = (("PQC score at most 100/100 (grade A)", "Partial result: 1% of the code was read.", "The rules do not cover these languages (files): Elixir (2), Clojure (1). The score says nothing about them: what was not read can only lower it.")
                              if lang == "en" else ("score PQC au mieux 100/100 (note A)", "Résultat partiel : 1\u00a0% du code a été lu.", "Les règles ne couvrent pas ces langages (fichiers) : Elixir (2), Clojure (1). "
                                                    "Le score ne dit rien d'eux : ce qui n'a pas été lu ne peut que le faire baisser."))
        assert score in said and f"{first} {rest}" in said and "⚠" not in said                                 # a console of Windows may not know the sign
        assert f"**{'at most' if lang == 'en' else 'au mieux'} 100/100 (" in md and f"> ⚠️ **{first}** {rest}\n" in md
        bom = json.load(open(tmp_path / "r.cdx.json", encoding="utf-8"))
        assert bom["compositions"] == [{"aggregate": "incomplete", "assemblies": ["target"]}] and {"name": "pqc-readiness:read-share", "value": str(rep["read_share"])} in bom["metadata"]["properties"]
        page = dashboard.build(rep)
        assert '"partial": true' in page and ("Résultat partiel" in page and "au mieux" in page)
        c = pr_comment.render(rep)                                                                             # in English, whatever the language of the reports
        assert "**at most 100/100 (grade A)**" in c and "⚠️ **Partial result: 1% of the code was read.** The rules do not cover" in c and "🎉" not in c and "in what was read" in c
        if NODE:
            got = subprocess.run([NODE, "-e", LOAD + "process.stdout.write(P.markdown(d.r, d.l, d.t))", DOCS], input=json.dumps({"r": dict(rep, target="bank"), "l": lang, "t": S.date.today().isoformat()}), capture_output=True, text=True, check=True).stdout
            assert got == md
    finally:
        set_lang("en")


def test_the_incomplete_inventory_follows_the_standard(tmp_path):
    pytest.importorskip("cyclonedx")
    from cyclonedx.schema import SchemaVersion
    from cyclonedx.validation.json import JsonStrictValidator
    S.run(make(tmp_path / "bank", {**PHOENIX, "a.py": "import hashlib\nhashlib.md5(b'x')\n"}), str(tmp_path / "r"), cbom=True)
    assert JsonStrictValidator(SchemaVersion.V1_6).validate_str(open(tmp_path / "r.cdx.json", encoding="utf-8").read()) is None


def test_most_of_the_code_read_or_nearly_all(tmp_path):
    note = lambda part, partial=False, unread={"Elixir": 3}, **more: S.read_note(unread, part, partial, **more)
    assert note(0.65) == "> ⚠️ 65% of the code was read. The rules do not cover these languages (files): Elixir (3). The score says nothing about them.\n"
    assert note(0.9) == "> 90% of the code was read. The rules do not cover these languages (files): Elixir (3). The score says nothing about them.\n"
    assert note(0.999).startswith("> 99% of the code was read. ") and note(0.001, True).startswith("> ⚠️ **Partial result: less than 1% of the code was read.** ")
    assert note(1.0, unread={}) == note(None, unread={}) == "" and note(None) == "> ⚠️ The rules do not cover these languages (files): Elixir (3). The score says nothing about them.\n"       # a report of an older version
    assert note(None, True, {}) == "> ⚠️ **Partial result: no source code was read, only data.**\n" and note(None, True, {}, scored=False) == ""
    assert note(0.0, True, scored=False) == "> ⚠️ The rules do not cover these languages (files): Elixir (3).\n"                        # no file read, no score: said already
    many = {f"L{i}": 20 - i for i in range(12)}
    assert S.unread_text(many).endswith("L7 (13)…") and S.unread_text(many).count("(") == 8
    if NODE:
        cases = [{"score": 1, "read_share": p, "partial": q, "unread": u} for p in (None, 0.0, 0.3, 0.65, 0.9, 0.995, 1.0) for q in (False, True) for u in ({}, {"Elixir": 3}, many)]
        cases += [dict(c, score=None) for c in cases]
        for lang in ("en", "fr"):
            set_lang(lang)
            try:
                assert node("console.log(JSON.stringify(d.c.map((r) => P.note(r, d.l))))", {"c": cases, "l": lang}) == [S.read_note(c["unread"], c["read_share"], c["partial"], c["score"] is not None) for c in cases]
            finally:
                set_lang("en")


def test_only_data_was_read(tmp_path, capsys):
    """A package that holds nothing but its build: package.json is read, dist/ is not, and that is no A."""
    root = make(tmp_path / "lib", {"package.json": '{"name": "x"}\n', "dist/x.js": "crypto.createHash('md5');\n"})
    S.run(root, str(tmp_path / "r"))
    rep = json.load(open(tmp_path / "r.json", encoding="utf-8"))
    assert rep["score"] == 100 and rep["read_share"] is None and rep["partial"] is True and "Partial result: no source code was read, only data." in capsys.readouterr().out
    assert "at most 100/100" in pr_comment.render(rep) and "compositions" in cbom.build("x", [], 100, "A", partial=True)
    # data alone: there was no code to read
    S.run(make(tmp_path / "data", {"a.json": "{}\n"}), str(tmp_path / "d"))
    rep = json.load(open(tmp_path / "d.json", encoding="utf-8"))
    assert rep["read_share"] is None and rep["partial"] is False and "at most" not in capsys.readouterr().out


def test_a_database_dump_does_not_hide_the_code(tmp_path):
    root = make(tmp_path / "p", {"app.py": "x = 1\n" * 9000, "dump.sql": "INSERT INTO t VALUES (1);\n" * 200_000})
    t = tool(root)
    assert t["code"] == 54_000 and t["weight"] == 25_000 and not t["partial"]


def test_two_reports_that_do_not_speak_of_the_same_part(tmp_path):
    """A service rewritten in a language that is not read goes from D to A: the comparison says why."""
    code = "import hashlib\nhashlib.md5(b'x')\n"
    for name, files in {"old": {"app.py": code * 9, "ci.yml": "a: 1\n"}, "new": {"app.ex": "x = :crypto.hash(:md5, y)\n" * 30, "ci.yml": "a: 1\n"}}.items():
        S.run(make(tmp_path / name, files), str(tmp_path / f"{name}_r"))
    old, new = (json.load(open(tmp_path / f"{n}_r.json", encoding="utf-8")) for n in ("old", "new"))
    d = diff.compare(old, new)
    assert d["shares"] == (1.0, new["read_share"]) and d["partial"] == (False, True)
    md = diff.to_markdown(d)
    assert "→ at most 100/100 (A)" in md and "⚠️ Share of the code that was read: 100% before, less than 1% after. The score says nothing about the rest." in md
    page = diff.to_html(d, old, new)
    assert '"shares": ["100%", "less than 1%"]' in page and "Part du code" in page
    c = pr_comment.render(new, base=old)
    assert "⚠️ Share of the code that was read: 100% on the base branch, less than 1% here." in c and "▲" not in c                       # no progress to show off
    same = diff.compare(old, old)
    assert same["shares"] is None and "Share of the code" not in diff.to_markdown(same) and "Share of the code" not in pr_comment.render(old, base=old)
    older = {k: v for k, v in old.items() if k not in ("read_share", "partial")}                              # a report made before the share existed
    assert diff.compare(older, new)["shares"] is None and "None" not in diff.to_markdown(diff.compare(older, new)) and "100/100" in pr_comment.render(new, base=older)


@pytest.mark.parametrize("lang, said, left", [
    ("en", "1 file | 1 finding | PQC score", "> Left out: 1 test file (`--include-tests` reads it), 1 file of copied third-party code (`--include-vendored` reads it), 1 translation file, "
           "1 folder set aside by `.gitignore` or by its name (`dist`; `--all-folders` reads it), 1 folder of installed packages, going by its name (`node_modules`; to be scanned on its own if it holds your code)."),
    ("fr", "1 fichier | 1 constat | score PQC", "> Laissés de côté : 1 fichier de test (`--include-tests` le lit), 1 fichier de code tiers recopié (`--include-vendored` le lit), 1 fichier de traduction, "
           "1 dossier écarté par `.gitignore` ou par son nom (`dist` ; `--all-folders` le lit), 1 dossier de paquets installés, d'après son nom (`node_modules` ; à scanner à part s'il contient votre code).")])
def test_one_file_is_singular(tmp_path, capsys, lang, said, left):
    root = make(tmp_path / "p", {"a.js": "md5(x);\n", "tests/a.js": "md5(x);\n", "vendor/a.js": "md5(x);\n", "locales/fr.json": "{}\n", "dist/a.js": "md5(x);\n", "node_modules/a/i.js": "md5(x);\n"})
    set_lang(lang)
    try:
        S.run(root, str(tmp_path / "r"))
        out, md, rep = capsys.readouterr().out, open(tmp_path / "r.md", encoding="utf-8").read(), json.load(open(tmp_path / "r.json", encoding="utf-8"))
        assert said in out and left in md and ("1 file analysed" if lang == "en" else "1 fichier analysé_") in md
        if NODE:
            got = subprocess.run([NODE, "-e", LOAD + "process.stdout.write(P.markdown(d.r, d.l, d.t))", DOCS], input=json.dumps({"r": dict(rep, target="p"), "l": lang, "t": S.date.today().isoformat()}), capture_output=True, text=True, check=True).stdout
            assert got == md
        S.run(make(tmp_path / "none", {"a.js": "x = 1\n", "b.js": "x = 1\n"}), str(tmp_path / "r"))
        assert ("2 files | 0 findings |" if lang == "en" else "2 fichiers | 0 constat |") in capsys.readouterr().out
    finally:
        set_lang("en")


def test_the_published_figures():
    """What the site and the notes say of the 40 projects is what their table holds."""
    rows = [(float(r["read_share"]), float(r["linguist_share"]), r["grade_before"]) for r in csv.DictReader(open(os.path.join(ROOT, "bench", "real_code", "shares.csv"), encoding="utf-8"))]
    small, gaps = [r[2] for r in rows if r[0] < C.PARTIAL], sorted(abs(a - b) for a, b, _ in rows)
    assert len(rows) == 40 and len(small) == 27 and [small.count(g) for g in ("A", "B", "")] == [19, 7, 1]
    assert sum((a < 0.5) == (b < 0.5) for a, b, _ in rows) == 39 and round((gaps[19] + gaps[20]) / 2, 4) == 0.0135 and sum(g > 0.1 for g in gaps) == 4
    read = lambda *p: open(os.path.join(ROOT, *p), encoding="utf-8").read()
    assert "27 were in that case and 26 of them had an A or a B" in read("docs", "index.html") and "39 of the 40 projects are on the right side" in read("docs", "index.html")
    assert "27 étaient dans ce cas et 26 d'entre eux avaient un A ou un B" in read("docs", "fr", "index.html") and "39 des 40 projets sont classés du bon côté" in read("docs", "fr", "index.html")


# ---------------------------------------------------------------- the page
NAMES = ["a.py", "b.js", "c.min.js", "d.ts", "e.d.ts", "run", "go", "LICENSE", "x.cgi", "main.ex", "main.dart", "Main.scala", "Jenkinsfile", "q.sql", "v.erb", "p.html", "p.vue", "n.ipynb", "k.rake", "m.pp", "u.pas", "g.gradle", "c.json", "c.yml", "z.cshtml", "Dockerfile", ".env", ".x", "big.js", "t_test.go", "u.F90", "é.go"]
FOLDERS = ["", "src", "src/dist", "dist", "build", "node_modules", "lib/node_modules", "lib/node_modules/a/node_modules", "vendor/x", "tests", "venv", ".venv", "l10n", "locales/fr", "deep/er/still"]
TEXTS = ["", "x = 1\n", "a" * 400, "line\n" * 300, "#!/bin/sh\necho a\n", "#!/usr/bin/env perl\nprint 1;\n", "#!/usr/bin/env python3\r\nx = 1\r\n", "<p>a</p><script>\r\nlet h = '🔑é';\r\n</script>\n", "é" * 90 + "\n", "\ufeff#!/bin/sh\n", "b\n" * 60_000, "c" * 1_100_000]


@needs_node
def test_the_page_measures_the_same_share(tmp_path):
    rnd, seen = random.Random(26), set()
    for k in range(25):
        files = {f"{rnd.choice(FOLDERS)}/{rnd.choice(NAMES)}".lstrip("/"): rnd.choice(TEXTS[:-2] if rnd.random() < 0.97 else TEXTS[-2:]) for _ in range(rnd.randrange(1, 40))}
        if rnd.random() < 0.4:
            files[".gitignore"] = rnd.choice(["node_modules\n", "dist/\nvenv\n", "node_modules/*\n!lib/node_modules\n", "*.sql\n"])
        root = make(tmp_path / str(k), files)
        for tests in (False, True):
            got, want = node("console.log(JSON.stringify(page(d.r, d.t)))", {"r": root, "t": tests}), tool(root, tests)
            assert got == want, (k, tests)
            seen |= {want["partial"], want["read_share"] is None} | set(want["left"]) | set(want["unread"])
    assert {True, False, "tests", "vendored", "translations", "folders", "packages", "Elixir", "SQL", "ERB", "Razor", "Jupyter", "Perl", "Pascal", "Puppet", "Fortran"} <= seen and not {"Dart", "Scala", "Groovy"} & seen


def test_the_page_shows_what_was_not_read():
    ui = open(os.path.join(DOCS, "scan-project-ui.js"), encoding="utf-8").read()
    assert "PQCProject.note(" in ui and "PQCProject.most(" in ui and ui.count("packages: (x)") == 2 and "known.kinds.set(" in ui
