"""The names of the cryptographic libraries (bench/api.py): the list stays consistent, the scanner still knows them, and the page answers like the tool."""
import json
import os
import shutil
import subprocess

import pytest

from bench import api
from pqc import scanner as S
from pqc.rules import FAMILY, RULES

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NODE = shutil.which("node")
FAMILIES = {FAMILY.get(r.id, r.id) for r in RULES}


@pytest.mark.parametrize("which, total", [("names", 2500), ("names2", 1400), ("names3", 650), ("names4", 230)])
def test_the_lists_are_consistent(which, total):
    libs = api.names(which)
    assert set(libs) == set(api.LISTS[which]) and not set(libs) & {lib for w in api.LISTS if w != which for lib in api.LISTS[w]}
    for lib, x in libs.items():
        repo, release, _, ext, _ = api.LISTS[which][lib]
        assert (x["repo"], x["release"], x["ext"]) == (repo, release, ext) and x["names"], lib
        for fam, entries in x["names"].items():
            assert fam in FAMILIES and entries == sorted(set(entries)), (lib, fam)
            for entry in entries:
                kind, name = entry.split(" ", 1)
                assert name and kind in ("call", "const", "class", "expr", "py", *api.MEMBER) and (kind == "py") == (ext == ".py"), entry
    assert sum(len(v) for x in libs.values() for v in x["names"].values()) > total


def test_floor():
    floor = json.load(open(os.path.join(api.HERE, "floor.json"), encoding="utf-8"))
    m = {lib: x for which in api.LISTS for lib, x in api.measure(which).items()}
    assert set(floor) == set(m)
    low = {lib: missed[:5] for lib, (n, missed) in m.items() if (n - len(missed)) / n < floor[lib]}
    assert not low, low


def test_the_command_prints_the_lists(capsys):
    api.main(["--check"])
    out = capsys.readouterr().out
    assert [out.count(x) for x in ("First list", "Second list", "Third list", "Fourth list", "ALL")] == [1, 1, 1, 1, 4] and "OpenSSL" in out and "Azure Key Vault" in out


def test_a_name_is_read_in_a_line_of_code():
    assert api.found("EC_KEY_new", "call", ".c") == {"asym"} and api.found("EC_KEY_new", "const", ".c") == {"asym"}
    assert api.found("DHPublicKey", "class", ".java") == {"asym"} and api.found("Widget", "class", ".cs") == set()
    assert api.found("from Crypto.PublicKey import ECC|ECC.construct", "py", ".py") == {"asym"}
    assert api.found("strlen", "call", ".c") == set()


@pytest.mark.skipif(NODE is None, reason="node not installed")
def test_the_page_knows_the_same_names():
    lines = {}
    for x in [x for which in api.LISTS for x in api.names(which).values()]:
        if x["ext"] != ".py":                    # Python goes through its syntax tree in the tool only
            for entry in (e for v in x["names"].values() for e in v):
                kind, name = entry.split(" ", 1)
                lines.setdefault(x["ext"], []).append(api.line_of(name, kind, x["ext"]))
    script = ("global.self = global; const [r, i, e] = process.argv.slice(1); require(r); global.PQCIgnore = require(i); const E = require(e);"
              "const d = JSON.parse(require('fs').readFileSync(0, 'utf8')); const o = {};"
              "for (const [ext, ls] of Object.entries(d)) o[ext] = E.scanText(ls.join('\\n'), 'a' + ext).map((x) => [x.rule, x.line]); console.log(JSON.stringify(o));")
    got = json.loads(subprocess.run([NODE, "-e", script] + [os.path.join(ROOT, "docs", f"scan-{n}.js") for n in ("rules", "ignore", "engine")],
                                    input=json.dumps(lines), capture_output=True, text=True, check=True).stdout)
    for ext, ls in lines.items():
        want = [list(h) for h in S.settle(S.regex_hits(ls, ext), ls)[0]]
        assert got[ext] == want, (ext, [ls[h[1] - 1] for h in want if h not in got[ext]][:4], [ls[h[1] - 1] for h in got[ext] if h not in want][:4])
