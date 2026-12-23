"""pqc-ignore.txt, the names a project asks not to count: format, what is masked and what is not, reports, comparisons."""
import json
import os
import re
import shutil
import subprocess

import pytest

from pqc import cbom, diff, hook, ignore as I, sarif, scanner as S
from pqc.i18n import set_lang
from pqc.pr_comment import render

LIST = """\ufeff# names that are not cryptography here

dsa: dynamic shared memory areas, not the signature
sha1 in bin/: commit ids: Git's
* in docs/
MD5sum # checksums
*: everything
rsa (the company)
sha1 in : no
"""

# word: {code: the code as the scanner reads it}
MASKED = {
    "dsa": {"dsa_free(area)": "____free(area)", "ParallelQueryDSA": "ParallelQuery___", "PARALLEL_QUERY_DSA": "PARALLEL_QUERY____", "DSAArea": "___Area", "XMLDsa": "XML___", "x.dsa": "x.___"},
    "sha1": {"git_sha1": "git_____", "oldSha1 = sha1": "old____ = ____", "$SHA1:refs": "$____:refs"},
    "SHA1": {"sha1": "____"},
    "des": {"Encryption.DES": "Encryption.___", "des->x": "___->x"},
    "md5sum": {"md5sum -c": "______ -c"},
    "sha-1": {"SHA-1": "_____"},
    "hmac-sha1": {"HMAC-SHA1": "_________"},
}
# word: code where it stays, a piece of another word or a name that is cryptography whatever the project
KEPT = {
    "dsa": ["ecdsa ECDSA mldsa", "EdDSA eddsa ed_dsa", "ML-DSA-65 ml_dsa SLH_DSA hashMLDSA", "DSAs dsa2", "dsa_private_key", "dsaPublicKey", "PGP_PUB_DSA_SIGN", "DSA_verify", "dsa.generate_private_key", "ssh-dsa", "SHA1WithDSA", "édsa dsaé"],
    "rsa": ["RSA_generate_key_ex", "id_rsa", "ssh-rsa", "RSA-SHA1", "ECDHE-RSA-AES128-GCM-SHA256", "TLS_RSA_WITH_AES_128_CBC_SHA", "rsa2048"],
    "sha1": ["HMAC-SHA1", "hmac_sha1", "SHA1WithRSA", "sha1sum", "diffie-hellman-group14-sha1", "PBKDF2WithHmacSHA1", "SHA-1"],
    "md5": ["CRAM-MD5", "HmacMD5", "md5WithRSAEncryption", "md5sum"],
    "des": ["3DES", "tripleDES", "des_ede3", "DES3", "TLS_RSA_WITH_DES_CBC_SHA", "DES-CBC3-SHA", "des-cbc", "DES/ECB"],
    "sha": ["SHA-1", "sha1"], "aes": ["AES-128", "aes_128_gcm"], "dh": ["EC-DH", "dh_params"],
}
PATHS = {"bin/": (["bin/a.sh", "bin/x/b.sh"], ["bin2/a.sh", "src/bin/a.sh", "binary"]), "bin/split.sh": (["bin/split.sh"], ["bin/split.sh2", "x/bin/split.sh"]),
         "docs/*.yaml": (["docs/a.yaml"], ["docs/b/a.yaml", "docs/a.yml"]), "**/generated/": (["generated/a.c", "a/b/generated/c.c"], ["a/regenerated/c.c"]),
         "packages/*/docs": (["packages/a/docs/x.js"], ["packages/a/b/docs/x.js"]), "docs/**": (["docs/a/b.c"], ["doc/a.c"]), "./src": (["src/a.c"], ["a/src/a.c"]),
         "\\src\\lib\\": (["src/lib/a.c"], ["src/a.c"]), "a b/c+d.c": (["a b/c+d.c"], ["a b/ccd.c"])}


def test_format():
    entries, wrong = I.parse(LIST)
    assert [(e.label, e.reason) for e in entries] == [("dsa", "dynamic shared memory areas, not the signature"), ("sha1 in bin/", "commit ids: Git's"), ("* in docs/", ""), ("MD5sum", "checksums")]
    assert wrong == [(7, "*: everything"), (8, "rsa (the company)"), (9, "sha1 in : no")]          # "*" alone would ignore the whole project


def test_control_characters_are_dropped():
    entries, wrong = I.parse("dsa\x1b[2J: \x1b]0;x\x07why\n\x1b[31mnot understood\x00 x\n")
    assert entries == [] and wrong == [(1, "dsa[2J: ]0;xwhy"), (2, "[31mnot understood x")]


def test_what_a_word_masks():
    for word, cases in MASKED.items():
        for code, want in cases.items():
            assert I.entry(word).mask(code) == want, (word, code)
    for word, lines in KEPT.items():
        for code in lines:
            assert I.entry(word).mask(code) == code, (word, code)
    assert I.entry("*", "docs/").mask("anything") == ""


def test_paths():
    for where, (yes, no) in PATHS.items():
        rx = I.entry("x", where).path_rx
        assert all(rx.fullmatch(p) for p in yes) and not any(rx.fullmatch(p) for p in no), where


def test_where_the_list_is_read(tmp_path):
    """In the scanned folder, or above it up to the root of the Git repository, never further."""
    src = tmp_path / "repo" / "src" / "lib"
    src.mkdir(parents=True)
    (tmp_path / I.NAME).write_text("md5: outside the repository\n")
    assert I.find(str(src)) == (None, "")                              # no repository: only the scanned folder counts
    (tmp_path / "repo" / ".git").write_text("gitdir: elsewhere\n")      # a worktree, as in the GitHub Action
    assert I.find(str(src)) == (None, "")
    (tmp_path / "repo" / I.NAME).write_text("dsa in src/lib/: memory\nsha1 in lib/: ids\n")
    path, base = I.find(str(src))
    assert path == str(tmp_path / "repo" / I.NAME) and base == "src/lib"
    ig = I.load(str(src))
    assert [e.word for e in ig.at("a.c")] == ["dsa"]                    # paths start from the folder of the list
    (src / I.NAME).write_text("rsa: x\n")
    assert I.find(str(src)) == (str(src / I.NAME), "")


@pytest.fixture
def project(tmp_path):
    files = {I.NAME: "dsa: shared memory | [x](http://e.vil) @someone <b>\nsha1 in bin/: commit ids\n* in docs/: examples\nnever in a`[y](//e.vil)`|@someone/: no such word\nnot understood `x`\n",
             "area.c": "  dsa_free(area, p);\n  RSA_generate_key_ex(r, 2048, e, NULL); dsa_free(a);\n  k = EdDSA_sign(k);\n  h = SHA1(x);\n  MD5_Init(&c); // pqc: ignore cache key\n",
             "bin/release.sh": "echo \"$SHA1\"\n", "docs/api.yaml": "algorithm: md5\ncurve: secp256r1\n",
             "tool.py": "import hashlib\nfrom hashlib import md5 as h\ndsa = 3\nh(b'x')\nhashlib.new('sha1')\n",
             "keys.py": "from cryptography.hazmat.primitives.asymmetric import dsa\n\ndef key(dsa_size):\n    return dsa.generate_private_key(2048)\n"}
    for name, text in files.items():
        p = tmp_path / "p" / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return str(tmp_path / "p")


def report(root, out, **kw):
    S.run(root, str(out), **kw)
    return json.load(open(f"{out}.json", encoding="utf-8")), open(f"{out}.md", encoding="utf-8").read()


def test_reports_show_what_is_ignored(project, tmp_path):
    rep, md = report(project, tmp_path / "r", cbom=True, sarif=True)
    everything, _ = report(project, tmp_path / "all", ignore=False)
    where = lambda f: (f["file"], f["line"], f["rule"])
    ig = rep["ignored"]
    assert [(e["word"], e["where"], e["findings"]) for e in ig["entries"]] == [("dsa", "", 3), ("sha1", "bin/", 1), ("*", "docs/", 2), ("never", "a`[y](//e.vil)`|@someone/", 0)]
    assert ig["file"] == I.NAME and ig["lines"] == 1 and ig["wrong"] == [[5, "not understood `x`"]]
    assert sorted((*where(f), f["ignored_by"]) for f in ig["findings"]) == [("area.c", 1, "DSA", "dsa"), ("area.c", 5, "MD5", I.MARK), ("bin/release.sh", 1, "SHA1", "sha1 in bin/"),
                                                                          ("docs/api.yaml", 1, "MD5", "* in docs/"), ("docs/api.yaml", 2, "ECDSA", "* in docs/"), ("keys.py", 3, "DSA", "dsa"), ("tool.py", 3, "DSA", "dsa")]
    # the generated DSA key stays, and nothing is lost: what is left plus what is ignored is what the scan finds without any list
    assert ("keys.py", 4, "DSA") in map(where, rep["findings"]) and ("area.c", 2, "RSA") in map(where, rep["findings"]) and ("area.c", 3, "ECDSA") in map(where, rep["findings"])
    assert sorted(map(where, rep["findings"] + ig["findings"])) == sorted(map(where, everything["findings"]))
    assert everything["ignored"] == {} and rep["score"] == S.readiness_score(rep["findings"]) > everything["score"]
    assert "| `dsa` | 3 | shared memory \\| \\[x\\](http://e.vil) \\@someone \\<b\\> |" in md and "| lines marked `pqc: ignore` | 1 | on each line |" in md
    assert "| `never in a'[y](//e.vil)'\\|@someone/` | 0 | no such word |" in md
    assert "`pqc-ignore.txt`, line 5 not understood: `not understood 'x'`" in md
    bom = json.load(open(tmp_path / "r.cdx.json", encoding="utf-8"))
    assert {"name": "pqc-readiness:ignored", "value": "sha1 in bin/ (1): commit ids"} in bom["metadata"]["properties"]
    assert not any("docs/" in o["location"] for c in bom["components"] for o in c["evidence"]["occurrences"])
    assert len(sarif.to_sarif(project, rep["findings"])["runs"][0]["results"]) == len(rep["findings"])


def test_a_project_without_a_list_is_unchanged(tmp_path):
    (tmp_path / "a.c").write_text("RSA_new();\n")
    rep, md = report(str(tmp_path), tmp_path / "r")
    assert rep["ignored"] == {} and "Ignored" not in md
    assert cbom.build("x", rep["findings"], 80, "B")["metadata"]["properties"] == cbom.build("x", rep["findings"], 80, "B", ignored={})["metadata"]["properties"]


def test_an_entry_never_adds_a_finding():
    """`git_sha1` is a commit id: masking "git" must not turn what is left into a SHA-1 use."""
    from pqc.rules import matching
    for word, code in (("git", "x = git_sha1(y)"), ("commit", "commit-sha1"), ("statement", "dsa_statement")):
        assert matching(code) == [] and I.judge(code, matching, [I.entry(word)]) == []
    lines = ["const e = createECDH('prime256v1');"]
    assert S.settle(S.regex_hits(lines, ".js", [I.entry("ecdh")]), lines) == ([("ECDSA", 1)], [])    # the curve is still there: the line stays, once


def test_an_earlier_report_in_the_folder_is_not_code(tmp_path, monkeypatch):
    """`pqc scan .` twice: the second run used to count the RSA of the first run's own report."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "a.c").write_text("RSA_new();\nMD5_Init(&c);\n")
    first, _ = report(".", tmp_path / "pqc_report", cbom=True, sarif=True)
    second, _ = report(".", tmp_path / "pqc_report", cbom=True, sarif=True)
    assert [first[k] for k in ("score", "findings")] == [second[k] for k in ("score", "findings")] and len(second["findings"]) == 2
    diff.main(["pqc_report.json", "pqc_report.json", "--json", "pqc_diff.json"])
    (tmp_path / "tls.json").write_text(json.dumps([{"target": "x.fr:443", "score": 60, "grade": "C", "pq_probe": {}, "config": {"cert_key": "RSA"}}], indent=2))
    (tmp_path / "sbom.json").write_text('{"$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json", "bomFormat": "CycloneDX", "components": [{"name": "RSA"}]}')
    (tmp_path / "conf.json").write_text('{"target": "RSA", "alg": "RS256"}')
    assert sorted({f["file"] for f in report(".", tmp_path / "pqc_report")[0]["findings"]}) == ["a.c", "conf.json"]


def test_command_line(project, tmp_path, capsys):
    try:
        S.main([project, "--out", str(tmp_path / "r"), "--lang", "fr"])
        out = capsys.readouterr().out
        assert "Non comptés, à la demande du projet : dsa (3), sha1 in bin/ (1), * in docs/ (2), never in a`[y](//e.vil)`|@someone/ (0), lignes marquées pqc: ignore (1)" in out and "ligne 5 non comprise" in out
        S.main([project, "--out", str(tmp_path / "r"), "--no-ignore", "--lang", "en"])
        assert "at the project's request" not in capsys.readouterr().out
    finally:
        set_lang("en")


def test_comparison_does_not_call_it_fixed(project, tmp_path):
    listed, _ = report(project, tmp_path / "listed")
    os.rename(os.path.join(project, I.NAME), tmp_path / "away")
    plain, _ = report(project, tmp_path / "plain")
    d = diff.compare(plain, listed)["findings"]
    assert d["added"] == d["removed"] == [] and len(d["ignored"]) == 6 and d["restored"] == []         # the marked line was already ignored
    assert d["score_counting"] == plain["score"] < listed["score"]
    text = diff.to_markdown(diff.compare(plain, listed))
    assert "6 newly ignored**, which is not a fix: `dsa` (3), `* in docs/` (2), `sha1 in bin/` (1). With them, the score would be " + str(plain["score"]) in text
    page = diff.to_html(diff.compare(plain, listed), plain, listed)
    assert '"ignored": {"n": 6, "restored": 0, "score": ' + str(plain["score"]) in page and "@someone \\u003cb>" in page
    back = diff.compare(listed, plain)["findings"]
    assert back["added"] == back["removed"] == [] and len(back["restored"]) == 6 and "score_counting" not in back
    assert diff.failures(diff.compare(listed, plain), "any") == []          # taking a word off the list adds no cryptography
    old = {k: v for k, v in plain.items() if k != "ignored"}                 # a report made before the list existed
    assert len(diff.compare(old, listed)["findings"]["removed"]) == 6


def test_a_really_fixed_line_is_still_fixed(project, tmp_path):
    before, _ = report(project, tmp_path / "b")
    path = os.path.join(project, "tool.py")
    open(path, "w").write("import hashlib\nh = hashlib.sha256(b'x')\n")
    d = diff.compare(before, report(project, tmp_path / "a")[0])["findings"]
    assert sorted(f["rule"] for f in d["removed"]) == ["MD5", "SHA1"] and [f["rule"] for f in d["restored"]] == ["DSA"] and not d["ignored"]


def test_pull_request_comment(project, tmp_path):
    """The reasons come from the pull request: no link, no mention, no HTML in the comment."""
    listed, _ = report(project, tmp_path / "listed")
    os.rename(os.path.join(project, I.NAME), tmp_path / "away")
    plain, _ = report(project, tmp_path / "plain")
    md = render(listed, base=plain)
    assert "`dsa` (3, `shared memory | [x](http://e.vil) @someone <b>`)" in md and "line 5 not understood: `not understood 'x'`" in md
    assert "**6 newly ignored**, which is not a fix" in md and "With them, the score would be" in md
    assert "▲" not in md and "▼" not in render(plain, base=listed)           # a score that only moves because of the list is not a change
    outside = re.sub(r"`[^`\n]*`", "", md)
    assert "@someone" not in outside and "e.vil" not in outside and "<b>" not in outside
    assert "Not counted" not in render(plain)[:400] or "lines marked" in render(plain)


@pytest.mark.skipif(not shutil.which("git"), reason="git not installed")
def test_commit_hook(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    git = lambda *a: subprocess.run(["git", *a], check=True, capture_output=True)
    git("init", "-q")
    (tmp_path / "area.c").write_text("dsa_free(area);\n"); git("add", ".")
    assert hook.main(["area.c"]) == 1 and "pqc-ignore.txt" in capsys.readouterr().out
    (tmp_path / I.NAME).write_text("dsa: shared memory\n")
    assert hook.main(["area.c"]) == 0
    (tmp_path / "key.c").write_text("DSA_generate_key(dsa);\n"); git("add", ".")
    assert hook.main(["key.c"]) == 1
