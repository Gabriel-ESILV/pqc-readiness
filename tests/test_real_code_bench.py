"""The real-code benchmark's data stay consistent (no network: the measure itself runs weekly, see .github/workflows)."""
import json
import os
import re
from collections import Counter

import pytest

from bench import real

FAMILIES = set(real.WIDE) | set(real.OLD_CIPHERS)


def test_projects_are_pinned_and_used_once():
    P = real.projects()
    assert len({p["repo"] for p in P}) == len(P) == 234
    assert Counter(p["round"] for p in P) == {n: 26 for n in range(1, 10)}
    assert all(re.fullmatch(r"[0-9a-f]{40}", p["commit"]) and p["tag"] and p["language"] for p in P)


def test_the_projects_of_round_9_were_drawn():
    """From a list of 104 written before, with the round and the language as the seed: nobody picked them one by one."""
    pool = json.load(open(os.path.join(real.HERE, "pool.json"), encoding="utf-8"))
    listed = [r for x in pool["places"] for r in x["from"]]
    assert len(set(listed)) == len(listed) == 104 and all(len(x["from"]) == 4 * x["take"] for x in pool["places"])
    assert real.drawn() == [(p["language"], p["repo"]) for p in real.projects() if p["round"] == 9]
    # none had been opened before, and there is one place per language as in the first four rounds
    assert not set(listed) & {p["repo"] for p in real.projects() if p["round"] < 9}
    same = lambda n: Counter(re.sub(r".*(?:/Java|Java/).*", "Kotlin/Java", p["language"]).replace("Objective-C/Swift", "Objective-C") for p in real.projects() if p["round"] == n)
    assert same(9) == same(1) == same(2) == same(3) == same(4)


def test_the_broad_pattern_of_round_9_knows_what_the_second_look_brought():
    for x in ("vapidPublicKey", "sub.p256dh", '"crv"', "ecSpec", "crypto.scalarMult(", "named_curve", "curveName", "modp2048", "dhParams"):
        assert real.wide(9)["asym"].search(x), x
    assert real.wide(9)["DES"].search("cipher = DES;") and real.wide(9)["DES"].search("desKey") and real.wide(8) is real.FROM_ROUND_8


def test_the_broad_pattern_knows_the_names_the_first_rounds_missed():
    new = ("DH_new(", "SSL_OP_SINGLE_DH_USE", "EC_KEY *k", "crypto_box_seal(", "nacl.sign.detached(", "MBEDTLS_PK_ECKEY", '"P-256"', "TLS_SRP_SHA_WITH_NULL", "publicEncrypt(", "forge.pki.OAEP")
    for x in new:
        assert real.WIDER["asym"].search(x) and not real.WIDE["asym"].search(x), x
    assert real.WIDER["SHA1"].search("CALG_SHA)") and real.WIDER["AES128"].search("A128GCM")
    for fam, x in (("asym", "new JSEncrypt()"), ("asym", "eccrypto.encrypt("), ("DES", "New-Object System.Security.Cryptography.DESCryptoServiceProvider"), ("SHA1", "SCHANNEL/Hashes/SHA'")):
        assert real.WIDER[fam].search(x) and not real.WIDE[fam].search(x), x
    # the draws of the first four rounds stay what they were
    assert set(real.WIDER) == set(real.WIDE) and real.WIDE["MD5"].pattern == real.WIDER["MD5"].pattern


def test_a_round_about_a_few_algorithms_draws_only_those(tmp_path, monkeypatch):
    p = {"round": 6, "repo": "a/b", "language": "C", "tag": "v1", "commit": "0" * 40}
    monkeypatch.setattr(real, "CACHE", str(tmp_path)); os.makedirs(real.folder(p))
    open(os.path.join(real.folder(p), "a.c"), "w").write("RC4_set_key(&k, 16, d);\nMD5_Init(&c);\nx = arc4random();\nsha1 = 1;\np = \"" + "QmFzZTY0rc4" * 9 + "\";\ncol_md_4 = 2;\n")
    n, found, cand, text = real.scan(p, candidates=True)
    assert (n, found, cand) == (1, {("a.c", 1, "RC4")}, {("a.c", 3, "RC4"), ("a.c", 6, "MD4")}) and text["a.c", 3] == "x = arc4random();"
    assert real.wide(4) is real.WIDE and real.wide(5) is real.WIDER and set(real.wide(6)) == set(real.ABOUT[6])


def test_every_line_of_a_page_is_a_candidate(tmp_path, monkeypatch):
    """The text of a page is not code: // and /* open no comment there, or a miss below them would never be seen."""
    p = {"round": 7, "repo": "a/b", "language": "Go", "tag": "v1", "commit": "0" * 40}
    monkeypatch.setattr(real, "CACHE", str(tmp_path)); os.makedirs(real.folder(p))
    open(os.path.join(real.folder(p), "a.html"), "w").write("<p>files: static/*</p>\n<option value='sha1'>http://x // SHA-1</option>\n<p>MD5</p>\n<div class='col-md-4 md4'>\n<img src='data:," + "QmFzZTY0md5" * 9 + "'>\n0xBF bf-cbc\n")
    n, found, cand, text = real.scan(p, candidates=True)
    assert (n, found, cand) == (1, {("a.html", 2, "SHA1")}, {("a.html", 3, "MD5"), ("a.html", 4, "MD4"), ("a.html", 6, "BLOWFISH")})
    assert not real.wide(7)["MD4"].search("col-md-4") and not real.wide(7)["BLOWFISH"].search("0xBF") and real.wide(6) is real.OLD_CIPHERS


def test_every_verdict_is_complete():
    rounds = {p["repo"]: p["round"] for p in real.projects()}
    seen = set()
    for r in real.verdicts():
        assert int(r["round"]) == rounds[r["repo"]] and r["kind"] in ("finding", "candidate") and r["verdict"] in ("use", "no") and r["family"] in FAMILIES
        key = (r["repo"], r["file"], r["line"], r["family"])
        assert key not in seen, key
        seen.add(key)
        # a reason for every false alarm and every miss
        assert bool(r["why"]) == ((r["kind"], r["verdict"]) in (("finding", "no"), ("candidate", "use"))), r


def test_a_line_judged_again_was_judged_otherwise():
    """The rule of 24 December 2026: what a list rules out is not a use; and that of round 9: nor is md5 among all the functions of SQL. The verdicts published before stay as they were."""
    before = {(r["repo"], r["file"], r["line"], r["family"]): (r["round"], r["verdict"]) for r in real.verdicts()}
    rows = real._table("rejudged.csv")
    assert len(rows) == len(real.rejudged()) == 20
    for r in rows:
        assert before[r["repo"], r["file"], r["line"], r["family"]] == (r["round"], "use") and r["verdict"] == "no" and r["why"], r


def test_history_agrees_with_the_verdicts():
    rows = real.verdicts()
    for h in json.load(open(os.path.join(real.HERE, "history.json"))):
        mine = [r for r in rows if int(r["round"]) == h["round"]]
        n = Counter((r["kind"], r["verdict"]) for r in mine)
        assert h["read"] == n["finding", "use"] + n["finding", "no"] and h["false"] == n["finding", "no"]
        assert h["candidates_read"] == n["candidate", "use"] + n["candidate", "no"] and h["missed"] == n["candidate", "use"]
        assert round(1 - h["false"] / h["read"], 3) == h["precision"]
        assert max(Counter((r["repo"], r["kind"]) for r in mine).values()) <= real.CAP.get(h["round"], 15)
        # once more names are known, the recall can only be lower than what the lines drawn say (`python -m bench.real since`)
        s = h["second_look"]
        assert round(s["found"] / s["lines"], 3) == h["recall_second_look"] <= h["recall_estimated"] and s["files_found"] <= s["files"] and re.fullmatch(r"[0-9a-f]{7}", h["scanner"])
        assert real.CAP.get(h["round"], 15) in (15, 30)


def test_the_errors_of_round_9_add_up():
    """Round 9 sorted every finding and every name, not only the lines drawn: its errors are listed one by one, and agree with the verdicts."""
    h = next(h for h in json.load(open(os.path.join(real.HERE, "history.json"))) if h["round"] == 9)
    rows, place = real._table("round9_errors.csv"), lambda r: (r["repo"], r["file"], r["line"])
    wrong, missing = ([r for r in rows if r["kind"] == k] for k in ("false alarm", "missing"))
    assert len(wrong) + len(missing) == len(rows) and all(r["why"] and r["family"] in FAMILIES for r in rows)
    assert (len(wrong), len(missing)) == (h["all_findings"]["wrong"], h["second_look"]["lines"] - h["second_look"]["found"]) and sum(h["all_findings"].values()) == h["findings"]
    no, use = {(*place(r), r["family"]) for r in wrong}, {place(r) for r in missing}
    for r in real.verdicts():
        if r["round"] == "9":
            assert (r["verdict"] == "no") == ((*place(r), r["family"]) in no) if r["kind"] == "finding" else (r["verdict"] == "use") == (place(r) in use), r


def test_measure_counts_only_files_read_by_default(tmp_path, monkeypatch):
    p = {"round": 1, "repo": "a/b", "language": "Go", "tag": "v1", "commit": "0" * 40}
    monkeypatch.setattr(real, "projects", lambda: [p]); monkeypatch.setattr(real, "CACHE", str(tmp_path))
    os.makedirs(real.folder(p) + "/vendor")
    for name in ("a.go", "a_test.go", "vendor/a.go"):
        open(os.path.join(real.folder(p), name), "w").write('h := md5.New()\nx := "sha1"\ny := 1\nz := rsaKey\n')
    row = lambda f, l, fam, v: {"round": "1", "repo": "a/b", "kind": "finding", "file": f, "line": str(l), "family": fam, "verdict": v, "why": ""}
    rows = [row(f, *x) for f in ("a.go", "a_test.go", "vendor/a.go") for x in ((1, "MD5", "use"), (2, "SHA1", "no"), (3, "asym", "use"), (4, "asym", "use"))]
    t = real.total(real.measure(rows))
    assert (t["tp"], t["fp"], t["fn"]) == (2, 1, 1)


def test_files_that_could_not_be_fetched_are_not_misses(tmp_path, monkeypatch, capsys):
    p = {"round": 1, "repo": "a/b", "language": "Go", "tag": "v1", "commit": "0" * 40}
    monkeypatch.setattr(real, "projects", lambda: [p]); monkeypatch.setattr(real, "CACHE", str(tmp_path))
    os.makedirs(real.folder(p))
    open(os.path.join(real.folder(p), "a.go"), "w").write("h := md5.New()\n" * 30)
    row = lambda f, l: {"round": "1", "repo": "a/b", "kind": "finding", "file": f, "line": str(l), "family": "MD5", "verdict": "use", "why": ""}
    rows = [row("a.go", i) for i in range(1, 31)] + [row("gone.go", 1)]
    monkeypatch.setattr(real, "verdicts", lambda: rows)
    t = real.main(["--check"])
    assert (t["tp"], t["fn"]) == (30, 0) and "1 lines not measured" in capsys.readouterr().out
    monkeypatch.setattr(real, "verdicts", lambda: rows + [row("gone.go", i) for i in range(2, 9)])
    with pytest.raises(SystemExit):              # too much is missing to conclude
        real.main(["--check"])


def test_a_second_look_lists_the_names_no_pattern_knows(tmp_path):
    """Round 8: 168 uses the broader pattern could not show, since nobody had thought of these names."""
    (tmp_path / "lib").mkdir()
    (tmp_path / "lib" / "a.dart").write_text("import 'package:keys/public_key.dart';\n/* PrivateKey */\nfinal k = box.PrivateKey(b);\nfinal c = other.PrivateKey(b);\nfinal d = box.PrivateKey(b);\nfinal pair = keyPair(RSAPrivateKey());\n"
                                             "curve: Curves.easeIn, tween: CurveTween(),\nuse(md5, signature);\nfinal dh = box.height;\nshow(tabDsaNotice, destroy);\n")
    seen = real.names(str(tmp_path))
    assert seen["box.PrivateKey"] == (2, "lib/a.dart", 3) and seen["other.PrivateKey"][0] == 1
    assert {"dh", "tabDsaNotice"} <= set(seen)                                                  # an algorithm is one word of the name: to be read, even when it means something else
    assert not {"RSAPrivateKey", "keyPair", "signature", "Curves.easeIn", "destroy"} & set(seen)          # a line with a finding is known already


@pytest.mark.skipif(not os.path.exists(os.path.join(os.path.dirname(os.path.dirname(real.HERE)), ".git")), reason="not a git checkout")
def test_the_scanner_of_a_round_is_run_again(tmp_path, monkeypatch):
    """`bench.real since`: the scanner of a commit against today's, in the files and for the algorithms of the round."""
    p = {"round": 7, "repo": "a/b", "language": "HTML", "tag": "v1", "commit": "0" * 40}
    monkeypatch.setattr(real, "projects", lambda: [p]); monkeypatch.setattr(real, "CACHE", str(tmp_path))
    os.makedirs(real.folder(p))
    open(os.path.join(real.folder(p), "a.html"), "w").write("<script>\nconst h = md5(x);\nconst k = rsaKey;\n</script>\n")
    open(os.path.join(real.folder(p), "a.go"), "w").write("h := md5.New()\n")
    os.mkdir(os.path.join(real.folder(p), "tests"))
    open(os.path.join(real.folder(p), "tests", "b.html"), "w").write("<script>\nconst h = md5(x);\n</script>\n")            # test code is left out by default
    assert real.since(7, "HEAD") == [("a/b", "a.html", 2, "MD5", True), ("a/b", "a.html", 3, "asym", True)]            # round 7 is about pages only
    p["round"] = 6
    assert real.since(6, "HEAD") == []                                                                                    # round 6 about RC4, MD4 and Blowfish
    with pytest.raises(SystemExit, match="unshallow"):
        real.since(6, "0" * 40)
