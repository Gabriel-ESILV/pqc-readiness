"""Errors found by scanning published open-source packages (bench/real): git commit ids taken for SHA-1, files the scanner
never opened, private keys pasted in Python strings, and a perfect score for a project where nothing was read."""
import json

import pytest

from pqc import dashboard, diff, pr_comment
from pqc.i18n import set_lang
from pqc.scanner import main, run, scan, scan_file, to_markdown, unread_code


def _rules(tmp_path, name, text):
    (tmp_path / name).write_text(text)
    return sorted((f["line"], f["rule"]) for f in scan_file(str(tmp_path / name), str(tmp_path)))


def test_git_commit_ids_are_not_sha1(tmp_path):
    assert _rules(tmp_path, "git.py", "ref_sha, ref_name = line.split()\nbase = os.environ['GITHUB_SHA']\nNULL_SHA = '0' * 40\n"
                  "rev = env.CIRCLE_SHA1\nif commit_sha == head_sha:\n    pass\n") == []
    assert _rules(tmp_path, "ci.yml", "env:\n  BASE_SHA: ${{ github.event.pull_request.base.sha }}\n  TAG: app-$CI_COMMIT_SHA\n") == []
    assert _rules(tmp_path, "bump.sh", 'head_sha=$(git rev-parse "${HEAD_SHA:-HEAD}")\necho "Head is $head_sha"\n') == []
    assert _rules(tmp_path, "remote.rs", "    current_sha: Cell<Option<InternedString>>,\n") == []


def test_cipher_suites_ending_in_sha_still_mean_sha1(tmp_path):
    for i, suite in enumerate(("TLS_RSA_WITH_AES_128_CBC_SHA", "TLS_RSA_WITH_RC4_128_SHA", "TLS_RSA_WITH_NULL_SHA", "SSL_RSA_FIPS_WITH_3DES_EDE_CBC_SHA",
                               "TLS_SRP_SHA_WITH_AES_128_CBC_SHA", "TLS_KRB5_EXPORT_WITH_DES_CBC_40_SHA", "DES-CBC3-SHA", "AES256-SHA", "RC4-SHA",
                               "DHE-RSA-CAMELLIA128-SHA", "NULL-SHA", "SEED-SHA", "ecdhe_rsa_aes_256_sha")):
        assert (1, "SHA1") in _rules(tmp_path, f"s{i}.go", f'x := "{suite}"\n'), suite
    for i, other in enumerate(("TLS_AES_128_GCM_SHA256", "ECDHE-RSA-AES256-GCM-SHA384", "RSA_PSS_2048_SHA256", "AES_256_SHA_384")):
        assert "SHA1" not in [r for _, r in _rules(tmp_path, f"o{i}.go", f'x := "{other}"\n')], other


def test_camel_case_hash_names(tmp_path):
    assert _rules(tmp_path, "h.js", "const h = createSha1();\nconst m = getMd5Hash(x);\nfunction createSha1() {\n}\nconst n = Sha10;\n") == [(1, "SHA1"), (2, "MD5")]


def test_licence_id_is_not_rsa(tmp_path):
    assert _rules(tmp_path, "spdx.py", "L = {'rsa-md': {'id': 'RSA-MD', 'deprecated': False}}\nD = 'RSA-MD5'\n") == [(2, "MD5"), (2, "RSA")]


def test_private_key_pasted_in_a_python_string(tmp_path):
    head = lambda k: "-----BEGIN " + k + " PRIVATE KEY-----"              # split: this file must not look like it holds a key
    text = f'A = """{head("RSA")}\nMIIE\n"""\nB = """\n{head("EC")}\nMHcC\n"""\nC = """{head("OPENSSH")}\nb3Bl\n"""\n'
    assert _rules(tmp_path, "keys.py", text) == [(1, "RSA"), (5, "ECDSA")]


@pytest.mark.parametrize("name", ["a.mjs", "a.cjs", "a.jsx", "a.tsx", "a.mts", "a.cts"])
def test_other_javascript_extensions_are_read(tmp_path, name):
    (tmp_path / name).write_text('// md5 in a comment\nconst h = crypto.createHash("md5");\n')
    n, found = scan(str(tmp_path))
    assert n == 1 and [(f["line"], f["rule"]) for f in found] == [(2, "MD5")]


def test_c_family_and_kotlin_script_extensions_are_read(tmp_path):
    for name in ("a.cc", "a.cxx", "a.hpp", "a.hh", "a.mm", "a.m", "b.kts"):
        (tmp_path / name).write_text("/* SHA-1 */\nx = EVP_sha1();\n" if name != "a.m" else "#import <RSA/RSA.h>\nCC_MD5(data, len, out);\n")
    n, found = scan(str(tmp_path))
    assert n == 7 and sorted({f["file"] for f in found}) == ["a.cc", "a.cxx", "a.hh", "a.hpp", "a.m", "a.mm", "b.kts"]
    assert [f["line"] for f in found] == [2] * 7


def test_cargo_commit_file_is_not_read(tmp_path):
    (tmp_path / ".cargo_vcs_info.json").write_text('{\n  "git": {\n    "sha1": "' + "a" * 40 + '"\n  }\n}\n')
    assert scan(str(tmp_path)) == (0, [])


# ---------------------------------------------------------------- nothing read: no score
@pytest.fixture
def dart(tmp_path):
    p = tmp_path / "app" / "lib"
    p.mkdir(parents=True)
    (p / "a.dart").write_text("final d = md5.convert(b);\n"); (p / "b.dart").write_text("")
    (tmp_path / "app" / "test").mkdir(); (tmp_path / "app" / "test" / "t.dart").write_text("")
    return str(tmp_path / "app")


def test_no_score_when_nothing_was_read(dart, tmp_path, capsys):
    out = str(tmp_path / "r")
    assert run(dart, out, cbom=True) is None
    said = capsys.readouterr().out
    assert "No score" in said and "Dart (2)" in said and "100/100" not in said
    rep = json.load(open(out + ".json"))
    assert rep["score"] is None and rep["grade"] is None and rep["unread"] == {"Dart": 2} and rep["files_scanned"] == 0
    assert "/100" not in open(out + ".md").read()
    assert json.load(open(out + ".cdx.json"))["metadata"]["properties"] == []
    assert unread_code(dart, include_tests=True) == {"Dart": 3}


def test_min_score_fails_when_nothing_was_read(dart, tmp_path):
    with pytest.raises(SystemExit) as e:
        main([dart, "--out", str(tmp_path / "r"), "--min-score", "50"])
    assert e.value.code == 1


@pytest.mark.parametrize("lang", ["en", "fr"])
def test_every_page_and_comment_copes_with_no_score(dart, tmp_path, lang):
    set_lang(lang)
    try:
        run(dart, str(tmp_path / "none"))
        (tmp_path / "py").mkdir(); (tmp_path / "py" / "a.py").write_text("import hashlib\nhashlib.md5(b'')\n")
        run(str(tmp_path / "py"), str(tmp_path / "some"))
        none, some = (json.load(open(tmp_path / f"{n}.json")) for n in ("none", "some"))
        assert '"score": null' in dashboard.build(none)
        for a, b in ((none, some), (some, none), (none, none)):
            d = diff.compare(a, b)
            md, page = diff.to_markdown(d), diff.to_html(d, a, b)
            assert "None" not in md and "–" in md and "None" not in page.split("<script>")[0]
            c = pr_comment.render(b, base=a)
            assert "None" not in c and ("no score" in c) == (b is none)
        assert "Dart (2)" in pr_comment.render(none) and "🎉" not in pr_comment.render(none)
    finally:
        set_lang("en")


def test_partly_covered_project_says_what_was_not_read(dart, tmp_path):
    (tmp_path / "app" / "ci.yml").write_text("name: x\n")
    run(dart, str(tmp_path / "r"))
    rep = json.load(open(tmp_path / "r.json"))
    assert rep["score"] == 100 and rep["unread"] == {"Dart": 2}
    assert "Dart (2)" in open(tmp_path / "r.md").read()
    assert "Dart" not in to_markdown("x", 1, [], 100)
