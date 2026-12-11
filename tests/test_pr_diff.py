"""Pull request comment: what a change adds and removes, compared with the base branch."""
from pqc.pr_comment import MARKER, diff, render
from pqc.scanner import grade, readiness_score, scan


def report(root):
    n, f = scan(str(root))
    score = readiness_score(f)
    return {"score": score, "grade": grade(score), "files_scanned": n, "findings": f}


def write(root, files):
    for name, text in files.items():
        p = root / name; p.parent.mkdir(parents=True, exist_ok=True); p.write_text(text)


BASE = {"auth.py": "import hashlib\n\ndef h(p):\n    return hashlib.md5(p).hexdigest()\n",
        "net.js": "const ecdh = crypto.createECDH('prime256v1');\n"}


def test_shifted_lines_are_not_changes(tmp_path):
    write(tmp_path / "b", BASE)
    write(tmp_path / "h", {**BASE, "auth.py": "# a new header comment\n\n\n" + BASE["auth.py"]})
    d = diff(report(tmp_path / "b"), report(tmp_path / "h"))
    assert d["added"] == [] and d["removed"] == [] and d["moved"] == 0
    md = render(report(tmp_path / "h"), base=report(tmp_path / "b"))
    assert MARKER in md and "No cryptography added or removed." in md


def test_added_removed_and_moved(tmp_path):
    write(tmp_path / "b", BASE)
    write(tmp_path / "h", {"auth.py": "from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
                           "legacy/net.js": BASE["net.js"]})
    b, h = report(tmp_path / "b"), report(tmp_path / "h")
    d = diff(b, h)
    assert {x["rule"] for x in d["added"]} == {"RSA"}
    assert {x["rule"] for x in d["removed"]} == {"MD5"}
    assert d["moved"] == 1                      # net.js moved to legacy/: same code, not a change
    md = render(h, base=b)
    assert "➕ | RSA" in md and "➖ | MD5" in md and "1 moved" in md
    assert "<details><summary>Full inventory of the branch" in md and md.count("</details>") == 1


def test_a_duplicated_line_counts_once_more(tmp_path):
    line = "import hashlib\nx = hashlib.sha1(b'a')\n"
    write(tmp_path / "b", {"a.py": line})
    write(tmp_path / "h", {"a.py": line + "y = hashlib.sha1(b'a')\n"})
    d = diff(report(tmp_path / "b"), report(tmp_path / "h"))
    assert [x["rule"] for x in d["added"]] == ["SHA1"] and d["removed"] == []


def test_without_base_the_comment_is_unchanged(tmp_path):
    write(tmp_path / "h", BASE)
    md = render(report(tmp_path / "h"))
    assert "What this pull request changes" not in md and "<details>" not in md


def test_pipes_in_code_do_not_break_the_table(tmp_path):
    write(tmp_path / "b", {"a.py": "pass\n"})
    write(tmp_path / "h", {"a.py": "import hashlib\nx = hashlib.md5(b'a|b').hexdigest() or 1 | 2\n"})
    md = render(report(tmp_path / "h"), base=report(tmp_path / "b"))
    row = next(l for l in md.splitlines() if l.startswith("| ➕"))
    import re
    assert len(re.split(r"(?<!\\)\|", row)) == 7 and "\\|" in row     # 5 cells, the code's pipes escaped
