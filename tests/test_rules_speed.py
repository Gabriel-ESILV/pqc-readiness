"""The literal parts checked before the rules (NEEDLES in pqc/rules.py) must never hide a match.

Proved on the patterns themselves: every way through a pattern is written out as the literal pieces it requires, and each
one must contain a needle. Optional parts are written out both ways; what is not a fixed letter breaks the text in two."""
import re

try:
    from re import _parser as sre
except ImportError:            # Python 3.10
    import sre_parse as sre

from pqc import scanner as S
from pqc.rules import NEEDLES, RULES, SUBJECTS, may_match, matching

BREAK = "\0"                   # something unknown: no needle may be read across it


def ways(tree):
    """Every sequence of literals a parsed pattern can require."""
    out = [""]
    for op, arg in tree:
        op = str(op)
        if op == "LITERAL":
            alt = [chr(arg).lower()]
        elif op == "IN":
            letters = {chr(v).lower() for o, v in arg if str(o) == "LITERAL"} if all(str(o) == "LITERAL" for o, _ in arg) else set()
            alt = sorted(letters) if 0 < len(letters) <= 6 else [BREAK]
        elif op == "BRANCH":
            alt = [w for t in arg[1] for w in ways(t)]
        elif op == "SUBPATTERN":
            alt = ways(arg[3])
        elif op in ("MAX_REPEAT", "MIN_REPEAT"):
            lo, hi, sub = arg
            alt = ways(sub) if (lo, hi) == (1, 1) else [""] + ways(sub) if (lo, hi) == (0, 1) else [BREAK] if lo == 0 else [w + BREAK for w in ways(sub)]
        elif op == "ASSERT":                      # a look-ahead or look-behind also requires its text, next to the match
            alt = [w + BREAK if arg[0] > 0 else w for w in ways(arg[1])] if arg[0] < 0 else [BREAK + w + BREAK for w in ways(arg[1])]
        elif op in ("ASSERT_NOT", "AT"):
            alt = [""]
        else:                                     # ANY, NOT_LITERAL…
            alt = [BREAK]
        out = sorted({a + b for a in out for b in alt})
        assert len(out) < 60000, "pattern too large to write out"
    return out


def test_every_way_through_a_pattern_contains_a_needle():
    for r in RULES:
        for w in ways(sre.parse(r.pattern.pattern, r.pattern.flags)):
            assert any(n in w for n in NEEDLES[r.id]), (r.id, w.replace(BREAK, "·"))


def test_no_subject_is_set_aside_by_mistake():
    """The words looked for before the patterns of a subject: one of them is in every way to write the subject, or in every way to write its names."""
    assert len({s.words[0] for s in SUBJECTS}) == len({s.words for s in SUBJECTS})          # the page tells the subjects apart by it
    for s in SUBJECTS:
        assert any(all(any(w in way for w in s.words) for way in ways(sre.parse(p.pattern, p.flags))) for p in (s.about, s.name)), s.words


def test_the_proof_finds_a_missing_needle():
    way = ways(sre.parse(r"md5|(?:sha|SHB)-?1", re.IGNORECASE))
    assert way == ["md5", "sha-1", "sha1", "shb-1", "shb1"]


def test_same_result_with_and_without_the_needles():
    lines = [l for p in S.iter_files("bench", include_tests=True) for l in open(p, encoding="utf-8", errors="ignore").read().splitlines()]
    assert len(lines) > 3000
    for l in lines:
        every = [r.id for r in RULES if r.pattern.search(l)]
        assert matching(l) == every and may_match(l) >= bool(every)


def test_a_file_on_a_single_line_stays_fast(tmp_path):
    """A minified JSON of 1.2 MB: the text before each string used to be read again from the start of the line (over a minute)."""
    import json
    import time
    from pqc.scanner import scan_file
    f = tmp_path / "data.json"
    f.write_text(json.dumps([{"name": f"item {i} of the", "ok": True, "alg": "RS256" if i == 9000 else "none"} for i in range(24000)]))
    assert f.stat().st_size > 1_200_000
    t = time.perf_counter()
    assert [(x["rule"], x["line"]) for x in scan_file(str(f), str(tmp_path))] == [("RSA", 1)]
    assert time.perf_counter() - t < 20


def test_a_message_is_still_recognised_from_what_comes_before(tmp_path):
    from pqc.scanner import scan_file
    f = tmp_path / "a.go"
    f.write_text('x := f(a, b); return errors.New("md5 not match")\nreturn check("md5 not match")\n')
    assert [x["line"] for x in scan_file(str(f), str(tmp_path))] == [2]


def test_a_list_of_forbidden_algorithms_always_holds_one_of_the_words_looked_for_first():
    from pqc.rules import FORBIDDEN, LIST_WORDS, without_lists
    assert all(any(w in way for w in LIST_WORDS) for way in ways(sre.parse(FORBIDDEN)))
    text = 'BLACKLISTED_CIPHERS = [\n  "RC4-SHA",\n]\nused = "RC4-SHA"\n'
    assert without_lists(text) == 'BLACKLISTED_CIPHERS = [\n\n]\nused = "RC4-SHA"\n' and without_lists("x = 1\n") == "x = 1\n"
