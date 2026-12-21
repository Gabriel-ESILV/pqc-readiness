"""Regression guard: the scanner must stay at least as accurate as measured on the labelled corpora
(see bench/ACCURACY.md). Raise the floors when the scanner improves; never lower them to make a change pass."""
from bench.accuracy import CONTROL, ROOT, ROUNDS, evaluate, expected_labels, report

FLOORS = {ROOT: (0.99, 0.99), **{r: (0.99, 0.99) for r in ROUNDS[:-1]}, CONTROL: (0.99, 0.99), ROUNDS[7]: (0.98, 0.99)}
# round 8 keeps one known false alarm (`md5Audit`, a route key that only mentions MD5): telling it apart from a variable
# that holds the algorithm would need data-flow analysis, so the floor is its real score rather than a tuned 0.99.   # the control floor is its measured score: it may only go up


def test_accuracy_floors():
    for root, (p, r) in FLOORS.items():
        o = report(evaluate(root))["overall"]
        assert o["precision"] >= p and o["recall"] >= r, (root, o)


def test_label_parser(tmp_path):
    f = tmp_path / "x.properties"
    f.write_text("# expect-next: DES, MD5\nalgs=DES, MD5\nx = rsa.new()  # expect: RSA\nplain = 1\n")
    assert expected_labels(str(f)) == {2: ["DES", "MD5"], 3: ["RSA"]}
