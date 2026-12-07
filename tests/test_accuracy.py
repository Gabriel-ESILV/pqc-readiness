"""Regression guard: the scanner must stay at least as accurate as measured on the labelled corpora
(see bench/ACCURACY.md). Raise the floors when the scanner improves; never lower them to make a change pass."""
from bench.accuracy import CONTROL, HOLDOUT, ROOT, evaluate, expected_labels, report

FLOORS = {"corpus": (ROOT, 0.99, 0.99), "holdout": (HOLDOUT, 0.96, 0.99), "control": (CONTROL, 0.95, 0.76)}


def test_accuracy_floors():
    for name, (root, p, r) in FLOORS.items():
        o = report(evaluate(root))["overall"]
        assert o["precision"] >= p and o["recall"] >= r, (name, o)


def test_label_parser(tmp_path):
    f = tmp_path / "x.properties"
    f.write_text("# expect-next: DES, MD5\nalgs=DES, MD5\nx = rsa.new()  # expect: RSA\nplain = 1\n")
    assert expected_labels(str(f)) == {2: ["DES", "MD5"], 3: ["RSA"]}
