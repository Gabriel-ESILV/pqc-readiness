"""Precision and recall of `pqc scan` on hand-labelled code (bench/corpus/, bench/holdout/, bench/control/).

    python -m bench.accuracy            # print the report
    python -m bench.accuracy --write    # also write bench/ACCURACY.md and bench/accuracy.json

Unit of evaluation: (file, line, family). The asymmetric primitives (RSA, ECDH, DH, ECDSA, DSA)
form one family, as in the scanner, which reports one asymmetric finding per line; whether the
exact algorithm was also right is reported separately.
"""
import argparse
import json
import os
import re

from pqc.rules import family
from pqc.scanner import EXTENSIONS, scan_file

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "corpus")          # development corpus: the scanner was improved while looking at it
HOLDOUT = os.path.join(HERE, "holdout")      # control of round 1, then used to improve the scanner in round 2
CONTROL = os.path.join(HERE, "control")      # control of round 2: written after the round-2 fixes, never tuned on
TAG = re.compile(r"expect(-next)?:\s*([A-Z0-9_]+(?:\s*,\s*[A-Z0-9_]+)*)")
LANG = {"": "Config", ".cnf": "Config", ".tf": "Config", ".php": "PHP", ".rb": "Ruby", ".kt": "Kotlin", ".py": "Python", ".java": "Java", ".js": "JavaScript", ".ts": "TypeScript", ".go": "Go", ".cs": "C#",
        ".rs": "Rust", ".c": "C", ".h": "C", ".conf": "Config", ".yaml": "Config", ".yml": "Config", ".properties": "Config"}


def expected_labels(path):
    out, pending = {}, None
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            if pending:
                out[n], pending = pending, None
            m = TAG.search(line)
            if not m:
                continue
            rules = [r.strip() for r in m.group(2).split(",")]
            if m.group(1):
                pending = rules
            else:
                out[n] = rules
    return out


def evaluate(root=ROOT):
    rows = []        # one row per (file, line, family): expected rule (or None), found rule (or None)
    for d, _, files in os.walk(root):
        for name in sorted(files):
            ext = os.path.splitext(name)[1].lower()
            if name == "README.md":
                continue
            path = os.path.join(d, name)
            rel = os.path.relpath(path, root)
            exp = {(ln, family(r)): r for ln, rules in expected_labels(path).items() for r in rules}
            # a file type the scanner does not read still counts: its labels are missed uses
            got = {(f["line"], family(f["rule"])): f["rule"] for f in scan_file(path, root)} if ext in EXTENSIONS else {}
            for key in sorted(set(exp) | set(got)):
                rows.append({"file": rel, "lang": LANG.get(ext, ext), "line": key[0], "family": key[1],
                             "expected": exp.get(key), "found": got.get(key), "readable": ext in EXTENSIONS})
    return rows


def prf(rows):
    tp = sum(1 for r in rows if r["expected"] and r["found"])
    fp = sum(1 for r in rows if r["found"] and not r["expected"])
    fn = sum(1 for r in rows if r["expected"] and not r["found"])
    p = tp / (tp + fp) if tp + fp else 1.0
    rc = tp / (tp + fn) if tp + fn else 1.0
    return {"tp": tp, "fp": fp, "fn": fn, "precision": p, "recall": rc, "f1": 2 * p * rc / (p + rc) if p + rc else 0.0}


def report(rows):
    total = prf(rows)
    asym = [r for r in rows if r["family"] == "asym" and r["expected"] and r["found"]]
    exact = sum(r["expected"] == r["found"] for r in asym) / len(asym) if asym else 1.0
    by = lambda key: {k: prf([r for r in rows if r[key] == k]) for k in sorted({r[key] for r in rows})}
    readable = prf([r for r in rows if r["readable"]])
    return {"overall": total, "readable": readable, "asym_exact_algorithm": exact, "by_language": by("lang"), "by_family": by("family"),
            "errors": [r for r in rows if bool(r["expected"]) != bool(r["found"])],
            "n_files": len({r["file"] for r in rows}), "n_labels": sum(1 for r in rows if r["expected"])}


def _section(rep, title, intro):
    f = lambda v: f"{v:.2f}"
    o = rep["overall"]
    lines = [f"## {title}", "", intro, "",
             f"**Precision {f(o['precision'])} · recall {f(o['recall'])} · F1 {f(o['f1'])}** "
             f"({rep['n_files']} files, {rep['n_labels']} labelled uses: {o['tp']} found, {o['fp']} false alarms, {o['fn']} missed). "
             f"Among asymmetric findings, the exact algorithm (RSA, ECDSA, ECDH…) is right {rep['asym_exact_algorithm']:.0%} of the time.", "",
             "| Language | Precision | Recall | Found | False alarms | Missed |", "|---|---|---|---|---|---|"]
    lines += [f"| {k} | {f(v['precision'])} | {f(v['recall'])} | {v['tp']} | {v['fp']} | {v['fn']} |" for k, v in rep["by_language"].items()]
    lines += ["", "<details><summary>Every error</summary>", "", "| File | Line | Family | Expected | Reported |", "|---|---|---|---|---|"]
    lines += [f"| {e['file']} | {e['line']} | {e['family']} | {e['expected'] or '—'} | {e['found'] or '—'} |" for e in rep["errors"]]
    return lines + ["", "</details>", ""]


def to_markdown(dev, r1, ctrl):
    f = lambda v: f"{v:.2f}"
    lines = ["# Scanner accuracy", "",
             "How often `pqc scan` is right, measured with `python -m bench.accuracy` on hand-labelled code. "
             "Labelling rules: [`bench/corpus/README.md`](corpus/README.md). The tests fail if any score drops.", "",
             "**Method.** Each round, the scanner is improved while looking at the errors on some corpora, then measured "
             "**once** on a new control corpus written afterwards. The control score is the honest one; the corpora used "
             "for improvements score high by construction. A control corpus is never edited to flatter the scanner.", "",
             "| Round | Control corpus | Precision | Recall | Recall on file types the scanner reads |", "|---|---|---|---|---|",
             f"| 1 | `bench/holdout/` (10 files) | 0.96 | 0.84 | 0.84 |",
             f"| 2 (current) | `bench/control/` ({ctrl['n_files']} files) | {f(ctrl['overall']['precision'])} | {f(ctrl['overall']['recall'])} | {f(ctrl['readable']['recall'])} |", "",
             "Round 1 is frozen history: since then `bench/holdout/` has been used for improvements and now scores "
             f"{f(r1['overall']['precision'])} / {f(r1['overall']['recall'])}.", ""]
    lines += _section(ctrl, "Round 2 control: `bench/control/` (never tuned on)",
                      "Written after the round-2 fixes (compound names such as `RSAKeyPairGenerator` and `HmacMD5`, Python names, "
                      "Go, Rust and C# APIs) and measured once. It includes file types the scanner does not read yet "
                      "(`sshd_config`, `openssl.cnf`, Terraform): their uses count as missed.")
    lines += _section(dev, "Improvement corpora: `bench/corpus/` + `bench/holdout/`", "Optimistic by construction.")
    lines += ["## Known weaknesses", "",
              "- `sshd_config`, `openssl.cnf` and Terraform files are not read at all (9 of the 13 uses missed in round 2).",
              "- Line by line, no data flow: `cipher.decrypt(data)` after `cipher = DES3.new(...)` is not linked to DES; "
              "a key size set on another line is not seen.",
              "- BouncyCastle C# names (`RsaKeyPairGenerator`), enum constants without quotes (`SignatureAlgorithm.RS256`) "
              "and an EC key parsed without naming its use (`ParseECPrivateKey`) are missed.",
              "- Function names such as `md5Hex()` are reported although the labels count only variables, APIs and identifiers; "
              "`ECDSA_SHA_256` is wrongly read as SHA-1.", ""]
    return "\n".join(lines)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--write", action="store_true", help="write bench/ACCURACY.md and bench/accuracy.json")
    a = p.parse_args(argv)
    dev_rows = evaluate(ROOT) + [dict(r, file="holdout/" + r["file"]) for r in evaluate(HOLDOUT)]
    dev, r1, ctrl = report(dev_rows), report(evaluate(HOLDOUT)), report(evaluate(CONTROL))
    md = to_markdown(dev, r1, ctrl)
    print(md)
    if a.write:
        open(os.path.join(HERE, "ACCURACY.md"), "w", encoding="utf-8").write(md)
        json.dump({"improvement": dev, "round1_holdout": r1, "control": ctrl},
                  open(os.path.join(HERE, "accuracy.json"), "w", encoding="utf-8"), indent=1)
    return dev, ctrl


if __name__ == "__main__":
    main()
