"""Precision and recall of `pqc scan` on hand-labelled code (bench/corpus/ and bench/round*/).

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
from pqc.scanner import EXTENSIONS, file_kind, scan_file

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "corpus")          # development corpus: the scanner was improved while looking at it
# Each round: improve the scanner on the corpora of the previous rounds, then measure it once on a
# new control corpus written afterwards. The control of round k becomes an improvement corpus in round k+1.
ROUNDS = [os.path.join(HERE, f"round{k}") for k in (1, 2, 3, 4, 5, 6, 7, 8)]
CONTROL = ROUNDS[-1]
TAG = re.compile(r"expect(-next)?:\s*([A-Z0-9_]+(?:\s*,\s*[A-Z0-9_]+)*)")
LANG = {".env": "Config", ".dockerfile": "Docker", ".sh": "Shell", ".bash": "Shell", ".zsh": "Shell", ".swift": "Swift", "": "Config", ".sshconf": "Config", ".cnf": "Config", ".tf": "Config", ".php": "PHP", ".rb": "Ruby", ".kt": "Kotlin", ".py": "Python", ".java": "Java", ".js": "JavaScript", ".ts": "TypeScript", ".go": "Go", ".cs": "C#",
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
            ext = file_kind(name)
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


HISTORY = [  # control scores as measured at the end of each round (frozen: later rounds improve on these corpora)
    (1, "bench/round1/", 10, 0.96, 0.84, 0.84),
    (2, "bench/round2/", 9, 0.96, 0.77, 0.91),
    (3, "bench/round3/", 10, 1.00, 0.82, 0.91),
    (4, "bench/round4/", 9, 1.00, 0.86, 0.90),
    (5, "bench/round5/", 12, 0.98, 0.89, 0.93),
    (6, "bench/round6/", 13, 1.00, 0.95, 1.00),
    (7, "bench/round7/", 15, 1.00, 0.95, 0.95),
    (8, "bench/round8/", 12, 0.98, 0.98, 0.98),
]


def to_markdown(dev, ctrl):
    f = lambda v: f"{v:.2f}"
    k = len(HISTORY) + 1
    lines = ["# Scanner accuracy", "",
             "How often `pqc scan` is right, measured with `python -m bench.accuracy` on hand-labelled code. "
             "Labelling rules: [`bench/corpus/README.md`](corpus/README.md). The tests fail if any score drops.", "",
             "**Method.** Each round, the scanner is improved while looking at the errors on the corpora of the previous rounds, "
             "then measured **once** on a new control corpus written afterwards. The control score is the honest one; the corpora "
             "used for improvements score high by construction. A control corpus is never edited to flatter the scanner.", "",
             "| Round | Control corpus | Precision | Recall | Recall on file types the scanner reads |", "|---|---|---|---|---|"]
    lines += [f"| {r} | `{d}` ({n} files) | {p:.2f} | {rc:.2f} | {rr:.2f} |" for r, d, n, p, rc, rr in HISTORY]
    lines += [f"| {k} (current) | `bench/round{k}/` ({ctrl['n_files']} files) | {f(ctrl['overall']['precision'])} | "
              f"{f(ctrl['overall']['recall'])} | {f(ctrl['readable']['recall'])} |", ""]
    lines += _section(ctrl, f"Round {k} control: `bench/round{k}/` (never tuned on)",
                      "Written after the round-8 fixes (Java's `\"XDH\"`; Python post-quantum names without underscore such as "
                      "`mldsa.MLDSA65PrivateKey`) and committed before the scanner was run on it (`9c0e9e3`), then measured once. "
                      "C with OpenSSL, PHP, Ruby, Swift, Terraform, Node, Python with paramiko and pycryptodome, Go SSH, "
                      "`openssl.cnf`, `sshd_config` and WebCrypto, with traps (URL paths that contain an algorithm name, prose, "
                      "an algorithm that is disabled rather than used). Reviewing that single measurement showed two labels "
                      "missing under the rules above (`ecdh.generateKeys()`, `ecdh.computeSecret()`: a variable named after the "
                      "primitive); they were added in a separate commit. Raw measurement before that fix: precision 0.94, "
                      "recall 0.98 (3 false alarms, 1 miss).")
    lines += _section(dev, "Improvement corpora: `bench/corpus/` + earlier rounds", "Optimistic by construction.")
    lines += ["## Known weaknesses", "",
              "- Node's `generateKeyPairSync(\"ec\", …)` (and `\"rsa\"`, `\"dsa\"`) is not recognised: the key type is a "
              "lowercase word too common to match alone (the round-8 miss).",
              "- A URL path or route name that contains an algorithm name (`\"/admin/audit/md5-usage\"`) is reported: "
              "strings without spaces are read as identifiers (the round-8 false alarm).",
              "- Line by line, no data flow: `cipher.decrypt(data)` after `cipher = DES3.new(...)` is not linked to DES; "
              "a key size set on another line (`g.init(128)` after `KeyGenerator.getInstance(\"AES\")`) is not seen.",
              "- Rounds 6 to 8 (169 uses in 40 files): 1 false alarm in all. The masks for prose, declarations and image "
              "names hold; each new corpus still finds one or two identifiers the rules do not know yet.", ""]
    return "\n".join(lines)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--write", action="store_true", help="write bench/ACCURACY.md and bench/accuracy.json")
    a = p.parse_args(argv)
    dev_rows = evaluate(ROOT) + [dict(r, file=f"{os.path.basename(d)}/{r['file']}") for d in ROUNDS[:-1] for r in evaluate(d)]
    dev, ctrl = report(dev_rows), report(evaluate(CONTROL))
    md = to_markdown(dev, ctrl)
    print(md)
    if a.write:
        open(os.path.join(HERE, "ACCURACY.md"), "w", encoding="utf-8").write(md)
        json.dump({"improvement": dev, "control": ctrl}, open(os.path.join(HERE, "accuracy.json"), "w", encoding="utf-8"), indent=1)
    return dev, ctrl


if __name__ == "__main__":
    main()
