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

from pqc.rules import RULES_BY_ID, family
from pqc.scanner import EXTENSIONS, file_kind, scan_file

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "corpus")          # development corpus: the scanner was improved while looking at it
# Each round: improve the scanner on the corpora of the previous rounds, then measure it once on a
# new control corpus written afterwards. The control of round k becomes an improvement corpus in round k+1.
ROUNDS = [os.path.join(HERE, f"round{k}") for k in (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14)]
CONTROL = ROUNDS[-1]
TAG = re.compile(r"expect(-next)?:\s*([A-Z0-9_]+(?:\s*,\s*[A-Z0-9_]+)*)")
LANG = {".cpp": "C++", ".h": "C", ".env": "Config", ".dockerfile": "Docker", ".sh": "Shell", ".bash": "Shell", ".zsh": "Shell", ".swift": "Swift", "": "Config", ".sshconf": "Config", ".cnf": "Config", ".tf": "Config", ".php": "PHP", ".rb": "Ruby", ".kt": "Kotlin", ".py": "Python", ".java": "Java", ".js": "JavaScript", ".ts": "TypeScript", ".go": "Go", ".cs": "C#",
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
             f"({rep['n_files']} files, {rep['n_labels']} labelled uses: {o['tp']} found, {o['fp']} false alarm{'s' if o['fp'] != 1 else ''}, {o['fn']} missed). "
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
    (9, "bench/round9/", 12, 0.96, 0.98, 0.98),
    (10, "bench/round10/", 12, 0.98, 0.88, 0.88),
    (11, "bench/round11/", 12, 1.00, 0.98, 0.98),
    (12, "bench/round12/", 12, 0.98, 0.89, 0.89),
    (13, "bench/round13/", 12, 1.00, 0.95, 0.95),
]


def _real_code():
    """The measure on open-source projects (bench/real.py), as recorded at the end of each round, before its errors were fixed."""
    h = json.load(open(os.path.join(HERE, "real_code", "history.json"), encoding="utf-8"))
    part = [r for r in h if r.get("only") or r.get("about")]                              # rounds about a few file types or a few algorithms stand apart
    h = [r for r in h if r not in part]
    names = lambda r: re.sub(r", (?=\w+$)", " and ", ", ".join(RULES_BY_ID[x].algorithm for x in r["about"].split()))
    what = lambda r: (f"Round {r['round']} read only the {', '.join(f'`{x}`' for x in r['only'].split())} files of {r['projects']} other projects, as soon as the scanner could open them: " if r.get("only") else
                      f"Round {r['round']} read only what the scanner says of {names(r)}, which no rule knew before, in {r['projects']} other projects: ")
    again = lambda r: r["second_look"]["found"] / r["second_look"]["lines"]
    floor = json.load(open(os.path.join(HERE, "real_code", "floor.json"), encoding="utf-8"))
    read, false = sum(r["read"] for r in h), sum(r["false"] for r in h)
    lines = ["## On real projects", "",
             f"{sum(r['projects'] for r in h)} open-source projects the scanner had never seen, in {len(h)} rounds. The list of a round is committed before any scan; "
             "lines are then drawn at random and read one by one. Protocol, projects and the verdict on every line: [`bench/real_code/`](real_code/README.md).", "",
             "| Round | Projects | Files read | Findings | Findings read | False alarms | Precision | Weighted by project size | Candidate lines read | Misses | Recall, lines drawn | Recall, second look |",
             "|---|---|---|---|---|---|---|---|---|---|---|---|"]
    lines += [f"| {r['round']} | {r['projects']} | {r['files']:,} | {r['findings']:,} | {r['read']} | {r['false']} | {r['precision']:.2f} | {r['precision_weighted']:.2f} | "
              f"{r['candidates_read']} | {r['missed']} | {r['recall_estimated']:.2f} | **{again(r):.2f}** |" for r in h]
    look = [sum(r["second_look"][k] for r in h) for k in ("found", "lines")]
    return lines + ["", f"Over the {len(h)} rounds, {false} of the {read:,} findings read were wrong: **about one in {round(read / false)}**. These are the honest figures, taken before the errors "
                    "of a round are fixed. \"Weighted\" counts each project by its number of findings. Both recalls are maxima, since a miss only shows if somebody knows the name. The first one goes by the lines drawn; the second look, by all that turns up when every "
                    f"name close to cryptography is read as well. It came on 29 December 2026 for rounds 1 to 4 and was part of the round from round 9 on: the scanners of these rounds had found {look[0]:,} of the {look[1]:,} lines, **{100 * look[0] / look[1]:.0f} %** "
                    "([how it was done](real_code/README.md#the-second-look-at-every-round-29-december-2026)).", "",
                    *(what(r) + f"{r['files']:,} files, {r['findings']:,} findings, {r['read']} of them read, {r['false']} wrong, **precision {r['precision']:.2f}**; {r['candidates_read']} candidate lines read, {r['missed']} misses, "
                      f"recall at most {r['recall_estimated']:.2f} going by them, {again(r):.2f} with the names known since.\n" for r in part),
                    f"With today's rules the same lines must give at least {floor['precision']:.3f} and {floor['recall']:.2f} (`python -m bench.real --check`, every week in CI). "
                    "That figure flatters the scanner: these lines served to correct it.", ""]


def to_markdown(dev, ctrl):
    f = lambda v: f"{v:.2f}"
    k = len(HISTORY) + 1
    lines = ["# Scanner accuracy", ""] + _real_code() + ["## On code written for the measurement", "",
             "Measured with `python -m bench.accuracy` on hand-labelled code. "
             "Labelling rules: [`bench/corpus/README.md`](corpus/README.md). The tests fail if any score drops.", "",
             "**Method.** Each round, the scanner is improved while looking at the errors on the corpora of the previous rounds, "
             "then measured **once** on a new control corpus written afterwards. The control score is the honest one; the corpora "
             "used for improvements score high by construction. A control corpus is never edited to flatter the scanner.", "",
             "| Round | Control corpus | Precision | Recall | Recall on file types the scanner reads |", "|---|---|---|---|---|"]
    lines += [f"| {r} | `{d}` ({n} files) | {p:.2f} | {rc:.2f} | {rr:.2f} |" for r, d, n, p, rc, rr in HISTORY]
    lines += [f"| {k} (current) | `bench/round{k}/` ({ctrl['n_files']} files) | {f(ctrl['overall']['precision'])} | "
              f"{f(ctrl['overall']['recall'])} | {f(ctrl['readable']['recall'])} |", ""]
    lines += _section(ctrl, f"Round {k} control: `bench/round{k}/` (never tuned on)",
                      "Written after the round-14 fixes (`ssh-dss`, PHP `OPENSSL_KEYTYPE_EC`, pyca `EllipticCurve…Key` types) and "
                      "committed before the scanner was run on it (`7672ee1`), then measured once. Authentication and server "
                      "configuration: Django settings, jsonwebtoken, ASP.NET `SecurityAlgorithms`, RustCrypto `rsa` and `p256`, "
                      "the JCA (`KeyFactory`, `SecretKeyFactory`, `Mac`), keytool, Apache `SSLOpenSSLConfCmd`, `openssl.cnf`, "
                      "Kafka client properties, Kubernetes ingress annotations, golang-jwt, Tink key templates; traps: names "
                      "imported under another name (`SigningKey`), environment variables ending in `_ES` / `_RS`, `bcrypt`, "
                      "messages naming algorithms. No error: this corpus stayed within what the rules know, so the next one "
                      "has to go further from it.")
    lines += _section(dev, "Improvement corpora: `bench/corpus/` + earlier rounds", "Optimistic by construction.")
    lines += ["## Known weaknesses", "",
              "- **Words with another meaning.** DSA is the Digital Services Act in Discourse and dynamic shared memory in PostgreSQL, `sha1` a commit id in Git, "
              "`dss` a DNS server in HAProxy. The rules know the cases met so far; the next project will bring its own. `# pqc: ignore` at the end of a line dismisses it, a line in `pqc-ignore.txt` dismisses the word in a folder or in the whole project.",
              "- An elliptic-curve key behind an imported alias is not seen: `SigningKey` from `p256::ecdsa` names no "
              "algorithm on the line where it is used. The corpus rules do not label it either (round 14): finding it would need "
              "to follow imports.",
              "- An identifier that only mentions an algorithm (`md5Audit` as a route key) is reported, like a variable "
              "that holds one (round 8): telling them apart would need to know what the variable holds.",
              "- Line by line, no data flow: `cipher.decrypt(data)` after `cipher = DES3.new(...)` is not linked to DES; "
              "a key size set on another line (`g.init(128)` after `KeyGenerator.getInstance(\"AES\")`) is not seen.",
              "- Rounds 6 to 14 (511 uses in 112 files): 5 false alarms in all. Recall depends on how far a corpus is "
              "from what the rules know: 0.88 on round 10, the first aimed at post-quantum code; 0.98 on round 11; 0.89 "
              "on round 12, whose libraries name keys by class rather than by algorithm; 0.95 on round 13; 1.00 on round 14, "
              "which stayed within what the rules know.", ""]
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
