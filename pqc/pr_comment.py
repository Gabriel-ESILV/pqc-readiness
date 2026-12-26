"""Markdown comment for a pull request, built from a `pqc scan` JSON report (used by the GitHub Action)."""
import argparse
import json
import os
from collections import Counter

MARKER = "<!-- pqc-readiness-report -->"
from .coverage import share_text, shares
from .i18n import MSG, normalize_risk

RISK = {"CRITICAL": "🔴 Critical", "HIGH": "🟠 High", "MEDIUM": "🟡 Medium", "INFO": "🟢 Post-quantum"}
ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "INFO": 3}
ADVICE = {
    "RSA": "ML-KEM-768 for key exchange (hybrid with X25519), ML-DSA-65 for signatures",
    "ECDH": "hybrid X25519 + ML-KEM-768", "DH": "ML-KEM-768 in hybrid mode",
    "ECDSA": "ML-DSA-65 (FIPS 204), or SLH-DSA for long-term signatures", "DSA": "ML-DSA-65 (FIPS 204)",
    "MD5": "SHA-256 minimum", "SHA1": "SHA-256 minimum", "DES": "AES-256-GCM", "RC4": "AES-256-GCM", "MD4": "SHA-256 minimum", "BLOWFISH": "AES-256-GCM", "AES128": "AES-256",
    "PQC": "already post-quantum: check FIPS compliance",
}


def _norm(report):
    return [dict(x, risk=normalize_risk(x["risk"])) for x in report["findings"]]   # reports from ≤ 0.7 use French codes


def _ignored(report):
    """Findings the project asks not to count; None for a report made before they were kept."""
    return (report["ignored"] or {}).get("findings", []) if "ignored" in report else None


def _what(x):
    """What a finding is, independent of where it sits: rule + the code itself, without its comment and
    whitespace-insensitive (removing `# legacy !` at the end of a line does not make the same code new)."""
    from .scanner import file_kind, strip_comment
    code = strip_comment(x.get("snippet", ""), file_kind(x.get("file", "")), False)[0]
    return (x["rule"], " ".join(code.split()))


def _minus(xs, ys, key):
    """Multiset difference xs − ys on key, keeping the elements of xs (a line can appear several times)."""
    left = Counter(key(y) for y in ys)
    out = []
    for x in xs:
        k = key(x)
        if left[k]:
            left[k] -= 1
        else:
            out.append(x)
    return out


def diff(base, head):
    """Findings added and removed by a change. Line numbers are ignored (they shift with every edit);
    the same code moved to another file is reported as moved, not as removed + added. A finding the project now asks to
    ignore (a word in pqc-ignore.txt, a `pqc: ignore` comment) is not fixed: it is counted apart."""
    b, h = _norm(base), _norm(head)
    where = lambda x: (x["file"],) + _what(x)
    added, removed = _minus(h, b, where), _minus(b, h, where)
    moved_in = _minus(added, removed, _what)        # added code that did not exist anywhere before
    moved_out = _minus(removed, added, _what)
    moved = len(added) - len(moved_in)
    before, after = _ignored(base), _ignored(head)
    known = before is not None and after is not None
    now, again = (_minus(after, before, _what), _minus(before, after, _what)) if known else ([], [])
    out = {"added": _minus(moved_in, again, _what), "removed": _minus(moved_out, now, _what), "moved": moved,
           "ignored": now, "restored": again, "score": (base["score"], head["score"]), "shares": shares(base, head)}
    if now and head["score"] is not None:           # what the score would be if they were still counted
        from .scanner import readiness_score
        out["score_counting"] = readiness_score(h + now)
    return out


def ignored_labels(findings):
    """[(entry of pqc-ignore.txt or `pqc: ignore`, number of findings)], most numerous first."""
    return Counter(x["ignored_by"] for x in findings).most_common()


def _label(x):
    from .ignore import MARK
    return "lines marked `pqc: ignore`" if x == MARK else "`" + x.replace("`", "'") + "`"          # the path comes from the pull request too


def _diff_md(d, max_rows=15):
    s0, s1 = ("–" if s is None else s for s in d["score"])          # a branch where no file was read has no score
    delta = s1 - s0 if None not in d["score"] else 0
    out = ["", "#### What this pull request changes", ""]
    if d["shares"] and d["shares"][0] != d["shares"][1]:
        out += ["⚠️ Share of the code that was read: {} on the base branch, {} here. The score says nothing about the rest.".format(*(share_text(p, "en") for p in d["shares"])), ""]
    ignored = []
    if d["ignored"]:
        same = d.get("score_counting")
        ignored += ["", f"⚠️ **{len(d['ignored'])} newly ignored**, which is not a fix: " + ", ".join(f"{_label(k)} ({n})" for k, n in ignored_labels(d["ignored"]))
                    + ("." if same is None or same == s1 else f". With them, the score would be {same}.")]
    if d["restored"]:
        ignored += ["", f"{len(d['restored'])} no longer ignored: " + ", ".join(f"{_label(k)} ({n})" for k, n in ignored_labels(d["restored"])) + "."]
    if not d["added"] and not d["removed"]:
        out.append("No cryptography added or removed." + (f" {d['moved']} finding(s) only moved to another file." if d["moved"] else ""))
        return out + ignored
    crit_add = sum(1 for x in d["added"] if x["risk"] == "CRITICAL")
    parts = []
    if d["added"]:
        parts.append(f"**{len(d['added'])} added**" + (f" ({crit_add} critical)" if crit_add else ""))
    if d["removed"]:
        parts.append(f"**{len(d['removed'])} removed**")
    if d["moved"]:
        parts.append(f"{d['moved']} moved")
    out.append(" · ".join(parts) + f" · score {s0} → {s1}" + (f" ({'+' if delta > 0 else '−'}{abs(delta)})" if delta else " (unchanged)"))
    out += ignored + ["", "| | Algorithm | Risk | Where | Code |", "|---|---|---|---|---|"]
    for sign, xs in (("➕", d["added"]), ("➖", d["removed"])):
        xs = sorted(xs, key=lambda x: (ORDER.get(x["risk"], 9), x["file"], x["line"]))
        for x in xs[:max_rows]:
            code = x.get("snippet", "")[:70].replace("|", "\\|").replace("`", "'")
            out.append(f"| {sign} | {x['algorithm']} | {RISK.get(x['risk'], x['risk'])} | `{x['file']}:{x['line']}` | `{code}` |")
        if len(xs) > max_rows:
            out.append(f"| {sign} | … and {len(xs) - max_rows} more | | | |")
    return out


def _not_counted(report):
    """What the project asks to ignore, with its reasons: they come from the pull request, so they stay in code spans
    (no link, no mention)."""
    from .ignore import MARK, rows
    ig = report.get("ignored") or {}
    out = [f"{_label(label)} ({n}" + ("" if label == MARK else ", " + (f"`{' '.join(reason.replace('`', chr(39)).split())[:120]}`" if reason else "no reason given")) + ")"
           for label, n, reason in rows(ig)]
    wrong = [f"\n⚠️ `pqc-ignore.txt`, line {n} not understood: `{x.replace('`', chr(39))[:120]}`\n" for n, x in ig.get("wrong", [])[:5]]
    return ("\nNot counted, at the project's request: " + ", ".join(out[:20]) + (f" and {len(out) - 20} more" if len(out) > 20 else "") + "\n" if out else "") + "".join(wrong)


def _extras(report):
    """Dependencies and certificates to act on (they do not change the score)."""
    lines = []
    deps = [x for x in report.get("dependencies", []) if x["status"] in ("upgrade", "classical")]
    if deps:
        lines += ["", f"<details><summary>Dependencies to act on ({len(deps)})</summary>", "",
                  "| Dependency | Declared | Action | Where |", "|---|---|---|---|"]
        for x in deps[:15]:
            lines.append(f"| `{x['name']}` | `{x['declared']}` | {x['message'].replace('|', '/')} | `{x['file']}:{x['line']}` |")
        lines += ["", "</details>"]
    certs = [c for c in report.get("certificates", []) if c["kind"] == "private-key" or c.get("expired") or len(c["issues"]) > 1]
    if certs:
        lines += ["", f"<details><summary>Certificates and keys to act on ({len(certs)})</summary>", "",
                  "| File | What | Why |", "|---|---|---|"]
        for c in certs[:15]:
            what = "🔑 private key" if c["kind"] == "private-key" else f"{c['subject']} ({c['key']}, {c['signature']})"
            lines.append(f"| `{c['file']}` | {what.replace('|', '/')} | {'; '.join(c['issues'][1:] if c['kind'] == 'certificate' else c['issues'])} |")
        lines += ["", "</details>"]
    return lines


def render(report, cbom_name=None, run_url=None, max_lines=3, base=None):
    f = _norm(report)
    groups = {}
    for x in f:
        groups.setdefault(x["rule"], []).append(x)
    rows = sorted(groups.items(), key=lambda kv: (ORDER.get(kv[1][0]["risk"], 9), kv[0]))
    crit = sum(1 for x in f if x["risk"] == "CRITICAL")
    none = report["score"] is None
    partial = bool(report.get("partial")) and not none
    title = "no score, no file that pqc reads was found" if none else f"{'at most ' if partial else ''}{report['score']}/100 (grade {report['grade']})"
    head = (f"{MARKER}\n### 🔐 Post-quantum readiness: **{title}**\n\n"
            f"{report['files_scanned']} files scanned · {len(f)} findings · {crit} critical (broken by a quantum computer)\n")
    from .scanner import read_note
    note = read_note(report.get("unread"), report.get("read_share"), partial, not none, lambda key, **kw: MSG[key]["en"].format(**kw), "en")
    head += "\n" + note[2:] if note else ""
    head += _not_counted(report)
    d = diff(base, report) if base is not None else None
    if d:
        delta = 0 if None in d["score"] or d["ignored"] or d["restored"] or d["shares"] else d["score"][1] - d["score"][0]     # no arrow when the list itself or the part that was read changed: said below
        if delta:
            head = head.replace("**\n\n", f"** {'▲' if delta > 0 else '▼'} {abs(delta)} vs the base branch\n\n", 1)
        head += "\n".join(_diff_md(d)) + "\n"
    if not f:
        return head + ("" if none else "\nNo vulnerable cryptography found in what was read.\n" if partial else "\nNo vulnerable cryptography found. 🎉\n") + "\n".join(_extras(report)) + ("\n" if _extras(report) else "")
    lines = ["", "| Algorithm | Risk | Where | Migrate to |", "|---|---|---|---|"]
    if d:
        lines = ["", f"<details><summary>Full inventory of the branch ({len(f)} findings)</summary>", ""] + lines[1:]
    for rule, xs in rows:
        where = ", ".join(f"`{x['file']}:{x['line']}`" for x in xs[:max_lines]) + (f" +{len(xs) - max_lines}" if len(xs) > max_lines else "")
        lines.append(f"| {xs[0]['algorithm']} | {RISK.get(xs[0]['risk'], xs[0]['risk'])} | {where} | {ADVICE.get(rule, xs[0]['recommendation'])} |")
    if d:
        lines += ["", "</details>"]
    lines += _extras(report)
    tail = ["", "<sub>Score: each distinct vulnerable algorithm costs 20 (critical), 8 (high) or 4 (medium) points, up to ×2 with wide use. "
            "Add `# pqc: ignore` at the end of a line to dismiss an accepted use, or a word that means something else in the whole project to `pqc-ignore.txt`."]
    if cbom_name:
        pages = [name for name, f in (("HTML dashboard", "pqc_dashboard.html"), ("before/after page", "pqc_diff.html")) if os.path.exists(f)]
        tail.append(f"{', '.join(pages + ['CycloneDX 1.6 CBOM'])} attached to the workflow run as `{cbom_name}`.")
    if run_url:
        tail.append(f"[Workflow run]({run_url})")
    tail.append("Generated by [pqc-readiness](https://github.com/Gabriel-ESILV/pqc-readiness).</sub>")
    return head + "\n".join(lines) + "\n" + " ".join(tail[:1]) + "\n" + " · ".join(tail[1:]) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("report"); ap.add_argument("--cbom-name"); ap.add_argument("--run-url"); ap.add_argument("--out", default="pqc_comment.md")
    ap.add_argument("--base", help="report of the base branch: the comment then starts with what the change adds and removes")
    a = ap.parse_args(argv)
    base = json.load(open(a.base, encoding="utf-8")) if a.base and os.path.exists(a.base) else None
    md = render(json.load(open(a.report, encoding="utf-8")), a.cbom_name, a.run_url, base=base)
    open(a.out, "w", encoding="utf-8").write(md)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8").write(md.replace(MARKER, "") + "\n")
    print(md)


if __name__ == "__main__":
    main()
