"""`pqc diff before.json after.json`: what changed between two `pqc scan` reports, locally.

Findings: same rules as the pull-request comment (line numbers ignored, the same code moved to another file counts
as moved, not removed + added; what the project newly asks to ignore is counted apart, not as fixed). Dependencies: compared by (file, name): added, removed, version or status changed.
Certificates and private keys: compared by (file, kind, subject, key, expiry): added, removed, newly expired.
A report made without dependency or certificate analysis (older version, --no-deps, --no-certs) is not compared on
that part, instead of reporting everything as added.

Exit code: 0, or 1 with --fail-on LEVEL when the change adds a finding at that level or above, or a private key."""
import argparse
import json
import os
import sys

from .i18n import MSG, add_lang_arg, lang, pick, set_lang
from .deps import RENAMED
from .coverage import share_text, shares
from .ignore import MARK
from .pr_comment import ORDER, diff as findings_diff, ignored_labels

TXT = {
    "desc": {"en": "Compare two `pqc scan` JSON reports: findings, dependencies and certificates added or removed",
             "fr": "Compare deux rapports JSON de `pqc scan` : constats, dépendances et certificats ajoutés ou retirés"},
    "before": {"en": "report before the change", "fr": "rapport avant le changement"},
    "after": {"en": "report after the change", "fr": "rapport après le changement"},
    "out": {"en": "also write the Markdown to this file", "fr": "écrire aussi le Markdown dans ce fichier"},
    "json": {"en": "write the differences as JSON to this file", "fr": "écrire les différences en JSON dans ce fichier"},
    "html": {"en": "write a self-contained before/after HTML page to this file", "fr": "écrire une page HTML avant/après autonome dans ce fichier"},
    "fail": {"en": "exit code 1 if the change adds a finding at this level or above, or a private key",
             "fr": "code de sortie 1 si le changement ajoute un constat de ce niveau ou plus, ou une clé privée"},
    "title": {"en": "## What changed between the two reports", "fr": "## Ce qui a changé entre les deux rapports"},
    "score": {"en": "Score:", "fr": "Score :"}, "unchanged": {"en": "unchanged", "fr": "inchangé"},
    "shares": {"en": "⚠️ Share of the code that was read: {x} before, {y} after. The score says nothing about the rest.", "fr": "⚠️ Part du code qui a été lue : {x} avant, {y} après. Le score ne dit rien du reste."},
    "findings": {"en": "### Findings", "fr": "### Constats"},
    "none": {"en": "No cryptography added or removed.", "fr": "Aucune cryptographie ajoutée ou retirée."},
    "ignored": {"en": "⚠️ **{n}**, which is not a fix: {x}.", "fr": "⚠️ **{n}**, ce n'est pas une correction : {x}."},
    "counting": {"en": " With them, the score would be {s}/100.", "fr": " Avec eux, le score serait de {s}/100."},
    "restored": {"en": "{n}: {x}.", "fr": "{n} : {x}."},
    "marked": {"en": "lines marked `pqc: ignore`", "fr": "lignes marquées `pqc: ignore`"},
    "fhead": {"en": "| | Algorithm | Risk | Where | Code |\n|---|---|---|---|---|",
              "fr": "| | Algorithme | Risque | Où | Code |\n|---|---|---|---|---|"},
    "more": {"en": "… and {n} more", "fr": "… et {n} de plus"},
    "deps": {"en": "### Dependencies", "fr": "### Dépendances"},
    "nodeps": {"en": "Not compared: one of the reports has no dependency analysis (made before 0.9 or with `--no-deps`).",
               "fr": "Non comparées : l'un des rapports n'a pas d'analyse des dépendances (fait avant la 0.9 ou avec `--no-deps`)."},
    "depsame": {"en": "No change.", "fr": "Aucun changement."},
    "dhead": {"en": "| | Dependency | Before | After | Where |\n|---|---|---|---|---|",
              "fr": "| | Dépendance | Avant | Après | Où |\n|---|---|---|---|---|"},
    "certs": {"en": "### Certificates and keys", "fr": "### Certificats et clés"},
    "nocerts": {"en": "Not compared: one of the reports has no certificate inventory (made before 0.9 or with `--no-certs`).",
                "fr": "Non comparés : l'un des rapports n'a pas d'inventaire des certificats (fait avant la 0.9 ou avec `--no-certs`)."},
    "chead": {"en": "| | File | What | Status |\n|---|---|---|---|", "fr": "| | Fichier | Quoi | État |\n|---|---|---|---|"},
    "pkey": {"en": "🔑 private key", "fr": "🔑 clé privée"}, "expired": {"en": "expired", "fr": "expiré"},
    "valid": {"en": "valid until {d}", "fr": "valide jusqu'au {d}"},
    "nowexp": {"en": "now expired", "fr": "désormais expiré"},
    "fail_msg": {"en": "pqc diff: the change adds {what} (--fail-on {lvl})", "fr": "pqc diff : le changement ajoute {what} (--fail-on {lvl})"},
    "fail_f": {"en": "{n} at {lvl} or above", "fr": "{n} de niveau {lvl} ou plus"},
}
PLURAL = {"added": {"en": ("added", "added"), "fr": ("ajouté", "ajoutés")},
          "removed": {"en": ("removed", "removed"), "fr": ("retiré", "retirés")},
          "moved": {"en": ("moved to another file", "moved to another file"), "fr": ("déplacé dans un autre fichier", "déplacés dans un autre fichier")},
          "ignored": {"en": ("newly ignored", "newly ignored"), "fr": ("désormais ignoré", "désormais ignorés")},
          "restored": {"en": ("no longer ignored", "no longer ignored"), "fr": ("n'est plus ignoré", "ne sont plus ignorés")},
          "critical": {"en": ("critical", "critical"), "fr": ("critique", "critiques")},
          "finding": {"en": ("finding", "findings"), "fr": ("constat", "constats")},
          "pkey": {"en": ("private key", "private keys"), "fr": ("clé privée", "clés privées")}}
RISK = {"CRITICAL": {"en": "🔴 Critical", "fr": "🔴 Critique"}, "HIGH": {"en": "🟠 High", "fr": "🟠 Élevé"},
        "MEDIUM": {"en": "🟡 Medium", "fr": "🟡 Moyen"}, "INFO": {"en": "🟢 Post-quantum", "fr": "🟢 Post-quantique"}}
STATUS = {"upgrade": {"en": "▲ upgrade", "fr": "▲ à mettre à jour"}, "classical": {"en": "⛔ classical only", "fr": "⛔ classique uniquement"},
          "check": {"en": "? check", "fr": "? à vérifier"}, "ready": {"en": "✓ ready", "fr": "✓ prêt"}, "pqc": {"en": "◆ post-quantum", "fr": "◆ post-quantique"}}
LEVELS = ["critical", "high", "medium", "any"]


def _(key, **kw):
    return pick(TXT[key]).format(**kw)


def _n(n, key):
    """'1 added' / '2 added'; in French '1 ajouté' / '2 ajoutés'."""
    one, many = pick(PLURAL[key])
    return f"{n} {one if n == 1 else many}"


def _cell(s):
    return str(s).replace("|", "\\|").replace("`", "'")


# ---------------------------------------------------------------- dependencies
def _version(d):
    v = d.get("locked") or d.get("declared") or ""
    return v


def deps_diff(before, after):
    """None when one report has no dependency analysis; otherwise added / removed / changed (version or status)."""
    if "dependencies" not in before or "dependencies" not in after:
        return None
    key = lambda d: (d["file"], d["name"])
    b = {key(d): d for d in before["dependencies"]}
    a = {key(d): d for d in after["dependencies"]}
    changed = [(b[k], a[k]) for k in a if k in b and (_version(b[k]) != _version(a[k]) or b[k]["status"] != a[k]["status"])]
    added, removed = [a[k] for k in a if k not in b], [b[k] for k in b if k not in a]
    # an artifact replaced by its new name (bcprov-jdk15on -> bcprov-jdk18on) is one change, not a removal + an addition
    for old in list(removed):
        new = RENAMED.get((old.get("ecosystem"), old["name"]))
        match = next((x for x in added if x["name"] == new and x["file"] == old["file"]), None)
        if match:
            removed.remove(old); added.remove(match); changed.append((old, match))
    return {"added": added, "removed": removed, "changed": changed}


# ---------------------------------------------------------------- certificates
def _ckey(c):
    return (c["file"], c["kind"], c.get("subject", ""), c.get("key", ""), c.get("not_after", ""))


def certs_diff(before, after):
    if "certificates" not in before or "certificates" not in after:
        return None
    b = {_ckey(c): c for c in before["certificates"]}
    a = {_ckey(c): c for c in after["certificates"]}
    return {"added": [a[k] for k in a if k not in b], "removed": [b[k] for k in b if k not in a],
            "expired": [a[k] for k in a if k in b and a[k].get("expired") and not b[k].get("expired")]}


# ---------------------------------------------------------------- everything
def compare(before, after):
    return {"score": (before["score"], after["score"]), "grade": (before.get("grade"), after.get("grade")),
            "partial": (bool(before.get("partial")), bool(after.get("partial"))), "shares": shares(before, after),
            "findings": findings_diff(before, after), "dependencies": deps_diff(before, after),
            "certificates": certs_diff(before, after)}


def _cert_what(c):
    if c["kind"] == "private-key":
        return pick(TXT["pkey"]) + (f" ({c['key']})" if c.get("key") else "")
    size = f" {c['key_size']}" if c.get("key_size") and c.get("key") in ("RSA", "DSA") else ""
    return f"{c['subject']} ({c['key']}{size}, {c['signature']})"


def _cert_state(c):
    if c["kind"] == "private-key":
        return pick(RISK["CRITICAL"])
    return _("expired") if c.get("expired") else _("valid", d=c.get("not_after", "?"))


def _by(findings):
    return ", ".join(f"{pick(TXT['marked']) if k == MARK else f'`{_cell(k)}`'} ({n})" for k, n in ignored_labels(findings))


def to_markdown(d, max_rows=30):
    (s0, s1), (g0, g1) = d["score"], d["grade"]
    known = s0 is not None and s1 is not None           # a report where no file was read has no score
    delta = s1 - s0 if known else 0
    show = lambda s, g, partial: "–" if s is None else (pick(MSG["md_most"]) if partial else "") + f"{s}/100 ({g})"
    out = [_("title"), "", f"**{_('score')} {show(s0, g0, d['partial'][0])} → {show(s1, g1, d['partial'][1])}** "
           + (f"({'+' if delta > 0 else '−'}{abs(delta)})" if delta else f"({_('unchanged')})" if known else ""), ""]
    if d["shares"]:
        out += [_("shares", **dict(zip("xy", (share_text(p, lang()) for p in d["shares"])))), ""]

    f = d["findings"]
    out += [_("findings"), ""]
    if f["ignored"]:
        same = f.get("score_counting")
        out += [_("ignored", n=_n(len(f["ignored"]), "ignored"), x=_by(f["ignored"])) + ("" if same is None or same == s1 else _("counting", s=same)), ""]
    if f["restored"]:
        out += [_("restored", n=_n(len(f["restored"]), "restored"), x=_by(f["restored"])), ""]
    if not f["added"] and not f["removed"]:
        out.append(_("none") + (f" {_n(f['moved'], 'moved')}." if f["moved"] else ""))
    else:
        crit = sum(1 for x in f["added"] if x["risk"] == "CRITICAL")
        parts = [f"**{_n(len(f['added']), 'added')}**" + (f" ({_n(crit, 'critical')})" if crit else ""),
                 f"**{_n(len(f['removed']), 'removed')}**"] + ([_n(f["moved"], "moved")] if f["moved"] else [])
        out += [" · ".join(parts), "", _("fhead")]
        for sign, xs in (("➕", f["added"]), ("➖", f["removed"])):
            xs = sorted(xs, key=lambda x: (ORDER.get(x["risk"], 9), x["file"], x["line"]))
            for x in xs[:max_rows]:
                out.append(f"| {sign} | {x['algorithm']} | {pick(RISK.get(x['risk'], {'en': x['risk']}))} | `{x['file']}:{x['line']}` | `{_cell(x.get('snippet', '')[:70])}` |")
            if len(xs) > max_rows:
                out.append(f"| {sign} | {_('more', n=len(xs) - max_rows)} | | | |")

    dd = d["dependencies"]
    out += ["", _("deps"), ""]
    if dd is None:
        out.append(_("nodeps"))
    elif not (dd["added"] or dd["removed"] or dd["changed"]):
        out.append(_("depsame"))
    else:
        out.append(_("dhead"))
        st = lambda x: f"`{_cell(_version(x) or '—')}` {pick(STATUS.get(x['status'], {'en': x['status']}))}"
        for x in dd["added"]:
            out.append(f"| ➕ | `{x['name']}` | | {st(x)} | `{x['file']}:{x['line']}` |")
        for x in dd["removed"]:
            out.append(f"| ➖ | `{x['name']}` | {st(x)} | | `{x['file']}` |")
        for x, y in dd["changed"]:
            name = f"`{y['name']}`" if x["name"] == y["name"] else f"`{x['name']}` → `{y['name']}`"
            out.append(f"| ↻ | {name} | {st(x)} | {st(y)} | `{y['file']}:{y['line']}` |")

    cd = d["certificates"]
    out += ["", _("certs"), ""]
    if cd is None:
        out.append(_("nocerts"))
    elif not (cd["added"] or cd["removed"] or cd["expired"]):
        out.append(_("depsame"))
    else:
        out.append(_("chead"))
        for sign, xs in (("➕", cd["added"]), ("➖", cd["removed"])):
            for c in xs:
                out.append(f"| {sign} | `{c['file']}` | {_cell(_cert_what(c))} | {_cert_state(c)} |")
        for c in cd["expired"]:
            out.append(f"| ⏰ | `{c['file']}` | {_cell(_cert_what(c))} | {_('nowexp')} |")
    return "\n".join(out) + "\n"


HTML_TEMPLATE = os.path.join(os.path.dirname(__file__), "diff_template.html")
HTML_TITLE = {"en": "Before and after: what the migration changed", "fr": "Avant et après : ce que la migration a changé"}
HTML_DESC = {"en": "Post-quantum migration measured with pqc diff: score {b} → {a}, {f} uses of vulnerable cryptography fixed, {t} still to migrate.",
             "fr": "Migration post-quantique mesurée avec pqc diff : score {b} → {a}, {f} usages de crypto vulnérable corrigés, {t} encore à migrer."}


def _reason(report, label):
    return next((e["reason"] for e in (report.get("ignored") or {}).get("entries", []) if label in (e["word"], f"{e['word']} in {e['where']}")), "")


def to_html(d, before, after):
    """A self-contained page: score before/after, what is fixed, what is left (with what to do), post-quantum in place,
    dependencies and certificates. Styles and icon come from the dashboard template, so both pages look alike."""
    import html as _html
    from . import dashboard
    dash = open(dashboard.TEMPLATE_PATH, encoding="utf-8").read()
    style = dash[dash.index("<style>"):dash.index("</style>") + len("</style>")]
    icon = next(l for l in dash.splitlines() if l.startswith('<link rel="icon"'))
    keep = ("rule", "algorithm", "risk", "file", "line", "snippet", "recommendation")
    slim = lambda fs: [{k: f.get(k) for k in keep} for f in fs]
    data = {"before": {"target": before.get("target", ""), "score": before["score"], "grade": before.get("grade"), "partial": d["partial"][0]},
            "after": {"target": after.get("target", ""), "score": after["score"], "grade": after.get("grade"), "partial": d["partial"][1], "findings": slim(after["findings"])},
            "shares": d["shares"] and [share_text(p, lang()) for p in d["shares"]],
            "fixed": slim(d["findings"]["removed"]), "added": slim(d["findings"]["added"]),
            "deps": d["dependencies"], "certs": d["certificates"],
            "ignored": {"n": len(d["findings"]["ignored"]), "restored": len(d["findings"]["restored"]), "score": d["findings"].get("score_counting"),
                        "rows": [[None if k == MARK else k, n, _reason(after, k)] for k, n in ignored_labels(d["findings"]["ignored"])]}}
    fixed = sum(1 for f in d["findings"]["removed"] if f["risk"] != "INFO")
    todo = sum(1 for f in after["findings"] if f["risk"] != "INFO")
    lg = lang()
    show = lambda s: "–" if s is None else s
    desc = HTML_DESC[lg].format(b=show(before["score"]), a=show(after["score"]), f=fixed, t=todo)
    payload = json.dumps(data, ensure_ascii=False).replace("<", "\\u003c")        # scanned code may hold "</script>" or "<!--<script>"
    tpl = open(HTML_TEMPLATE, encoding="utf-8").read()
    return (tpl.replace("/*__DATA__*/null", payload).replace('lang="__LANG__"', f'lang="{lg}"')
               .replace("__TITLE__", HTML_TITLE[lg]).replace("__DESC__", _html.escape(desc, quote=True))
               .replace("__STYLE__", style).replace("__ICON__", icon))


def failures(d, level):
    """What makes --fail-on LEVEL fail: added findings at that level or above, and added private keys."""
    if not level:
        return []
    cut = {"critical": 0, "high": 1, "medium": 2, "any": 3}[level]
    bad = [x for x in d["findings"]["added"] if ORDER.get(x["risk"], 9) <= cut]
    keys = [c for c in (d["certificates"] or {"added": []})["added"] if c["kind"] == "private-key"]
    lvl = pick(RISK[{"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "any": "INFO"}[level]])
    out = []
    if bad:
        out.append(_("fail_f", n=_n(len(bad), "finding"), lvl=lvl))
    if keys:
        out.append(_n(len(keys), "pkey"))
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(prog="pqc diff", description=_("desc"))
    ap.add_argument("before", help=_("before"))
    ap.add_argument("after", help=_("after"))
    ap.add_argument("--out", help=_("out"))
    ap.add_argument("--json", help=_("json"))
    ap.add_argument("--html", help=_("html"))
    ap.add_argument("--fail-on", choices=LEVELS, help=_("fail"))
    add_lang_arg(ap)
    a = ap.parse_args(argv)
    set_lang(a.lang)
    load = lambda p: json.load(open(p, encoding="utf-8"))
    before, after = load(a.before), load(a.after)
    d = compare(before, after)
    md = to_markdown(d)
    print(md)
    if a.out:
        open(a.out, "w", encoding="utf-8").write(md)
    if a.json:
        json.dump(dict(d, dependencies=d["dependencies"] and dict(d["dependencies"], changed=[{"before": x, "after": y} for x, y in d["dependencies"]["changed"]])),
                  open(a.json, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    if a.html:
        open(a.html, "w", encoding="utf-8").write(to_html(d, before, after))
    bad = failures(d, a.fail_on)
    if bad:
        print(_("fail_msg", what=" + ".join(bad), lvl=a.fail_on), file=sys.stderr)
        sys.exit(1)
    return d


if __name__ == "__main__":
    main()
