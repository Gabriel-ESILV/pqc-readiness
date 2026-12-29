"""Write docs/scan-rules.js: the scanner's rules and line filters, for the in-browser scanner (docs/scan-engine.js),
and docs/dashboard-template.html, the copy of the dashboard's template that the page fills (docs/scan-export.js).

One source: everything comes from pqc/rules.py and pqc/scanner.py. Python's case-insensitive rules with
case-sensitive parts `(?-i:…)` are rewritten for browsers that do not support regex modifiers: the pattern is
compiled without the `i` flag and every letter outside a `(?-i:…)` group becomes `[xX]` (inside a character class,
the other case is added). tests/test_scan_js.py checks that every rewritten pattern matches exactly like the
original on every line of every corpus, and that this file is up to date.

    python tools/export_rules.py
"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from pqc import ignore as I  # noqa: E402
from pqc import markup as K  # noqa: E402
from pqc import rules as R  # noqa: E402
from pqc import scanner as S  # noqa: E402

OUT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "docs", "scan-rules.js")
TEMPLATE_OUT = os.path.join(os.path.dirname(OUT), "dashboard-template.html")


def _swap(c):
    return c.swapcase() if c.isalpha() and c.isascii() else None


def _class(src, i, insensitive):
    """Copy a character class starting at src[i] == '['; returns (text, next index)."""
    j, out, items = i + 1, ["["], []
    if j < len(src) and src[j] == "^":
        out.append("^"); j += 1
    first = True
    while j < len(src) and (src[j] != "]" or first):
        first = False
        if src[j] == "\\":
            items.append(src[j:j + 2]); j += 2
        elif j + 2 < len(src) and src[j + 1] == "-" and src[j + 2] != "]":
            items.append(src[j:j + 3]); j += 3
        else:
            items.append(src[j]); j += 1
    extra = []
    if insensitive:
        for it in items:
            if len(it) == 1 and _swap(it) and _swap(it) not in items:
                extra.append(_swap(it))
            elif len(it) == 3 and it[1] == "-" and it[0].isalpha() and it[2].isalpha() and it[0].isascii():
                sw = _swap(it[0]) + "-" + _swap(it[2])
                if sw not in items:
                    extra.append(sw)
    out += items + extra + ["]"]
    return "".join(out), j + 1


def to_js(src, insensitive):
    """Python regex -> JS regex source with the same meaning, compiled WITHOUT the i flag."""
    out, i, stack = [], 0, []
    sens = lambda: (stack[-1] if stack else not insensitive)
    while i < len(src):
        c = src[i]
        if c == "\\":
            nxt = src[i + 1]
            if nxt.isalpha() and nxt not in "bBdDsSwWnrtfvu":
                raise ValueError(f"escape \\{nxt} not handled in {src!r}")
            out.append(src[i:i + 2]); i += 2
        elif c == "[":
            txt, i = _class(src, i, not sens())
            out.append(txt)
        elif src.startswith("(?-i:", i):
            stack.append(True); out.append("(?:"); i += 5
        elif src.startswith("(?i:", i):
            stack.append(False); out.append("(?:"); i += 4
        elif c == "(":
            m = re.match(r"\(\?(?::|=|!|<=|<!)", src[i:])
            if src.startswith("(?", i) and not m:
                raise ValueError(f"group {src[i:i + 4]!r} not handled in {src!r}")
            stack.append(sens()); pre = m.group(0) if m else "("
            out.append(pre); i += len(pre)
        elif c == ")":
            stack.pop(); out.append(")"); i += 1
        elif c == "{" and re.match(r"\{\d+(,\d*)?\}", src[i:]):
            q = re.match(r"\{\d+(,\d*)?\}", src[i:]).group(0); out.append(q); i += len(q)
        elif not sens() and _swap(c):
            out.append(f"[{c}{_swap(c)}]"); i += 1
        else:
            out.append(c); i += 1
    return "".join(out)


def js(p):
    return to_js(p.pattern, bool(p.flags & re.IGNORECASE))


def build():
    from pqc import coverage as V
    from pqc import deps as D
    from pqc import certs as C
    from pqc import cbom as B
    from pqc import dashboard as H
    from pqc.i18n import set_lang, MSG
    rules = []
    for r in R.RULES:
        rules.append({"id": r.id, "algorithm": r.algorithm, "risk": r.risk, "family": R.family(r.id),
                      "threat": dict(zip(("en", "fr"), r.threat_i18n)),
                      "recommendation": dict(zip(("en", "fr"), r.recommendation_i18n)), "re": js(r.pattern),
                      "needles": list(R.NEEDLES[r.id])})
    assert set(R.VAGUE) <= {n for r in R.RULES for n in R.NEEDLES[r.id]}
    data = {
        "rules": rules, "vague": list(R.VAGUE),
        "hashComment": sorted(S.HASH_COMMENT), "slashComment": sorted(S.SLASH_COMMENT), "knownNames": S.KNOWN_NAMES, "aliases": S.ALIASES,
        # what is not read, and the share of the code that was (pqc/coverage.py)
        "coverage": {"unread": V.UNREAD, "mostlyText": sorted(V.MOSTLY_TEXT), "nameless": sorted(V.NAMELESS), "head": V.HEAD, "runs": V.RUNS, "handsOver": js(V.HANDS_OVER),
                     "cap": V.CAP, "maxBytes": V.MAX_BYTES, "longLines": V.LONG_LINES, "partial": V.PARTIAL, "nearlyAll": V.NEARLY_ALL, "shown": S.SHOWN_LANGUAGES},
        "braceImportExt": sorted(S.BRACE_IMPORT_EXT), "cLike": sorted(S.C_LIKE), "initialsOf": list(S.INITIALS_OF), "minified": S.MINIFIED, "halt": S.HALT, "sha1Name": S.SHA1_NAME, "long": [R.LONG, R.AROUND], "plainExt": sorted(S.PLAIN_EXT), "templateExt": sorted(S.TEMPLATE_EXT),
        "typedExt": sorted(S.TYPED_EXT), "textExt": sorted(S.TEXT_EXT), "regexExt": sorted(S.REGEX_EXT), "buildExt": sorted(S.BUILD_EXT),
        "extensions": sorted(S.EXTENSIONS), "before": S.BEFORE, "listWords": list(R.LIST_WORDS), "functionWords": list(R.FUNCTION_WORDS), "dense": R.DENSE, "functionsBefore": [js(p) for p in R.BEFORE], "functionsAfter": [js(p) for p in R.AFTER],
        # the names that the rest of the file explains: "EC", dh, DSS, pss, desKey
        "subjects": [{"name": js(s.name), "about": js(s.about), "unless": s.unless and js(s.unless), "mark": s.mark, "words": list(s.words), "family": s.family} for s in R.SUBJECTS],
        # Vue and Svelte components, HTML pages (pqc/markup.py)
        "markup": {"kinds": list(K.KINDS), "re": {k: js(getattr(K, k)) for k in (
            "VUE", "SVELTE", "ATTR", "EXPRESSION", "BOUND", "SHOWN", "FOR_THE_PAGE", "LABEL_IS_VALUE", "QUOTED", "INSERTED",
            "PAGE", "PAGE_ATTR", "SCRIPT_TYPE", "IS_SCRIPT", "IS_TEMPLATE", "STATEMENT", "ARGUMENT", "PAGE_BOUND", "DECORATION", "PAGE_SHOWN", "PAGE_LINK", "FOR_THIS_PAGE", "PAGE_DATA", "SHOWS_VALUE", "DRAWING",
            "BUTTON", "TEXT_VALUE", "DATA", "PAGE_TEXT", "THYMELEAF", "NOT_COMPUTED", "COMPUTED", "SLASH")}},
        "weight": S.WEIGHT,
        "skipDirs": sorted(S.SKIP_DIRS), "shownFolders": S.SHOWN_FOLDERS,
        # the Markdown report's sentences, so a project scanned in the page gives the same report as `pqc scan`
        "md": {k: v for k, v in MSG.items() if k.startswith(("md_", "risk_"))},
        # what a project asks to ignore (pqc/ignore.py, docs/scan-ignore.js)
        "ignore": {"name": I.NAME, "mark": I.MARK, "starts": I.STARTS, "ends": I.ENDS, "longer": js(I.LONGER), "entry": js(I.ENTRY)},
        # dependency manifests and lock files (pqc/deps.py), for the in-page project scan (docs/scan-deps.js)
        "deps": {"milestones": {f"{e} {n}": [m, {"en": w[0], "fr": w[1]}, src] for (e, n), (m, w, src) in D.MILESTONES.items()},
                 "renamed": {f"{e} {n}": v for (e, n), v in D.RENAMED.items()},
                 "pqcLibs": sorted(f"{e} {n}" for e, n in D.PQC_LIBS),
                 "classical": {f"{e} {n}": v for (e, n), v in D.CLASSICAL_ONLY.items()},
                 "txt": {k: {"en": v[0], "fr": v[1]} for k, v in D.TXT.items()},
                 "label": {k: {"en": v[0], "fr": v[1]} for k, v in D.LABEL.items()},
                 "md": D.MD, "platforms": sorted(D.PLATFORMS), "skipDirs": sorted(D.SKIP_DIRS)},
        # certificates and private keys (pqc/certs.py), for the in-page project scan (docs/scan-certs.js)
        "certs": {"exts": sorted(C.EXTS), "skipDirs": sorted(C.SKIP_DIRS), "maxBytes": C.MAX_BYTES, "soonDays": C.SOON_DAYS,
                  "pubkeyOid": C.PUBKEY_OID, "sigOid": C.SIG_OID, "t": {k: {"en": v[0], "fr": v[1]} for k, v in C.T.items()},
                  "md": C.MD, "oidNames": C.SIG_NAMES, "curves": {o: list(v) for o, v in C.CURVES.items()}},
        # the dashboard's title and description, and the CycloneDX tables (docs/scan-export.js)
        "dashboard": {"title": H.TITLE, "desc": H.DESC},
        "cbom": {"version": B.TOOL_VERSION, "profile": {k: list(v) for k, v in B.PROFILE.items()}, "levels": B.PQC_LEVELS, "purl": D.PURL_TYPE},
        "re": {k: js(getattr(mod, k)) for mod, k in ((S, "IMPORT_LINE"), (S, "STRING_LIT"), (S, "PROSE_WORD"), (S, "DECL_NAME"),
                                                      (S, "SUPPRESS"), (S, "DOCKER_FROM"), (S, "DOCKER_STAGE"), (S, "URL"), (S, "INTERP"), (S, "LOCATION"),
                                                      (S, "IMPORT_OPEN"), (S, "DEP_ENTRY"), (S, "LINT"), (S, "BLOB"), (S, "SRC_FILE"),
                                                      (S, "ROUTE_ENTRY"), (S, "PLAIN_VALUE"), (S, "SENTENCE"), (S, "COMMAND"),
                                                      (S, "TEST_DIR"), (S, "TEST_FILE"), (S, "VENDOR_DIR"), (S, "TRANSLATION"), (S, "QT_TS"), (S, "INVENTORY"), (S, "NOT_TEXT"), (S, "TEMPLATE_LIT"),
                                                      (S, "CODE_TEXT"), (S, "MESSAGE"), (S, "GO_RECEIVER"), (S, "MEMBER"), (S, "HEADER"), (S, "GIT_LINE"), (S, "GIT_ID"), (S, "GIT_COMMAND"), (S, "GIT_VAR"), (S, "XML_ALG"),
                                                      (S, "IMPORT_START"), (S, "PROTOTYPE"), (S, "TF_NAME"), (S, "INITIALS"), (S, "LABEL"), (S, "CHOICE"), (S, "VALUE"), (S, "USAGE"), (S, "SHORT"), (S, "TOOL"),
                                                      (S, "TRANSLATED"), (S, "SCREEN"), (S, "PS_DECL"), (S, "THROWN"), (S, "ORDINARY"), (S, "INNER_LABEL"), (S, "PROP_LABEL"), (S, "TEXT_NAME"),
                                                      (S, "ON_PAGE"), (S, "TAG"), (S, "SELECTOR"), (S, "REQUEST"), (S, "MARKUP_TEXT"), (S, "REGEX_LIT"), (S, "REGEX_AFTER"),
                                                      (S, "TEST_SOURCES"), (S, "GO_IMPORT"), (S, "DART_IMPORT"), (S, "TYPED"), (S, "CONSTRUCTOR"), (S, "FIRST_PARAM"), (S, "OPENS"), (S, "EMPTY"), (S, "GOES_ON"),
                                                      (S, "GROOVY_VAR"), (S, "SHOWN_TEXT"), (S, "TRANSLATES"), (S, "HELP"), (S, "LIBRARY"), (S, "HASHED"), (S, "DEP_YAML"),
                                                      (R, "ROUTE"), (R, "KEY_FILE"), (R, "COUNTRY"), (R, "SYMMETRIC_BOX"), (R, "SEALED_BOX"), (R, "NUMBERED"), (R, "OTHER_FISH"), (R, "NOT_CIPHER"), (R, "FISH_NAME"), (R, "CIPHERS"),
                                                      (R, "EASY_RSA"), (R, "DEBHELPER"), (R, "REGISTERS"), (R, "PACKAGING"), (R, "KEY_TITLE"), (R, "SOUTH_AFRICA"), (R, "RELEASE"), (R, "RULED_OUT"), (R, "LISTED"), (R, "HASH_NAME"), (S, "OBJECT_ID"))},
    }
    set_lang("en")
    return ("/* Generated by tools/export_rules.py from pqc/rules.py and pqc/scanner.py: do not edit by hand.\n"
            "   Patterns are rewritten to work without the `i` flag (see the tool). */\n"
            "self.PQC_RULES = " + json.dumps(data, ensure_ascii=False, indent=1) + ";\n")


if __name__ == "__main__":
    from pqc.dashboard import TEMPLATE_PATH
    open(OUT, "w", encoding="utf-8").write(build())
    open(TEMPLATE_OUT, "w", encoding="utf-8").write(open(TEMPLATE_PATH, encoding="utf-8").read())
    print("wrote", OUT, "and", TEMPLATE_OUT)
