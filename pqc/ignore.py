"""What a project asks the scanner not to count: `pqc-ignore.txt`, one entry per line, with the reason.

    # a word that is not cryptography in this project
    dsa: dynamic shared memory areas, not the signature
    # only in a folder or a file, from the root of the project
    sha1 in bin/: Git commit ids
    # everything in a folder
    * in docs/: examples for the documentation

The scanner then reads the code as if the word were not there. Capitals do not matter; the word is ignored alone or as a
part of a name (`dsa`, `dsa_free`, `ParallelQueryDSA`), never as a piece of another word (`ecdsa`), nor in a name that is
cryptography whatever the project (`EdDSA`, `ML-DSA`, `dsa_private_key`, a cipher suite: LONGER below). Paths take `*`
(any name) and `**` (any depth).

The file is read in the scanned folder, or in the nearest folder above it in the same Git repository. Nothing disappears
silently: the reports give every entry, its reason and the number of findings it takes out, next to the lines marked
`pqc: ignore`. docs/scan-ignore.js is the same code for the in-page scan (tests/test_ignore_js.py)."""
import os
import re
from collections import Counter
from typing import NamedTuple

NAME = "pqc-ignore.txt"
MARK = "pqc: ignore"                    # a finding taken out by the marker at the end of its line

# word [in path][: reason], or a reason after " #"
ENTRY = re.compile(r"(\*|[A-Za-z0-9_][A-Za-z0-9_.+-]*)(?:\s+in\s+([^:#]*[^:#\s]))?(?:\s*:\s*(.*)|\s+#\s*(.*))?")
# A name starts or ends here: no letter or digit on the other side, or a capital that opens a new part (queryDSA, DSAArea)
_L = "A-Za-z0-9\u00c0-\u024f"
STARTS = rf"(?:(?<![{_L}])|(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z]))"
ENDS = rf"(?:(?![{_L}])|(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z]))"
# Longer names in which a word keeps its cryptographic meaning, whatever it stands for elsewhere in the project: they stay
# counted. Ignoring "dsa" leaves EdDSA, ML-DSA and dsa_private_key alone, "sha1" HMAC-SHA1, "des" 3DES, "rc4" and "blowfish" cipher suites.
LONGER = re.compile(STARTS + "(?:" + "|".join((
    r"(?:TLS|SSL)_(?:[A-Z0-9]+_)+WITH_[A-Z0-9_]+", r"(?:[A-Z0-9]+-){2,}(?:SHA(?:256|384)?|MD5)(?![A-Za-z0-9-])",        # TLS_RSA_WITH_DES_CBC_SHA, DES-CBC3-SHA
    r"(?i:" + "|".join((
        r"diffie-hellman-group[a-z0-9-]*sha1",
        r"(?:hmac|cram|pbkdf2|rsa|ecdsa|dsa)[-_ ]?(?:with[-_ ]?)?(?:sha[-_]?1(?![0-9])|md5)",                            # HMAC-SHA1, CRAM-MD5, RSA-SHA1
        r"(?:sha[-_]?1|md5)[-_]?(?:with[-_]?)?(?:rsa|ecdsa|dsa|hmac)",                                                    # SHA1withRSA
        r"(?:rsa|e[cd]?dsa|dsa|ecdh|dh)[-_.]?(?:priv|pub|key|sign|verif|gen|param)", r"(?:ssh|id)[-_](?:rsa|dsa|dss)",    # a key, a signature
        r"(?:ec|ed|ml|slh|fn)[-_ ]?dsa", r"ec[-_ ]?dhe?", r"(?:3|triple)[-_ ]?des", r"des[-_]?ede", r"des[-_/](?:cbc|ecb|cfb|ofb)",
        r"(?:rc4|arc4|arcfour)[-_](?:(?:40|56|64|128)(?![0-9])|md5|sha|hmac)", r"hmac[-_ ]?md4", r"(?:blowfish|bf)[-_/](?:cbc|ecb|cfb|ofb|ctr)",
        r"aes[-_ ]?128", r"sha[-_ ]?1(?![0-9])")) + ")")) + ")")


class Entry(NamedTuple):
    word: str                           # as written in the file; "*" is everything
    where: str                          # "" in the whole project
    reason: str
    name_rx: re.Pattern
    path_rx: re.Pattern

    @property
    def label(self):
        return f"{self.word} in {self.where}" if self.where else self.word

    def mask(self, code):
        """The code without the word."""
        if self.word == "*":
            return ""
        longer = None

        def blank(m):
            nonlocal longer
            if longer is None:
                longer = [x.span() for x in LONGER.finditer(code)]
            i, j = m.span()
            inside = any(a <= i and j <= b and b - a > j - i for a, b in longer)
            return m.group(0) if inside else "_" * (j - i)
        return self.name_rx.sub(blank, code)


def _escape(s):
    return re.sub(r"[^A-Za-z0-9_]", lambda m: "\\" + m.group(0) if m.group(0).isascii() else m.group(0), s)


def name_pattern(word):
    """The word, capitals or not, alone or as a part of a name."""
    letters = "".join(f"[{c.lower()}{c.upper()}]" if c.isalpha() else _escape(c) for c in word)
    return STARTS + letters + ENDS


def path_pattern(where):
    """bin/ is all it holds; docs/*.yaml, packages/*/docs/, **/generated/."""
    parts = [p for p in where.replace("\\", "/").split("/") if p not in ("", ".")]
    while parts and parts[-1] == "**":
        parts.pop()
    out = "".join("(?:[^/]+/)*" if p == "**" else "[^/]*".join(_escape(x) for x in p.split("*")) + "/" for p in parts)
    return out[:-1] + "(?:/.*)?" if parts else ".*"


def entry(word, where="", reason=""):
    return Entry(word, where, reason, re.compile(name_pattern(word)), re.compile(path_pattern(where)))


def parse(text):
    """(entries, lines not understood: [(line number, text)])."""
    entries, wrong = [], []
    for n, raw in enumerate(text.lstrip("\ufeff").splitlines(), 1):
        line = re.sub(r"[\x00-\x08\x0e-\x1b\x7f-\x9f]", "", raw).strip()          # control characters: nothing to do in a terminal
        if not line or line.startswith("#"):
            continue
        m = ENTRY.fullmatch(line)
        if not m or (m.group(1) == "*" and not m.group(2)):          # "*" alone would ignore the whole project
            wrong.append((n, line))
        else:
            entries.append(entry(m.group(1), m.group(2) or "", (m.group(3) or m.group(4) or "").strip()))
    return entries, wrong


def find(root):
    """(path of the project's list, path of the scanned folder from the list's folder), or (None, "")."""
    here = os.path.abspath(root)
    if not os.path.isdir(here):
        here = os.path.dirname(here)
    if os.path.isfile(os.path.join(here, NAME)):
        return os.path.join(here, NAME), ""
    above, d = [], here
    while not os.path.exists(os.path.join(d, ".git")):
        d, below = os.path.dirname(d), d
        if d == below:
            return None, ""                                          # not in a Git repository
        above.append(d)
    for d in above:
        if os.path.isfile(os.path.join(d, NAME)):
            return os.path.join(d, NAME), os.path.relpath(here, d).replace(os.sep, "/")
    return None, ""


class Ignore(NamedTuple):
    """A project's list, as read from its file."""
    path: str = None
    entries: tuple = ()
    wrong: tuple = ()                   # lines not understood: (line number, text)
    base: str = ""                      # the scanned folder, from the list's folder
    marks: bool = True                  # False: count the lines marked `pqc: ignore` as well

    def at(self, rel):
        """The entries that apply to a file of the scanned folder."""
        path = f"{self.base}/{rel}" if self.base else rel
        return [e for e in self.entries if not e.where or e.path_rx.fullmatch(path.replace(os.sep, "/"))]


EVERYTHING = Ignore(marks=False)        # --no-ignore: count what the project asks to ignore


def load(root):
    path, base = find(root)
    if not path:
        return Ignore()
    with open(path, encoding="utf-8", errors="replace") as f:
        entries, wrong = parse(f.read())
    return Ignore(path, tuple(entries), tuple(wrong), base)


def summary(ignore, out, root="."):
    """The "ignored" part of a report: every entry with its reason and what it takes out, the marked lines, and the
    findings themselves. {} when the project asks nothing."""
    n = Counter(f["ignored_by"] for f in out)
    if not (ignore.path or out):
        return {}
    keep = ("rule", "algorithm", "risk", "file", "line", "snippet", "ignored_by")
    return {"file": os.path.relpath(ignore.path, root).replace(os.sep, "/") if ignore.path else None,
            "entries": [{"word": e.word, "where": e.where, "reason": e.reason, "findings": n.pop(e.label, 0)} for e in ignore.entries],
            "lines": n[MARK], "wrong": [list(w) for w in ignore.wrong], "findings": [{k: f[k] for k in keep} for f in out]}


def rows(ignored):
    """[(label, number of findings, reason)] of a report's "ignored" part; the label of the marked lines is MARK."""
    out = [(f"{e['word']} in {e['where']}" if e["where"] else e["word"], e["findings"], e["reason"]) for e in ignored.get("entries", [])]
    return out + ([(MARK, ignored["lines"], "")] if ignored.get("lines") else [])


def judge(text, rules_of, entries):
    """[(rule id, None or the label of the entry that takes it out)] for a piece of code. rules_of(text) gives the rules
    a text sets off; an entry can only take rules out, never bring one in."""
    ids = rules_of(text)
    if not ids or not entries:
        return [(r, None) for r in ids]
    left, by = set(ids), {}
    for e in entries:
        masked = e.mask(text)
        if masked == text:
            continue
        text = masked
        now = set(rules_of(text))
        by.update((r, e.label) for r in left - now)
        left &= now
        if not left:
            break
    return [(r, by.get(r)) for r in ids]
