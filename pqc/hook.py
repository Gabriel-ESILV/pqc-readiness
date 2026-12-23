"""pre-commit hook: stop a commit that *adds* vulnerable cryptography or a private key.

Only the lines the commit adds are judged (git diff --cached), so touching an old file does not block on its
existing RSA: the migration of existing code is the job of `pqc scan`. A private key file is always blocked.

    pqc-hook [--fail-on critical|high|medium] [--all] FILES...

--fail-on  lowest risk that blocks (default: high, i.e. CRITICAL and HIGH block, MEDIUM only warns)
--all      judge whole files, not only added lines (e.g. `pre-commit run --all-files`)
An accepted line is kept with `# pqc: ignore` (or `// pqc: ignore`) at its end, a word that means something else in the
whole project with a line in `pqc-ignore.txt`; a one-off skip with SKIP=pqc-scan git commit ...
"""
import argparse
import os
import re
import subprocess
import sys

from .i18n import pick
from .ignore import load as load_ignore
from .rules import CRITICAL, HIGH, MEDIUM, RISK_ORDER
from .scanner import EXTENSIONS, file_kind, read_file as read_code

LEVEL = {"critical": CRITICAL, "high": HIGH, "medium": MEDIUM}
HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def added_lines_map():
    """{path: line numbers the staged version adds or changes}, for the whole index in one call. Renames are
    detected (-M), so a file that only moved adds nothing. None when git cannot tell (not a repository)."""
    try:
        out = subprocess.run(["git", "diff", "--cached", "-U0", "-M", "--no-color", "--no-ext-diff", "--diff-filter=ACMR"],
                             capture_output=True, text=True, check=True).stdout
    except (OSError, subprocess.CalledProcessError):
        return None
    added, current = {}, None
    for line in out.splitlines():
        if line.startswith("+++ "):
            current = line[6:] if line.startswith("+++ b/") else None
            if current is not None:
                added.setdefault(current, set())
        elif current is not None:
            m = HUNK.match(line)
            if m:
                start, count = int(m.group(1)), int(m.group(2) or 1)
                added[current].update(range(start, start + count))
    return added


def check(files, fail_on=HIGH, whole=False):
    """Returns (blocking, warnings): lists of (file, line, label, advice)."""
    from .certs import EXTS as CERT_EXTS, read_file
    import datetime as dt
    blocking, warnings = [], []
    limit = RISK_ORDER[fail_on]
    staged, ignore = None if whole else added_lines_map(), load_ignore(".")
    for path in files:
        if not os.path.isfile(path):
            continue
        ext = os.path.splitext(path)[1].lower()
        if ext in CERT_EXTS:
            for c in read_file(path, path, dt.datetime.now(dt.timezone.utc)):
                if c["kind"] == "private-key":
                    blocking.append((path, 1, pick({"en": "private key", "fr": "clé privée"}) + f" ({c['key']})",
                                     pick({"en": "never commit a private key: remove it and use a secret store",
                                           "fr": "ne jamais versionner une clé privée : la retirer et utiliser un coffre à secrets"})))
                elif c["expired"]:
                    warnings.append((path, 1, f"{c['subject']} ({c['key']})", c["issues"][-1]))
        if file_kind(path) not in EXTENSIONS:
            continue
        added = None if staged is None else staged.get(os.path.normpath(path).replace(os.sep, "/"), set())
        for f in read_code(path, ".", ignore)[0]:
            if added is not None and f["line"] not in added:
                continue
            item = (f["file"], f["line"], f"{f['algorithm']} [{f['risk']}]", f["recommendation"])
            (blocking if RISK_ORDER[f["risk"]] <= limit else warnings).append(item)
    return blocking, warnings


def main(argv=None):
    ap = argparse.ArgumentParser(prog="pqc-hook", description=__doc__.split("\n\n")[0])
    ap.add_argument("files", nargs="*")
    ap.add_argument("--fail-on", choices=list(LEVEL), default="high")
    ap.add_argument("--all", action="store_true", help="judge whole files, not only the lines the commit adds")
    a = ap.parse_args(argv)
    blocking, warnings = check(a.files, LEVEL[a.fail_on], a.all)
    for title, items in ((pick({"en": "Blocked", "fr": "Bloqué"}), blocking), (pick({"en": "Warning", "fr": "Avertissement"}), warnings)):
        for file, line, label, advice in items:
            print(f"{title}{pick({'en': ':', 'fr': ' :'})} {file}:{line}  {label}  → {advice}")
    if blocking:
        print(pick({"en": "\nThis commit adds cryptography that a quantum computer breaks, or that is already weak. "
                          "Migrate it, or keep a reviewed line with `# pqc: ignore` at its end (one-off: SKIP=pqc-scan git commit). "
                          "A word that means something else in this project goes in pqc-ignore.txt, with the reason.",
                    "fr": "\nCe commit ajoute de la cryptographie cassée par un ordinateur quantique, ou déjà faible. "
                          "La migrer, ou garder une ligne relue avec `# pqc: ignore` en fin de ligne (ponctuellement : SKIP=pqc-scan git commit). "
                          "Un mot qui désigne autre chose dans ce projet va dans pqc-ignore.txt, avec la raison."}))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
