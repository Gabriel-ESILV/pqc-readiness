"""Rebuild the published example pages with today's scanner and templates: docs/dashboard.html, docs/fr/dashboard.html and
samples/dashboard_demo.html (the demo bank app and the recorded TLS tests), then docs/diff.html and docs/fr/diff.html.

The TLS results and the date of each page are kept: they were recorded on real servers and cannot be replayed here.

    python tools/rebuild_pages.py
"""
import json
import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from pqc import dashboard, scanner  # noqa: E402
from pqc.i18n import set_lang  # noqa: E402

PAGES = (("docs/dashboard.html", "en"), ("docs/fr/dashboard.html", "fr"), ("samples/dashboard_demo.html", "en"))


def main():
    os.chdir(ROOT)
    for path, lang in PAGES:
        old = json.loads(re.search(r"const DATA = (.*?);\nconst LANG", open(path, encoding="utf-8").read(), re.S).group(1))
        set_lang(lang)
        code = None
        if old["code"]:
            with tempfile.TemporaryDirectory() as t:
                scanner.run("samples/legacy_bank_app", os.path.join(t, "r"))
                code = json.load(open(os.path.join(t, "r.json"), encoding="utf-8"))
            code["target"] = old["code"]["target"]
        with open(path, "w", encoding="utf-8") as f:
            f.write(dashboard.build(code, old["tls"] or None, generated=old["generated"]))
        same = code and [(x["rule"], x["file"], x["line"]) for x in code["findings"]] == [(x["rule"], x["file"], x["line"]) for x in old["code"]["findings"]]
        print("wrote", path, "" if same or not code else "(the findings changed)")
    set_lang("en")
    subprocess.run([sys.executable, "tools/build_demo_diff.py"], check=True)       # also rewrites the share previews


if __name__ == "__main__":
    main()
