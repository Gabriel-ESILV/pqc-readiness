"""HTML dashboard: merges the code report (pqc scan) and the TLS report (pqc tls).

Usage:
    pqc dashboard --code pqc_report.json --tls tls_report.json --out dashboard.html [--lang fr]
Writes a self-contained HTML file (no dependencies, works offline). Reports from older versions,
with French risk codes, are read as well.
"""
import argparse
import datetime as dt
import json
import os

from .i18n import t, add_lang_arg, set_lang, lang

TEMPLATE_PATH = os.path.join(os.path.dirname(__file__), "dashboard_template.html")
TITLE = {"en": "Post-quantum readiness dashboard", "fr": "Dashboard de maturité post-quantique"}


def build(code_report=None, tls_report=None, generated=None) -> str:
    fmt = "%d/%m/%Y %H:%M" if lang() == "fr" else "%Y-%m-%d %H:%M"
    data = {
        "generated": generated or dt.datetime.now().strftime(fmt),
        "code": code_report,
        "tls": tls_report or [],
    }
    with open(TEMPLATE_PATH, encoding="utf-8") as f:
        tpl = f.read()
    payload = json.dumps(data, ensure_ascii=False).replace("</", "<\\/")
    return (tpl.replace("/*__DATA__*/null", payload)
               .replace('lang="__LANG__"', f'lang="{lang()}"')
               .replace("__TITLE__", TITLE[lang()]))


def main(argv=None):
    p = argparse.ArgumentParser(description=t("dash_desc"))
    p.add_argument("--code", help=t("dash_code"))
    p.add_argument("--tls", help=t("dash_tls"))
    p.add_argument("--out", default="dashboard.html")
    add_lang_arg(p)
    a = p.parse_args(argv)
    set_lang(a.lang)
    if not (a.code or a.tls):
        p.error(t("dash_need"))
    load = lambda path: json.load(open(path, encoding="utf-8")) if path else None
    html = build(load(a.code), load(a.tls))
    with open(a.out, "w", encoding="utf-8") as f:
        f.write(html)
    print(f"-> {a.out}")


if __name__ == "__main__":
    main()
