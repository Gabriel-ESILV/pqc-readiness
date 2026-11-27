"""Dashboard HTML (v0.5) : fusionne les rapports code (pqc.scanner) et TLS (pqc.tls).

Usage :
    python -m pqc.dashboard --code pqc_report.json --tls tls_report.json --out dashboard.html
Produit un fichier HTML autonome (aucune dépendance, fonctionne hors ligne).
"""
import argparse
import datetime as dt
import json
import os

TEMPLATE_PATH = os.path.join(os.path.dirname(__file__), "dashboard_template.html")


def build(code_report=None, tls_report=None) -> str:
    data = {
        "generated": dt.datetime.now().strftime("%d/%m/%Y %H:%M"),
        "code": code_report,
        "tls": tls_report or [],
    }
    with open(TEMPLATE_PATH, encoding="utf-8") as f:
        tpl = f.read()
    payload = json.dumps(data, ensure_ascii=False).replace("</", "<\\/")
    return tpl.replace("/*__DATA__*/null", payload)


def main(argv=None):
    p = argparse.ArgumentParser(description="Génère le dashboard HTML de maturité PQC")
    p.add_argument("--code", help="rapport JSON de pqc.scanner")
    p.add_argument("--tls", help="rapport JSON de pqc.tls")
    p.add_argument("--out", default="dashboard.html")
    a = p.parse_args(argv)
    if not (a.code or a.tls):
        p.error("donne au moins --code ou --tls")
    load = lambda path: json.load(open(path, encoding="utf-8")) if path else None
    html = build(load(a.code), load(a.tls))
    with open(a.out, "w", encoding="utf-8") as f:
        f.write(html)
    print(f"-> {a.out}")


if __name__ == "__main__":
    main()
