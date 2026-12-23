"""The HTML dashboard shows dependencies and certificates from the code report."""
import json
import re

from pqc import dashboard
from pqc.scanner import run


def _data(html):
    return json.loads(re.search(r"const DATA = (\{.*?\});\nconst LANG", html, re.S).group(1))


def test_dashboard_carries_dependencies_and_certificates(tmp_path):
    run("samples/legacy_bank_app", str(tmp_path / "r"))
    html = dashboard.build(json.load(open(tmp_path / "r.json")))
    assert 'id="depsCard"' in html and 'id="certsCard"' in html and "renderDeps()" in html
    code = _data(html)["code"]
    assert {d["status"] for d in code["dependencies"]} >= {"upgrade", "classical"}
    assert code["certificates"][0]["key"] == "RSA" and code["certificates"][0]["ca"]


def test_private_key_is_described_not_copied(tmp_path):
    from cryptography.hazmat.primitives import serialization as s
    from cryptography.hazmat.primitives.asymmetric import ec
    (tmp_path / "app").mkdir()
    pem = ec.generate_private_key(ec.SECP256R1()).private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption())
    (tmp_path / "app" / "server.key").write_bytes(pem)
    run(str(tmp_path / "app"), str(tmp_path / "r"))
    html = dashboard.build(json.load(open(tmp_path / "r.json")))
    body = pem.decode().splitlines()[1]
    assert "private-key" in html and body not in html


def test_published_demo_dashboards_show_both_sections():
    for p in ("docs/dashboard.html", "docs/fr/dashboard.html", "samples/dashboard_demo.html"):
        code = _data(open(p).read())["code"]
        assert code["dependencies"] and code["certificates"], p


def test_dashboard_and_diff_pages_print_cleanly():
    """Printing or saving as PDF: light colours, no controls, folded tables opened and charts redrawn at page width
    (checked by hand in Chromium's PDF output); every published page carries it."""
    for p in ("docs/dashboard.html", "docs/fr/dashboard.html", "docs/diff.html", "docs/fr/diff.html", "samples/dashboard_demo.html"):
        html = open(p, encoding="utf-8").read()
        assert "@media print" in html and "--page: #fff !important" in html, p
        if "dashboard" in p:
            assert 'addEventListener("beforeprint"' in html and 'addEventListener("afterprint"' in html, p


def test_scanned_text_cannot_break_the_pages(tmp_path):
    """"<!--<script>" in a snippet used to leave the dashboard blank: the browser no longer saw the end of the script."""
    from pqc import diff, scanner
    (tmp_path / "p").mkdir()
    (tmp_path / "p" / "a.js").write_text('const h = md5("<!--<script>");\nconst k = md5("</script><img src=x onerror=alert(1)>");\n')
    scanner.run(str(tmp_path / "p"), str(tmp_path / "r"))
    rep = json.load(open(tmp_path / "r.json"))
    for page in (dashboard.build(rep), diff.to_html(diff.compare(rep, rep), rep, rep)):
        line = next(l for l in page.splitlines() if l.startswith("const DATA = "))
        assert "<" not in line and "<!--<script>" in json.dumps(json.loads(line[len("const DATA = "):].rstrip(";")))
