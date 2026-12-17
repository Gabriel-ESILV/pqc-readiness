"""Share previews: Open Graph and Twitter/X tags on the published pages (run after regenerating a page,
e.g. docs/dashboard.html with `pqc dashboard`). python tools/share_meta.py

The images (docs/img/pqc-og-*.png, 1200x630) reuse the site's own "intercepted traffic" panel. They hold no monthly
figure on purpose, so they never go out of date.
"""
import html, os, re
DOCS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "docs")
PAGES = []
for lang, pre in (("en", ""), ("fr", "fr/")):
    for page in ("index.html", "dashboard.html", "classement.html", "diff.html"):
        alt = ("pqc-readiness: what is encrypted today can be read tomorrow; intercepted traffic, still unreadable, waiting for 2030"
               if lang == "en" else "pqc-readiness : ce qui est chiffré aujourd'hui pourra être lu demain ; un trafic intercepté, encore illisible, attend 2030")
        PAGES.append((os.path.join(DOCS, pre, page), "pqc-readiness",
                      f"https://gabriel-esilv.github.io/pqc-readiness/{pre}{'' if page == 'index.html' else page}", f"img/pqc-og-{lang}.png", lang, alt))
BLOCK = re.compile(r"\n<!-- share -->.*?<!-- /share -->", re.S)
for path, site, url, img, lang, alt in PAGES:
    s = open(path, encoding="utf-8").read()
    s = BLOCK.sub("", s)
    title = html.unescape(re.search(r"<title>(.*?)</title>", s, re.S).group(1).strip())
    m = re.search(r'<meta name="description" content="([^"]*)"\s*/?>', s)
    desc = html.unescape(m.group(1)) if m else (
        "Interactive post-quantum readiness dashboard: code inventory, TLS audit and migration plan, made with pqc-readiness."
        if lang == "en" else "Tableau de bord interactif de maturité post-quantique : inventaire du code, audit TLS et plan de migration, réalisé avec pqc-readiness.")
    base = url.split(site + "/")[0] + site + "/"
    e = lambda x: html.escape(x, quote=True)
    tags = [("property", "og:type", "website"), ("property", "og:site_name", site), ("property", "og:title", title),
            ("property", "og:description", desc), ("property", "og:url", url), ("property", "og:image", base + img),
            ("property", "og:image:width", "1200"), ("property", "og:image:height", "630"), ("property", "og:image:alt", alt),
            ("property", "og:locale", "en_US" if lang == "en" else "fr_FR"), ("property", "og:locale:alternate", "fr_FR" if lang == "en" else "en_US"),
            ("name", "twitter:card", "summary_large_image"), ("name", "twitter:image:alt", alt)]
    block = "\n<!-- share -->\n" + "\n".join(f'<meta {a}="{k}" content="{e(v)}">' for a, k, v in tags) + "\n<!-- /share -->"
    anchor = m.group(0) if m else re.search(r"<title>.*?</title>", s, re.S).group(0)
    s = s.replace(anchor, anchor + block, 1)
    open(path, "w", encoding="utf-8").write(s)
    print(os.path.relpath(path, DOCS), "->", base + img)
