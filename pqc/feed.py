"""Atom feeds of the observatory: one entry per monthly measurement, in English and in French.

    docs/feed.xml      (English)
    docs/fr/feed.xml   (French)

Written by `pqc observatory build`, so they follow the monthly measurement automatically. Each entry
says how many French sites are protected and how that changed, which sites switched to post-quantum
(or lost it), the world reference, the European comparison and the half-protected sites. Entry ids are
stable (one per month), so a feed reader shows each month once.
"""
import html
import os

SITE = "https://gabriel-esilv.github.io/pqc-readiness/"
MONTHS = {"en": ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"],
          "fr": ["janvier", "février", "mars", "avril", "mai", "juin", "juillet", "août", "septembre", "octobre", "novembre", "décembre"]}
COUNTRY = {"en": {"fr": "France", "de": "Germany", "es": "Spain", "it": "Italy", "nl": "Netherlands", "be": "Belgium"},
           "fr": {"fr": "France", "de": "Allemagne", "es": "Espagne", "it": "Italie", "nl": "Pays-Bas", "be": "Belgique"}}
T = {
    "en": {
        "feed": "pqc-readiness observatory", "sub": "Monthly measurement of post-quantum TLS adoption on French sites, the world top 10,000 and French neighbours.",
        "title": lambda m, p, r: f"{m}: {p} of {r} French sites protected ({pct(p, r)}%)",
        "fr_line": lambda p, r: f"<b>{p} of {r}</b> reachable French sites accept the hybrid post-quantum key exchange X25519MLKEM768 ({pct(p, r)}%).",
        "delta": lambda d, prev: f"Change since {prev}: {d:+d} percentage point{'s' if abs(d) != 1 else ''}.",
        "first": "First measurement of this series.", "new": "Switched to post-quantum:", "lost": "Lost post-quantum protection:",
        "more": lambda n: f"and {n} more", "world": lambda w: f"World top 10,000: {w}% protected.",
        "europe": lambda s: f"Top 500 sites of each national extension: {s}.",
        "split": lambda n, f: f"Half-protected sites (one name protected, not the other): {n}" + (f", {f} fixed since last month." if f else "."),
        "see": "See the observatory", "lang": "en"},
    "fr": {
        "feed": "Observatoire pqc-readiness", "sub": "Mesure mensuelle de l'adoption du TLS post-quantique sur les sites français, le top 10 000 mondial et les voisins de la France.",
        "title": lambda m, p, r: f"{m.capitalize()} : {p} sites français protégés sur {r} ({pct(p, r)} %)",
        "fr_line": lambda p, r: f"<b>{p} sur {r}</b> sites français joignables acceptent l'échange de clés hybride post-quantique X25519MLKEM768 ({pct(p, r)} %).",
        "delta": lambda d, prev: f"Évolution depuis {prev} : {d:+d} point{'s' if abs(d) > 1 else ''}.",
        "first": "Première mesure de cette série.", "new": "Passés au post-quantique :", "lost": "Ont perdu la protection post-quantique :",
        "more": lambda n: f"et {n} autre{'s' if n > 1 else ''}", "world": lambda w: f"Top 10 000 mondial : {w} % protégés.",
        "europe": lambda s: f"500 premiers sites de chaque extension nationale : {s}.",
        "split": lambda n, f: f"Sites à moitié protégés (un nom protégé, pas l'autre) : {n}" + (f", dont {f} corrigé{'s' if f > 1 else ''} depuis le mois dernier." if f else "."),
        "see": "Voir l'observatoire", "lang": "fr"},
}


def pct(p, r):
    return round(100 * p / r) if r else 0


def _reach(c):
    return c.get("protected", 0) + c.get("tls13", 0) + c.get("tls12", 0)


def _month_name(m, lang):
    y, mo = m.split("-")
    return f"{MONTHS[lang][int(mo) - 1]} {y}"


def entries(months, world, europe, split_by_month):
    """Language-independent facts for each month (oldest first)."""
    w = {x["month"]: x for x in world}
    e = {x["month"]: x for x in europe}
    out = []
    for i, m in enumerate(months):
        st = {r["domain"]: r["state"] for r in m["results"]}
        prot = sum(s == "protected" for s in st.values())
        reach = sum(s in ("protected", "tls13", "tls12") for s in st.values())
        item = {"month": m["month"], "updated": m.get("measured_at") or f"{m['month']}-01T00:00:00Z", "protected": prot, "reachable": reach}
        if i:
            prev = {r["domain"]: r["state"] for r in months[i - 1]["results"]}
            pp = sum(s == "protected" for s in prev.values()); pr = sum(s in ("protected", "tls13", "tls12") for s in prev.values())
            item["delta"] = pct(prot, reach) - pct(pp, pr)
            item["prev"] = months[i - 1]["month"]
            item["new"] = sorted(d for d, s in st.items() if s == "protected" and prev.get(d) in ("tls13", "tls12"))
            item["lost"] = sorted(d for d, s in st.items() if s in ("tls13", "tls12") and prev.get(d) == "protected")
        if m["month"] in w:
            a = w[m["month"]]["tiers"]["all"]; item["world"] = pct(a["protected"], _reach(a))
        if m["month"] in e:
            item["europe"] = sorted(((t, pct(c["protected"], _reach(c))) for t, c in e[m["month"]]["countries"].items()), key=lambda x: -x[1])
        if m["month"] in split_by_month:
            item["split"] = split_by_month[m["month"]]
        out.append(item)
    return out


def _list(domains, lang, n=15):
    shown = ", ".join(html.escape(d) for d in domains[:n])
    return shown + (f", {T[lang]['more'](len(domains) - n)}" if len(domains) > n else "")


def render(items, lang, self_url):
    t = T[lang]
    page = SITE + ("fr/" if lang == "fr" else "") + "#observatoire"
    updated = items[-1]["updated"] if items else "2026-12-01T00:00:00Z"
    parts = ['<?xml version="1.0" encoding="utf-8"?>',
             f'<feed xmlns="http://www.w3.org/2005/Atom" xml:lang="{lang}">',
             f"  <title>{html.escape(t['feed'])}</title>", f"  <subtitle>{html.escape(t['sub'])}</subtitle>",
             f'  <link rel="self" type="application/atom+xml" href="{self_url}"/>', f'  <link rel="alternate" type="text/html" href="{page}"/>',
             f"  <id>{self_url}</id>", f"  <updated>{updated}</updated>", "  <author><name>pqc-readiness</name></author>"]
    for it in reversed(items):                     # newest first
        m = _month_name(it["month"], lang)
        body = [f"<p>{t['fr_line'](it['protected'], it['reachable'])}</p>"]
        body.append(f"<p>{t['delta'](it['delta'], _month_name(it['prev'], lang))}</p>" if "delta" in it else f"<p>{t['first']}</p>")
        if it.get("new"):
            body.append(f"<p>{t['new']} {_list(it['new'], lang)}</p>")
        if it.get("lost"):
            body.append(f"<p>{t['lost']} {_list(it['lost'], lang)}</p>")
        if "world" in it:
            body.append(f"<p>{t['world'](it['world'])}</p>")
        if "europe" in it:
            sep = " %, " if lang == "fr" else "%, "
            body.append(f"<p>{t['europe'](sep.join(f'{COUNTRY[lang].get(c, c)} {p}' for c, p in it['europe']) + (' %' if lang == 'fr' else '%'))}</p>")
        if "split" in it:
            body.append(f"<p>{t['split'](*it['split'])}</p>")
        body.append(f'<p><a href="{page}">{t["see"]}</a></p>')
        parts += ["  <entry>", f"    <title>{html.escape(t['title'](m, it['protected'], it['reachable']))}</title>",
                  f'    <link rel="alternate" type="text/html" href="{page}"/>',
                  f"    <id>{SITE}observatory/{lang}/{it['month']}</id>", f"    <updated>{it['updated']}</updated>",
                  f'    <content type="html">{html.escape("".join(body))}</content>', "  </entry>"]
    parts.append("</feed>")
    return "\n".join(parts) + "\n"


def write_feeds(months, world, europe, split_by_month, docs="docs"):
    items = entries(months, world, europe, split_by_month)
    for lang, rel in (("en", "feed.xml"), ("fr", "fr/feed.xml")):
        path = os.path.join(docs, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(render(items, lang, SITE + rel))
    return items
