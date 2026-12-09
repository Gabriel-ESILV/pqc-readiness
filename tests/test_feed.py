"""Atom feeds of the observatory: valid, one stable entry per month, the right facts in both languages."""
import feedparser

from pqc.feed import entries, render

R = lambda dom, st: {"domain": dom, "sector": "banks", "state": st}
NOV = {"month": "2026-11", "measured_at": "2026-11-01T06:20:00Z",
       "results": [R("a.fr", "tls13"), R("b.fr", "protected"), R("c.fr", "tls12"), R("d<&>.fr", "tls13"), R("e.fr", "unreachable")]}
DEC = {"month": "2026-12", "measured_at": "2026-12-01T06:20:00Z",
       "results": [R("a.fr", "protected"), R("b.fr", "tls13"), R("c.fr", "tls12"), R("d<&>.fr", "protected"), R("e.fr", "protected")]}
WORLD = [{"month": "2026-12", "tiers": {"all": {"protected": 62, "tls13": 30, "tls12": 8, "unreachable": 0}}}]
EUROPE = [{"month": "2026-12", "countries": {"fr": {"protected": 49, "tls13": 41, "tls12": 10}, "be": {"protected": 60, "tls13": 30, "tls12": 10}}}]


def test_facts_month_to_month():
    items = entries([NOV, DEC], WORLD, EUROPE, {"2026-12": (84, 3)})
    nov, dec = items
    assert (nov["protected"], nov["reachable"]) == (1, 4) and "delta" not in nov
    assert (dec["protected"], dec["reachable"]) == (3, 5) and dec["delta"] == 60 - 25
    assert dec["new"] == ["a.fr", "d<&>.fr"] and dec["lost"] == ["b.fr"]      # e.fr was unreachable: not "new"
    assert dec["world"] == 62 and dec["europe"] == [("be", 60), ("fr", 49)] and dec["split"] == (84, 3)


def test_valid_atom_in_both_languages():
    items = entries([NOV, DEC], WORLD, EUROPE, {"2026-12": (84, 3)})
    for lang in ("en", "fr"):
        xml = render(items, lang, f"https://example.org/{lang}.xml")
        d = feedparser.parse(xml)
        assert not d.bozo and d.version == "atom10" and d.feed.title and d.feed.updated
        assert [e.id.rsplit("/", 1)[-1] for e in d.entries] == ["2026-12", "2026-11"]          # newest first, stable ids
        assert all(e.title and e.updated and e.link for e in d.entries)
        body = d.entries[0].content[0].value
        assert "d&lt;&amp;&gt;.fr" in body                                                     # domain names are escaped
        assert ("Switched to post-quantum" if lang == "en" else "Passés au post-quantique") in body
    assert "Décembre 2026" in render(items, "fr", "x") and "+35 points" in render(items, "fr", "x")
