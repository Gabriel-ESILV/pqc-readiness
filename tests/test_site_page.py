"""The page of the site: its menu leads to every chapter and can be seen whole; the demos keep their styles to themselves."""
import json
import os
import re
import shutil
import subprocess

import pytest

DOCS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "docs")
PAGES = {"index.html": "menu.js", "fr/index.html": "../menu.js"}


def read(page):
    text = open(os.path.join(DOCS, page), encoding="utf-8").read()
    nav = re.search(r'<nav class="top".*?</nav>', text, re.S).group(0)
    return text, nav, re.findall(r'<li><a href="#([\w-]+)">([^<]+)</a></li>', nav)


@pytest.mark.parametrize("page", PAGES)
def test_every_entry_leads_to_a_chapter(page):
    text, _, entries = read(page)
    chapters = re.findall(r'<section class="chapter" id="([\w-]+)"', text)
    assert [i for i, _ in entries] == [i for i in chapters if i != "sources"]
    assert [i for i, _ in entries] == [i for i, _ in read("index.html")[2]]


@pytest.mark.parametrize("page", PAGES)
def test_all_of_them_can_be_seen(page):
    """The last ones were out of sight on a computer, and all but the first on a phone, until 29 December 2026."""
    text, nav, entries = read(page)
    assert sum(len(name) for _, name in entries) <= 80              # what fits on the line, 760 px wide
    assert re.search(r'<button class="menu"[^>]* aria-expanded="false" aria-controls="chapters">', nav) and '<ul id="chapters">' in nav
    assert f'<script src="{PAGES[page]}"></script>' in text         # on a phone, they fold behind that button


@pytest.mark.parametrize("page", PAGES)
def test_the_style_of_one_demo_does_not_reach_another(page):
    """`.plain`, the giant letters of the message that Shor deciphers, also caught the message of the interception demo."""
    text, _, _ = read(page)
    style = re.search(r"<style>.*?</style>", text, re.S).group(0)
    assert not re.search(r"^\.plain\b", style, re.M) and ":where(.plainbox) .plain {" in style


@pytest.mark.parametrize("page", PAGES)
def test_every_colour_that_is_used_is_defined(page):
    """The borders of the observatory asked for `--line`, which this page never defined: they were not drawn."""
    text, _, _ = read(page)
    scripts = "".join(open(os.path.join(DOCS, f), encoding="utf-8").read() for f in os.listdir(DOCS) if f.endswith(".js"))
    assert set(re.findall(r"var\((--[\w-]+)\s*\)", text + scripts)) <= set(re.findall(r"(--[\w-]+)\s*:", text))


@pytest.mark.parametrize("page", PAGES)
def test_a_table_split_into_blocks_keeps_the_names_of_its_columns(page):
    """On a phone, a table of words is one block per line: each value carries the name of its column."""
    text, _, _ = read(page)
    tables = re.findall(r'<table class="stack">.*?</table>', text, re.S)
    assert len(tables) == 3
    for t in tables:
        names = [re.sub(r"<[^>]+>", "", h) for h in re.findall(r"<th[^>]*>(.*?)</th>", t)]
        rows = re.findall(r"<tr><td>.*?</tr>", t)
        assert rows and all(re.findall(r'<td(?: class="num")? data-l="([^"]*)">', r) == names[1:] for r in rows)


@pytest.mark.parametrize("page", PAGES)
def test_a_drawing_too_wide_for_a_phone_has_a_second_version(page):
    """Shrunk to the width of a phone, their text was 4 to 9 pixels high."""
    text, _, _ = read(page)
    phone, wide = (re.findall(rf'<svg class="only-{k}( early)?" viewBox="0 0 (\d+) \d+" role="img" aria-label="([^"]+)"', text) for k in ("phone", "wide"))
    assert len(phone) == len(wide) == 3 and [(e, label) for e, _, label in phone] == [(e, label) for e, _, label in wide]
    assert all(int(w) == 342 for _, w, _ in phone)          # what is left of 390 pixels between the margins: the text is drawn at its real size
    ids = re.findall(r'<marker id="([^"]+)"', text)
    assert len(ids) == len(set(ids)) and set(re.findall(r"url\(#([^)]+)\)", text)) <= set(ids)


TEMPLATE = os.path.join(os.path.dirname(DOCS), "pqc", "dashboard_template.html")


def test_every_table_of_the_dashboard_can_be_read_on_a_phone():
    """The findings and the TLS results scrolled sideways there: neither the code nor the advice could be seen."""
    text = open(TEMPLATE, encoding="utf-8").read()
    tables = re.findall(r"<table id=\"(\w+)\"([^>]*)>", text)
    assert len(tables) == 6 and all('class="stack"' in rest for _, rest in tables)
    assert text.count("labelled(") == 4 and text.count("data-label=\"${S.") == 6            # the cells of all six carry the name of their column


@pytest.mark.skipif(not shutil.which("node"), reason="node not found")
def test_the_cells_of_the_dashboard_carry_the_name_of_their_column():
    line = next(x for x in open(TEMPLATE, encoding="utf-8") if x.startswith("const labelled = "))
    row = '<tr><td>a &lt;td b</td><td class="num">1</td></tr>'
    out = subprocess.run(["node", "-e", line + f"console.log(labelled({json.dumps(row)}, ['Risk', 'Score'])); console.log(labelled('<tr><td colspan=\"5\">none</td></tr>', ['Risk']))"], capture_output=True, text=True, check=True).stdout
    assert out == '<tr><td data-label="Risk">a &lt;td b</td><td data-label="Score" class="num">1</td></tr>\n<tr><td colspan="5">none</td></tr>\n'


@pytest.mark.parametrize("page", ["dashboard.html", "classement.html"])
def test_a_recorded_result_speaks_the_language_of_its_page(page):
    """The French example gave its TLS findings in English, and the English one held a sentence in French."""
    said = {}
    for lang in ("", "fr/"):
        data = json.loads(re.search(r"const DATA = (.*?);\nconst LANG", open(os.path.join(DOCS, lang, page), encoding="utf-8").read(), re.S).group(1))
        said[lang] = [(r["target"], r["score"], r["pq_probe"]["detail"], [f[1] for f in r["findings"]]) for r in data["tls"]]
        assert all(("serveur" in d) == (lang == "fr/") and all(bool(re.search(r"[éàè]|TLSv1.2 négocié|Certificat ", x)) == (lang == "fr/") for x in f) for _, _, d, f in said[lang])
    assert [x[:2] for x in said[""]] == [x[:2] for x in said["fr/"]]
