"""The page of the site: its menu leads to every chapter and can be seen whole; the demos keep their styles to themselves."""
import os
import re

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
