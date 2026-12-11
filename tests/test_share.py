"""Share previews: every published page has its Open Graph image, and the image exists at 1200x630."""
import os
import re
import struct

import pytest

DOCS = os.path.join(os.path.dirname(__file__), "..", "docs")
PAGES = ["index.html", "dashboard.html", "classement.html", "fr/index.html", "fr/dashboard.html", "fr/classement.html"]


@pytest.mark.parametrize("page", PAGES)
def test_open_graph_tags(page):
    s = open(os.path.join(DOCS, page), encoding="utf-8").read()
    tags = dict(re.findall(r'<meta (?:property|name)="((?:og|twitter):[a-z:_]+)" content="([^"]*)"', s))
    for k in ("og:title", "og:description", "og:url", "og:image", "og:image:alt", "twitter:card"):
        assert tags.get(k), (page, k)
    assert tags["twitter:card"] == "summary_large_image"
    assert tags["og:locale"] == ("fr_FR" if page.startswith("fr/") else "en_US")
    img = tags["og:image"].split("github.io/", 1)[1].split("/", 1)[1]           # path inside docs/
    with open(os.path.join(DOCS, img), "rb") as f:
        head = f.read(24)
    assert head[:8] == b"\x89PNG\r\n\x1a\n" and struct.unpack(">II", head[16:24]) == (1200, 630)
