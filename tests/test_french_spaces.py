"""French page: a colon, a question mark or a percent sign never starts a line alone, and a number is never cut (non-breaking spaces)."""
import os
import re

import pytest

DOCS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "docs", "fr")
NOT_TEXT = re.compile(r"<(title|script|style|pre|code|textarea)\b.*?</\1>|<!--.*?-->", re.S | re.I)


@pytest.mark.parametrize("page", sorted(f for f in os.listdir(DOCS) if f.endswith(".html")))
def test_non_breaking_spaces(page):
    text = re.sub(r"<[^>]*>", "\x00", NOT_TEXT.sub("\x00", open(os.path.join(DOCS, page), encoding="utf-8").read()))
    loose = re.findall(r".{0,30}[\w)»\]\x00] [:;?!»%](?=[\s\x00).,]|$)|.{0,20}« |.{0,20}\d \d{3}(?!\d)", text)
    assert not loose, loose[:10]
