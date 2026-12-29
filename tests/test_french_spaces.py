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


# the sentences of the scripts too
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FILES = ["docs/fr/index.html", "pqc/dashboard_template.html", "pqc/diff_template.html"] + sorted(f"docs/{f}" for f in os.listdir(os.path.join(ROOT, "docs")) if f.endswith(".js") and f != "scan-rules.js")


def sentences(code):
    """The strings of a script and the text of its templates; what a ${…} computes is read apart, and a closing bracket stands for it."""
    out, stack, i = [], [], 0                          # stack: [what closes it, its text] for a string, ["}", None] for the code of a ${…}
    before = ""                                        # the last sign of code: after some, a slash opens a regular expression
    while i < len(code):
        c, two = code[i], code[i:i + 2]
        if stack and stack[-1][1] is not None:
            if c == "\\":
                stack[-1][1] += two
                i += 2
                continue
            if c == stack[-1][0]:
                out.append(stack.pop()[1])
                before = c
            elif two == "${" and stack[-1][0] == "`":
                stack.append(["}", None])
                before = "{"
                i += 1
            else:
                stack[-1][1] += c
        elif two in ("//", "/*"):
            i = code.find("\n" if two == "//" else "*/", i)
            i = len(code) if i < 0 else i + (two == "/*")
        elif c == "/" and before in "(,=:[!&|?{};>+":
            i += re.match(r"/(?:\\.|\[(?:\\.|[^\]\\])*\]|[^/\\\[\n])+/", code[i:]).end() - 1
            before = "/"
        elif c in "\"'`":
            stack.append([c, ""])
        elif c in "{}":
            if c == "{":
                stack.append(["}", None])
            elif stack:
                stack.pop()
                if stack and stack[-1][1] is not None:
                    stack[-1][1] += ")"
            before = c
        elif not c.isspace():
            before = c
        i += 1
    return out


@pytest.mark.parametrize("file", FILES)
def test_non_breaking_spaces_in_the_scripts(file):
    text = open(os.path.join(ROOT, file), encoding="utf-8").read()
    if file.endswith(".html"):
        text = "\n".join(re.findall(r"<script(?![^>]*(?:src=|application/))[^>]*>(.*?)</script>", text, re.S))
    loose = [s[:80] for s in sentences(text) if re.search(r"[\w)»\]>] [:;?!»%](?=[\s<.,)]|$)|« ", s)]
    assert not loose, loose[:10]
