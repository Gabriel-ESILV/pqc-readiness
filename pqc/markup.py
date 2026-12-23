"""Vue and Svelte components: one file mixes markup, code and style. code_of() keeps what runs and turns the rest into spaces,
so that line numbers stay the same and the scanner can read what is left like TypeScript:

  - the content of <script>;
  - in the markup, the expressions: {{ … }} and the bound attributes of Vue (:key="…", v-if="…", @click="…"), { … } in Svelte;
  - the constant an attribute passes on (value="rsa", algorithm="sha1"), unless it is a text to show or a hook for the style sheet.

The text between the tags, the comments and <style> say nothing about what the program does. docs/scan-engine.js holds a port of
code_of() (tests/test_markup.py compares the two).
"""
import re

KINDS = (".vue", ".svelte")
# What a tag holds. A quoted value can contain a ">": @click="() => open(rsa)". Characters one by one: a longer step would try every way of cutting the text
IN_TAG = r"(?:[^<>\"']|\"[^\"]*\"|'[^']*')*"
# { … } and what it holds, up to five levels deep: on:click={() => { if (ok) { save({ alg }); } }}
INSIDE = r"[^{}]*"
for _ in range(4):
    INSIDE = r"(?:[^{}]|\{" + INSIDE + r"\})*"
BRACES = r"\{" + INSIDE + r"\}"
IN_TAG_SVELTE = r"(?:[^<>\"'{}]|\"[^\"]*\"|'[^']*'|" + BRACES + ")*"
END = r"(?![\s\S])"
_RAW = r"<!--[\s\S]*?(?:-->|" + END + r")|<(script|style)\b(?:" + IN_TAG + r")>([\s\S]*?)(?=</\1\s*>|" + END + r")"
VUE = re.compile(_RAW + r"|<([A-Za-z][\w:.-]*)(" + IN_TAG + r")>|\{\{([\s\S]*?)\}\}")
SVELTE = re.compile(_RAW + r"|<([A-Za-z][\w:.-]*)(" + IN_TAG_SVELTE + r")>|\{(" + INSIDE + r")\}")
# an attribute: its name, then its value in "…", in '…' or in { … }; or { … } alone ({value}, {...props})
ATTR = re.compile(r"([^\s\"'<>/={}]+)(?:\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|\{(" + INSIDE + r")\}))?|\{(" + INSIDE + r")\}")
EXPRESSION = re.compile(BRACES)
BOUND = re.compile(r"[:@#]|v-")
# Attributes whose value is a text to show, or serves the page and not the program
SHOWN = re.compile(r"(?:[:@#]|v-bind:|v-)?(?:label|title|placeholder|tooltip|hint|description|alt|text|html|message|caption|subtitle|header|help(?:-?text)?|summary|aria-[\w-]+)(?:\.[\w.]+)?")
FOR_THE_PAGE = re.compile(r"class|id|style|for|name|href|src|srcset|to|icon|role|rel|target|slot|ref|key|d|(?:key-?)?path|points|fill|viewBox|lang|xmlns.*|data-.*|i18n.*")
# Element UI's radio buttons and check boxes: their label is the value they stand for
LABEL_IS_VALUE = re.compile(r"[a-z]+-(?:radio|checkbox)(?:-button)?")
QUOTED = re.compile(r"'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"|`(?:[^`\\]|\\.)*`")
INSERTED = re.compile(r"\$" + BRACES)


def blank(text: str) -> str:
    return re.sub(r"[^\n]", " ", text)


def blank_words(m) -> str:
    """A string without its words. The code a template holds stays: `${fingerprint('md5')} (MD5)`"""
    text, out, at = m.group(0), [], 0
    for x in INSERTED.finditer(text) if text[0] == "`" else ():
        out += [blank(text[at:x.start()]), x.group(0)]
        at = x.end()
    return "".join(out) + blank(text[at:])


def code_of(text: str, kind: str) -> str:
    """The component's code, everything else turned into spaces: same length, same lines."""
    out, at = [], 0

    def skip(to):
        nonlocal at
        out.append(blank(text[at:to]))
        at = to

    def keep(start, end, shown=False):
        """The text from start to end; if it is for people to read, without its strings."""
        nonlocal at
        skip(start)
        part = text[start:end]
        out.append(QUOTED.sub(blank_words, part) if shown else part)
        at = end

    for m in (VUE if kind == ".vue" else SVELTE).finditer(text):
        if m.group(1) == "script":
            keep(*m.span(2))
        elif m.group(5) is not None:                       # {{ … }}, or { … } in Svelte
            keep(*m.span(5))
        elif m.group(4) is not None:                       # a tag
            for a in ATTR.finditer(text, *m.span(4)):
                name = a.group(1)
                shown = bool(name and SHOWN.fullmatch(name)) and not (name[-5:] == "label" and LABEL_IS_VALUE.fullmatch(m.group(3)))
                value = next((k for k in (2, 3, 4, 5) if a.group(k) is not None), None)
                if value is None:
                    continue
                if value > 3 or (kind == ".vue" and BOUND.match(name)):
                    if name and not shown:
                        keep(a.start(1), a.start(value) - 1)              # the name and its "=": a prop called sha1 says as much as a variable
                    keep(*a.span(value), shown=shown)
                elif kind == ".svelte" and "{" in a.group(value):          # class="key {alg}"
                    for x in EXPRESSION.finditer(text, *a.span(value)):
                        keep(x.start() + 1, x.end() - 1, shown=shown)
                elif not shown and not FOR_THE_PAGE.fullmatch(name):       # the quotes stay: it is a string
                    keep(a.start(1), a.end(value) + 1)
    skip(len(text))
    return "".join(out)
