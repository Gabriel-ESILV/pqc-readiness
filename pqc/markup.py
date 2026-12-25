"""Vue and Svelte components, HTML pages: one file mixes markup, code and style. code_of() keeps what runs and turns the rest into
spaces, so that line numbers stay the same and the scanner can read what is left like TypeScript:

  - the content of <script>;
  - in the markup, the expressions: {{ … }} and the bound attributes of Vue (:key="…", v-if="…", @click="…"), { … } in Svelte;
  - the constant an attribute passes on (value="rsa", algorithm="sha1"), unless it is a text to show or a hook for the style sheet.

The text between the tags, the comments and <style> say nothing about what the program does. An HTML page is often a template too:
page_code() knows how Angular, Jinja, Django, Twig, Go, Handlebars, Thymeleaf, EJS and PHP write their expressions in it.
docs/scan-engine.js holds a port of both functions (tests/test_markup.py and tests/test_html.py compare the two).
"""
import re

KINDS = (".vue", ".svelte", ".html")
# What a tag holds. A quoted value can contain a ">": @click="() => open(rsa)". Characters one by one: a longer step would try every way of cutting the text
IN_TAG = r"(?:[^<>\"']|\"[^\"]*\"|'[^']*')*"
# { … } and what it holds, up to five levels deep: on:click={() => { if (ok) { save({ alg }); } }}
INSIDE = r"[^{}]*"
for _ in range(4):
    INSIDE = r"(?:[^{}]|\{" + INSIDE + r"\})*"
BRACES = r"\{" + INSIDE + r"\}"
IN_TAG_SVELTE = r"(?:[^<>\"'{}]|\"[^\"]*\"|'[^']*'|" + BRACES + ")*"
END = r"(?![\s\S])"
_RAW = r"<!--[\s\S]*?(?:-->|" + END + r")|<(script|style)\b(?:" + IN_TAG + r")(?<!/)>([\s\S]*?)(?=</\1\s*>|" + END + r")"
VUE = re.compile(_RAW + r"|<([A-Za-z][\w:.-]*)(" + IN_TAG + r")>|\{\{((?:(?!\{\{|\}\})[\s\S])*)\}\}")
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


# ---------------------------------------------------------------- HTML
# What a template language inserts in a page, up to the first closing mark: {{ … }}, {% … %}, <% … %>, <?php … ?>. An opening mark in between means that the
# first one never closes: without that check a broken page would be read again from every mark
def _between(start, end):
    return start + r"(?:(?!" + start + "|" + end + r")[\s\S])*" + end


_INSERT = "|".join(_between(*x) for x in ((r"\{\{", r"\}\}"), (r"\{%", r"%\}"), (r"<%", r"%>"), (r"<\?", r"\?>")))
# A tag as browsers read it: a value in "…", in '…' or without quotes. Each piece can be read in one way only, for the same reason
_IN = {q: r"[^" + q + r"{<]*(?:(?:" + _INSERT + "|(?!" + _INSERT + r")[{<])[^" + q + r"{<]*)*" for q in "\"'"}
_BARE = r"(?:" + _INSERT + r"|(?!" + _INSERT + r")[^\s\"'><])(?:" + _INSERT + r"|(?!" + _INSERT + r")[^\s><])*(?=[\s>]|" + END + ")"
_NAME = r"(?!" + _INSERT + r")[^\s/><][^\s/>=<]*(?=[\s/>=]|" + END + ")"
IN_PAGE_TAG = (r"(?:[\s/]+(?![\s/])|" + _INSERT + "|" + _NAME + r"(?:\s*=\s*(?:\"" + _IN['"'] + r"\"|'" + _IN["'"] + r"'|" + _BARE + r"|(?=>))|(?!\s*=)))*")
PAGE_ATTR = re.compile(r"(" + _INSERT + r")|(" + _NAME + r")(?:\s*=\s*(?:\"(" + _IN['"'] + r")\"|'(" + _IN["'"] + r")'|(" + _BARE + r")))?")
_PARENS = r"[^()]*"
for _ in range(3):
    _PARENS = r"(?:[^()]|\(" + _PARENS + r"\))*"
PAGE = re.compile(
    # comments: of HTML, Handlebars, Go, Jinja, Django, JSP, EJS
    r"<!--[\s\S]*?(?:-->|" + END + r")|" + _between(r"\{\{!--", r"--\}\}") + r"|\{\{![^{}]*\}\}|" + _between(r"\{\{-?\s*/\*", r"\*/\s*-?\}\}") + "|" + _between(r"\{#", r"#\}")
    + "|" + _between(r"\{%-?\s*comment\b", r"\{%-?\s*endcomment\b[^%]*%\}") + "|" + _between(r"<%--", r"--%>") + "|" + _between(r"<%#", r"%>")
    # <style> and <script>, unless closed at once (<script src="…"/> in XHTML)
    + r"|<(?i:style)(?=[\s>])" + IN_PAGE_TAG + r"(?<!/)>[\s\S]*?(?=</(?i:style)[\s/>]|" + END + r")"
    r"|<(?i:script)(?=[\s>])(" + IN_PAGE_TAG + r")(?<!/)>([\s\S]*?)(?=</(?i:script)[\s/>]|" + END + r")"
    r"|<\?(?:php\b|=)([\s\S]*?)(?:\?>|" + END + r")|<%((?:(?!<%|%>)[\s\S])*)%>"
    r"|<([A-Za-z][^\s/><]*)(" + IN_PAGE_TAG + r")>"
    r"|\{\{((?:(?!\{\{|\}\})[\s\S])*)\}\}|\{%-?\s*(\w+)((?:(?!\{%|%\})[\s\S])*)%\}"
    # Angular's blocks: @if (alg === 'rsa') {; the expressions of Java's templates: #{cert.sha1}, ${alg}
    r"|(?<![\w.@])@(?:(?:else\s+)?if|for|switch|case)\s*\((" + _PARENS + r")\)|([#$]\{[^{}]*\})")
# <script type="…">: JavaScript and its relatives, or JSON; a template is a page inside the page. The rest (lists of modules, data for search engines, shaders) says nothing
SCRIPT_TYPE = re.compile(r"(?:^|\s)(?i:type)\s*=\s*[\"']?([^\s\"'>;]+)")
IS_SCRIPT = re.compile(r"module|(?:(?:text|application)/)?(?:x-)?(?:java|ecma|j|live|type|coffee)script(?:1\.\d)?|text/(?:babel|jsx)|(?:text|application)/json", re.IGNORECASE)
IS_TEMPLATE = re.compile(r"template|html|handlebars|hbs|mustache|tmpl|underscore|ractive|x-dot|ng-", re.IGNORECASE)
# The words of {% … %} that hold an expression. The others (trans, include, block, macro…) name a text or a file: only what they are given counts,
# as in {% include "key.html" with alg=key.md5 %}, and for an address its arguments: {% url 'report' md5 %}
STATEMENT = re.compile(r"(?:els?e?_?)?if|for|set|assign|with|case|when|unless|call|do|filter|print|let|switch|capture")
ARGUMENT = re.compile(r"(?<![\w.-])[A-Za-z_]\w*\s*=\s*[A-Za-z_][\w.]*")
# Attributes whose value is an expression: Angular, AngularJS, Vue, Alpine, htmx, Knockout, Thymeleaf, and onclick
PAGE_BOUND = re.compile(r"[:@*(\[]|v-|(?:data-)?ng-(?!href|src|attr-)|x-(?:data|init|show|if|for|on|bind|model|text|html|effect)(?![a-z])|hx-on|data-bind$|(?:data-)?th[:-]|on[a-z]{3,}$")
# …and what its name is without that: [attr.title], (click), ng-attr-title, th:title
DECORATION = re.compile(r"^(?:data-(?=bind$)|\[\(|[\[(*:@]|v-bind:|x-bind:|(?:data-)?ng-attr-|(?:data-)?th[:-]|(?:data-)?ng-)(?:attr\.)?|[)\]]+$")
PAGE_SHOWN = re.compile(r"(?:.*(?:label|title|placeholder|tooltip|hint|description|message|caption|heading|help|legend|popover|confirm|prompt|summary)|(?:.*[-.])?(?:alt|html|header|note|info)"
                        r"|(?!(?:con|plain|cipher)text$).*text|innerhtml|textcontent|aria-.*|(?:data-)?(?:i18n|l10n|transl|transloco).*)")
# Addresses: the strings of an expression are pieces of path there
PAGE_LINK = re.compile(r"href|src|srcset|action|formaction|router-?link|ui-sref|xlink:href|data|poster|to|include|fragment|replace|insert|template-?url|url|hx-(?:get|post|put|patch|delete)")
FOR_THIS_PAGE = re.compile(FOR_THE_PAGE.pattern + r"|content|integrity|nonce|list|headers|usemap|property|itemprop|itemtype|controller|app|ping|manifest|srcdoc|.*class(?:es|name)?")
# …but data-algorithm="sha1" tells a script what to do
PAGE_DATA = re.compile(r"data-(?:[\w-]*-)?(?:alg(?:o|orithm)?|hash|cipher|digest|curve|key-?type|value)")
# Tags whose value is a text: <input type="submit" value="Create an RSA key">, <h:outputText value="…">
SHOWS_VALUE = re.compile(r"\w+:(?:output\w*|command\w*|button|link|submit|message)", re.IGNORECASE)
# A drawing: the letters in its attributes are regions of a map, not algorithms
DRAWING = re.compile(r"svg|g|path|circle|ellipse|rect|line|polyline|polygon|text|tspan|use|defs|symbol|marker|stop|mask|pattern|image|filter|fe\w+|animate\w*|\w+gradient|clippath")
BUTTON = re.compile(r"(?:^|\s)(?i:type)\s*=\s*[\"']?(?i:submit|button|reset|image)(?![\w-])")
# <option>RS256</option>: without a value, the text is the value. So is the content of a <textarea>, when it is data ({"alg":"RS256"}, a key) and not a sentence
TEXT_VALUE, DATA = re.compile(r"[^<]*"), re.compile(r"[{}=]|\"\s*:|-----BEGIN")
_WORD = r"(?:'(?:[^'\\\n]|\\.)*'|\"(?:[^\"\\\n]|\\.)*\")"
# In an expression, the strings that are a text or the key of its translation, the name of a template or an address
PAGE_TEXT = re.compile(_WORD + r"\s*\|\s*(?:translate|trans|transloco|i18n|t|tr|locali[sz]e|gettext|(?:asset|relative|absolute|rel|abs)_?(?:url|URL))(?![\w])"
                       r"|(?<![\w$])(?:url_for|url|path|route|asset|static|static_url|reverse_url|_|__|\$?tc?|tr|\$?n?gettext|getString|trans|translate|i18n|T|locali[sz]e)\s*\(\s*" + _WORD +
                       r"|(?<![\w$])(?:i18n|T|Tr|t|translate|template|partial|partialCached|include|block|define|ref|relref|relURL|absURL|relLangURL)\s+" + _WORD +
                       r"|(?<![\w$])\w*(?i:label|title|placeholder|caption|description|heading|headline|help_?text)\s*=(?!=)\s*" + _WORD +
                       r"|[#$]\{\s*(?:\w+\.)?(?:msgs?|messages?|i18n|bundle|text|labels?|lang)\b[^{}]*\}")
# Thymeleaf: th:if="…"; a message #{…}, a link @{…}, a fragment ~{…}; what it computes: ${…}, *{…}
THYMELEAF, NOT_COMPUTED, COMPUTED = re.compile(r"(?:data-)?th[:-]"), re.compile(r"[#@~]\{[^{}]*\}"), re.compile(r"[$*]\{[^{}]*\}")
# Without quotes around it, accept=image/* would open a comment
SLASH = re.compile(r"/(?=\*)")


def page_code(text: str) -> str:
    """The code of an HTML page, everything else turned into spaces: same length, same lines."""
    out, at = [], 0

    def put(start, end, part):
        """The part of the page from start to end, as it is to be read. {{ … }} in the text of an <option> has been read with it."""
        nonlocal at
        if start >= at:
            out.append(blank(text[at:start]) + part)
            at = end

    def expression(start, end, shown=False, also=None):
        """Code, without the strings that are only texts; without any string if what it gives is for people to read."""
        part = text[start:end]
        for rx in (PAGE_TEXT, also) if also else (PAGE_TEXT,):
            part = rx.sub(lambda m: blank(m.group(0)), part)
        put(start, end, QUOTED.sub(blank_words, part) if shown else part)

    def inside(start, end, shown=False):
        """What a template language inserts between start and end, in a value or among the attributes."""
        for m in PAGE.finditer(text, start, end):
            read(m, shown)

    def read(m, shown=False):
        script, template, tag, inserted, word, statement = m.group(2, 4, 5, 7, 8, 9)
        if script is not None:
            kind = SCRIPT_TYPE.search(m.group(1))
            if not kind or IS_SCRIPT.fullmatch(kind.group(1)):
                put(*m.span(2), script)
            elif IS_TEMPLATE.search(kind.group(1)):
                inside(*m.span(2))
        elif tag is not None:
            attributes(tag.lower(), *m.span(6))
        elif word and word != "url" and not STATEMENT.fullmatch(word):
            for x in ARGUMENT.finditer(QUOTED.sub(blank_words, statement)):
                expression(m.start(9) + x.start(), m.start(9) + x.end())
        # not {{> part of a page }}, nor <%@ a directive %>, <%: a translation %>, <%+ a file %>
        elif not (inserted and inserted.lstrip("{-~ ").startswith(">") or template and template[0] in "@:+"):
            for k in (3, 4, 7, 9, 10, 11):
                if m.group(k) is not None:
                    expression(*m.span(k), shown=shown or word == "url")

    def attributes(tag, start, end):
        shows, drawing, valued = bool(SHOWS_VALUE.fullmatch(tag) or (tag == "input" and BUTTON.search(text, start, end))), DRAWING.fullmatch(tag), False
        for a in PAGE_ATTR.finditer(text, start, end):
            if a.group(1) is not None:
                inside(*a.span(1))
                continue
            k = next((i for i in (3, 4, 5) if a.group(i) is not None), None)
            if k is None:
                continue
            name = a.group(2).lower()
            bare, call = DECORATION.sub("", name), a.group(k)[:11].lower() == "javascript:"               # href="javascript:sign('ES256')"
            bound, link, hook = call or bool(PAGE_BOUND.match(name)), not call and bool(PAGE_LINK.fullmatch(bare)), not call and bool(FOR_THIS_PAGE.fullmatch(bare))
            shown, valued = bool(PAGE_SHOWN.fullmatch(bare)) or (shows and bare == "value"), valued or bare in ("value", "ngvalue")
            thymeleaf = THYMELEAF.match(name)
            if thymeleaf and link:                                          # th:href="@{/keys/{id}(id=${key.id})}"
                for x in COMPUTED.finditer(text, *a.span(k)):
                    expression(*x.span(), shown=True)
            elif bound:
                if hook and not link and bare not in ("class", "style"):
                    continue
                if not shown and not link:
                    put(a.start(2), a.start(k) - (k < 5), text[a.start(2):a.start(k) - (k < 5)])              # the name and its "=": a property called sha1 says as much as a variable
                expression(*a.span(k), shown=shown or link, also=NOT_COMPUTED if thymeleaf else None)
            elif shown or link or drawing or (hook and not PAGE_DATA.fullmatch(name)) or (k == 5 and "//" in a.group(k)):
                inside(*a.span(k), shown=shown)
            elif k < 5:                                                     # the quotes stay: it is a string
                expression(a.start(2), a.end(k) + 1)
            else:
                put(a.start(2), a.end(k), SLASH.sub(" ", a.group(0)))
        if tag == "textarea" or (tag == "option" and not valued):
            m = TEXT_VALUE.match(text, end + 1)
            if tag == "option" or DATA.search(m.group(0)):
                put(*m.span(), m.group(0))

    inside(0, len(text))
    put(len(text), len(text), "")
    return "".join(out)


def code_of(text: str, kind: str) -> str:
    """The component's code, everything else turned into spaces: same length, same lines."""
    if kind == ".html":
        return page_code(text)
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
                elif not shown and not FOR_THE_PAGE.fullmatch(name):       # the quotes stay: it is a string. A label that is a value goes without its name
                    keep(a.start(value) - 1 if SHOWN.fullmatch(name) else a.start(1), a.end(value) + 1)
    skip(len(text))
    return "".join(out)
