"""HTML pages: the scripts, the expressions of the template and the values of the form are read; what people read is not. The tool and the page alike."""
import json
import os
import shutil
import subprocess
import time

import pytest

from pqc.markup import code_of
from pqc.scanner import scan_file

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NODE = shutil.which("node")


def _found(tmp_path, name, text):
    (tmp_path / name).write_text(text, encoding="utf-8")
    return sorted((f["line"], f["rule"]) for f in scan_file(str(tmp_path / name), str(tmp_path)))


# (a piece of a page, the rules it sets off)
SCRIPTS = [
    ("<script>h = hex_md5(x);</script>", ["MD5"]),
    ("<SCRIPT LANGUAGE=\"JavaScript\">h = hex_md5(x);</SCRIPT >", ["MD5"]),
    ("<script type=\"module\" defer>const k = await crypto.subtle.generateKey({ name: 'RSA-OAEP' }, true, ['encrypt']);</script>", ["RSA"]),
    ("<script type=text/javascript>md5(x)</script>", ["MD5"]),
    ("<script type=\"application/json\" id=\"config\">{\"alg\": \"RS256\"}</script>", ["RSA"]),
    ("<script type=\"text/babel\">const a = 'RS256';</script>", ["RSA"]),
    # a template: a page inside the page
    ("<script type=\"text/x-handlebars-template\"><p>RSA</p><p>{{ file.md5 }}</p><option value=\"RS256\">x</option></script>", ["RSA", "MD5"]),
    # nothing the page runs
    ("<script type=\"importmap\">{\"imports\": {\"md5\": \"/js/x.js\"}}</script>", []),
    ("<script type=\"application/ld+json\">{\"name\": \"MD5\"}</script>", []),
    ("<script type=\"x-shader/x-vertex\">float md5;</script>", []),
    ("<script src=\"js/md5.min.js\" integrity=\"sha1-8IY=\"></script><link href=\"rsa.css\">", []),
    ("<script>// the RSA key\n/* md5(x) */</script>", []),
    # closed at once, as XHTML allows: what follows is the page
    ("<script src=\"a.js\"/><p>the RSA key</p><p>md5(x)</p><style src=\"b.css\"/><b title=\"MD5\">RSA</b><option value=\"rsa\"></option>", ["RSA"]),
    ("<!--[if lt IE 9]><script>md5(x)</script><![endif]-->", []),
    ("<style>.md5 { background: url(rsa.png) }</style>", []),
]
TEXTS = [
    ("<title>RSA key generator</title><h1>RSA</h1><td>MD5</td><code>md5(x)</code><pre>openssl genrsa 2048</pre>", []),
    ("<textarea>Paste your RSA key here</textarea><p>5 < 6 and rsa > 3</p>", []),
    ("<h1 title=\"RSA\" class=\"md5\" id=\"rsa\" aria-label=\"DSA\">x</h1><img alt=\"MD5\" src=\"data:image/png;base64,md5\">", []),
    ("<a href=\"/keys/rsa\" name=\"rsa\">x</a><form action=\"/md5\"></form><meta name=\"description\" content=\"MD5, RSA\">", []),
    ("<input type=\"submit\" value=\"RSA\"><input type='button' value='MD5'><input placeholder=\"ssh-rsa AAAA\">", []),
    ("<svg><path id=\"bf\" iso=\"GB-EDH\" postal=\"BF\"/><text x=\"1\">RSA</text></svg><p>al&#305;n&#305;rsa</p>", []),
    ("<div data-title=\"RSA\" data-target=\"#rsa\" infoText=\"RSA key\" styleClass=\"md5\"></div>", []),
]
FORMS = [
    ("<select><option value=\"RS256\">x</option><option value=sha1>SHA-1</option><option value='md5' selected>x</option></select>", ["RSA", "MD5", "SHA1"]),
    ("<select><option>RS256</option><option selected> MD5 </option><option value=\"1\">DSA</option></select>", ["RSA", "MD5"]),
    ("<input type=\"radio\" name=\"alg\" value=\"ES256\" checked/>", ["ECDSA"]), ("<keygen name=\"k\" keytype=\"rsa\">", ["RSA"]),
    ("<input name=\"file\" accept=image/* value=1>\n<input value=http://example.org/md5>\n<option value=\"rsa\"></option>", ["RSA"]),       # no comment opens there
    ("<textarea name=\"header\">{\"alg\":\"RS256\"}</textarea><option>{{ file.md5 }} md4 {{ sha1 }}</option>", ["RSA", "MD5", "MD4", "SHA1"]),
    ("<x-hash algorithm=\"md5\"></x-hash><button data-alg=\"sha1\">x</button>", ["MD5", "SHA1"]),
    ("<button onclick=\"sign('ES256')\">x</button><a href=\"javascript:hash('md5', x)\">x</a><body onload=\"sha1(x)\">", ["ECDSA", "MD5", "SHA1"]),
]
TEMPLATES = [
    # Angular
    ("<p *ngIf=\"key.type === 'RSA'; else other\" [title]=\"'DSA'\" [algorithm]=\"'ES256'\">{{ cert.sha1 }} {{ 'keys.md5' | translate }}</p>", ["RSA", "SHA1"]),
    ("<app-key [md5]=\"checksum\" (click)=\"open(rsaKey)\" i18n=\"@@dsa\" i18n-title title=\"DSA\"></app-key>", ["RSA", "MD5"]),
    ("@if (alg === 'RS256') { <p>MD5</p> } @else if (check(alg, 'sha1')) { <p>x</p> }", ["RSA", "SHA1"]),
    ("<p>write to rsa@if (x)</p>", []),
    # AngularJS
    ("<div data-ng-if=\"k.type=='RSA'\" ng-href=\"/md5/{{id}}\" uib-tooltip=\"MD5\" translate=\"md5.title\"></div>", ["RSA"]),
    ("<select ng-options=\"a for a in ['sha1WithRSAEncryption', 'sha256WithRSAEncryption']\"></select>", ["RSA", "SHA1"]),
    # Vue, Alpine and Knockout in a page
    ("<div id=\"app\"><p v-if=\"alg == 'RS256'\" :label=\"'DSA'\" @click=\"md5(x)\">x</p></div>", ["RSA", "MD5"]),
    ("<div x-data=\"{ alg: 'RS256' }\" x-text=\"'MD5'\" data-bind=\"text: file.sha1\"></div>", ["RSA", "SHA1"]),
    # Jinja, Django, Twig, Liquid
    ("<a href=\"https://gravatar.com/avatar/{{ email|md5 }}\" title=\"{{ 'RSA' }}\">x</a>{# RSA #}", ["MD5"]),
    ("{% if key.type == 'rsa' %}<b>x</b>{% endif %}{% trans \"MD5\" %}{% include 'md5.html' %}{% block dsa %}{% endblock %}{% comment %}{{ md5 }}{% endcomment %}", ["RSA"]),
    ("{% set title = 'RSA key' %}{% set alg = 'ES256' %}{{ _('MD5') }}{{ url_for('md5') }}{{ 'DSA'|trans }}", ["ECDSA"]),
    ("<tr {% if h == 'md5' %}class=\"on\"{% endif %}><td {{ attrs }} title=\"{% if rsa %}x{% endif %}\">x</td></tr>", ["RSA", "MD5"]),
    # Go, Hugo
    ("{{ if eq .KeyType \"rsa\" }}x{{ end }}{{ template \"md5.html\" . }}{{/* MD5 */}}{{ i18n \"dsa\" }}{{ .SHA1 }}", ["RSA", "SHA1"]),
    # Handlebars, Mustache
    ("{{#if rsa}}{{> md5 }}{{!-- {{md5}} --}}{{! md5 }}{{/if}}{{{ sha1 }}}", ["RSA", "SHA1"]),
    # EJS, JSP, PHP
    ("<% if (alg == 'RS256') { %>MD5<% } %><%= sha1 %><%-- md5 --%><%# md5 %><%@ include file=\"md5.jsp\" %>", ["RSA", "SHA1"]),
    ("<%- if cfg.alg == 'rsa' then -%><%:MD5 of the key%><%+md5%><% end %>", ["RSA"]),
    ("<?php echo md5($x); ?><p>RSA</p><?= sha1($y) ?><?xml version=\"1.0\" encoding=\"rsa\"?>", ["MD5", "SHA1"]),
    # Thymeleaf, JSF
    ("<td th:if=\"${alg == 'RSA'}\" th:text=\"#{md5.title}\" th:href=\"@{/keys/md5(id=${key.id})}\" th:value=\"'ES256'\">MD5</td>[[${cert.sha1}]]", ["RSA", "SHA1"]),
    ("<h:outputText value=\"#{msg.md5}\"/><h:outputText value=\"#{cert.sha1}\" rendered=\"#{key.alg eq 'RSA'}\"/><f:selectItem itemValue=\"ES256\" itemLabel=\"MD5\"/>", ["RSA", "SHA1"]),
]
# RSA and ECDSA are one threat: one finding per line, the first in the order of the rules
CASES = [(kind, i, text, rules) for kind, cases in (("scripts", SCRIPTS), ("texts", TEXTS), ("forms", FORMS), ("templates", TEMPLATES)) for i, (text, rules) in enumerate(cases)]


@pytest.mark.parametrize("kind, i, text, rules", CASES, ids=[f"{k}{i}" for k, i, _, _ in CASES])
def test_what_runs_is_read_and_what_people_read_is_not(tmp_path, kind, i, text, rules):
    assert sorted({r for _, r in _found(tmp_path, "a.html", text)}) == sorted(rules)


PAGE = "<!DOCTYPE html>\n<html>\n" + "\n".join(text for _, _, text, _ in CASES if "<!--" not in text) + "\n</html>\n"


def test_the_lines_are_those_of_the_file(tmp_path):
    text = "<!DOCTYPE html>\n<title>RSA</title>\n<script>\n  // RSA\n  const h = md5(x);\n</script>\n<p\n  *ngIf=\"alg ===\n    'RS256'\">RSA</p>\n<option value=\"sha1\">x</option> <!-- pqc: ignore -->\n<option value=\"dsa\">x</option>\n"
    for name in ("a.html", "b.HTM", "c.xhtml"):
        assert _found(tmp_path, name, text) == [(5, "MD5"), (9, "RSA"), (11, "DSA")], name


ODD = ["", "\n", "<", "<a", "<a ", "<a b", "<a b=", "<a b='", "<a b=c", "<a b=c>", "<a/>", "</a>", "<!--", "<!-- RSA", "<script>md5(x)", "<script", "<script>\nlet a = `</div>`;\n</script>x", "<style>.a{}", "{{ rsa", "{{", "}}", "{%", "{% if", "<%", "<?php md5()", "<?",
       "<p a='>' b=\"x > 1\" onclick='md5(\"a\")'>{{ md5 }}</p>", "<p a=\"{{ x > \"y\" }}\" value=\"md5\">", "<p a=\"{{ md5>", "a < b && c > d {{ md5(x) }}", "<x\n  [y]=\"[\n    'RS256',\n    'ES256'\n  ]\"\n  z=\"sha1\"\n/>", "é « {{ clé.md5 }} » 🔑 <k [v]=\"rsa\" w=\"dsa\"/>",
       "<option>md5<option value=rsa>x<option>\nsha1\n</option>", "<option>{{ md5 }}</option>", "<p {{#if x}}class=\"a\"{{/if}} value={{ md5 }}>", "<p value=a{{ md5 }}b c>", "@if (a(b(c(d(e))))) { }", "#{md5} ${sha1} $x{rsa}", "<a href='javascript:md5(\"x\")'>", "\r\n<b>\u2028</b>",
       "<script>md5(x)</script><script>sha1(x)</script>", "<script type='text/x-template'><script>md5(x)</script>", "<%= md5 %><%", "{{!-- {{ md5 }} --}} {{ sha1 }}", "{# {{ md5 }} #} {{ sha1 }}", "{{ '}}' }} {{ md5 }}", "<textarea>{{ md5 }}</textarea> {{ sha1 }}", "<textarea>{\"a\": 1} <b>md5</b></textarea>", "<textarea", "<textarea>{", "<option>{{ a }}{{ b }}<option>{{ c }}"]


def test_lines_and_columns_do_not_move():
    for text in [PAGE, *ODD]:
        code = code_of(text, ".html")
        assert len(code) == len(text) and all(c in (t, " ") for c, t in zip(code, text)), text


def test_a_broken_page_does_not_take_minutes():
    """Each start of a tag or of an expression that never closes must not read the rest of the file again."""
    t, n = time.time(), 20000
    for text in ("<a " * n, '<a "' * n, '<a b="' * n, "<a b=c " * n, "<a " + "a=" * n, "{{ " * n, "{% if " * n, "<% " * n, "<?php " * n, "<!-- " * n, "{{!-- " * n, "{# " * n, "{% comment %}" * n, "<%-- " * n, "{{/* " * n, "@if (" * n, "@if (" + "()" * n, "${" * n,
                 "<script " * n, "<script>" * n, "<style>" * n, "<a b=\"" + "' {{ \" " * n, "<a b=\"" + "{" * n, "{{ " + "'a' | " * n, "<a" + " " * n, "<a " + "b" * n, "<a b=" + "{{x" * n, "<option>" * n):
        code_of(text, ".html")
    for text in ("{{ " * n, "<a b='{{" * n):
        code_of(text, ".vue")
    assert time.time() - t < 25


@pytest.mark.skipif(NODE is None, reason="node not installed")
def test_the_page_reads_them_the_same_way(tmp_path):
    script = ("global.self = global; const [r, i, e] = process.argv.slice(1); require(r); global.PQCIgnore = require(i); const E = require(e);"
              "const texts = JSON.parse(require('fs').readFileSync(0, 'utf8'));"
              "console.log(JSON.stringify(texts.map((t) => [E.codeOf(t, '.html'), E.scanText(t, 'a.html').map((x) => [x.line, x.rule, x.snippet])])));")
    texts = [PAGE, *ODD, *(text for _, _, text, _ in CASES), *(code for code, _ in JAVASCRIPT)]
    out = json.loads(subprocess.run([NODE, "-e", script] + [os.path.join(ROOT, "docs", f"scan-{n}.js") for n in ("rules", "ignore", "engine")],
                                    input=json.dumps(texts), capture_output=True, text=True, check=True).stdout)
    for text, (code, found) in zip(texts, out):
        assert code.split() == code_of(text, ".html").split() and code.count("\n") == text.count("\n"), text
        (tmp_path / "a.html").write_text(text, encoding="utf-8", newline="")
        assert found == [[f["line"], f["rule"], f["snippet"]] for f in scan_file(str(tmp_path / "a.html"), str(tmp_path))], text


# What pages showed about JavaScript, in a file of its own as well: (code, lines and rules)
JAVASCRIPT = [
    # a regular expression can hold // and /*
    ("const host = url.replace(/^https?:\\/\\//, ''); const h = md5(url);", [(1, "MD5")]),
    ("const glob = /[/*]/.test(p) && x;\nconst h = md5(p);", [(2, "MD5")]),
    ("const a = b / c; // md5(x)\nconst d = (e) / 2 / f; // sha1(x)", []),
    ("return /\\//; // md5(x)", []),
    ("const el = <br/>; // md5(x)", []),
    # never closed: a path, not a comment
    ("const help = `\n  static/*\n`;\nconst h = md5(x);", [(4, "MD5")]),
    ("const help = `\n  static/*\n`;\n/* md5(x) */\nconst h = md5(x);", [(5, "MD5")]),
    # what a page shows
    ("alert('invalid RSA key'); confirm(\"MD5\");", []),
    ("title.textContent = 'SHA-1: ' + hash; out.innerText += 'RSA';", []),
    ("$('#t').text('RSA'); $('#t').html('MD5 of the file: ' + md5(x));", [(1, "MD5")]),
    ("console.log('RSA ok', key); console.error(`${md5(x)} (SHA-1)`);", [(1, "MD5")]),
    ("list.innerHTML = '<option value=\"RS256\">x</option>';", [(1, "RSA")]),
    ("const row = '<td>MD5</td><td>' + file.sha1 + '</td>';", [(1, "SHA1")]),
    ("const row = <p className=\"a\">RSA key</p>;", []),
    ("const b = <button onClick={() => rsa.sign(k)}>DSA</button>;", [(1, "RSA")]),
    ("const f = <Field label=\"MD5\" helpText='RSA key' value={file.sha1} />;", [(1, "SHA1")]),
    ("form += '<input placeholder=\"RSA key\" value=\"md5\">';", [(1, "MD5")]),
    ("params.append('alg', 'RS256');", [(1, "RSA")]),
    ("const a = i < b && c > md5(x);", [(1, "MD5")]),
]


@pytest.mark.parametrize("code, found", JAVASCRIPT)
def test_javascript_as_pages_write_it(tmp_path, code, found):
    assert _found(tmp_path, "a.js", code) == found
    assert _found(tmp_path, "a.html", f"<p>x</p><script>{code}</script>") == found


@pytest.mark.parametrize("name, code, found", [("a.php", "echo '<h3>RSA key</h3><p>' . md5($x) . '</p>';", ["MD5"]), ("a.cpp", "auto k = std::get<i>(rsa_keys);", ["RSA"]), ("A.java", "Map<String, b> m = rsa(x); // </b>", ["RSA"]),
                                               ("a.cs", "var s = \"<td>MD5</td>\";", []), ("a.json", "{\"text\": \"<b>RSA</b> 2048\"}", []), ("a.go", "s := `<li>MD5</li><li>` + sum.SHA1", ["SHA1"])])
def test_text_between_two_tags_in_other_languages(tmp_path, name, code, found):
    assert [r for _, r in _found(tmp_path, name, code + "\n")] == found
