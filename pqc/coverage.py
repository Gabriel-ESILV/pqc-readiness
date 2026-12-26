"""What share of a project's code was read, so that a report on a small part of it does not pass for a report on the project.

  - UNREAD names the languages the rules were not written for: a project written in Dart must not get an A because nothing was looked at;
  - a script without an extension is known by its first line (#!/usr/bin/env bash). It is read when its language is, named among the others when it is not;
  - the share is in bytes: what was read, over the same plus what is written in those languages. Test code, copies of other people's code and the folders set
    aside are not part of it: they are left out on purpose, and the report names them;
  - under half, the result is partial and its score a maximum, since what was not read can only lower it.

docs/scan-engine.js and docs/scan-project.js hold a port of this module (tests/test_coverage.py compares the two).
"""
import re

# Languages and templates the rules do not cover, by extension. Left out: extensions that several languages share (.v, .d, .m), those of parsers, shaders and
# build files, where nobody writes cryptography, and .bat, which nearly every Java project has for its build (gradlew.bat).
UNREAD = {"." + ext: language for language, exts in {
    "Dart": "dart", "Scala": "scala sc sbt", "Groovy": "groovy gvy gradle", "Clojure": "clj cljs cljc", "Elixir": "ex exs", "Erlang": "erl hrl",
    "Haskell": "hs lhs hsc", "OCaml": "ml mli", "F#": "fs fsi fsx", "Visual Basic": "vb vbs bas", "Perl": "pl pm perl", "Lua": "lua luau", "R": "r", "Julia": "jl",
    "Pascal": "pas dpr lpr", "COBOL": "cbl cob cpy", "PL/I": "pli pl1", "RPG": "rpgle sqlrpgle", "REXX": "rexx rex", "ABAP": "abap", "Apex": "cls trigger", "SAS": "sas",
    "1C": "bsl", "AL": "al", "ArkTS": "ets", "Fortran": "f f77 f90 f95 f03 f08", "Ada": "adb ads", "Assembly": "s asm nasm", "CUDA": "cu", "OpenCL": "cl",
    "SystemVerilog": "sv svh", "VHDL": "vhd vhdl", "Zig": "zig", "Nim": "nim", "Crystal": "cr", "Odin": "odin", "Vala": "vala", "Haxe": "hx", "Cython": "pyx pxd",
    "Tcl": "tcl", "AWK": "awk", "fish": "fish", "csh": "csh tcsh", "AppleScript": "applescript", "AutoHotkey": "ahk", "AutoIt": "au3", "Smali": "smali",
    "Common Lisp": "lisp lsp asd", "Emacs Lisp": "el", "Scheme": "scm ss sld", "Racket": "rkt", "Elm": "elm", "PureScript": "purs", "Gleam": "gleam", "Mojo": "mojo",
    "Ballerina": "bal", "CoffeeScript": "coffee", "Ember": "gjs gts", "Astro": "astro", "QML": "qml", "GDScript": "gd", "Hack": "hack",
    "Solidity": "sol", "Vyper": "vy", "Move": "move", "Cairo": "cairo", "Circom": "circom", "Noir": "nr", "Cadence": "cdc",
    "Nix": "nix", "Puppet": "pp", "Bicep": "bicep", "Zeek": "zeek", "VCL": "vcl",
    # mostly text or data (MOSTLY_TEXT)
    "SQL": "sql pls plsql pkb pks pck", "Jupyter": "ipynb", "ColdFusion": "cfm cfc", "ERB": "erb", "Razor": "cshtml vbhtml razor", "ASP": "asp aspx ascx", "JSP": "jsp jspx jspf",
    "Twig": "twig", "Jinja": "j2 jinja jinja2", "Handlebars": "hbs handlebars", "Mustache": "mustache", "Liquid": "liquid", "FreeMarker": "ftl ftlh", "Velocity": "vm vtl",
    "Haml": "haml", "Slim": "slim", "Pug": "pug jade", "EJS": "ejs", "HEEx": "heex eex leex", "Jelly": "jelly", "Latte": "latte", "Mako": "mako", "Nunjucks": "njk",
    "Go templates": "gotmpl gohtml", ".tmpl": "tmpl", ".tpl": "tpl",
}.items() for ext in exts.split()}
# Code makes less than a fifth of a template, against three quarters of a source file (measured on 9,500 templates and 15,000 source files of bench/real_code):
# they count for a quarter of their size, and so do notebooks, mostly results, and SQL, mostly tables and data
MOSTLY_TEXT = {"SQL", "Jupyter", "ColdFusion", "ERB", "Razor", "ASP", "JSP", "Twig", "Jinja", "Handlebars", "Mustache", "Liquid", "FreeMarker", "Velocity", "Haml", "Slim", "Pug", "EJS",
               "HEEx", "Jelly", "Latte", "Mako", "Nunjucks", "Go templates", ".tmpl", ".tpl"}

# ---------------------------------------------------------------- scripts without an extension
NAMELESS = {"", ".cgi"}          # kinds of files whose name says nothing: their first line may
HEAD = 1000                      # bytes read to find out
# The program on the first line, and the extension of what it runs
RUNS = {program: ext for ext, programs in {
    ".py": "python pypy uv", ".sh": "sh bash dash ash ksh mksh bashio openrc-run", ".zsh": "zsh", ".rb": "ruby jruby", ".js": "node nodejs", ".ts": "deno bun tsx ts-node",
    ".php": "php", ".ps1": "pwsh", ".swift": "swift",
    ".pl": "perl", ".tcl": "tclsh wish expect", ".lua": "lua luajit", ".r": "rscript", ".awk": "awk gawk mawk", ".fish": "fish", ".csh": "csh tcsh", ".groovy": "groovy",
    ".exs": "elixir", ".erl": "escript", ".hs": "runghc runhaskell stack", ".jl": "julia", ".scala": "scala", ".ml": "ocaml", ".scm": "guile", ".rkt": "racket",
    ".lisp": "sbcl clisp", ".clj": "bb clojure", ".el": "emacs", ".cr": "crystal", ".dart": "dart",
}.items() for program in programs.split()}
# A shell script that hands itself over to another program on one of its first lines is written in that one's language: exec wish "$0" -- "$@"
HANDS_OVER = re.compile(r"\bexec[\"']?[ \t]+[\"']?(?:[^\s\"']*/)?([\w.-]+)[\"']?(?:[ \t]+-\S+)*[ \t]+[\"']?\$\{?0\b")


def _runs(word: str) -> str:
    """"/usr/bin/python3.12" -> ".py"."""
    return RUNS.get(re.sub(r"[0-9.]+$", "", word.rpartition("/")[2].lower()), "")


def script_kind(text: str) -> str:
    """What a file without an extension holds, from its first line: ".sh" for #!/usr/bin/env bash, "" if it is not a script."""
    lines = text[:HEAD].splitlines()[:10]
    if not lines or not lines[0].startswith("#!"):
        return ""
    kind = next(filter(None, map(_runs, lines[0][2:].split())), "")          # env -S and with-contenv come before the program, options after it
    if kind == ".sh":
        kind = next(filter(None, (_runs(m[1]) for m in map(HANDS_OVER.search, lines[1:]) if m)), kind)
    return kind


# ---------------------------------------------------------------- the share
CAP = 100_000                    # no file counts for more: a table of data or the dump of a database weighs no more than code written by hand
MAX_BYTES = 1 << 20              # larger: a bundle or data, which the page does not read
LONG_LINES = 110                 # minified code: more characters than this in a line, on average
PARTIAL, NEARLY_ALL = 0.5, 0.9   # below the first one the result is partial; above the second one what was not read is said without a warning sign


def _scripts(page: str) -> int:
    """Characters in the scripts of an HTML page: the rest is text and markup. Those of ASCII, since the page and the tool do not read a broken character alike."""
    page, n, i = page.lower(), 0, 0
    while (i := page.find("<script", i)) >= 0:
        start = page.find(">", i)
        end = page.find("</script", start + 1)
        if start < 0 or end < 0:
            break
        n, i = n + len(page[start + 1:end].encode("ascii", "ignore")), end
    return n


def read_weight(size: int, kind: str, text: str) -> int:
    """What a file that was read counts for: its size, but nothing for data (JSON, more than 1 MB, minified code) and the scripts alone of an HTML page."""
    if kind == ".json" or size > MAX_BYTES or (kind in (".js", ".ts") and size > LONG_LINES * (text.count("\n") + 1)):
        return 0
    return min(_scripts(text) if kind == ".html" else size, CAP)


def unread_weight(size: int, language: str) -> int:
    """At least 1: the share is 1.0 only when there is nothing the rules do not cover."""
    return max(1, min(size, CAP) // (4 if language in MOSTLY_TEXT else 1))


def share(read: int, unread: int, left: dict):
    """(share of the code that was read, True if the result is partial). No share when there was no code to read, or none but in what was left out."""
    total = read + unread
    if not total:
        return None, any(k in left for k in ("tests", "vendored", "folders", "packages"))
    part = read * 1000 // total / 1000               # rounded down, as in the texts: 99.9% is not all
    return part, part < PARTIAL


def shares(before: dict, after: dict):
    """The shares of two reports, when their scores do not speak for the same part of the project or speak for a small one; None when there is nothing to say."""
    a, b = before.get("read_share"), after.get("read_share")
    return None if a is None or b is None or not (before.get("partial") or after.get("partial") or abs(a - b) >= 0.05) else (a, b)


def share_text(part: float, lang: str) -> str:
    """"17%", "less than 1%", "100%" when all of it was read."""
    n = round(part * 1000) // 10
    return (str(n) if n else "less than 1" if lang == "en" else "moins de 1") + ("%" if lang == "en" else "\u00a0%")
