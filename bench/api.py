"""Does `pqc scan` know the names the cryptographic libraries, the standards and the cloud services themselves use?

The written corpora hold what their author thought of; the real projects hold what 104 teams happened to call. Neither shows
a function that nobody there uses. This measure starts from the other end: the public interface of the main libraries, at a
given release, then the registries of the standards and the values two clouds take. Which algorithm a name stands for is read
from the source itself (bench/api_sources.py says how), never decided with the scanner's own patterns.

  python -m bench.api build DIR   fetch the interface files into DIR and write the lists of bench/api_names (names.json to names4.json)
  python -m bench.api             ask the scanner about each name and print the share it recognises, per source
  python -m bench.api -v          same, with every name it does not recognise
  python -m bench.api --check     exit code 1 if a library fell below the recorded floor (tests)

Only names are kept in this repository, not the libraries' code.
"""
import json
import os
import sys

from bench.api_sources import LISTS, fetch, folder
from pqc import scanner as S
from pqc.pyast import python_hits
from pqc.rules import family

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "api_names")
# One line of code per kind of name. A constant is compared, a function called, a class built.
CALL = {".c": "    ret = {}(ctx, buf, len);", ".php": "    $x = {}($a, $b);", ".go": "\tx, err := {}(a, b)", ".rs": "    let x = {}(a, b);", ".js": "  const x = {}(a, b);",
        ".cs": "        var x = {}(a, b);", ".java": "        Object x = {}(a, b);", ".swift": "    let x = {}(a, b)"}
CALL[".rb"] = "x = {}(a, b)"
CLASS = {".java": "        {0} x = new {0}(a, b);", ".cs": "        {0} x = new {0}(a, b);", ".cpp": "    {} x(a, b);", ".php": "    $x = new {}($a, $b);", ".swift": "    let x: {}", ".ts": "  const p: {} = {{ name, hash }};"}
CONST = {".c": "    if (alg == {})", ".php": "    if ($alg === {}) {{", ".go": "\tcase {}:", ".rs": "    if alg == {} {{", ".js": "  const x = {{ name: \"{}\", key }};",
         ".cs": "        if (alg == {})", ".java": "        x.with(key, {});", ".swift": "    query[kSecAttr] = {}", ".json": "  \"KeySpec\": \"{}\",", ".conf": "    proposals = {}"}
MEMBER = {k: "  \"" + k + "\": \"{}\"," for k in ("kty", "crv", "alg", "enc")}          # of a JSON web key or token


def group(pairs):
    out = {}
    for fam, kind, name in pairs:
        out.setdefault(fam, set()).add((kind, name))
    return out


def build(cache):
    fetch(cache)
    os.makedirs(HERE, exist_ok=True)
    for file, libraries in LISTS.items():
        out = {}
        for lib, (repo, tag, paths, ext, names) in libraries.items():
            found = group(names(folder(cache, repo, tag)))
            out[lib] = {"repo": repo, "release": tag, "ext": ext, "names": {fam: [f"{k} {n}" for k, n in sorted(found[fam])] for fam in sorted(found)}}
            print(f"{lib:28s} {', '.join(f'{f} {len(x)}' for f, x in sorted(found.items()))}")
        with open(os.path.join(HERE, file + ".json"), "w", encoding="utf-8") as f:
            json.dump(out, f, indent=0, ensure_ascii=False)
            f.write("\n")


# ---------------------------------------------------------------- The scanner's answer
def line_of(name, kind, ext):
    """One line of code that uses this name."""
    if kind == "expr":
        return f"  if (x === {name}) {{"
    return MEMBER[kind].format(name) if kind in MEMBER else {"call": CALL, "class": CLASS, "const": CONST}[kind][ext].format(name)


def found(name, kind, ext):
    """Families the scanner reports for one line of code that uses this name."""
    if kind == "py":
        head, call = name.split("|")
        hits = python_hits(f"{head}\nx = {call}(a, b)\n") or []
        return {family(r) for r, line, _ in hits if line == 2}
    return {family(r) for r, _, _ in S.regex_hits([line_of(name, kind, ext)], ext)}


def names(which="names"):
    with open(os.path.join(HERE, which + ".json"), encoding="utf-8") as f:
        return json.load(f)


def measure(which="names"):
    """{library: (names, names not recognised as [family, name])}"""
    out = {}
    for lib, x in names(which).items():
        missed, n = [], 0
        for fam, xs in x["names"].items():
            for entry in xs:
                kind, name = entry.split(" ", 1)
                n += 1
                if fam not in found(name, kind, x["ext"]):
                    missed.append((fam, name.split("|")[-1]))
        out[lib] = (n, missed)
    return out


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    if args[:1] == ["build"]:
        return build(os.path.abspath(args[1]))
    m = {}
    for i, which in enumerate(LISTS):
        part = measure(which)
        print(("" if i == 0 else "\n") + ("First list: 20 libraries", "Second list: 16 other libraries", "Third list: standards and cloud services", "Fourth list: RC4, MD4 and Blowfish")[i])
        for lib, (n, missed) in part.items():
            print(f"  {lib:28s} {n - len(missed):4d} of {n:4d}  {(n - len(missed)) / n:6.1%}")
            if "-v" in args:
                for fam, name in missed:
                    print(f"        {fam:6s} {name}")
        n, k = sum(x[0] for x in part.values()), sum(len(x[1]) for x in part.values())
        print(f"  {'ALL':28s} {n - k:4d} of {n:4d}  {(n - k) / n:6.1%}")
        m.update(part)
    if "--check" in args:
        floor = json.load(open(os.path.join(HERE, "floor.json"), encoding="utf-8"))
        low = [lib for lib, (a, b) in m.items() if (a - len(b)) / a < floor.get(lib, 0)]
        if low:
            print("below the recorded floor:", ", ".join(low))
            raise SystemExit(1)
    return m


if __name__ == "__main__":
    main()
