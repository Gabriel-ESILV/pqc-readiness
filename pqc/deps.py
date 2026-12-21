"""Dependencies: do the versions a project declares already support post-quantum cryptography?

Reads the usual manifests (requirements*.txt, pyproject.toml, package.json, go.mod, pom.xml,
Cargo.toml, *.csproj) and compares each known library or platform with the first version that
ships ML-KEM / ML-DSA or the hybrid TLS key exchange X25519MLKEM768. Every threshold below comes
with the page it was checked on (December 2026); the table is small on purpose: a library is only
listed when its first post-quantum version could be checked.

Statuses
  ready      the declared version (or the lowest one a range allows) already has it
  upgrade    the declared version, or every version the range allows, is older
  check      the range allows both: the lock file or the build decides
  pqc        a dedicated post-quantum library (inventory)
  classical  a library that only implements classical asymmetric cryptography: plan a replacement
The score of the scan is not changed by dependencies.
"""
import json
import os
import re
import xml.etree.ElementTree as ET

from .i18n import pick

try:
    import tomllib
except ImportError:                    # Python 3.10: the same parser, packaged as tomli (a dependency there)
    try:
        import tomli as tomllib
    except ImportError:
        tomllib = None

PLATFORMS = {"node", "go", "java", "dotnet"}      # runtimes and toolchains, not packages
SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build", "target", "vendor"}

# (ecosystem, name) -> first version with post-quantum support, what it brings (en, fr), where it was checked
MILESTONES = {
    ("pypi", "cryptography"): ("48", ("ML-KEM and ML-DSA in the Python API", "ML-KEM et ML-DSA dans l'API Python"),
                               "https://blog.trailofbits.com/2026/06/30/shipping-post-quantum-cryptography-to-python/"),
    ("npm", "node"): ("24.5.0", ("X25519MLKEM768 in TLS by default (bundled OpenSSL 3.5); ML-KEM in WebCrypto from 24.7.0",
                                 "X25519MLKEM768 en TLS par défaut (OpenSSL 3.5 intégré) ; ML-KEM dans WebCrypto dès 24.7.0"),
                      "https://nodejs.org/en/blog/release/v24.5.0"),
    ("go", "go"): ("1.24", ("crypto/mlkem, and X25519MLKEM768 in crypto/tls by default",
                            "crypto/mlkem, et X25519MLKEM768 dans crypto/tls par défaut"),
                   "https://go.dev/doc/go1.24"),
    ("go", "golang.org/x/crypto"): ("0.38.0", ("SSH key exchange mlkem768x25519-sha256", "échange de clés SSH mlkem768x25519-sha256"),
                                    "https://words.filippo.io/2025-state/"),
    ("maven", "org.bouncycastle:bcprov-jdk18on"): ("1.79", ("final ML-KEM, ML-DSA and SLH-DSA (FIPS 203–205)", "ML-KEM, ML-DSA et SLH-DSA finaux (FIPS 203 à 205)"),
                                                   "https://bouncycastle.org/resources/latest-nist-pqc-standards-and-more-bouncy-castle-java-1-79/"),
    ("maven", "java"): ("24", ("ML-KEM and ML-DSA APIs; hybrid X25519MLKEM768 in TLS by default from JDK 27",
                               "API ML-KEM et ML-DSA ; X25519MLKEM768 hybride en TLS par défaut dès le JDK 27"),
                        "https://openjdk.org/jeps/496"),
    ("cargo", "rustls"): ("0.23.27", ("X25519MLKEM768 with the default aws-lc-rs provider (not with ring)",
                                      "X25519MLKEM768 avec le fournisseur par défaut aws-lc-rs (pas avec ring)"),
                          "https://hackernoon.com/x25519mlkem768-explained-how-the-web-is-preparing-for-quantum-attacks"),
    ("nuget", "dotnet"): ("10.0", ("MLKem, MLDsa and SlhDsa in System.Security.Cryptography", "MLKem, MLDsa et SlhDsa dans System.Security.Cryptography"),
                          "https://learn.microsoft.com/dotnet/core/whats-new/dotnet-10/libraries"),
}
# The old Bouncy Castle artifacts stopped before post-quantum standards: the fix is a new artifact, not a version.
RENAMED = {("maven", "org.bouncycastle:bcprov-jdk15on"): "org.bouncycastle:bcprov-jdk18on",
           ("maven", "org.bouncycastle:bcprov-jdk15to18"): "org.bouncycastle:bcprov-jdk18on"}
PQC_LIBS = {("npm", "@noble/post-quantum"), ("go", "github.com/cloudflare/circl"), ("cargo", "ml-kem"), ("cargo", "ml-dsa"),
            ("cargo", "oqs"), ("cargo", "pqcrypto"), ("cargo", "rustls-post-quantum"), ("pypi", "liboqs-python")}
CLASSICAL_ONLY = {("pypi", "rsa"): "RSA", ("pypi", "ecdsa"): "ECDSA", ("npm", "node-rsa"): "RSA", ("npm", "elliptic"): "ECDSA / ECDH",
                  ("cargo", "rsa"): "RSA"}

TXT = {
    "ready": ("already supports it", "le prend déjà en charge"),
    "upgrade": ("upgrade to {v} or later", "passer à {v} ou plus"),
    "check": ("the range allows versions before and after {v}: check the lock file", "la plage autorise des versions avant et après {v} : vérifier le fichier de verrouillage"),
    "check_runtime": ("the range allows versions before and after {v}: check the version that actually runs or builds it",
                      "la plage autorise des versions avant et après {v} : vérifier la version réellement utilisée pour l'exécuter ou le compiler"),
    "pqc": ("post-quantum library", "bibliothèque post-quantique"),
    "classical": ("classical {a} only: plan a replacement (ML-KEM / ML-DSA)", "{a} classique uniquement : prévoir un remplacement (ML-KEM / ML-DSA)"),
    "renamed": ("this artifact stopped before the post-quantum standards: move to {n} 1.79 or later",
                "cet artefact s'est arrêté avant les standards post-quantiques : passer à {n} 1.79 ou plus"),
    "java_note": ("the language level does not say which JDK runs the application; Oracle backports these features to JDK 25, 21 and 17 updates",
                  "le niveau de langage ne dit pas quel JDK exécute l'application ; Oracle rétroporte ces fonctions dans des mises à jour des JDK 25, 21 et 17"),
    "go_note": ("the go directive is the minimum: a newer toolchain may build it", "la directive go est un minimum : une chaîne d'outils plus récente peut compiler le projet"),
}


# ---------------------------------------------------------------- versions
def vtuple(v):
    """'v1.24.3' -> (1, 24, 3); pre-release suffixes are ignored ('3.5.0-rc1' -> (3, 5, 0))."""
    nums = re.findall(r"\d+", re.split(r"[-+]", str(v).lstrip("vV=~^><! "), maxsplit=1)[0])
    return tuple(int(n) for n in nums[:4]) or (0,)


def _cmp(a, b):
    a, b = vtuple(a), vtuple(b)
    n = max(len(a), len(b))
    a, b = a + (0,) * (n - len(a)), b + (0,) * (n - len(b))
    return (a > b) - (a < b)


def bounds(spec, eco):
    """(lowest allowed version or None, upper bound or None, upper bound inclusive?) of a version spec.
    A bare version is exact, except in npm and Cargo where it means ^version."""
    spec = (spec or "").strip()
    lo, hi, inc = None, None, False
    if not spec or spec in ("*", "latest", "x"):
        return lo, hi, inc
    for part in re.split(r"\s*,\s*|\s+(?=[<>=!~^])", spec):
        m = re.match(r"^(==|>=|<=|~=|!=|>|<|\^|~|=)?\s*v?(\d[\w.*-]*)$", part.strip())
        if not m:
            continue
        op, raw = m.group(1) or "", m.group(2)
        wild = "*" in raw or ".x" in raw
        v = re.sub(r"(\.\*|\.x)+$", "", raw)
        t = vtuple(v)
        bump = lambda i: ".".join(map(str, t[:i] + (t[i] + 1,)))
        if op == "!=":
            continue
        if op in ("", "=", "==") and not (op == "" and eco in ("npm", "cargo")):
            if wild:
                lo, hi, inc = v, bump(len(t) - 1), False
            else:
                lo, hi, inc = v, v, True
        elif op in (">=", ">"):
            lo = v
        elif op == "<":
            hi, inc = v, False
        elif op == "<=":
            hi, inc = v, True
        elif op == "~=":                                  # PEP 440: ~=1.4.2 means >=1.4.2, <1.5
            lo, hi, inc = v, (bump(len(t) - 2) if len(t) > 1 else None), False
        elif op == "~":                                   # npm / Cargo: ~1.2.3 means >=1.2.3, <1.3
            lo, hi, inc = v, (bump(1) if len(t) > 1 else bump(0)), False
        else:                                             # ^ (or a bare npm/Cargo version): up to the next non-zero part
            i = next((k for k, x in enumerate(t) if x), len(t) - 1)
            lo, hi, inc = v, bump(i), False
    return lo, hi, inc


def status(spec, minimum, eco):
    lo, hi, inc = bounds(spec, eco)
    if lo is not None and _cmp(lo, minimum) >= 0:
        return "ready"
    if hi is not None and (_cmp(hi, minimum) < 0 or (_cmp(hi, minimum) == 0 and not inc)):
        return "upgrade"
    return "check"


# ---------------------------------------------------------------- manifests
def _line_of(text, needle):
    i = text.find(needle)
    return text.count("\n", 0, i) + 1 if i >= 0 else 1


def parse_requirements(text):
    for n, line in enumerate(text.splitlines(), 1):
        line = line.split(" #", 1)[0].strip()
        if not line or line.startswith(("#", "-", "git+", "http")):
            continue
        m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*([^;]*)", line)
        if m:
            yield "pypi", m.group(1).lower().replace("_", "-"), m.group(2).strip(), n


def parse_pyproject(text):
    if tomllib is None:
        return
    data = tomllib.loads(text)
    reqs = list(data.get("project", {}).get("dependencies", []))
    for extra in data.get("project", {}).get("optional-dependencies", {}).values():
        reqs += extra
    for r in reqs:
        for eco, name, spec, _ in parse_requirements(r):
            yield eco, name, spec, _line_of(text, r)
    for name, v in data.get("tool", {}).get("poetry", {}).get("dependencies", {}).items():
        spec = v if isinstance(v, str) else v.get("version", "") if isinstance(v, dict) else ""
        if name.lower() != "python":
            yield "pypi", name.lower(), spec, _line_of(text, name)


def parse_package_json(text):
    data = json.loads(text)
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        for name, spec in (data.get(section) or {}).items():
            yield "npm", name, str(spec), _line_of(text, f'"{name}"')
    node = (data.get("engines") or {}).get("node")
    if node:
        yield "npm", "node", str(node), _line_of(text, '"node"')


def parse_go_mod(text):
    in_block = False
    for n, line in enumerate(text.splitlines(), 1):
        s = line.split("//", 1)[0].strip()
        if s.startswith("go ") and not in_block:
            yield "go", "go", s.split()[1], n
        elif s.startswith("toolchain "):
            yield "go", "go", s.split()[1].replace("go", "", 1), n
        elif s.startswith("require ("):
            in_block = True
        elif in_block and s == ")":
            in_block = False
        elif (in_block or s.startswith("require ")) and s:
            parts = s.replace("require ", "").split()
            if len(parts) >= 2:
                yield "go", parts[0], parts[1], n


def parse_pom(text):
    root = ET.fromstring(text)
    strip = lambda tag: tag.split("}", 1)[-1]
    props = {}
    for el in root.iter():
        if strip(el.tag) == "properties":
            props.update({strip(p.tag): (p.text or "").strip() for p in el})
    sub = lambda v: re.sub(r"\$\{([^}]+)\}", lambda m: props.get(m.group(1), m.group(0)), v or "")
    for key in ("maven.compiler.release", "java.version", "maven.compiler.source"):
        if key in props:
            yield "maven", "java", sub(props[key]), _line_of(text, f"<{key}>")
            break
    for dep in root.iter():
        if strip(dep.tag) != "dependency":
            continue
        f = {strip(c.tag): (c.text or "").strip() for c in dep}
        if f.get("groupId") and f.get("artifactId"):
            name = f"{f['groupId']}:{f['artifactId']}"
            yield "maven", name, sub(f.get("version", "")), _line_of(text, f"<artifactId>{f['artifactId']}</artifactId>")


def parse_cargo(text):
    if tomllib is None:
        return
    data = tomllib.loads(text)
    for section in ("dependencies", "dev-dependencies", "build-dependencies"):
        for name, v in (data.get(section) or {}).items():
            spec = v if isinstance(v, str) else v.get("version", "") if isinstance(v, dict) else ""
            yield "cargo", name, spec, _line_of(text, name)


def parse_csproj(text):
    for m in re.finditer(r"<TargetFrameworks?>([^<]+)</TargetFrameworks?>", text):
        for fw in m.group(1).split(";"):
            mm = re.match(r"\s*net(\d+\.\d+)", fw)
            if mm and int(mm.group(1).split(".")[0]) >= 5:     # net5.0+ (not net48, netstandard)
                yield "nuget", "dotnet", mm.group(1), _line_of(text, m.group(0))


PARSERS = [
    (re.compile(r"^requirements.*\.txt$|^.*-requirements\.txt$"), parse_requirements),
    (re.compile(r"^pyproject\.toml$"), parse_pyproject),
    (re.compile(r"^package\.json$"), parse_package_json),
    (re.compile(r"^go\.mod$"), parse_go_mod),
    (re.compile(r"^pom\.xml$"), parse_pom),
    (re.compile(r"^Cargo\.toml$"), parse_cargo),
    (re.compile(r"\.csproj$"), parse_csproj),
]


def judge(eco, name, spec):
    """(status, message, minimum, source) for one declared dependency, or None if it is not crypto-relevant."""
    key = (eco, name)
    if key in PQC_LIBS:
        return "pqc", pick(dict(zip(("en", "fr"), TXT["pqc"]))), None, None
    if key in CLASSICAL_ONLY:
        return "classical", pick(dict(zip(("en", "fr"), TXT["classical"]))).format(a=CLASSICAL_ONLY[key]), None, None
    if key in RENAMED:
        return "upgrade", pick(dict(zip(("en", "fr"), TXT["renamed"]))).format(n=RENAMED[key]), "1.79", MILESTONES[("maven", RENAMED[key])][2]
    if key not in MILESTONES:
        return None
    minimum, what, src = MILESTONES[key]
    st = status(spec, minimum, eco)
    key_txt = "check_runtime" if st == "check" and name in PLATFORMS else st
    msg = pick(dict(zip(("en", "fr"), what))) + " — " + pick(dict(zip(("en", "fr"), TXT[key_txt]))).format(v=minimum)
    if key == ("maven", "java"):
        msg += " (" + pick(dict(zip(("en", "fr"), TXT["java_note"]))) + ")"
    if key == ("go", "go") and st != "ready":
        msg += " (" + pick(dict(zip(("en", "fr"), TXT["go_note"]))) + ")"
    return st, msg, minimum, src


# ---------------------------------------------------------------- lock files
# The version actually installed. go.sum is not read: it also lists versions that are not selected, and go.mod
# already holds the selected version of each direct dependency after `go mod tidy`.
def _lock_npm(text):
    data = json.loads(text)
    out = {}
    for key, v in (data.get("packages") or {}).items():             # lockfileVersion 2 and 3
        if key.startswith("node_modules/") and isinstance(v, dict) and v.get("version"):
            out.setdefault(key.rsplit("node_modules/", 1)[1], set()).add(v["version"])
    def walk(deps):                                                  # lockfileVersion 1
        for name, v in (deps or {}).items():
            if isinstance(v, dict):
                if v.get("version"):
                    out.setdefault(name, set()).add(v["version"])
                walk(v.get("dependencies"))
    walk(data.get("dependencies"))
    return out


def _lock_yarn(text):
    out = {}
    for m in re.finditer(r'^"?(@?[^@\s"]+)@[^\n]*:\n(?:[ \t]+[^\n]*\n)*?[ \t]+version:? "?([^"\s]+)"?', text, re.M):
        out.setdefault(m.group(1), set()).add(m.group(2))
    return out


def _lock_pnpm(text):
    out = {}
    for m in re.finditer(r"^\s{2}'?/?(@?[^@\s'/]+(?:/[^@\s']+)?)@(\d[^:'(\s]*)", text, re.M):
        out.setdefault(m.group(1), set()).add(m.group(2))
    return out


def _lock_toml_packages(text):                                       # poetry.lock, uv.lock, Cargo.lock
    if tomllib is None:
        return {}
    out = {}
    for pkg in tomllib.loads(text).get("package", []):
        if pkg.get("name") and pkg.get("version"):
            out.setdefault(pkg["name"].lower().replace("_", "-"), set()).add(pkg["version"])     # PyPI and crates.io: - and _ are the same
    return out


def _lock_pipfile(text):
    data = json.loads(text)
    out = {}
    for section in ("default", "develop"):
        for name, v in (data.get(section) or {}).items():
            ver = (v.get("version") or "").lstrip("=") if isinstance(v, dict) else ""
            if ver:
                out.setdefault(name.lower().replace("_", "-"), set()).add(ver)
    return out


LOCKS = [("package-lock.json", "npm", _lock_npm), ("npm-shrinkwrap.json", "npm", _lock_npm), ("yarn.lock", "npm", _lock_yarn),
         ("pnpm-lock.yaml", "npm", _lock_pnpm), ("poetry.lock", "pypi", _lock_toml_packages), ("uv.lock", "pypi", _lock_toml_packages),
         ("Pipfile.lock", "pypi", _lock_pipfile), ("Cargo.lock", "cargo", _lock_toml_packages)]
KNOWN = set(MILESTONES) | set(RENAMED) | PQC_LIBS | set(CLASSICAL_ONLY)


def _lowest(versions):
    return min(versions, key=vtuple)


def scan_dependencies(root):
    """Declared dependencies, corrected by the lock file of the same folder when there is one; libraries known to
    matter for post-quantum readiness that only appear in a lock file (pulled by another package) are listed too."""
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        locks = {}                                   # ecosystem -> (lock file, its text, {name: versions})
        for fn, eco, parse in LOCKS:
            if fn in filenames:
                path = os.path.join(dirpath, fn)
                try:
                    text = open(path, encoding="utf-8", errors="replace").read()
                    locked = parse(text)
                except Exception:
                    continue
                prev = locks.get(eco)
                if prev:                             # two lock files for one ecosystem: merge
                    for k, v in locked.items():
                        prev[2].setdefault(k, set()).update(v)
                else:
                    locks[eco] = (os.path.relpath(path, root).replace(os.sep, "/"), text, locked)
        declared = set()
        for fn in sorted(filenames):
            parser = next((p for rx, p in PARSERS if rx.search(fn)), None)
            if not parser:
                continue
            path = os.path.join(dirpath, fn)
            rel = os.path.relpath(path, root).replace(os.sep, "/")
            try:
                text = open(path, encoding="utf-8", errors="replace").read()
                entries = list(parser(text))
            except Exception:                        # a broken manifest must not stop the scan
                continue
            for eco, name, spec, line in entries:
                declared.add((eco, name))
                lock = locks.get(eco)
                versions = lock[2].get(name) if lock else None
                locked = _lowest(versions) if versions else None
                j = judge(eco, name, "=" + locked if locked else spec)
                if j:
                    st, msg, minimum, src = j
                    d = {"file": rel, "line": line, "ecosystem": eco, "name": name, "declared": spec or "*",
                         "status": st, "minimum": minimum, "message": msg, "source": src}
                    if locked:
                        d.update(locked=locked, lockfile=lock[0])
                        if len(versions) > 1:
                            d["locked_all"] = sorted(versions, key=vtuple)
                    out.append(d)
        for eco, (lrel, ltext, locked) in locks.items():       # pulled in by another package
            for name in sorted(locked):
                if (eco, name) in KNOWN and (eco, name) not in declared:
                    v = _lowest(locked[name])
                    j = judge(eco, name, "=" + v)
                    if j:
                        st, msg, minimum, src = j
                        d = {"file": lrel, "line": _line_of(ltext, name), "ecosystem": eco, "name": name, "declared": "",
                             "status": st, "minimum": minimum, "message": msg, "source": src, "locked": v, "lockfile": lrel,
                             "transitive": True}
                        if len(locked[name]) > 1:
                            d["locked_all"] = sorted(locked[name], key=vtuple)
                        out.append(d)
    order = {"upgrade": 0, "classical": 1, "check": 2, "ready": 3, "pqc": 4}
    return sorted(out, key=lambda d: (order[d["status"]], d["file"], d["line"]))


LABEL = {"upgrade": ("⬆️ upgrade", "⬆️ à mettre à jour"), "classical": ("❌ classical only", "❌ classique uniquement"),
         "check": ("❓ check", "❓ à vérifier"), "ready": ("✅ ready", "✅ prêt"), "pqc": ("🔐 post-quantum", "🔐 post-quantique")}


MD = {   # the Markdown report's section (also exported to docs/scan-rules.js for the in-page project scan)
    "head": {"en": "\n## Dependencies and post-quantum support\n\nVersions declared in the manifests, or installed according to the lock file when there is one, compared with the first version of each library that supports post-quantum cryptography (sources linked). Not counted in the score.\n",
             "fr": "\n## Dépendances et post-quantique\n\nVersions déclarées dans les manifestes, ou installées d'après le fichier de verrouillage quand il existe, comparées à la première version de chaque bibliothèque qui prend en charge le post-quantique (sources en lien). Non comptées dans le score.\n"},
    "cols": {"en": "| Dependency | Declared | Status | Details | Where |", "fr": "| Dépendance | Déclarée | Statut | Détail | Où |"},
    "pulled": {"en": "*(pulled in)*", "fr": "*(indirecte)*"},
    "lowest": {"en": "(lowest of ", "fr": "(la plus ancienne de "},
}


def to_markdown(deps):
    if not deps:
        return ""
    L = lambda k: pick(dict(zip(("en", "fr"), LABEL[k])))
    rows = [pick(MD["head"]), pick(MD["cols"]), "|---|---|---|---|---|"]
    for d in deps:
        det = d["message"] + (f" ([source]({d['source']}))" if d.get("source") else "")
        dec = (f"`{d['declared']}`" if d["declared"] else pick(MD["pulled"]))
        if d.get("locked"):
            dec += f" → `{d['locked']}`" + (" " + pick(MD["lowest"]) + ", ".join(d["locked_all"]) + ")" if d.get("locked_all") else "")
        rows.append(f"| `{d['name']}` | {dec} | {L(d['status'])} | {det} | `{d['file']}:{d['line']}` |")
    return "\n".join(rows) + "\n"


def cbom_components(deps):
    """CycloneDX library components, with the post-quantum status as properties."""
    purl_type = {"pypi": "pypi", "npm": "npm", "go": "golang", "maven": "maven", "cargo": "cargo", "nuget": "nuget"}
    comps = []
    for d in deps:
        if d["name"] in ("go", "node", "java", "dotnet"):
            ctype, purl = "platform", None
        else:
            ctype = "library"
            n = d["name"].replace(":", "/") if d["ecosystem"] == "maven" else d["name"]
            v = d.get("locked") or (re.sub(r"^[^\d]*", "", d["declared"]) if re.fullmatch(r"[=v]*\d[\w.-]*", d["declared"]) else "")
            purl = f"pkg:{purl_type[d['ecosystem']]}/{n}" + (f"@{v}" if v else "")
        c = {"type": ctype, "bom-ref": f"dependency/{d['ecosystem']}/{d['name']}/{d['file']}", "name": d["name"],
             "properties": [{"name": "pqc-readiness:dependency-status", "value": d["status"]},
                            {"name": "pqc-readiness:declared", "value": d["declared"] or "(transitive)"},
                            {"name": "pqc-readiness:manifest", "value": f"{d['file']}:{d['line']}"}]}
        if d.get("minimum"):
            c["properties"].append({"name": "pqc-readiness:first-pqc-version", "value": d["minimum"]})
        if purl:
            c["purl"] = purl
        comps.append(c)
    return comps
