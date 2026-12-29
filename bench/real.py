"""Accuracy of `pqc scan` on real code: open-source projects at a pinned commit, chosen before any scan.

The corpora of bench/accuracy.py were written for the measurement. Real projects contain things nobody thinks of
writing (git commit ids called `sha`, licence tables, generated files), so they are measured separately, here.

  python -m bench.real fetch      clone the pinned commits (into $PQC_REAL_CACHE, default ~/.cache/pqc-real), 10 GB;
                                  fetch --judged takes only the files that hold a verdict, enough for the measure
  python -m bench.real sample     print the lines to judge in the last round: a fixed random sample per project, of the findings
                                  and of the lines that name an algorithm but gave none (candidates for misses)
  python -m bench.real names      list the identifiers of its projects that look like a key, a signature or a curve, or one word of
                                  which is an algorithm (desKey), on the lines that gave nothing: what neither the rules nor the
                                  broader pattern know can only show there. `names 1 2` for the projects of other rounds
  python -m bench.real since      run again the scanner that each round measured, taken out of the history of this repository, and
                                  count what it had found of what today's finds: its recall, as far as is known now. `since 1 2`
  python -m bench.real            compare the scanner with the verdicts and print the measure
  python -m bench.real --check    same, exit code 1 if a project got worse than the recorded floor (weekly CI)

Only the project list and the verdicts (file, line, yes or no, why) are in this repository, not the projects' code.
See bench/real_code/README.md for the protocol.
"""
import csv
import functools
import json
import os
import random
import re
import subprocess
import sys
import tempfile

from pqc import scanner as S
from pqc.rules import family

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "real_code")
CACHE = os.environ.get("PQC_REAL_CACHE") or os.path.join(os.path.expanduser("~"), ".cache", "pqc-real")
ONLY = {5: (".vue", ".svelte", ".ps1", ".psm1"), 7: (".html", ".htm", ".xhtml"), 8: (".dart", ".scala", ".sc", ".sbt", ".groovy", ".gvy", ".gradle", "jenkinsfile")}      # a round about the file types the scanner has just learned to open: the rest of its projects is not fetched
ABOUT = {6: ("RC4", "MD4", "BLOWFISH")}               # a round about the algorithms it has just learned: only their findings and their names are drawn
CAP = {1: 30, 2: 30}  # lines judged per project and per kind (findings, candidates), 15 from round 3 on: one large project must not decide the result
FIELDS = ["round", "repo", "kind", "file", "line", "family", "verdict", "why"]

# A broad pattern per family, written without looking at the rules: a line that matches it and has no finding of that
# family is a candidate miss, to be read. What names an algorithm in a way these patterns do not know stays invisible.
WIDE = {
    "asym": r"(?i:(?<![a-z0-9])(?:rsa|dsa|dss|ecc|ecdsa|ecdhe?|dhe)(?![a-z0-9]))|(?<![A-Za-z])(?:rsa|dsa|ecdsa|ecdh)(?=[A-Z])"      # rsaKey
            r"|(?<=[a-z0-9])(?:R(?:SA|sa)|DSA|Dsa|E(?:CDSA|cdsa|CDH|cdh))(?![a-z])|(?<![A-Za-z])(?:RSA|DSA|ECDSA|ECDH)(?=[A-Z][a-z])"  # isRsa, RSAKey
            r"|(?<![A-Za-z])(?:Rsa|Dsa|Ecdsa|Ecdh)(?![a-z])|(?i:ed25519|ed448|eddsa|curve25519|x25519|x448|secp\d{3}|prime\d{3}v|brainpool)"
            r"|(?i:nistp|elliptic|diffie|pkcs#?_?1(?![0-9]))|(?<![A-Za-z0-9])[RPE]S(?:256|384|512)(?![0-9])",
    "MD5": r"(?i:md5)", "SHA1": r"(?i:sha[-_]?1(?![0-9]))|[\"']SHA[\"']",
    "DES": r"(?i:3des|triple[-_ ]?des|desede|(?<![a-z0-9])des(?:3|[-_](?:cbc|ede|ecb)))|[\"']DES(?![A-Za-z])",
    "AES128": r"(?i:aes[-_]?128|aes.{0,40}(?<![0-9])128(?![0-9]))", "PQC": r"(?i:ml[-_]?kem|ml[-_]?dsa|slh[-_]?dsa|kyber|dilithium|sphincs|sntrup)",
}
# What it did not know in the first four rounds, learned from the interfaces of the libraries (bench/api.py) and added for the next ones: Diffie-Hellman written DH,
# EC_KEY, NaCl's names, the curves of WebCrypto, the paddings of RSA, keys agreed from a password, short names of SHA-1 and AES-128; and, for browsers and Windows,
# two libraries that say neither RSA nor ECDH, the classes that start with DES and SCHANNEL's Hashes\SHA
FROM_ROUND_5 = {
    "asym": r"(?<![A-Za-z0-9])(?:DH|EC)(?![A-Za-z0-9])|(?<![A-Za-z0-9])(?:DH|EC|Dh|Ec)(?=[A-Z][a-z]|_)|(?<=[a-z_])(?:DH|EC|Dh)(?![A-Za-z])|(?<=_)(?:dh|ec|ecc)(?![a-z])|(?<![A-Za-z0-9])ecc?_"
            r"|(?i:crypto_(?:box|sign|kx|scalarmult)|(?<![a-z])nacl(?![a-z])|ecies|el_?gamal|mqv|schnorr|(?<![a-z])gost|j-?pake|spake|(?<![a-z])srp(?![a-z])|bls12|(?<![a-z0-9])sm2(?![a-z0-9])|x9[._]?6[23])"
            r"|(?i:oaep|(?<![a-z])pss(?![a-z])|(?:public|private)_?(?:en|de)crypt|(?<![a-z0-9])p-?(?:256|384|521)(?![a-z0-9]))|(?<=_)PK_EC|(?i:jsencrypt|eccrypto)",
    "SHA1": r"(?<=[A-Za-z0-9][-_])SHA(?![A-Za-z0-9])|(?<=[\\/])SHA(?![A-Za-z0-9])", "DES": r"(?<![A-Za-z0-9])DES(?=[A-Z][a-z])", "AES128": r"(?<![A-Za-z0-9])A128",
}
# RC4, MD4 and Blowfish under any writing (rc4, RC-4, arcfour, md_4, blow fish, OpenSSL's bf), in text without long runs of base64. Too broad: 0xBF and
# src4 match as well. Kept as it was, since the draw of round 6 depends on it
OLD_CIPHERS = {
    "RC4": r"(?i:rc[-_]?4(?![0-9])|arc[-_ ]?four)", "MD4": r"(?i:md[-_]?4(?![0-9]))",
    "BLOWFISH": r"(?i:blow[-_ ]?fish|(?<![a-z0-9])bf[-_]?(?:cbc|ecb|cfb|ofb|ctr|set|key|init|enc|dec|block|cipher|crypt|compat)|[\"']bf[\"'])|(?<=[a-z:.])BF(?![A-Za-z0-9])",
}
LONG_RUN = re.compile(r"[A-Za-z0-9+/=_-]{80,}")
WIDER = {k: re.compile(v + ("|" + FROM_ROUND_5[k] if k in FROM_ROUND_5 else "")) for k, v in WIDE.items()}
# From round 7 on, all together; without 0xBF, nor the grids of web pages (class="col-md-4")
FROM_ROUND_7 = {**WIDER, "RC4": re.compile(OLD_CIPHERS["RC4"]), "MD4": re.compile(r"(?i:md_?4(?![0-9])|(?<!-)md-4(?![0-9]))"), "BLOWFISH": re.compile(OLD_CIPHERS["BLOWFISH"].replace("(?<=[a-z:.])BF", "(?<=[a-z:.])(?<!0x)BF"))}
# …and what round 7 showed it could not see, algES256, "es256", with what the libraries of Dart did: passwordSrp, SSHKexDHInit
# Without Radius.elliptical, 0x448…, species and receptionistProtocol, which fill the draw of an ordinary application
_QUIET = (("elliptic|", "elliptic(?!al)|"), ("|x448|", "|(?<!0)x448|"), ("|x9[._]", "|(?<!0)x9[._]"), ("|ecies|", "|(?<!sp)ecies|"), ("(?i:nistp|", "(?i:(?<!io)nistp|"))
FROM_ROUND_8 = {**FROM_ROUND_7, "asym": re.compile(functools.reduce(lambda p, ab: p.replace(*ab), _QUIET, WIDER["asym"].pattern) + r"|(?<=[a-z])[RPE]S(?:256|384|512)(?![0-9])|[\"'][rpe]s(?:256|384|512)[\"']|(?<=[a-z])Srp(?![a-z])|[Kk]ex_?D[Hh]")}
# …and, for round 9, the names that the second look at the eight others brought up, wherever they stand: vapidKey, p256dh, "crv", ecSpec, scalarmult, named_curve, modp2048, DES alone
FROM_ROUND_9 = {**FROM_ROUND_8, "DES": re.compile(FROM_ROUND_8["DES"].pattern + r"|(?<![A-Za-z0-9])DES(?![A-Za-z0-9])|(?<![A-Za-z0-9])des(?=[A-Z])"), "asym": re.compile(FROM_ROUND_8["asym"].pattern
                + r"|(?i:vapid|web_?push|p256|p384|p521|25519|edwards|montgomery_?(?:point|curve)|ristretto|wireguard|scalar_?(?:base_?)?mult|sealed_?box|named_?curve|curve_?(?:names?|ids?|nid|oid|type|pref)(?![a-z])"
                  r"|(?<![a-z])(?:crv|okp|ffdhe|modp)(?![a-z])|mgf1|sec1(?![0-9])|(?:un)?compressed_?point)|(?<![A-Za-z0-9])(?:ec|dh)(?=[A-Z][a-z])")}
WIDE, OLD_CIPHERS = ({k: re.compile(v) for k, v in d.items()} for d in (WIDE, OLD_CIPHERS))


def wide(round_):
    return OLD_CIPHERS if round_ in ABOUT else WIDE if round_ < 5 else WIDER if round_ < 7 else FROM_ROUND_7 if round_ < 8 else FROM_ROUND_8 if round_ < 9 else FROM_ROUND_9


def projects():
    return json.load(open(os.path.join(HERE, "projects.json"), encoding="utf-8"))


def drawn(pool=None):
    """[(language, repo)] of the round whose projects were drawn (from round 9 on) in a list of well-known ones, four for each place: the name of the round and the language are the seed."""
    pool = pool or json.load(open(os.path.join(HERE, "pool.json"), encoding="utf-8"))
    order = lambda x: random.Random(f"round {pool['round']}:{x['language']}").sample(x["from"], len(x["from"]))
    return [(x["language"], repo) for x in pool["places"] for repo in [r for r in order(x) if r not in pool["without_recent_release"]][:x["take"]]]


def folder(p):
    return os.path.join(CACHE, p["repo"].replace("/", "__") + "@" + p["commit"][:12])


def in_scope(rel):
    """Does `pqc scan` read this file by default?"""
    return (S.file_kind(rel) in S.EXTENSIONS or S.file_kind(rel) in S.NAMELESS) and not S.why_left_out(rel)         # a script without an extension: drawn only if it was read


def fetch(judged=False):
    """Each project at its pinned commit, without its history. A commit id is a hash of the content: nothing else can come.
    With judged=True only the files that hold a verdict (about 700, instead of 300,000): enough for the measure. For a round in ONLY, its types of file."""
    rows = verdicts()
    for p in projects():
        d = folder(p)
        if os.path.exists(os.path.join(d, ".git", "pqc_ok")):
            continue
        files = sorted({r["file"] for r in rows if r["repo"] == p["repo"] and in_scope(r["file"])})
        if judged and not files:
            continue
        if judged and all(os.path.exists(os.path.join(d, f)) for f in files):
            continue
        os.makedirs(d, exist_ok=True)
        types, part = ONLY.get(p["round"]), judged or p["round"] in ONLY
        git = lambda *a, stdin=None: subprocess.run(["git", "-C", d, *a], input=stdin, check=True, capture_output=True, text=True, timeout=900).stdout.strip()
        try:
            git("init", "-q")
            if "origin" not in git("remote"):
                git("remote", "add", "origin", f"https://github.com/{p['repo']}")
            git("fetch", "-q", "--depth", "1", *(["--filter=blob:none"] if part else []), "origin", p["commit"])
            assert git("rev-parse", "FETCH_HEAD") == p["commit"], p
            if part:
                tree = dict(reversed(x.split("\t", 1)) for x in git("ls-tree", "-r", "-z", "FETCH_HEAD").split("\0") if " blob " in x)
                files = [f for f in (files if judged else tree) if f in tree and (judged or f.lower().endswith(types))]
                # all their contents at once: the checkout would ask for them one by one
                git("fetch", "-q", "--no-tags", "--no-write-fetch-head", "--filter=blob:none", "--stdin", "origin", stdin="".join(tree[f].split()[2] + "\n" for f in files))
            # by name and to the letter: pages/[id].vue is a file, not a pattern. Without any name, git would take the whole project
            if files or not part:
                git("--literal-pathspecs", "-c", "advice.detachedHead=false", "-c", "core.symlinks=false", "checkout", "-q", "FETCH_HEAD",
                    *(["--pathspec-from-file=-", "--pathspec-file-nul"] if part else []), stdin="\0".join(files) if part else None)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as e:       # a project moved or deleted: measured without it
            print(f"::warning::{p['repo']}: not fetched ({(getattr(e, 'stderr', '') or str(e)).strip().splitlines()[-1][:200]})", flush=True)
            continue
        if not judged:
            open(os.path.join(d, ".git", "pqc_ok"), "w").close()
        print("fetched", p["repo"], p["tag"], f"({len(files)} files)" if part else "", flush=True)


def imported(lines, ext):
    """The lines of the imports that go on over several lines: names there are not uses, and would fill the draw."""
    out, closing, depth = set(), "", 0
    for i, code in enumerate(lines, 1):
        if not closing and not depth:
            if ext == ".dart" and S.DART_IMPORT.match(code):
                closing = ";"
            elif ext in S.BRACE_IMPORT_EXT and S.IMPORT_OPEN.match(code):
                depth = code.count("{") - code.count("}")
            continue
        out.add(i)
        closing = "" if closing and closing in code else closing
        depth = max(0, depth + code.count("{") - code.count("}")) if depth else 0
    return out


def scan(p, candidates=False):
    """(files read, findings {(file, line, family)}, candidates {(file, line, family)} if asked for, text of a line)."""
    root, about = folder(p), ABOUT.get(p["round"])
    found, cand, text, n = set(), set(), {}, 0
    for path in S.iter_files(root):
        n += 1
        rel = os.path.relpath(path, root).replace(os.sep, "/")
        here = {(f["line"], family(f["rule"])) for f in S.scan_file(path, root) if not about or family(f["rule"]) in about}
        found |= {(rel, l, f) for l, f in here}
        if not candidates:
            continue
        lines = S.read_text(path).splitlines()
        ext, block = S.kind_of(path), False
        page = ext == ".html"                                    # a page: comments included, since // and /* open nothing in its text
        ext = ".ts" if ext in S.markup.KINDS else ext            # every line of a component, text included: what markup.py sets aside must be seen here
        inside = imported(lines, ext) if p["round"] > 7 else ()
        for i, raw in enumerate(lines, 1):
            code, block = (raw, False) if page else S.strip_comment(raw, ext, block)
            if i in inside or S.IMPORT_LINE.search(code):
                continue
            if about or page:                                    # a picture in base64 names every algorithm sooner or later
                code = LONG_RUN.sub("_", code)
            for fam, rx in wide(p["round"]).items():
                if (i, fam) not in here and rx.search(code):
                    cand.add((rel, i, fam))
        for rel_, l, f in [x for x in found | cand if x[0] == rel]:
            text[(rel, l)] = lines[l - 1].strip()
    return n, found, cand, text


# The broader pattern only knows the names somebody thought of. ed.PrivateKey, BlsSignature, Curve.generateKeyPair, sodium.crypto.box.seal do not say their algorithm
LOOKS_LIKE = re.compile(r"(?i:key_?pair|(?:private|public|secret|generate)_?key|signature|(?<![a-z])curve(?!s?\.ease)|sodium|agreement|ephemeral|cipher)")
IDENTIFIER = re.compile(r"(?<![\w.$])[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*){0,3}")
# …and others hold it as one word among several, written as nobody had thought of: desKey, pssSaltLength, MissingEcParameters, camelliaWithDSS
WORD = re.compile(r"[A-Z]+(?![a-z])\d*|[A-Z]?[a-z]+\d*")
ALGORITHMS = frozenset("rsa dsa dss ecdsa ecdh ecdhe dh dhe edh ec ecc ecies eddsa ed25519 ed448 x25519 x448 curve25519 secp p256 p384 p521 oaep pss elgamal schnorr bls srp spake spake2 jpake mqv sm2 gost "
                       "es256 es384 es512 rs256 ps256 modp crv okp md5 sha1 des des3 tripledes rc4 arcfour md4 blowfish aes128".split())


def names(root):
    """{identifier: (number of times, file, line)} of those that look like a key, a signature or a curve, or one word of which is an algorithm, on the lines of a project without any finding."""
    out = {}
    for path in S.iter_files(root):
        rel, ext, block = os.path.relpath(path, root).replace(os.sep, "/"), S.kind_of(path), False
        found = {f["line"] for f in S.scan_file(path, root)}
        for i, raw in enumerate(S.read_text(path).splitlines(), 1):
            code, block = S.strip_comment(raw, ext, block)
            if i not in found and not S.IMPORT_LINE.search(code):
                for name in IDENTIFIER.findall(code):
                    if LOOKS_LIKE.search(name) or any(w.lower() in ALGORITHMS for w in WORD.findall(name)):
                        n, *place = out.get(name, (0, rel, i))
                        out[name] = (n + 1, *place)
    return out


# Run with the scanner of a round: the files it opens, the families it knows, what it finds
_THEN = """
import json, os, sys
sys.path.insert(0, sys.argv[1])
from pqc import scanner as S
from pqc.rules import RULES, family
out = {}
for root in sys.argv[2:]:
    files = {os.path.relpath(p, root).replace(os.sep, "/"): p for p in S.iter_files(root)}
    out[root] = {f: sorted({(x["line"], family(x["rule"])) for x in S.scan_file(p, root)}) for f, p in files.items()}
json.dump({"families": sorted({family(r.id) for r in RULES}), "found": out}, sys.stdout)
"""


def since(n, commit=None):
    """What today's scanner reports in the projects of a round, in the files opened and for the algorithms known at the time: [(repo, file, line, family, found then?)].
    The scanner of the time is the one of the commit that history.json names. The first three also opened test code and third-party copies, which are not counted."""
    commit = commit or next(h["scanner"] for h in json.load(open(os.path.join(HERE, "history.json"), encoding="utf-8")) if h["round"] == n)
    mine = [p for p in projects() if p["round"] == n and os.path.isdir(folder(p))]
    with tempfile.TemporaryDirectory() as d:
        then = subprocess.run(["git", "-C", os.path.dirname(os.path.dirname(HERE)), "archive", commit, "pqc"], capture_output=True)
        if then.returncode:
            raise SystemExit(f"commit {commit} is not in this copy of the repository: git fetch --unshallow")
        subprocess.run(["tar", "-x", "-C", d], input=then.stdout, check=True)
        then = json.loads(subprocess.run([sys.executable, "-c", _THEN, d, *map(folder, mine)], check=True, capture_output=True, text=True).stdout)
    known, out = set(ABOUT.get(n, then["families"])), []
    for p in mine:
        root = folder(p)
        now = {os.path.relpath(x, root).replace(os.sep, "/") for x in S.iter_files(root)}
        for f, before in then["found"][root].items():
            if f in now and f.lower().endswith(ONLY.get(n, "")):
                before = {tuple(x) for x in before}
                out += [(p["repo"], f, l, fam, (l, fam) in before) for l, fam in sorted({(x["line"], family(x["rule"])) for x in S.scan_file(os.path.join(root, f), root)}) if fam in known]
    return out


def draw(items, p, kind):
    items, cap = sorted(items), CAP.get(p["round"], 15)
    return sorted(random.Random(f"{p['repo']}:{kind}").sample(items, cap)) if len(items) > cap else items


def _table(name):
    path = os.path.join(HERE, name)
    return list(csv.DictReader(open(path, encoding="utf-8"))) if os.path.exists(path) else []


def verdicts():
    return _table("verdicts.csv")


def rejudged():
    """{(repo, file, line, family): verdict} of the lines that a later change of the judging rules decides otherwise. The verdicts of a round stay as published."""
    return {(r["repo"], r["file"], r["line"], r["family"]): r["verdict"] for r in _table("rejudged.csv")}


def measure(rows=None):
    """The scanner of today against the verdicts, per project. Only the files that `pqc scan` reads by default count: a line
    in test code, in copied third-party code or in a translation is not reported, whatever it says. Only files with a verdict are scanned."""
    out, again = {}, rejudged()
    rows = verdicts() if rows is None else rows
    for p in projects():
        root = folder(p)
        mine = [r for r in rows if r["repo"] == p["repo"] and in_scope(r["file"])]
        c = out[p["repo"]] = {"tp": 0, "fp": 0, "fn": 0, "absent": 0, "language": p["language"], "round": p["round"]}
        found = {}
        for r in mine:
            if not os.path.exists(os.path.join(root, r["file"])):
                c["absent"] += 1                 # not fetched: says nothing about the scanner
                continue
            if r["file"] not in found:
                found[r["file"]] = {(f["line"], family(f["rule"])) for f in S.scan_file(os.path.join(root, r["file"]), root)}
            hit = (int(r["line"]), r["family"]) in found[r["file"]]
            if again.get((r["repo"], r["file"], r["line"], r["family"]), r["verdict"]) == "use":
                c["tp" if hit else "fn"] += 1
            elif hit:
                c["fp"] += 1
    return out


def ratio(a, b):
    return a / b if b else 1.0


def total(m):
    tp, fp, fn = (sum(c[k] for c in m.values()) for k in ("tp", "fp", "fn"))
    return {"tp": tp, "fp": fp, "fn": fn, "precision": ratio(tp, tp + fp), "recall": ratio(tp, tp + fn)}


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    if args[:1] in (["-h"], ["--help"]):
        return print(__doc__)
    if args[:1] == ["fetch"]:
        return fetch(judged="--judged" in args)
    if args[:1] == ["sample"]:
        last = max(p["round"] for p in projects())
        for p in projects():
            if p["round"] != last:
                continue
            n, found, cand, text = scan(p, candidates=True)
            print(f"\n######## {p['repo']} ({p['language']}, {p['tag']}): {n} files read, {len(found)} findings, {len(cand)} candidate lines, not read: {S.unread_text(S.unread_code(folder(p))) or 'nothing'}")
            for kind, items in (("finding", found), ("candidate", cand)):
                for rel, l, fam in draw(items, p, kind):
                    print(f"{kind[0].upper()} {fam:6s} {rel}:{l}\t{text[(rel, l)][:200]}")
        return None
    if args[:1] == ["names"]:
        rounds = {int(x) for x in args[1:]} or {max(p["round"] for p in projects())}
        for p in projects():
            if p["round"] in rounds:
                seen = names(folder(p))
                print(f"\n######## {p['repo']} ({p['language']}, {p['tag']}): {len(seen)} names")
                for name, (n, rel, l) in sorted(seen.items(), key=lambda x: (-x[1][0], x[0])):
                    print(f"{n:5d} {name:50s} {rel}:{l}")
        return None
    if args[:1] == ["since"]:
        for n in [int(x) for x in args[1:]] or sorted({p["round"] for p in projects()}):
            rows = since(n)
            count = lambda xs: (len({x[:-1] for x in xs if x[-1]}), len({x[:-1] for x in xs}))
            part = lambda xs: "{} of {} ({:.3f})".format(*count(xs), ratio(*count(xs)))
            missed = {r[0] for r in rows if not r[-1]}
            print(f"ROUND {n} {part(rows)} lines, {part([(r[0], r[1], r[3], r[4]) for r in rows])} files, {part([(r[0], r[3], r[4]) for r in rows])} algorithms of a project; "
                  f"nothing missing in {len({r[0] for r in rows} - missed)} of the {len({r[0] for r in rows})} projects with something to find")
            print("        " + "  ".join(f"{fam} {part([r for r in rows if r[3] == fam])}" for fam in sorted({r[3] for r in rows})), flush=True)
        return None
    m = measure()
    for repo, c in m.items():
        if c["tp"] + c["fp"] + c["fn"]:
            print(f"{repo:42s} {c['language']:12s} round {c['round']}  found {c['tp']:3d}  false {c['fp']:3d}  missed {c['fn']:3d}")
    show = lambda name, t: print(f"{name} precision {t['precision']:.3f} ({t['fp']} false of {t['tp'] + t['fp']}), recall {t['recall']:.3f} ({t['fn']} missed of {t['tp'] + t['fn']})")
    for n in sorted({c["round"] for c in m.values()}):
        show(f"ROUND {n}", total({k: c for k, c in m.items() if c["round"] == n}))
    t = total(m)
    show("ALL    ", t)
    absent = sum(c["absent"] for c in m.values())
    if absent:
        print(f"{absent} lines not measured: their files were not fetched (python -m bench.real fetch --judged)")
    if "--check" in args:
        if absent > 0.1 * (absent + t["tp"] + t["fp"] + t["fn"]):
            print("::error::real code: more than a tenth of the lines could not be measured")
            raise SystemExit(1)
        floor = json.load(open(os.path.join(HERE, "floor.json"), encoding="utf-8"))
        if t["precision"] < floor["precision"] or t["recall"] < floor["recall"]:
            print(f"::error::real code: below the recorded floor {floor}")
            raise SystemExit(1)
    return t


if __name__ == "__main__":
    main()
