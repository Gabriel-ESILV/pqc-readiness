"""Semantic analysis of Python files with the `ast` module.

Unlike regexes, the AST:
  - naturally ignores comments and docstrings;
  - does not count a bare `import` as a use;
  - resolves aliases (`from hashlib import md5 as h`, then `h()` -> MD5).
We look for CALLS to cryptographic functions and a few constants ("RS256", etc.).
Returns None if the file does not parse: the scanner then falls back to regexes.
"""
import ast
import re
import warnings

from .ignore import judge
from .rules import CIPHERS, CIPHERS_HERE, EASY_RSA, FORBIDDEN, OTHER_FISH, RULES, allowed, family, in_context, matching, numbered, route_like, subjects

# suffix of the call's fully qualified name -> rule id
CALLS = {
    # RSA
    "rsa.generate_private_key": "RSA", "RSA.generate": "RSA", "RSA.import_key": "RSA",
    "RSA.importKey": "RSA", "PKCS1_OAEP.new": "RSA", "PKCS1_v1_5.new": "RSA", "pss.new": "RSA",
    "padding.OAEP": "RSA", "padding.PSS": "RSA", "padding.PKCS1v15": "RSA", "pkcs1_15.new": "RSA",
    # Key exchange
    "ec.ECDH": "ECDH", "X25519PrivateKey.generate": "ECDH", "X448PrivateKey.generate": "ECDH",
    "dh.generate_parameters": "DH",
    # Signatures
    "ec.ECDSA": "ECDSA", "ec.generate_private_key": "ECDSA", "Ed25519PrivateKey.generate": "ECDSA",
    "Ed448PrivateKey.generate": "ECDSA", "ECC.generate": "ECDSA", "DSS.new": "ECDSA",
    "SigningKey.generate": "ECDSA",
    "ec.derive_private_key": "ECDSA", "ec.get_curve_for_oid": "ECDSA", "ECC.construct": "ECDSA", "ECC.import_key": "ECDSA", "DH.key_agreement": "ECDH",      # Crypto.Protocol.DH works on ECC keys
    "padding.MGF1": "RSA", "padding.calculate_max_pss_salt_length": "RSA",
    "dsa.generate_private_key": "DSA", "DSA.generate": "DSA",
    # Weak hashes / symmetric
    "hashlib.md5": "MD5", "hashes.MD5": "MD5", "MD5.new": "MD5",
    "hashlib.sha1": "SHA1", "hashes.SHA1": "SHA1", "SHA1.new": "SHA1", "SHA.new": "SHA1",
    "algorithms.TripleDES": "DES", "DES3.new": "DES", "DES.new": "DES",
    "algorithms.ARC4": "RC4", "ARC4.new": "RC4", "MD4.new": "MD4", "algorithms.Blowfish": "BLOWFISH", "Blowfish.new": "BLOWFISH",
}
# packages whose own name says what their classes do: `from nacl.public import SealedBox`, `from ecdsa import VerifyingKey`
PACKAGES = {"nacl.public": "ECDH", "nacl.signing": "ECDSA", "ecdsa": "ECDSA", "fastecdsa": "ECDSA", "coincurve": "ECDSA", "secp256k1": "ECDSA", "ed25519": "ECDSA", "ecies": "ECDH",
            "rsa": "RSA", "pyDes": "DES"}
STRINGS = {  # exact constants (JWT/JOSE algorithms, OpenSSL names)
    "RS256": "RSA", "RS384": "RSA", "RS512": "RSA", "PS256": "RSA", "PS384": "RSA", "PS512": "RSA",
    "ES256": "ECDSA", "ES384": "ECDSA", "ES512": "ECDSA", "ES256K": "ECDSA", "EdDSA": "ECDSA",
    "aes-128-gcm": "AES128", "aes-128-cbc": "AES128", "aes128": "AES128",
}
IN_CONTEXT = {"EC", "ec", "crv", "OKP", "DH", "DHE", "EDH", "DSS", "dss", "PSS", "pss"}          # strings that the rest of the file explains (SUBJECTS in rules.py)
HASHLIB_NEW = {"md5": "MD5", "sha1": "SHA1", "md4": "MD4"}
PQC_MODULES = ("ml_kem", "ml_dsa", "slh_dsa", "kyber", "dilithium", "oqs", "sphincs")
PQC_NAME = next(r.pattern for r in RULES if r.id == "PQC")
SOURCE_NAME = re.compile(r"[\w./*@+-]*\.(?:c|cc|cpp|h|hpp|go|py|js|mjs|ts|tsx|rs|java|kt|rb|php|cs|swift|md|html?)")   # "mozilla-sha1/sha1.c"
XML_ALG = re.compile(r"https?://www\.w3\.org/\d{4}/(?:\d\d/)?xml(?:dsig|enc)[\w-]*#")           # …/xmldsig-more#rsa-sha256 names an algorithm
# a command given as one string: subprocess.run("openssl genrsa -out key.pem 2048", shell=True)
COMMAND = re.compile(r"\b(?:openssl|gpg2?|ssh-keygen|keytool|certtool|certutil|md5sum|sha1sum)\s+-?-?\w")
FORBIDDEN = re.compile(FORBIDDEN)
WORD = re.compile(r"(?:(?<=\s)|^)[a-z]+(?=\s|$|[.,;:!?])")          # five plain words: a sentence about the command, not the command
PEM_KEY = re.compile(r"-----BEGIN (?:(?:RSA|EC|DSA) PRIVATE KEY|(?:X9\.42 )?DH PARAMETERS)-----")
PEM_KIND = re.compile(r"(?:RSA|EC|DSA) (?:PRIVATE|PUBLIC) KEY|(?:EC|DSA|(?:X9\.42 )?DH) PARAMETERS")          # what a header names: pem(der, kind='DH PARAMETERS')
# the algorithm of a header, among other words: 'Digest realm="…", algorithm="MD5"'
HEADER_ALG = re.compile(r"(?<![\w-])alg(?:orithm)?=[\"']?[A-Za-z][\w-]*")


def _dotted(node):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return None


def _matches(fullname, key):
    return fullname == key or fullname.endswith("." + key)


def _pqc_call(full):
    return ["PQC"] if any(m in full.lower() for m in PQC_MODULES) or PQC_NAME.search(full) else []


def _named(text):
    """The rule of an exact constant ("RS256", "aes-128-gcm")."""
    rule = STRINGS.get(text) or STRINGS.get(text.lower())
    return [rule] if rule and len(text) <= 12 else []


def _ruled_out(tree):
    """The parts of the tree that say what is forbidden: WEAK_CIPHERS = ["RC4"], connect(disabled_algorithms={"pubkeys": ["ssh-rsa"]}), excluded_hashes.add("md5")."""
    out = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            pairs = [(_dotted(t), [node.value]) for t in node.targets]
        elif isinstance(node, (ast.AnnAssign, ast.AugAssign)):
            pairs = [(_dotted(node.target), [node.value])]
        elif isinstance(node, ast.keyword):
            pairs = [(node.arg, [node.value])]
        elif isinstance(node, ast.Dict):
            pairs = [(k.value, [v]) for k, v in zip(node.keys, node.values) if isinstance(k, ast.Constant) and isinstance(k.value, str)]
        elif isinstance(node, ast.Call):
            pairs = [(_dotted(node.func), node.args)]
        else:
            continue
        for name, parts in pairs:
            if name and FORBIDDEN.search(name):
                out.update(id(n) for part in parts if part is not None for n in ast.walk(part))
    return out


def python_hits(source: str, entries=()):
    """List of (rule_id, lineno, entry of the project's list that takes it out or None). None on a syntax error.

    PQC is reported where a post-quantum API is called, not where it is imported (an import alone
    does not use anything). Names as written in the code (paramiko.RSAKey, ossl.TYPE_RSA) and string
    constants without spaces (algorithm identifiers, cipher-suite lists such as
    "ECDHE-RSA-AES128-GCM-SHA256") also go through the regex rules."""
    try:
        with warnings.catch_warnings():          # an invalid escape in the scanned code is not this tool's message to print
            warnings.simplefilter("ignore")
            tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return None

    aliases, hits, waiting, docs, about, lines, numbers = {}, [], [], set(), subjects(source), source.splitlines(), numbered(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant):
            docs.add(id(node.value))             # a docstring, or a string used as a comment
        elif isinstance(node, ast.Import):
            for a in node.names:
                aliases[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom) and node.module:
            for a in node.names:
                aliases[a.asname or a.name] = f"{node.module}.{a.name}"
        elif isinstance(node, ast.Assign) and isinstance(node.value, ast.Call) and (_dotted(node.value.func) or "").split(".")[-1] in ("NewType", "TypeVar"):
            docs.update(map(id, [*node.targets, *node.value.args[:1]]))          # DHParams = NewType("DHParams", bytes): the name of a type where it is defined

    ruled_out = _ruled_out(tree) if FORBIDDEN.search(source) else ()

    def resolve(name):
        head, _, rest = name.partition(".")
        full = aliases.get(head, head)
        return f"{full}.{rest}" if rest else full

    def tell(text, lineno, rules_of=matching, to=hits, unless=None):
        to.extend((rule_id, lineno, by or unless) for rule_id, by in judge(EASY_RSA.sub("_", text), rules_of, entries))

    def tell_name(name, lineno, quoted=False):
        """A name as the code writes it; one that only the rest of the file explains (an "EC", a dh) waits: it counts on the lines that no other name announces."""
        bare = f'"{name}"' if quoted else name
        if (named := in_context(bare, about)) != bare:
            tell(named, lineno, to=waiting)
        elif not quoted:                         # `nacl.public` in the project's list also covers SealedBox, imported from it
            package = next((p for p in PACKAGES if entries and resolve(name).startswith(p + ".")), "")
            tell(name, lineno, unless=next((e.label for e in entries if e.mask(package) != package), None))

    for node in ast.walk(tree):
        if id(node) in ruled_out:
            continue
        if isinstance(node, ast.Call):
            name = _dotted(node.func)
            if not name:
                continue
            full = resolve(name)
            if _pqc_call(full):                  # ml_dsa, mldsa.MLDSA65PrivateKey, Kyber…
                tell(full, node.lineno, _pqc_call)
                continue
            for key, rule in CALLS.items():
                if _matches(full, key) or _matches(name, key):
                    tell(f"{full}\n{name}", node.lineno, lambda s: [rule] if any(_matches(x, key) for x in s.split("\n")) else [])
                    break
            else:
                package = next((p for p in PACKAGES if full.startswith(p + ".")), None)
                if package:
                    tell(full, node.lineno, lambda s: [PACKAGES[package]] if s.startswith(package + ".") else [])
                elif _matches(full, "hashlib.new") and node.args and isinstance(node.args[0], ast.Constant):
                    tell(str(node.args[0].value), node.lineno, lambda s: [HASHLIB_NEW[s.lower()]] if s.lower() in HASHLIB_NEW else [])
                elif _matches(full, "AESGCM.generate_key"):
                    for kw in node.keywords:
                        if kw.arg == "bit_length" and isinstance(kw.value, ast.Constant) and kw.value.value == 128:
                            tell(full, node.lineno, lambda s: ["AES128"] if _matches(s, "AESGCM.generate_key") else [])
        elif isinstance(node, (ast.Attribute, ast.Name)) and id(node) not in docs:
            # names as written in the code (paramiko.RSAKey, ossl.TYPE_RSA, a variable called md5),
            # not their resolved import path; imports never reach this point
            name = _dotted(node)
            if name and name not in numbers:
                tell_name(name + " =" if isinstance(node.ctx, ast.Store) else name, node.lineno)
        elif isinstance(node, ast.arg):
            # a parameter named after the primitive (peer_x25519, peer_mlkem, rsa_key): same reading as a variable;
            # PQC included, since a parameter is never an import
            tell_name(node.arg, node.lineno)
        elif isinstance(node, ast.keyword) and node.arg:
            tell_name(node.arg, node.lineno)              # Attachment(md5=tag): the field of a call is a name chosen for the algorithm too
        elif isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)) and id(node) not in docs:
            if isinstance(node.value, bytes):        # b"ssh-rsa", b"""-----BEGIN RSA PRIVATE KEY-----…"""
                node.value = node.value.decode("latin-1")
            m = PEM_KEY.search(node.value)           # a private key pasted in the source: KEY = """-----BEGIN RSA PRIVATE KEY-----…"""
            if m:
                tell(m.group(0), node.lineno + node.value.count("\n", 0, m.start()))
                continue
            if _named(node.value):
                tell(node.value, node.lineno, _named)
            elif node.value in IN_CONTEXT:           # "EC", an elliptic-curve key or Ecuador
                tell_name(node.value, node.lineno, quoted=True)
            elif node.value.lower() == "blowfish":   # the cipher, the emoji or bcrypt: the rest of the line says it, or the file
                if not OTHER_FISH.search(source):
                    tell(lines[node.lineno - 1] + (CIPHERS_HERE if CIPHERS.search(source) else ""), node.lineno, lambda s: [r for r in matching(s) if r == "BLOWFISH"])
            elif node.value and not any(c.isspace() for c in node.value) and len(node.value) <= 300 and not SOURCE_NAME.fullmatch(node.value) \
                    and (not route_like(node.value) or XML_ALG.match(node.value)):
                tell(allowed(node.value), node.lineno)
            elif PEM_KIND.fullmatch(node.value) or (len(node.value) <= 300 and "\n" not in node.value and COMMAND.search(node.value) and len(WORD.findall(node.value)) < 5):
                tell(node.value, node.lineno)
            elif m := HEADER_ALG.search(node.value):
                tell(m.group(0), node.lineno)
    said = {(family(rule_id), lineno) for rule_id, lineno, _ in hits}
    return hits + [h for h in waiting if (family(h[0]), h[1]) not in said]
