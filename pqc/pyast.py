"""Analyse sémantique des fichiers Python via le module `ast`.

Contrairement aux regex, l'AST :
  - ignore naturellement les commentaires et les docstrings ;
  - ne compte pas un simple `import` comme un usage ;
  - résout les alias (`from hashlib import md5 as h` puis `h()` -> MD5).
On repère les APPELS de fonctions cryptographiques et quelques constantes (« RS256 », etc.).
Renvoie None si le fichier ne se parse pas : le scanner retombe alors sur les regex.
"""
import ast

# suffixe du nom pleinement qualifié de l'appel -> id de règle
CALLS = {
    # RSA
    "rsa.generate_private_key": "RSA", "RSA.generate": "RSA", "RSA.import_key": "RSA",
    "RSA.importKey": "RSA", "PKCS1_OAEP.new": "RSA", "PKCS1_v1_5.new": "RSA", "pss.new": "RSA",
    "padding.OAEP": "RSA", "padding.PSS": "RSA", "padding.PKCS1v15": "RSA",
    # Échange de clés
    "ec.ECDH": "ECDH", "X25519PrivateKey.generate": "ECDH", "X448PrivateKey.generate": "ECDH",
    "dh.generate_parameters": "DH",
    # Signatures
    "ec.ECDSA": "ECDSA", "ec.generate_private_key": "ECDSA", "Ed25519PrivateKey.generate": "ECDSA",
    "Ed448PrivateKey.generate": "ECDSA", "ECC.generate": "ECDSA", "DSS.new": "ECDSA",
    "SigningKey.generate": "ECDSA",
    "dsa.generate_private_key": "DSA", "DSA.generate": "DSA",
    # Hash / symétrique faibles
    "hashlib.md5": "MD5", "hashes.MD5": "MD5", "MD5.new": "MD5",
    "hashlib.sha1": "SHA1", "hashes.SHA1": "SHA1", "SHA1.new": "SHA1", "SHA.new": "SHA1",
    "algorithms.TripleDES": "DES", "DES3.new": "DES", "DES.new": "DES",
}
STRINGS = {  # constantes exactes (algorithmes JWT/JOSE, noms OpenSSL)
    "RS256": "RSA", "RS384": "RSA", "RS512": "RSA", "PS256": "RSA", "PS384": "RSA", "PS512": "RSA",
    "ES256": "ECDSA", "ES384": "ECDSA", "ES512": "ECDSA", "ES256K": "ECDSA", "EdDSA": "ECDSA",
    "aes-128-gcm": "AES128", "aes-128-cbc": "AES128", "aes128": "AES128",
}
HASHLIB_NEW = {"md5": "MD5", "sha1": "SHA1"}
PQC_MODULES = ("ml_kem", "ml_dsa", "slh_dsa", "kyber", "dilithium", "oqs", "sphincs")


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


def python_hits(source: str):
    """Liste de (rule_id, lineno). None si erreur de syntaxe."""
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return None

    aliases, hits = {}, []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                aliases[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
                if any(m in a.name.lower() for m in PQC_MODULES):
                    hits.append(("PQC", node.lineno))
        elif isinstance(node, ast.ImportFrom) and node.module:
            for a in node.names:
                aliases[a.asname or a.name] = f"{node.module}.{a.name}"
            if any(m in node.module.lower() for m in PQC_MODULES):
                hits.append(("PQC", node.lineno))

    def resolve(name):
        head, _, rest = name.partition(".")
        full = aliases.get(head, head)
        return f"{full}.{rest}" if rest else full

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = _dotted(node.func)
            if not name:
                continue
            full = resolve(name)
            for key, rule in CALLS.items():
                if _matches(full, key) or _matches(name, key):
                    hits.append((rule, node.lineno))
                    break
            else:
                if _matches(full, "hashlib.new") and node.args and isinstance(node.args[0], ast.Constant):
                    rule = HASHLIB_NEW.get(str(node.args[0].value).lower())
                    if rule:
                        hits.append((rule, node.lineno))
                elif _matches(full, "AESGCM.generate_key"):
                    for kw in node.keywords:
                        if kw.arg == "bit_length" and isinstance(kw.value, ast.Constant) and kw.value.value == 128:
                            hits.append(("AES128", node.lineno))
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            rule = STRINGS.get(node.value) or STRINGS.get(node.value.lower())
            if rule and len(node.value) <= 12:
                hits.append((rule, node.lineno))
    return hits
