"""Does `pqc scan` know the names the cryptographic libraries themselves use?

The written corpora hold what their author thought of; the real projects hold what 104 teams happened to call. Neither shows
a function that nobody there uses. This measure starts from the other end: the public interface of the main libraries, at a
given release. Which algorithm a name stands for is read from the library itself (its header file, its package, the class it
extends, the build option that removes it), never decided with the scanner's own patterns.

  python -m bench.api build DIR   fetch the interface files into DIR and write bench/api_names/names.json and names2.json
  python -m bench.api             ask the scanner about each name and print the share it recognises, per library
  python -m bench.api -v          same, with every name it does not recognise
  python -m bench.api --check     exit code 1 if a library fell below the recorded floor (tests)

Only names are kept in this repository, not the libraries' code.
"""
import json
import os
import re
import subprocess
import sys

from pqc import scanner as S
from pqc.pyast import python_hits
from pqc.rules import family

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "api_names")
ID = r"[A-Za-z_]\w*"
# One line of code per kind of name. A constant is compared, a function called, a class built.
CALL = {".c": "    ret = {}(ctx, buf, len);", ".php": "    $x = {}($a, $b);", ".go": "\tx, err := {}(a, b)", ".rs": "    let x = {}(a, b);", ".js": "  const x = {}(a, b);",
        ".cs": "        var x = {}(a, b);", ".java": "        Object x = {}(a, b);", ".swift": "    let x = {}(a, b)"}
CALL[".rb"] = "x = {}(a, b)"
CLASS = {".java": "        {0} x = new {0}(a, b);", ".cs": "        {0} x = new {0}(a, b);", ".cpp": "    {} x(a, b);", ".php": "    $x = new {}($a, $b);", ".swift": "    let x: {}"}
CONST = {".c": "    if (alg == {})", ".php": "    if ($alg === {}) {{", ".go": "\tcase {}:", ".rs": "    if alg == {} {{", ".js": "  const x = {{ name: \"{}\", key }};",
         ".cs": "        if (alg == {})", ".java": "        x.with(key, {});", ".swift": "    query[kSecAttr] = {}", ".json": "  \"KeySpec\": \"{}\","}


def read(root, *path):
    with open(os.path.join(root, *path), encoding="utf-8", errors="ignore") as f:
        return f.read()


def tree(root, sub, ext):
    for d, dirs, files in os.walk(os.path.join(root, sub)):
        dirs.sort()
        for n in sorted(files):
            if n.endswith(ext):
                yield os.path.join(d, n)


def group(pairs):
    out = {}
    for fam, kind, name in pairs:
        out.setdefault(fam, set()).add((kind, name))
    return out


# ---------------------------------------------------------------- What each library says of its own names
def openssl(root):
    """util/*.num: every exported function with the build options that remove it (EC, DH, DSA, DES, MD5). RSA and SHA-1 have no
    such option: the header that declares the function says it."""
    by_header = {}
    for h, fam in (("rsa.h", "asym"), ("sha.h", "SHA1")):
        for m in re.finditer(rf"\b({ID})\s*\(", re.sub(r"/\*.*?\*/", "", next(read(p) for p in tree(root, "include/openssl", h)), flags=re.S)):
            by_header[m.group(1)] = fam
    for n in ("CRYPTO_get_ex_new_index", "EVP_PKEY_Q_keygen"):                      # general functions that a macro of rsa.h calls
        by_header.pop(n, None)
    opts = {"EC": "asym", "EC2M": "asym", "ECX": "asym", "DH": "asym", "DSA": "asym", "SM2": "asym", "DES": "DES", "MD5": "MD5"}
    for f in ("libcrypto.num", "libssl.num"):
        for line in read(root, "util", f).splitlines():
            name, _, _, info = line.split()[:4]
            if ":FUNCTION:" not in info or info.startswith("NOEXIST") or name.startswith("BN_"):      # big numbers: they serve a curve without naming one
                continue
            fams = {opts[o] for o in info.split(":")[-1].split(",") if o in opts}
            fam = by_header.get(name)
            if not fams and fam and (fam != "SHA1" or re.match(r"SHA1", name)):         # sha.h declares every SHA
                fams = {fam}
            if not fams and re.fullmatch(r"EVP_sha1|EVP_md5_sha1", name):
                fams = {"SHA1"}
            if re.fullmatch(r"EVP_aes_128_\w+", name):
                fams = {"AES128"}
            for x in fams:
                yield x, "call", name


def headers(files, macro=r""):
    """Functions declared in header files named after one algorithm."""
    def names(root):
        for sub, fam, pat in files:
            text = re.sub(r"/\*.*?\*/", "", read(root, sub), flags=re.S)
            for m in re.finditer(rf"\b({pat})\s*\(", text):
                yield fam, "call", m.group(1)
    return names


def mbedtls(root):
    inc = "include/mbedtls/"
    yield from headers([(inc + h + ".h", f, rf"mbedtls_{p}_\w+") for h, p, f in (("rsa", "rsa", "asym"), ("ecdsa", "ecdsa", "asym"), ("ecdh", "ecdh", "asym"), ("ecp", "ecp", "asym"),
                        ("dhm", "dhm", "asym"), ("md5", "md5", "MD5"), ("sha1", "sha1", "SHA1"), ("des", "des3?", "DES"))])(root)
    for m in re.finditer(r"#define (PSA_\w+)", read(root, "include/psa/crypto_values.h")):          # the PSA interface names the algorithm in its constants
        n = m.group(1)
        for fam, tok in (("asym", "RSA|ECC|ECDSA|EDDSA|ED25519PH|ED448PH|ECDH|FFDH|DH"), ("MD5", "MD5"), ("SHA1", "SHA_1"), ("DES", "DES")):
            if re.search(rf"_(?:{tok})(?:_|$)", n) and re.match(r"PSA_(?:ALG|KEY_TYPE|ECC|DH)_", n):
                yield fam, "const", n


def wolfcrypt(root):
    for h, fam in (("rsa", "asym"), ("ecc", "asym"), ("dh", "asym"), ("dsa", "asym"), ("ed25519", "asym"), ("ed448", "asym"), ("curve25519", "asym"), ("curve448", "asym"),
                   ("eccsi", "asym"), ("sm2", "asym"), ("md5", "MD5"), ("sha", "SHA1"), ("des3", "DES")):
        text = re.sub(r"/\*.*?\*/", "", read(root, "wolfssl/wolfcrypt", h + ".h"), flags=re.S)
        for m in re.finditer(r"WOLFSSL_API\s+[^;{}()]*?\b(wc_\w+)\s*\(", text):
            if not re.match(r"wc_CheckProbablePrime|wc_X963_KDF", m.group(1)):                  # a primality test and a key derivation, not RSA nor a curve
                yield fam, "call", m.group(1)


def libsodium(root):
    """crypto_box and crypto_kx are X25519, crypto_sign is Ed25519, whatever the function: the library offers nothing else under these names."""
    for p in tree(root, "src/libsodium/include", ".h"):
        base = os.path.basename(p)
        if re.match(r"crypto_(?:box|kx|sign|scalarmult|core_ed25519|core_ristretto255)", base):
            for m in re.finditer(r"SODIUM_EXPORT(?:_\w+)?\s+[^;{}()]*?\b(crypto_\w+)\s*\(", re.sub(r"/\*.*?\*/", "", read(p), flags=re.S)):
                yield "asym", "call", m.group(1)


TOKENS = (("asym", r"RSA|RSAES|RSASSA|RSAPSS|ECC|EC|ECDSA|ECDH|ECDH1|ECMQV|ECDAA|ECSCHNORR|EDDSA|XEDDSA|DSA|DSS|DH|X3DH|SM2"), ("MD5", "MD5"), ("SHA1", "SHA1|SHA_1"),
          ("DES", "DES|DES2|DES3|3DES|TDES|DESX"))


def constants(path, name, skip=r"(?!)"):
    """Constants of a header that name the algorithm in one of their words: the list of words is the standard's."""
    def names(root):
        for p in tree(root, *path):
            for m in re.finditer(rf"^\s*#\s*define\s+({name})\b", read(p), flags=re.M):
                n = m.group(1)
                for fam, tok in TOKENS:
                    if re.search(rf"_(?:{tok})(?:_|$)", n) and not re.search(skip, n):
                        yield fam, "const", n
    return names


def apple(root):
    for p in tree(root, "include", ".h"):
        text = re.sub(r"/\*.*?\*/", "", read(p), flags=re.S)
        for m in re.finditer(r"\b(CC_(MD5|SHA1)\w*)\s*\(", text):
            yield m.group(2), "call", m.group(1)
        for m in re.finditer(r"\b(kCC(?:Algorithm|HmacAlg|KeySize|BlockSize)(MD5|SHA1|3DES|DES|AES128)\w*)\b", text):
            yield {"3DES": "DES"}.get(m.group(2), m.group(2)), "const", m.group(1)
    for p in tree(root, "keychain/headers", ".h"):
        text = read(p)
        for m in re.finditer(r"\b(kSec(?:Attr)?KeyTypeRSA|kSec(?:Attr)?KeyType(?:DSA|DH|EC\w*|Ed25519|X25519|Ed448|X448))\b", text):
            yield "asym", "const", m.group(1)
        for m in re.finditer(r"\b(kSecKeyAlgorithm(?:RSA|ECDSA|ECIES|ECDH|EdDSA)\w*)", text):          # SecKey is asymmetric only
            yield "asym", "const", m.group(1)


def java(root):
    for d in ("java/security/interfaces", "java/security/spec", "javax/crypto/interfaces", "javax/crypto/spec"):
        for p in tree(root, "src/java.base/share/classes/" + d, ".java"):
            n = os.path.basename(p)[:-5]
            if re.match(r"RSA|DSA|EC[A-Z]|XEC|EdEC|EdDSA|EllipticCurve|DH|PSSP|OAEP", n):            # PSS and OAEP: RSA paddings
                yield "asym", "class", n
            elif n.startswith("DES"):
                yield "DES", "class", n


PQC_CLASS = r"MLDSA|MLKEM|SLHDSA|XMSS|LMS|HSS|LMOts|LMSig|Frodo|CMCE|PQC"


def bouncy_castle(root):
    """Every key agreement, signature and key pair of the lightweight interface rests on factoring or discrete logarithms, apart from the post-quantum classes."""
    base = "core/src/main/java/org/bouncycastle/crypto/"
    for d, pat in (("agreement", r"\w+Agreement|DHStandardGroups"), ("signers", r"\w+Signer"), ("generators", r"\w+KeyPairGenerator|(?:DH|DSA|ElGamal|GOST3410)ParametersGenerator"),
                   ("params", r"\w+(?:Public|Private)KeyParameters|(?:RSA|DH|DSA|EC|ECNamed|ElGamal|X25519|X448|Ed25519|Ed448)\w*Parameters"), ("engines", r"(?:RSA|ElGamal|SM2|IES|EthereumIES|NaccacheStern)\w*Engine")):
        for p in tree(root, base + d, ".java"):
            n = os.path.basename(p)[:-5]
            if re.fullmatch(pat, n) and not re.search(PQC_CLASS, n) and n not in ("GenericSigner", "BasicRawAgreement", "EphemeralKeyPairGenerator", "AsymmetricKeyParameter") \
                    and os.path.basename(os.path.dirname(p)) == d:
                yield "asym", "class", n
    for d, pat, fam in (("digests", "MD5Digest", "MD5"), ("digests", "SHA1Digest", "SHA1"), ("engines", r"DES\w*Engine", "DES"), ("generators", r"DES\w*", "DES"), ("params", r"DES\w*", "DES")):
        for p in tree(root, base + d, ".java"):
            if re.fullmatch(pat, os.path.basename(p)[:-5]):
                yield fam, "class", os.path.basename(p)[:-5]


def dotnet(root):
    """Class hierarchy: what derives from RSA, ECAlgorithm, DSA, MD5…"""
    text = read(root, "src/libraries/System.Security.Cryptography/ref/System.Security.Cryptography.cs")
    of = {"RSA": "asym", "ECAlgorithm": "asym", "DSA": "asym", "MD5": "MD5", "SHA1": "SHA1", "DES": "DES", "TripleDES": "DES"}
    base = dict(re.findall(r"class (\w+) : System\.Security\.Cryptography\.(\w+)", text))
    for n in list(base):
        k, seen = n, 0
        while k in base and k not in of and seen < 9:
            k, seen = base[k], seen + 1
        if k in of and n not in of and n != "ECAlgorithm":
            yield of[k], "class", n
    for n, fam in of.items():
        yield fam, "call", n + (".Create" if n != "ECAlgorithm" else "")
    for n in re.findall(r"(?:struct|enum|class) ((?:RSA|ECDsa|ECDiffieHellman|DSA|EC)\w+)", text):
        yield "asym", "class", n
    for n in re.findall(r"static [\w.?]+ (Get(?:RSA|ECDsa|ECDiffieHellman|DSA)\w+)\(this", text):           # certificate.GetRSAPrivateKey()
        yield "asym", "call", "cert." + n
    for cls, n in re.findall(r"public static System\.Security\.Cryptography\.(CngAlgorithm|HashAlgorithmName|CngAlgorithmGroup) (\w+) \{ get;", text):
        fam = {"MD5": "MD5", "Sha1": "SHA1", "SHA1": "SHA1"}.get(n) or ("asym" if re.match(r"RSA|Rsa|EC|DSA|Dsa", n) else None)
        if fam:
            yield fam, "const", f"{cls}.{n}"
    for n in re.findall(r"public static System\.Security\.Cryptography\.ECCurve (\w+) \{ get;", text):
        yield "asym", "const", "ECCurve.NamedCurves." + n


GO_PACKAGES = {"crypto/rsa": "asym", "crypto/ecdsa": "asym", "crypto/ecdh": "asym", "crypto/elliptic": "asym", "crypto/ed25519": "asym", "crypto/dsa": "asym",
               "crypto/md5": "MD5", "crypto/sha1": "SHA1", "crypto/des": "DES"}


def go(root):
    text = "\n".join(read(p) for p in tree(root, "api", ".txt"))
    for pkg, kind, n in re.findall(rf"^pkg ([\w/]+)(?: \([\w-]+\))?, (func|type|const|var) ({ID})", text, flags=re.M):
        short = pkg.split("/")[-1]
        if pkg in GO_PACKAGES:
            yield GO_PACKAGES[pkg], "call" if kind == "func" else "const", f"{short}.{n}"
        elif pkg in ("crypto", "crypto/tls", "crypto/x509"):                       # a constant or a function named after the algorithm
            for fam, pat in (("asym", r"RSA|PSS|PKCS1|EC(?:DSA|DHE)|ECP|EC(?=Private|Public)|Ed25519|X25519|CurveP|DSA"), ("MD5", "MD5"), ("SHA1", r"SHA1(?!\d)"), ("DES", "3DES"), ("AES128", "AES_128")):
                if re.search(pat, n) and not re.search(r"MLKEM|MLDSA|Requirement|Opts|RSAKeyExchange$", n):
                    yield fam, "call" if kind == "func" else "const", f"{short}.{n}"


def pyca(root):
    base = "src/cryptography/hazmat/primitives/asymmetric"
    for mod, fam in (("rsa", "asym"), ("ec", "asym"), ("dsa", "asym"), ("dh", "asym"), ("x25519", "asym"), ("x448", "asym"), ("ed25519", "asym"), ("ed448", "asym"), ("padding", "asym")):
        for kind, n in re.findall(r"^(def|class) ([A-Za-z]\w*)", read(root, base, mod + ".py"), flags=re.M):
            if n not in ("MGF", "AsymmetricPadding"):
                yield fam, "py", f"from cryptography.hazmat.primitives.asymmetric import {mod}|{mod}.{n}"
    for n, fam in (("MD5", "MD5"), ("SHA1", "SHA1")):
        yield fam, "py", f"from cryptography.hazmat.primitives import hashes|hashes.{n}"
    yield "DES", "py", "from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES|TripleDES"


def pycryptodome(root):
    for mod, fam in (("PublicKey/RSA", "asym"), ("PublicKey/ECC", "asym"), ("PublicKey/DSA", "asym"), ("PublicKey/ElGamal", "asym"), ("Signature/pkcs1_15", "asym"), ("Signature/pss", "asym"),
                     ("Signature/DSS", "asym"), ("Signature/eddsa", "asym"), ("Protocol/DH", "asym"), ("Cipher/PKCS1_OAEP", "asym"), ("Cipher/PKCS1_v1_5", "asym"), ("Cipher/DES", "DES"),
                     ("Cipher/DES3", "DES"), ("Hash/MD5", "MD5"), ("Hash/SHA1", "SHA1"), ("Hash/SHA", "SHA1")):
        pkg, name = mod.split("/")
        found = re.findall(r"^def ([a-z]\w*)", read(root, "lib/Crypto", mod + ".pyi"), flags=re.M) or ["new"]
        for n in sorted(set(found)):
            yield fam, "py", f"from Crypto.{pkg} import {name}|{name}.{n}"


def rust_openssl(root):
    for mod in ("rsa", "ec", "ecdsa", "dh", "dsa"):
        text = read(root, "openssl/src", mod + ".rs")
        for ty, body in re.findall(r"^impl(?:<[^>]*>)? (\w+)(?:<[^>]*>)? \{(.*?)^\}", text, flags=re.M | re.S):
            if ty.endswith("Ref") or ty in ("Asn1Flag", "PointConversionForm", "Padding"):
                continue
            for n, args in re.findall(r"^    pub (?:unsafe )?fn (\w+)(?:<[^>]*>)?\(\s*([^)]*)", body, flags=re.M):
                if not re.match(r"&?\s*(?:mut )?self", args):                        # called on the type: Rsa::generate(…)
                    yield "asym", "call", f"{ty}::{n}"
    text = read(root, "openssl/src/pkey.rs")
    for n in re.findall(r"pub const (\w+): Id = ", text):
        if re.match(r"RSA|DSA|DH|EC|ED|X25519|X448|SM2", n):
            yield "asym", "const", "Id::" + n
    for n in re.findall(r"pub fn (\w+)\(", read(root, "openssl/src/symm.rs")):
        for fam, pat in (("AES128", r"aes_128_\w+"), ("DES", r"des_\w+")):
            if re.fullmatch(pat, n):
                yield fam, "call", "Cipher::" + n
    for n, fam in (("md5", "MD5"), ("sha1", "SHA1")):
        yield fam, "call", "MessageDigest::" + n


def php(root):
    text = read(root, "ext/openssl/openssl.stub.php")
    for n in re.findall(r"^const (OPENSSL_\w+)", text, flags=re.M):
        for fam, pat in (("asym", r"OPENSSL_KEYTYPE_\w+|OPENSSL_PKCS1\w*"), ("MD5", "OPENSSL_ALGO_MD5"), ("SHA1", "OPENSSL_ALGO_SHA1"), ("DES", r"OPENSSL_CIPHER_3?DES"), ("AES128", r"OPENSSL_CIPHER_AES_128\w*")):
            if re.fullmatch(pat, n):
                yield fam, "const", n
    for n in re.findall(r"^function (openssl_(?:dh_compute_key|(?:public|private)_(?:en|de)crypt))\(", text, flags=re.M):        # RSA only, says the manual
        yield "asym", "call", n
    for n in re.findall(r"^function (sodium_crypto_(?:box|kx|sign|scalarmult)\w*)\(", read(root, "ext/sodium/libsodium.stub.php"), flags=re.M):
        yield "asym", "call", n
    for n in re.findall(r"^function ((md5|sha1)(?:_file)?)\(", read(root, "ext/standard/basic_functions.stub.php"), flags=re.M):
        yield n[1].upper(), "call", n[0]


def node(root):
    for n in sorted(set(re.findall(r"^#+ `crypto\.(\w+)\(", read(root, "doc/api/crypto.md"), flags=re.M))):
        if re.search(r"DiffieHellman|diffieHellman|ECDH", n) or re.fullmatch(r"(?:public|private)(?:En|De)crypt", n):
            yield "asym", "call", "crypto." + n
    for n in sorted(set(re.findall(r"`'(RSA[\w-]*|ECDSA|ECDH|Ed25519|Ed448|X25519|X448)'`", read(root, "doc/api/webcrypto.md")))):
        yield "asym", "const", n


def kms(root):
    for v in json.loads(read(root, "botocore/data/kms/2014-11-01/service-2.json"))["shapes"].values():
        for n in v.get("enum", []):
            if re.match(r"(?:RSA|ECC|ECDSA|ED25519|SM2)", n) and not re.match(r"ED25519_PH_SHA_512$", n):
                yield "asym", "const", n


def openssh(root):
    for f in ("sshkey.c", "kex-names.c", "myproposal.h"):
        for p in tree(root, "", f):
            for n in re.findall(r"\"([a-z][\w@.+-]*-[\w@.+-]*)", read(p)):
                if re.match(r"(?:sk-)?ssh-(?:rsa|dss|ed25519)|rsa-sha2|(?:sk-)?ecdsa-|curve25519|ecdh-|diffie-hellman|webauthn-sk-ecdsa", n):
                    yield "asym", "const", n
    for n in ("diffie-hellman-group14-sha1", "diffie-hellman-group1-sha1", "diffie-hellman-group-exchange-sha1", "hmac-sha1"):
        yield "SHA1", "const", n


# library: (repository, release, paths, extension the names are read in, extraction)
LIBRARIES = {
    "OpenSSL": ("openssl/openssl", "openssl-3.5.10", ["util/libcrypto.num", "util/libssl.num", "include/openssl"], ".c", openssl),
    "Mbed TLS": ("Mbed-TLS/mbedtls", "v3.6.5", ["include"], ".c", mbedtls),
    "wolfCrypt": ("wolfSSL/wolfssl", "v5.9.6-stable", ["wolfssl/wolfcrypt"], ".c", wolfcrypt),
    "libsodium": ("jedisct1/libsodium", "1.0.22-RELEASE", ["src/libsodium/include"], ".c", libsodium),
    "PKCS#11": ("oasis-tcs/pkcs11", "3-01", ["published"], ".c", constants(("published", ".h"), r"CK[KM]_\w+")),
    "TPM 2.0 TSS": ("tpm2-software/tpm2-tss", "4.2.3", ["include/tss2"], ".c", constants(("include/tss2", "types.h"), r"TPM2_(?:ALG|ECC|RSA|EC)_\w+|TPMI?_ECC_\w+")),
    "Windows CNG and CryptoAPI": ("mingw-w64/mingw-w64", "v14.0.0", ["mingw-w64-headers/include/bcrypt.h", "mingw-w64-headers/include/wincrypt.h", "mingw-w64-headers/include/ncrypt.h"], ".c",
                                  constants(("mingw-w64-headers/include", "crypt.h"), r"(?:BCRYPT|NCRYPT|CALG)_\w+", skip="_RNG_")),
    "Apple CommonCrypto": ("apple-oss-distributions/CommonCrypto", "CommonCrypto-600035", ["include"], ".swift", apple),
    "Apple Security": ("apple-oss-distributions/Security", "Security-61901.120.67", ["keychain/headers"], ".swift", apple),
    "Java": ("openjdk/jdk", "jdk-25-ga", ["src/java.base/share/classes/java/security/interfaces", "src/java.base/share/classes/java/security/spec",
                                          "src/java.base/share/classes/javax/crypto/interfaces", "src/java.base/share/classes/javax/crypto/spec"], ".java", java),
    "Bouncy Castle": ("bcgit/bc-java", "r1rv87", ["core/src/main/java/org/bouncycastle/crypto"], ".java", bouncy_castle),
    ".NET": ("dotnet/runtime", "v10.0.16", ["src/libraries/System.Security.Cryptography/ref"], ".cs", dotnet),
    "Go": ("golang/go", "go1.27.5", ["api"], ".go", go),
    "Python cryptography": ("pyca/cryptography", "51.0.1", ["src/cryptography/hazmat/primitives"], ".py", pyca),
    "PyCryptodome": ("Legrandin/pycryptodome", "v3.24.1", ["lib/Crypto"], ".py", pycryptodome),
    "rust-openssl": ("rust-openssl/rust-openssl", "openssl-v0.10.83", ["openssl/src"], ".rs", rust_openssl),
    "PHP": ("php/php-src", "php-8.5.14", ["ext/openssl/openssl.stub.php", "ext/sodium/libsodium.stub.php", "ext/standard/basic_functions.stub.php"], ".php", php),
    "Node.js": ("nodejs/node", "v26.15.1", ["doc/api/crypto.md", "doc/api/webcrypto.md"], ".js", node),
    "AWS KMS": ("boto/botocore", "1.45.7", ["botocore/data/kms"], ".json", kms),
    "OpenSSH": ("openssh/openssh-portable", "V_10_6_P2", ["sshkey.c", "kex-names.c", "myproposal.h"], ".json", openssh),
}


# ---------------------------------------------------------------- Second list: libraries never used to write the rules
def bare(text):
    return re.sub(r"//[^\n]*", "", re.sub(r"/\*.*?\*/", "", text, flags=re.S))


def gnutls(root):
    text = "\n".join(bare(read(p)) for p in list(tree(root, "lib/includes/gnutls", ".h")) + list(tree(root, "lib/includes/gnutls", ".h.in")))
    for n in sorted(set(re.findall(r"\bGNUTLS_(?:PK|KX|SIGN|ECC_CURVE|GROUP|MAC|DIG|CIPHER)_\w+", text))):
        if re.search(r"KYBER|MLKEM|MLDSA|_FLAG_|_(?:MAX|MIN|INVALID|UNKNOWN|NULL)$", n):
            continue
        for fam, pat in (("asym", r"GNUTLS_(?:ECC_CURVE|GROUP)_\w+|GNUTLS_(?:PK|KX|SIGN)_\w*(?:RSA|DSA|DSS|DH|EC|GOST)\w*"), ("MD5", r"GNUTLS_(?:MAC|DIG|SIGN)_(?:RSA_)?MD5\w*"),
                         ("SHA1", r"GNUTLS_(?:MAC|DIG|SIGN)_(?:\w+_)?SHA1?"), ("DES", r"GNUTLS_CIPHER_3?DES_\w+"), ("AES128", r"GNUTLS_(?:CIPHER|MAC)_(?:AES|RIJNDAEL)_?(?:[A-Z]+_)?128\w*")):
            if re.fullmatch(pat, n):
                yield fam, "const", n
    for n in sorted(set(re.findall(r"\b(gnutls_\w+)\s*\(", text))):
        if re.search(r"_(?:rsa|dsa|ecc|ecdh|ecdsa|dh|dhe|gost)(?:_|$)", n):
            yield "asym", "call", n


def libgcrypt(root):
    text = bare(read(root, "src/gcrypt.h.in"))
    for n in sorted(set(re.findall(r"\bGCRY_(?:PK|MD|CIPHER|MAC|ECC|KEM)_\w+", text))):
        for fam, pat in (("asym", r"GCRY_PK_(?!NONE|SPHINCS|MLDSA|KEM|DILITHIUM|USAGE|FLAG|GET|ML)\w+|GCRY_ECC_CURVE\w+|GCRY_KEM_(?:DHKEM|ECC|RAW_(?:X|BP|P))\w+"), ("MD5", r"GCRY_(?:MD|MAC_HMAC)_MD5"),
                         ("SHA1", r"GCRY_(?:MD|MAC_HMAC)_SHA1"), ("DES", r"GCRY_CIPHER_3?DES"), ("AES128", r"GCRY_CIPHER_(?:AES|RIJNDAEL)(?:128)?")):        # without a size: 128 bits, says the header
            if re.fullmatch(pat, n):
                yield fam, "const", n
    for n in sorted(set(re.findall(r"\b(gcry_(?:ecc|mpi_ec)_\w+)\s*\(", text))):
        yield "asym", "call", n


def nss(root):
    for n in re.findall(r"\b([A-Z][A-Za-z0-9]*_\w+)\s*\(", bare(read(root, "lib/freebl/blapi.h"))):
        for fam, pat in (("asym", r"(?:RSA|DSA|DH|KEA|EC|ECDH|ECDSA|X25519|ED|JPAKE)_\w+"), ("MD5", r"MD5_\w+"), ("SHA1", r"SHA1_\w+"), ("DES", r"DES_\w+")):
            if re.fullmatch(pat, n):
                yield fam, "call", n
    for n in sorted(set(re.findall(r"\bSEC_OID_\w+", bare(read(root, "lib/util/secoidt.h"))))):
        for fam, pat in (("asym", r"_RSA(?:_|$)|_DSA(?:_|$)|_DSS(?:_|$)|_EC(?:_|$)|_ECDSA(?:_|$)|_ECDHE?(?:_|$)|_(?:FF)?DHE?(?:_|$)|DIFFIE|_KEA(?:_(?!ANY)|$)|25519"), ("MD5", r"_MD5(?:_|$)"), ("SHA1", r"_SHA1(?:_|$)"),
                         ("DES", r"_3?DES(?:_|$)"), ("AES128", r"_AES_128")):
            if re.search(pat, n) and not re.search(r"ML_?DSA|MLKEM|KYBER", n):
                yield fam, "const", n


def botan(root):
    dirs = "rsa dsa ecdsa ecgdsa eckcdsa ecdh dh elgamal curve25519 curve448 dlies ecies gost_3410 sm2 ec_group ecc_key dl_group dl_algo".split()
    for sub, fam in [("pubkey/" + d, "asym") for d in dirs] + [("hash/md5", "MD5"), ("hash/sha1", "SHA1"), ("block/des", "DES")]:
        for p in tree(root, "src/lib/" + sub, ".h"):
            for n in re.findall(r"^class BOTAN_PUBLIC_API\([\d, ]+\) (\w+)(?: final)?\s*(?::|\{)", bare(read(p)), flags=re.M):
                yield fam, "class", "Botan::" + n


def cryptopp(root):
    for h, fam in [(x, "asym") for x in "rsa eccrypto dsa dh dh2 mqv elgamal xed25519 ecp ec2n ecpoint".split()] + [("md5", "MD5"), ("sha", "SHA1"), ("des", "DES")]:
        text = bare(read(root, h + ".h"))
        for n in re.findall(r"^(?:class|struct)\s+(?:CRYPTOPP_(?:DLL|NO_VTABLE)\s+)*(\w+)[^;{]*\{", text, flags=re.M) + re.findall(r"^typedef\s[^;{]*?\b(\w+)\s*;", text, flags=re.M):
            if h != "sha" or n == "SHA1":                                   # sha.h declares every SHA
                yield fam, "class", "CryptoPP::" + n


def libtomcrypt(root):
    """Each group of functions sits between the #ifdef that removes the algorithm and its #endif."""
    for h, wanted in (("tomcrypt_pk.h", {"LTC_MRSA": "asym", "LTC_MDH": "asym", "LTC_MECC": "asym", "LTC_MDSA": "asym"}), ("tomcrypt_hash.h", {"LTC_MD5": "MD5", "LTC_SHA1": "SHA1"}),
                      ("tomcrypt_cipher.h", {"LTC_DES": "DES"})):
        stack = []
        for line in bare(read(root, "src/headers", h)).splitlines():
            m = re.match(r"\s*#\s*(ifdef|if|ifndef|endif)\b\s*(\w*)", line)
            if m:
                stack.pop() if m.group(1) == "endif" else stack.append(m.group(2) if m.group(1) == "ifdef" else "")
                continue
            fam = next((wanted[s] for s in stack if s in wanted), None)
            m = fam and re.match(r"(?:int|void|const \w+ ?\*?|unsigned long)\s+\*?(\w+)\s*\(", line)
            if m:
                yield fam, "call", m.group(1)


def nettle(root):
    for h, fam in (("rsa", "asym"), ("dsa", "asym"), ("ecc", "asym"), ("ecc-curve", "asym"), ("ecdsa", "asym"), ("eddsa", "asym"), ("curve25519", "asym"), ("curve448", "asym"), ("gostdsa", "asym"),
                   ("md5", "MD5"), ("sha1", "SHA1"), ("des", "DES"), *((h, "AES128") for h in "aes cbc ccm cmac eax gcm nist-keywrap ocb siv-cmac siv-gcm xts".split())):
        text = bare(read(root, h + ".h"))
        for n in sorted(set(re.findall(r"^#define (\w+) nettle_\w+", text, flags=re.M)) | set(re.findall(r"\b(nettle_get_\w+)\s*\(", text))):
            if fam != "AES128" or "aes128" in n:                             # these headers declare every size
                yield fam, "call", n


def phpseclib(root):
    shared = re.findall(r"^\s+public static function (\w+)\(", read(root, "phpseclib/Crypt/Common/AsymmetricKey.php"), flags=re.M)
    for cls in ("RSA", "EC", "DSA", "DH"):
        own = re.findall(r"^\s+public static function (\w+)\(", read(root, f"phpseclib/Crypt/{cls}.php"), flags=re.M)
        for n in sorted(set(own + shared)):
            yield "asym", "call", f"{cls}::{n}"
    for p in tree(root, "phpseclib/Crypt/EC/Curves", ".php"):
        yield "asym", "const", "'" + os.path.basename(p)[:-4] + "'"
    for n in ("DES", "TripleDES"):
        yield "DES", "class", n


def forge(root):
    for f, fam, prefix in (("rsa", "asym", ""), ("ed25519", "asym", "forge.pki."), ("md5", "MD5", "forge.md."), ("sha1", "SHA1", "forge.md."), ("des", "DES", "")):
        for n in re.findall(r"^([\w.]+) = (?:\w+\.\w+ = )*(?:async )?function", read(root, "lib", f + ".js"), flags=re.M):
            if "prototype" not in n:
                yield fam, "call", ("forge." + n if n.startswith("pki.") else prefix + n)


def pynacl(root):
    for mod in ("public", "signing"):
        for n in re.findall(r"^class ([A-Z]\w*)", read(root, f"src/nacl/{mod}.py"), flags=re.M):
            if n != "SignedMessage":
                yield "asym", "py", f"from nacl.{mod} import {n}|{n}"
                yield "asym", "py", f"import nacl.{mod}|nacl.{mod}.{n}"
    for f in ("crypto_box", "crypto_sign", "crypto_kx", "crypto_scalarmult"):
        for n in re.findall(r"^def (crypto_\w+)", read(root, f"src/nacl/bindings/{f}.py"), flags=re.M):
            yield "asym", "py", f"import nacl.bindings|nacl.bindings.{n}"


def jjwt(root):
    base = "api/src/main/java/io/jsonwebtoken/"
    for n in re.findall(r"^\s+([REP]S\d{3})\(", read(root, base + "SignatureAlgorithm.java"), flags=re.M):
        yield "asym", "const", "SignatureAlgorithm." + n
    text = read(root, base + "Jwts.java")
    for cls, body in re.findall(r"public static final class (ENC|SIG|KEY) \{(.*?)^    \}", text, flags=re.M | re.S):
        for n in re.findall(r"public static final [\w<>, ]+ ([A-Z0-9_]+) = ", body):
            if re.match(r"RS|PS\d|ES|RSA|ECDH", n):
                yield "asym", "const", f"Jwts.{cls}.{n}"
            if re.search(r"A128", n):
                yield "AES128", "const", f"Jwts.{cls}.{n}"


def vault(root):
    text = read(root, "sdk/helper/keysutil/policy.go")
    for n in sorted(set(re.findall(r"^\s+(KeyType_\w+)", text, flags=re.M))):
        for fam, pat in (("asym", r"_(?:RSA\d+|ECDSA_\w+|ED25519)$"), ("AES128", r"_AES128_")):
            if re.search(pat, n):
                yield fam, "const", "keysutil." + n
    for n in sorted(set(re.findall(r"return \"([\w-]+)\"", text))):
        for fam, pat in (("asym", r"rsa-\d+|ecdsa-\w+|ed25519"), ("AES128", r"aes128-\w+")):
            if re.fullmatch(pat, n):
                yield fam, "const", f'"{n}"'


def swift_crypto(root):
    """Public types nested in the namespaces P256, P384, P521, Curve25519 and Insecure, and the RSA types of the extras."""
    def types(path):
        stack, depth, out = [], 0, []
        for line in bare(read(path)).splitlines():
            m = re.match(r"\s*(?:@\w+(?:\([^)]*\))?\s*)*(?:public )?(?:extension|(?:public )?(?:final )?(?:enum|struct|class)) ([\w.]+)", line)
            if m and "{" in line:
                stack.append((depth, m.group(1)))
                out.append(".".join(n for _, n in stack))
            depth += line.count("{") - line.count("}")
            while stack and depth <= stack[-1][0]:
                stack.pop()
        return out
    seen = set()
    for f in ("Keys/EC/NISTCurvesKeys", "Keys/EC/Ed25519Keys", "Keys/EC/X25519Keys", "Keys/EC/Curve25519", "Signatures/ECDSA", "Key Agreement/ECDH"):
        for n in types(os.path.join(root, "Sources/Crypto", f + ".swift")):
            if re.match(r"P(?:256|384|521)|Curve25519", n) and n not in seen:
                seen.add(n)
                yield "asym", "class", n
    for n in types(os.path.join(root, "Sources/Crypto/Insecure/Insecure_HashFunctions.swift")):
        if n in ("Insecure.MD5", "Insecure.SHA1"):
            yield n.split(".")[1], "class", n
    for p in tree(root, "Sources/CryptoExtras/RSA", ".swift"):
        for n in types(p):
            if n.startswith("_RSA") and n not in seen:
                seen.add(n)
                yield "asym", "class", n


def tink(root):
    for d in ("signature", "hybrid", "jwt"):
        for p in tree(root, "src/main/java/com/google/crypto/tink/" + d, ".java"):
            n = os.path.basename(p)[:-5]
            if os.path.basename(os.path.dirname(p)) == d and re.match(r"(?:Jwt)?(?:Ecdsa|Ed25519|RsaSsa|Ecies)", n):
                yield "asym", "class", n
    text = read(root, "src/main/java/com/google/crypto/tink/signature/PredefinedSignatureParameters.java")
    for n in sorted(set(re.findall(r"public static final \w+Parameters\s+(\w+)\s*=", text))):
        if re.match(r"ECDSA|ED25519|RSA", n):
            yield "asym", "const", "PredefinedSignatureParameters." + n


def google_kms(root):
    """The algorithms of a key version, a list of the service's own interface."""
    enum = re.search(r"enum CryptoKeyVersionAlgorithm \{(.*?)^  \}|enum CryptoKeyVersionAlgorithm \{(.*?)^    \}", read(root, "google/cloud/kms/v1/resources.proto"), flags=re.M | re.S)
    for n in re.findall(r"^\s+([A-Z][A-Z0-9_]+) = \d+", enum.group(1) or enum.group(2), flags=re.M):
        for fam, pat in (("asym", r"(?:RAW_)?(?:RSA|EC)_\w+|KEY_AGREEMENT_\w+"), ("SHA1", r"\w+_SHA1"), ("AES128", r"AES_128_\w+")):
            if re.fullmatch(pat, n):
                yield fam, "const", n


def ruby_openssl(root):
    for f, cls in (("rsa", "RSA"), ("dsa", "DSA"), ("dh", "DH"), ("ec", "EC")):
        text = read(root, "ext/openssl", f"ossl_pkey_{f}.c")
        for var, name in [("c" + cls, cls)] + [("c" + a, f"{cls}::{b}") for a, b in re.findall(rf"c(\w+) = rb_define_class_under\(c{cls}, \"(\w+)\"", text)]:
            yield "asym", "call", f"OpenSSL::PKey::{name}.new"
            for n in re.findall(rf"rb_define_singleton_method\({var}, \"(\w+)\"", text):
                yield "asym", "call", f"OpenSSL::PKey::{name}.{n}"
    digests, ciphers = (re.search(r"%w\(([\w ]+)\)\.each", read(root, "lib/openssl", f + ".rb")).group(1).split() for f in ("digest", "cipher"))
    for n in {"MD5", "SHA1"} & set(digests):                             # a class per hash and per cipher, created from these two lists
        yield n, "call", f"OpenSSL::Digest::{n}.new"
    if "DES" in ciphers:
        yield "DES", "call", "OpenSSL::Cipher::DES.new"
    if re.search(r"%w\(128 192 256\)\.each.*?const_set\(\"AES#\{keylen\}\"", read(root, "lib/openssl/cipher.rb"), flags=re.S):
        yield "AES128", "call", "OpenSSL::Cipher::AES128.new"


# Chosen, extracted and committed before the scanner was asked about any of them
SECOND = {
    "GnuTLS": ("gnutls/gnutls", "3.8.14", ["lib/includes/gnutls"], ".c", gnutls),
    "Libgcrypt": ("gpg/libgcrypt", "libgcrypt-1.12.5", ["src/gcrypt.h.in"], ".c", libgcrypt),
    "NSS": ("nss-dev/nss", "NSS_3_135_RTM", ["lib/freebl/blapi.h", "lib/util/secoidt.h"], ".c", nss),
    "Nettle": ("gnutls/nettle", "nettle_4.0_release_20260205", ["*.h"], ".c", nettle),
    "LibTomCrypt": ("libtom/libtomcrypt", "v1.18.2", ["src/headers"], ".c", libtomcrypt),
    "Botan": ("randombit/botan", "3.14.1", ["src/lib/pubkey", "src/lib/hash", "src/lib/block"], ".cpp", botan),
    "Crypto++": ("weidai11/cryptopp", "CRYPTOPP_8_9_0", ["*.h"], ".cpp", cryptopp),
    "phpseclib": ("phpseclib/phpseclib", "3.0.60", ["phpseclib/Crypt"], ".php", phpseclib),
    "node-forge": ("digitalbazaar/forge", "v1.4.5", ["lib"], ".js", forge),
    "PyNaCl": ("pyca/pynacl", "1.6.2", ["src/nacl"], ".py", pynacl),
    "JJWT": ("jwtk/jjwt", "0.13.0", ["api/src/main/java/io/jsonwebtoken"], ".java", jjwt),
    "Tink": ("tink-crypto/tink-java", "v1.24.0", ["src/main/java/com/google/crypto/tink/signature", "src/main/java/com/google/crypto/tink/hybrid", "src/main/java/com/google/crypto/tink/jwt"], ".java", tink),
    "Swift Crypto": ("apple/swift-crypto", "5.4.0", ["Sources/Crypto", "Sources/CryptoExtras"], ".swift", swift_crypto),
    "HashiCorp Vault": ("hashicorp/vault", "v2.2.3", ["sdk/helper/keysutil/policy.go"], ".go", vault),
    "Google Cloud KMS": ("googleapis/googleapis", "172e6463a2dfae51c381cbeff940454b04f62bff", ["google/cloud/kms/v1/resources.proto"], ".json", google_kms),
    "Ruby OpenSSL": ("ruby/openssl", "v4.1.0", ["ext/openssl", "lib/openssl"], ".rb", ruby_openssl),
}
LISTS = {"names": LIBRARIES, "names2": SECOND}


def fetch(cache):
    for repo, tag, paths, _, _ in [x for lib in LISTS.values() for x in lib.values()]:
        d = os.path.join(cache, repo.replace("/", "__") + "@" + tag)
        if os.path.exists(os.path.join(d, ".done")):
            continue
        os.makedirs(d, exist_ok=True)
        git = lambda *a: subprocess.run(["git", "-C", d, *a], check=True, stdout=subprocess.DEVNULL)
        git("init", "-q")
        git("fetch", "-q", "--depth", "1", "--filter=blob:none", "https://github.com/" + repo, tag)
        git("-c", "remote.origin.url=https://github.com/" + repo, "-c", "remote.origin.promisor=true", "checkout", "-q", "FETCH_HEAD", "--", *paths)
        open(os.path.join(d, ".done"), "w").close()
        print("fetched", repo, tag)


def build(cache):
    fetch(cache)
    os.makedirs(HERE, exist_ok=True)
    for file, libraries in LISTS.items():
        out = {}
        for lib, (repo, tag, paths, ext, names) in libraries.items():
            found = group(names(os.path.join(cache, repo.replace("/", "__") + "@" + tag)))
            out[lib] = {"repo": repo, "release": tag, "ext": ext, "names": {fam: [f"{k} {n}" for k, n in sorted(found[fam])] for fam in sorted(found)}}
            print(f"{lib:28s} {', '.join(f'{f} {len(x)}' for f, x in sorted(found.items()))}")
        with open(os.path.join(HERE, file + ".json"), "w", encoding="utf-8") as f:
            json.dump(out, f, indent=0, ensure_ascii=False)
            f.write("\n")


# ---------------------------------------------------------------- The scanner's answer
def line_of(name, kind, ext):
    """One line of code that uses this name."""
    return {"call": CALL, "class": CLASS, "const": CONST}[kind][ext].format(name)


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
        print(("" if i == 0 else "\n") + ("First list", "Second list")[i])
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
