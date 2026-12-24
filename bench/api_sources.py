"""Where the names of bench/api.py come from: the official interface of each library, the registries of the standards, the values cloud services take.

Each function reads the files of one release and yields (family, kind, name). Which algorithm a name stands for is read from the source itself:
its header file, its package, the class it extends, the build option that removes it, the table it sits in. Never from the scanner's patterns.
"""
import json
import os
import re
import subprocess

ID = r"[A-Za-z_]\w*"


def read(root, *path):
    with open(os.path.join(root, *path), encoding="utf-8", errors="ignore") as f:
        return f.read()


def tree(root, sub, ext):
    for d, dirs, files in os.walk(os.path.join(root, sub)):
        dirs.sort()
        for n in sorted(files):
            if n.endswith(ext):
                yield os.path.join(d, n)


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
# ---------------------------------------------------------------- Third list: the names in the standards and in the cloud services
POST_QUANTUM = r"(?i)ml[-_]?kem|ml[-_]?dsa|slh[-_]?dsa|kyber|dilithium|falcon|sphincs|sidh|sike|bike|hqc|ntru|frodo|picnic|rainbow|saber|sntrup|newhope"


def tls(root):
    """The supported groups, signature schemes and HPKE mechanisms IANA registers for TLS, as Wireshark prints them. All rest on factoring or discrete
    logarithms, the post-quantum ones apart (hybrids included). The cipher suites are left out: 340 names built from the same few words."""
    text = read(root, "epan/dissectors/packet-tls-utils.c")
    for table in ("ssl_extension_curves", "tls13_signature_algorithm", "kem_id_type_vals", "token_binding_key_parameter_vals"):
        body = re.search(rf"value_string {table}\[\] = \{{(.*?)^\}};", text, flags=re.M | re.S).group(1)
        for n in re.findall(r"\{\s*\w+,\s*\"([^\"]+)\"\s*\}", re.sub(r"/\*.*?\*/", "", body, flags=re.S)):
            if re.search(POST_QUANTUM, n) or re.match(r"GREASE|Reserved|Unassigned", n):
                continue
            yield "asym", "const", n
            if table == "tls13_signature_algorithm" and n.endswith("_sha1"):
                yield "SHA1", "const", n


def ipsec(column):
    """strongSwan's table of proposal keywords says what each one stands for: "aes128gcm16, ENCRYPTION_ALGORITHM, ENCR_AES_GCM_ICV16, 128"."""
    def names(root):
        text = read(root, "src/libstrongswan/crypto/proposal/proposal_keywords_static.txt")
        for row in re.findall(r"^(\w+),\s*(\w+),\s*(\w+),\s*(\d+)", text, flags=re.M):
            _, kind, alg, size = row
            if kind == "KEY_EXCHANGE_METHOD" and not re.search(POST_QUANTUM + "|NULL|NONE", alg):
                yield "asym", "const", row[column]
            for fam, pat in (("DES", r"ENCR_3?DES"), ("SHA1", r"(?:AUTH|PRF)_HMAC_SHA1\w*"), ("MD5", r"(?:AUTH|PRF)_HMAC_MD5\w*")):
                if re.fullmatch(pat, alg):
                    yield fam, "const", row[column]
            if column == 0 and kind == "ENCRYPTION_ALGORITHM" and "_AES_" in alg and size == "128":        # the constant does not say the size, the keyword does
                yield "AES128", "const", row[column]
    return names


def dnssec(root):
    """The mnemonics of the DNSSEC algorithms, as BIND reads them in its configuration: all are signatures with a public key."""
    table = re.search(r"#define SECALGNAMES(.*?)SENTINEL", read(root, "lib/dns/rcode.c"), flags=re.S).group(1)
    for n in re.findall(r"\"(\w+)\"", table):
        if re.search(POST_QUANTUM, n) or n in ("INDIRECT", "PRIVATEDNS", "PRIVATEOID"):
            continue
        yield "asym", "const", n
        for fam in ("MD5", "SHA1"):
            if n.endswith(fam):
                yield fam, "const", n


def jose(root):
    """The members "kty", "crv", "alg" and "enc" of a JSON web key or token. The library's own comment says what each value stands for."""
    member = {"KeyType": "kty", "EllipticCurveAlgorithm": "crv", "SignatureAlgorithm": "alg", "KeyEncryptionAlgorithm": "alg", "ContentEncryptionAlgorithm": "enc"}
    for part in re.split(r"^  - name: ", read(root, "jwa/objects.yml"), flags=re.M)[1:]:
        kind = member.get(part.split("\n", 1)[0].strip())
        for item in re.split(r"^      - name: ", part, flags=re.M)[1:]:
            value = re.search(r"^ +value: \"?([\w+-]+)\"?$", item, flags=re.M)
            if not kind or not value or "invalid: true" in item:
                continue
            said = " ".join(re.findall(r"^ +(?:returnval_)?comment: (.*)$", item, flags=re.M))
            if kind == "crv" or re.search(r"\bRSA|ECDSA|EdDSA|ECDH|DHKEM|Elliptic|Octet string key", said):
                yield "asym", kind, value.group(1)
            if re.search(r"AES.*\(128\)|AES-128", said):
                yield "AES128", kind, value.group(1)


def openpgp(root):
    """The numbers of RFC 9580, under the names OpenPGP.js gives them."""
    text = read(root, "src/enums.js")
    part = lambda name: re.sub(r"/\*.*?\*/|//[^\n]*", "", re.search(rf"^  {name}: \{{(.*?)^  \}}", text, flags=re.M | re.S).group(1), flags=re.S)
    for n in sorted(set(re.findall(r"'(\w+)'", part("curve")))):
        yield "asym", "const", n
    for n in re.findall(r"(\w+): \d+", part("publicKey")):
        if n not in ("aedh", "aedsa"):                                       # two numbers reserved and never defined
            yield "asym", "expr", "enums.publicKey." + n
    for name, wanted in (("hash", {"md5": "MD5", "sha1": "SHA1"}), ("symmetric", {"tripledes": "DES", "aes128": "AES128"})):
        for n in re.findall(r"(\w+): \d+", part(name)):
            if n in wanted:
                yield wanted[n], "expr", f"enums.{name}.{n}"
    if "'SHA-1'" in part("webHash"):
        yield "SHA1", "const", "SHA-1"


def xml_security(root):
    """XML signature and encryption: the addresses that identify an algorithm, and the constants of Apache Santuario that hold them."""
    base = "src/main/java/org/apache/xml/security/"
    space = {}
    for f in ("utils/Constants.java", "utils/EncryptionConstants.java"):
        space.update(re.findall(r"String (\w+)\s*=\s*\"(http[^\"]+)\"", read(root, base + f)))
    for f in ("signature/XMLSignature", "utils/EncryptionConstants", "algorithms/MessageDigestAlgorithm"):
        for const, value in re.findall(r"String (ALGO_ID_\w+)\s*=\s*([^;]+);", read(root, base + f + ".java")):
            address = "".join(space.get(x.strip().split(".")[-1], "") if '"' not in x else x.strip().strip('"') for x in value.split("+"))
            assert address.startswith("http"), (const, value)
            for fam, pat in (("asym", r"SIGNATURE_(?:NOT_RECOMMENDED_)?(?:RSA|DSA|ECDSA|EDDSA)|KEYTRANSPORT_RSA|KEYAGREEMENT_"), ("SHA1", r"(?:HMAC|DIGEST|SIGNATURE\w*)_SHA1(?:_|$)"),
                             ("MD5", r"_MD5(?:_|$)"), ("DES", r"TRIPLEDES"), ("AES128", r"AES128")):
                if re.search(pat, const):
                    yield fam, "const", f.split("/")[1] + "." + const
                    yield fam, "const", f'"{address}"'


# Where the object identifiers of public-key algorithms and of their curves live in the tree
PUBLIC_KEY_ARCS = (r"1\.2\.840\.113549\.1\.1\.(?![89]$)\d+|1\.2\.840\.113549\.1\.3\.1|1\.2\.840\.10040\.4\.[13]|1\.2\.840\.10045\.(?:2\.1|3\..*|4\..*)|1\.2\.840\.10046\.2\.1"            # RSA, DH, DSA, X9.62, X9.42
                   r"|1\.3\.132\.[01]\..*|1\.3\.133\.16\.840\.63\.0\..*|1\.3\.36\.3\.3\.(?:1\.2|2\.8\.1\.1\..*)|1\.3\.101\.11[0-3]|1\.3\.14\.3\.2\.(?:3|12|13|15|27|29)"          # SEC 2, X9.63, Brainpool, Curve25519…
                   r"|2\.16\.840\.1\.101\.3\.4\.3\.(?:\d|1[0-6])|1\.2\.156\.10197\.1\.(?:301|501)|1\.2\.643\.7\.1\.(?:1\.(?:1|3|6)|2\.1)\..*|1\.2\.643\.2\.2\.(?:3|4|19|20|35|36)(?:\..*)?")     # NIST, SM2, GOST R 34.10


def object_names(root):
    """X.509 and CMS: OpenSSL's names for the object identifiers. The place in the tree says what each one is."""
    text = read(root, "include/openssl/obj_mac.h")
    raw = dict(re.findall(r"#\s*define OBJ_(\w+)\s+([\w,]+)", text))
    number = lambda ref: [y for x in ref.split(",") for y in ([x[:-1]] if re.fullmatch(r"\d+L", x) else number(raw[x[4:]]))]
    for key, ref in raw.items():
        if key == "undef" or not re.fullmatch(PUBLIC_KEY_ARCS, ".".join(number(ref))):
            continue
        for n in set(re.findall(rf"#\s*define [SL]N_{key}\s+\"([^\"]+)\"", text)):
            if " " not in n:                                                 # the others are titles: "GOST R 34.10-2012 with 256 bit modulus"
                yield "asym", "const", n


def aws(root):
    """The values of the key and signature parameters of AWS services other than KMS."""
    for service in ("acm", "acm-pca", "ec2", "payment-cryptography", "sesv2", "signer", "transfer", "rds"):
        for p in tree(root, f"botocore/data/{service}", "service-2.json"):
            for shape, v in json.loads(read(p))["shapes"].items():
                if not re.search(r"Algorithm|Alg$|KeyType|KeySpec|KeyLength|AuthType", shape):
                    continue
                for n in v.get("enum", []):
                    for fam, pat in (("asym", r"(?i)RSA(?:_|-|$)|(?<![A-Z])EC(?:C|_|-)|ECDSA|ED(?:25519|448)"), ("MD5", "MD5"), ("SHA1", r"SHA1$"), ("DES", r"TDES|DES_"), ("AES128", "AES_?128")):
                        if re.search(pat, n):
                            yield fam, "const", n


def azure(root):
    """Key Vault: the constants of the Go library and the values they hold."""
    for const, value in re.findall(r"^\s+(\w+) \w+ = \"([^\"]+)\"", read(root, "sdk/security/keyvault/azkeys/constants.go"), flags=re.M):
        for fam, pat in (("asym", r"CurveName|KeyType(?:EC|RSA)|\w*Algorithm(?:RSA|CKMRSA|[RPE]S\d)"), ("AES128", r"\w*AlgorithmA128")):
            if re.match(pat, const):
                yield fam, "const", "azkeys." + const
                yield fam, "const", f'"{value}"'


def browsers(root):
    """The Web Cryptography interface, as TypeScript declares it."""
    for n in sorted(set(re.findall(r"^interface ((?:Rsa|Ec|Ecdh|Ecdsa)[A-Z]\w*)", read(root, "tsc/internal/bundled/libs/lib.dom.d.ts"), flags=re.M))):
        yield "asym", "class", n


# Chosen once "P-256" turned out to be unknown to the scanner (bench/api_names/README.md); extracted and committed before the rules changed and before any other name was asked
STANDARDS = {
    "TLS (IANA)": ("wireshark/wireshark", "v5.0.1", ["epan/dissectors/packet-tls-utils.c"], ".json", tls),
    "IPsec proposals": ("strongswan/strongswan", "6.2.0", ["src/libstrongswan/crypto/proposal/proposal_keywords_static.txt"], ".conf", ipsec(0)),
    "IPsec constants": ("strongswan/strongswan", "6.2.0", ["src/libstrongswan/crypto/proposal/proposal_keywords_static.txt"], ".c", ipsec(2)),
    "DNSSEC": ("isc-projects/bind9", "v9.21.29", ["lib/dns/rcode.c"], ".json", dnssec),
    "JOSE": ("lestrrat-go/jwx", "v4.8.0", ["jwa/objects.yml"], ".json", jose),
    "OpenPGP": ("openpgpjs/openpgpjs", "v6.3.3", ["src/enums.js"], ".js", openpgp),
    "XML security": ("apache/santuario-xml-security-java", "xmlsec-4.0.4", ["src/main/java/org/apache/xml/security/signature/XMLSignature.java", "src/main/java/org/apache/xml/security/utils",
                                                                         "src/main/java/org/apache/xml/security/algorithms/MessageDigestAlgorithm.java"], ".java", xml_security),
    "X.509 and CMS objects": ("openssl/openssl", "openssl-3.5.10", ["util/libcrypto.num", "util/libssl.num", "include/openssl"], ".json", object_names),
    "AWS services": ("boto/botocore", "1.45.7", ["botocore/data/kms"] + [f"botocore/data/{x}" for x in ("acm", "acm-pca", "ec2/2016-11-15", "payment-cryptography", "sesv2", "signer", "transfer", "rds/2014-10-31")], ".json", aws),
    "Azure Key Vault": ("Azure/azure-sdk-for-go", "sdk/security/keyvault/azkeys/v1.6.0", ["sdk/security/keyvault/azkeys/constants.go"], ".go", azure),
    "Web Cryptography": ("microsoft/TypeScript", "v7.1.2", ["tsc/internal/bundled/libs/lib.dom.d.ts"], ".ts", browsers),
}
# ---------------------------------------------------------------- Fourth list: the names of RC4, MD4 and Blowfish
OLD_WORDS = (("RC4", r"RC4|ARC4|ARCFOUR"), ("MD4", r"MD4"), ("BLOWFISH", r"BLOWFISH|BF"))


def old_words(paths, name, skip=r"(?!)", kind="const", text=read):
    """Identifiers of a file or a folder that hold one of the three names as a word: the list of words is the standard's."""
    def names(root):
        for p in paths:
            files = tree(root, p, (".h", ".in", ".php")) if os.path.isdir(os.path.join(root, p)) else [os.path.join(root, p)]
            for n in {n for f in files for n in re.findall(name, bare(text(f)))}:
                for fam, words in OLD_WORDS:
                    if re.search(rf"(?:^|_)(?:{words})(?:_|$)", n, flags=re.I) and not re.search(skip, n):
                        yield fam, kind, n
    return names


def openssl_old(root):
    """The build options no-rc4, no-md4 and no-bf say which functions go with each algorithm; the object identifiers are named after them."""
    for f in ("libcrypto.num", "libssl.num"):
        for line in read(root, "util", f).splitlines():
            name, _, _, info = line.split()[:4]
            for opt, fam in (("RC4", "RC4"), ("MD4", "MD4"), ("BF", "BLOWFISH")):
                if ":FUNCTION:" in info and opt in info.split(":")[-1].split(","):
                    yield fam, "call", name
    text = read(root, "include/openssl/obj_mac.h")
    for key in sorted(set(re.findall(r"#\s*define NID_(\w+)", text))):
        for fam, pat in (("RC4", r"rc4"), ("MD4", r"md4"), ("BLOWFISH", r"^bf_")):
            if re.search(pat, key, flags=re.I):
                for n in set(re.findall(rf"#\s*define [SL]N_{key}\s+\"([^\"]+)\"", text)):
                    yield fam, "const", f'"{n}"'


def wolfcrypt_old(root):
    for h, fam in (("arc4", "RC4"), ("md4", "MD4")):
        for m in re.finditer(r"WOLFSSL_API\s+[^;{}()]*?\b(wc_\w+)\s*\(", bare(read(root, "wolfssl/wolfcrypt", h + ".h"))):
            yield fam, "call", m.group(1)


def apple_old(root):
    text = "\n".join(bare(read(p)) for p in tree(root, "include", ".h"))
    for n in set(re.findall(r"\b(CC_MD4\w*)\s*\(", text)):
        yield "MD4", "call", n
    for n, w in set(re.findall(r"\b(kCC[A-Z]\w*(RC4|Blowfish|MD4)\w*)\b", text)):
        yield w.upper(), "const", n


def java_old(root):
    """The names under which the provider of the JDK registers its algorithms."""
    text = read(root, "src/java.base/share/classes/com/sun/crypto/provider/SunJCE.java")
    for n, cls in set(re.findall(r"psA?\(\"\w+\",\s*\"([^\"]+)\",\s*\"([^\"]+)\"", text)):
        for fam, words in OLD_WORDS:
            if re.search(words, cls, flags=re.I):
                yield fam, "const", f'"{n}"'


def bouncy_castle_old(root):
    base, prov = "core/src/main/java/org/bouncycastle/crypto/", "prov/src/main/java/org/bouncycastle/jcajce/provider/"
    for d, cls, fam in (("engines", "RC4Engine", "RC4"), ("engines", "BlowfishEngine", "BLOWFISH"), ("digests", "MD4Digest", "MD4")):
        if os.path.exists(os.path.join(root, base, d, cls + ".java")):
            yield fam, "class", cls
    for f, fam in (("symmetric/ARC4", "RC4"), ("symmetric/Blowfish", "BLOWFISH"), ("digest/MD4", "MD4")):              # each class registers the names of its algorithm
        for n in set(re.findall(r"addAlgorithm\(\"(?:Alg\.Alias\.)?\w+\.([A-Za-z]\w*)\"", read(root, prov + f + ".java"))):
            yield fam, "const", f'"{n}"'


def go_old(root):
    text = "\n".join(read(p) for p in tree(root, "api", ".txt"))
    for kind, n in re.findall(rf"^pkg crypto/rc4, (func|type) ({ID})", text, flags=re.M):
        yield "RC4", "call" if kind == "func" else "const", "rc4." + n
    if re.search(r"^pkg crypto, const MD4 ", text, flags=re.M):
        yield "MD4", "const", "crypto.MD4"


def go_x_old(root):
    """golang.org/x/crypto: a package per algorithm (what blowfish exports only for bcrypt apart), and the ciphers of its SSH client."""
    for d, fam in (("md4", "MD4"), ("blowfish", "BLOWFISH")):
        for p in tree(root, d, ".go"):
            if not p.endswith("_test.go"):
                for kind, n in re.findall(r"^(func|type|const|var) ([A-Z]\w*)", read(p), flags=re.M):
                    if n not in ("ExpandKey", "NewSaltedCipher"):
                        yield fam, "call" if kind == "func" else "const", f"{d}.{n}"
    for n, value in re.findall(r"^\s+(\w+)\s*=\s*\"([\w@.+-]+)\"", read(root, "ssh/common.go"), flags=re.M):
        for fam, words in OLD_WORDS:
            if re.match(rf"(?:{words})(?![a-z])", value, flags=re.I):
                yield fam, "const", "ssh." + n
                yield fam, "const", f'"{value}"'


def pyca_old(root):
    for n in re.findall(r"^class (\w+)", read(root, "src/cryptography/hazmat/decrepit/ciphers/algorithms.py"), flags=re.M):
        for fam, words in OLD_WORDS:
            if re.fullmatch(words, n, flags=re.I):
                yield fam, "py", f"from cryptography.hazmat.decrepit.ciphers.algorithms import {n}|{n}"
                yield fam, "py", f"from cryptography.hazmat.decrepit.ciphers import algorithms|algorithms.{n}"


def pycryptodome_old(root):
    for mod, fam in (("Cipher/ARC4", "RC4"), ("Cipher/Blowfish", "BLOWFISH"), ("Hash/MD4", "MD4")):
        pkg, name = mod.split("/")
        for n in sorted(set(re.findall(r"^def ([a-z]\w*)", read(root, "lib/Crypto", mod + ".pyi"), flags=re.M))):
            yield fam, "py", f"from Crypto.{pkg} import {name}|{name}.{n}"


def rust_openssl_old(root):
    for n in re.findall(r"pub fn (\w+)\(", read(root, "openssl/src/symm.rs")):
        for fam, pat in (("RC4", r"rc4\w*"), ("BLOWFISH", r"bf_\w+")):
            if re.fullmatch(pat, n):
                yield fam, "call", "Cipher::" + n


def rust_crypto(crate, fam):
    def names(root):
        text = read(root, crate, "src/lib.rs")
        for n in set(re.findall(r"^\s*pub (?:struct|type) (\w+)", text, flags=re.M)) | set(re.findall(rf"^\s*pub struct ({ID})", text, flags=re.M)):
            yield fam, "const", f"{crate}::{n}"
            yield fam, "call", f"{n}::new"
    return names


def php_old(root):
    yield from old_words(["ext/openssl/openssl.stub.php"], r"(?<=\nconst )OPENSSL_\w+")(root)
    if re.search(r"php_hash_register_algo\(\"md4\"", read(root, "ext/hash/hash.c")):
        yield "MD4", "const", "'md4'"


def mcrypt(root):
    """MCRYPT_ENTRY2_2_4(BLOWFISH, "blowfish"): a constant and the value it holds."""
    for const, value in re.findall(r"MCRYPT_ENTRY\w*\((\w+),\s*\"([^\"]+)\"", read(root, "mcrypt.c")):
        for fam, words in OLD_WORDS:
            if re.match(words, value, flags=re.I):
                yield fam, "const", "MCRYPT_" + const
                yield fam, "const", f"'{value}'"


def gnutls_old(root):
    yield from old_words(["lib/includes/gnutls"], r"\bGNUTLS_\w+")(root)
    for f in ("ciphers", "mac"):                                                # the names of a priority string: NORMAL:+ARCFOUR-128
        for n in re.findall(r"(?:\.name = |\{)\"([\w-]+)\"", read(root, f"lib/algorithms/{f}.c")):
            for fam, words in OLD_WORDS:
                if re.match(rf"(?:{words})(?:-|$)", n):
                    yield fam, "const", f'"{n}"'


def nss_old(root):
    for n in set(re.findall(r"\b((?:RC4|MD4)_\w+)\s*\(", bare(read(root, "lib/freebl/blapi.h")))):
        yield n[:3], "call", n
    yield from old_words(["lib/util/secoidt.h"], r"\bSEC_OID_\w+")(root)


def nettle_old(root):
    for h, fam in (("arcfour", "RC4"), ("md4", "MD4"), ("blowfish", "BLOWFISH")):
        text = bare(read(root, h + ".h"))
        for n in sorted(set(re.findall(r"^#define (\w+) nettle_\w+", text, flags=re.M)) | set(re.findall(r"\b(nettle_get_\w+)\s*\(", text))):
            if "bcrypt" not in n:
                yield fam, "call", n


def libtomcrypt_old(root):
    for h, wanted in (("tomcrypt_cipher.h", {"LTC_RC4": "RC4", "LTC_RC4_STREAM": "RC4", "LTC_BLOWFISH": "BLOWFISH"}), ("tomcrypt_hash.h", {"LTC_MD4": "MD4"}), ("tomcrypt_prng.h", {"LTC_RC4": "RC4"})):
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


def cpp_old(folders, suffix=".h", prefix=""):
    def names(root):
        for path, fam in folders:
            files = [os.path.join(root, path)] if path.endswith(suffix) else list(tree(root, path, suffix))
            for n in {n for p in files for n in re.findall(r"^(?:class|struct)\s+(?:(?:CRYPTOPP|BOTAN)_\w+(?:\([\w\W]*?\))?\s+)*(\w+)[^;{]*\{", bare(read(p)), flags=re.M)
                      + re.findall(r"^(?:typedef\s[^;{]*?\b|(?:DOCUMENTED_)?TYPEDEF\([^;]*,\s*)(\w+)\)?\s*;?\s*$", bare(read(p)), flags=re.M)}:
                yield fam, "class", prefix + n
    return names


def phpseclib_old(root):
    for cls, fam in (("RC4", "RC4"), ("Blowfish", "BLOWFISH")):
        if os.path.exists(os.path.join(root, "phpseclib/Crypt", cls + ".php")):
            yield fam, "class", cls
    if re.search(r"case 'md4", read(root, "phpseclib/Crypt/Hash.php")):
        yield "MD4", "const", "'md4'"


def ruby_old(root):
    digests, ciphers = (re.search(r"%w\(([\w ]+)\)\.each", read(root, "lib/openssl", f + ".rb")).group(1).split() for f in ("digest", "cipher"))
    for n, where, fam in (("MD4", digests, "MD4"), ("RC4", ciphers, "RC4"), ("BF", ciphers, "BLOWFISH")):
        if n in where:
            yield fam, "call", f"OpenSSL::{'Digest' if n == 'MD4' else 'Cipher'}::{n}.new"


def strongswan_old(root):
    for word, const in re.findall(r"^(\w+),\s*ENCRYPTION_ALGORITHM,\s*(\w+)", read(root, "src/libstrongswan/crypto/proposal/proposal_keywords_static.txt"), flags=re.M):
        if const == "ENCR_BLOWFISH":
            yield "BLOWFISH", "const", word


def openpgp_old(root):
    if re.search(r"^\s+blowfish: \d", read(root, "src/enums.js"), flags=re.M):
        yield "BLOWFISH", "expr", "enums.symmetric.blowfish"


# Written, extracted and committed after the three rules and before the scanner was asked about any of these names
OLD = {
    "OpenSSL (old ciphers)": ("openssl/openssl", "openssl-3.5.10", ["util/libcrypto.num", "util/libssl.num", "include/openssl"], ".c", openssl_old),
    "wolfCrypt (old ciphers)": ("wolfSSL/wolfssl", "v5.9.6-stable", ["wolfssl/wolfcrypt"], ".c", wolfcrypt_old),
    "PKCS#11 (old ciphers)": ("oasis-tcs/pkcs11", "3-01", ["published"], ".c", old_words(["published"], r"\bCK[KM]_\w+")),
    "Windows (old ciphers)": ("mingw-w64/mingw-w64", "v14.0.0", ["mingw-w64-headers/include/bcrypt.h", "mingw-w64-headers/include/wincrypt.h", "mingw-w64-headers/include/ncrypt.h"], ".c",
                              old_words(["mingw-w64-headers/include/bcrypt.h", "mingw-w64-headers/include/wincrypt.h", "mingw-w64-headers/include/ncrypt.h"], r"\b(?:BCRYPT|NCRYPT|CALG)_\w+")),
    "CommonCrypto (old ciphers)": ("apple-oss-distributions/CommonCrypto", "CommonCrypto-600035", ["include"], ".swift", apple_old),
    "Java (old ciphers)": ("openjdk/jdk", "jdk-25-ga", ["src/java.base/share/classes/com/sun/crypto/provider/SunJCE.java"], ".java", java_old),
    "Bouncy Castle (old ciphers)": ("bcgit/bc-java", "r1rv87", ["core/src/main/java/org/bouncycastle/crypto", "prov/src/main/java/org/bouncycastle/jcajce/provider/symmetric",
                                                              "prov/src/main/java/org/bouncycastle/jcajce/provider/digest"], ".java", bouncy_castle_old),
    "Go (old ciphers)": ("golang/go", "go1.27.5", ["api"], ".go", go_old),
    "Go x/crypto": ("golang/crypto", "v0.62.0", ["md4", "blowfish", "ssh/common.go"], ".go", go_x_old),
    "Python cryptography (old ciphers)": ("pyca/cryptography", "51.0.1", ["src/cryptography/hazmat/decrepit"], ".py", pyca_old),
    "PyCryptodome (old ciphers)": ("Legrandin/pycryptodome", "v3.24.1", ["lib/Crypto"], ".py", pycryptodome_old),
    "rust-openssl (old ciphers)": ("rust-openssl/rust-openssl", "openssl-v0.10.83", ["openssl/src"], ".rs", rust_openssl_old),
    "RustCrypto rc4": ("RustCrypto/stream-ciphers", "rc4-v0.2.0", ["rc4"], ".rs", rust_crypto("rc4", "RC4")),
    "RustCrypto md4": ("RustCrypto/hashes", "md4-v0.11.0-rc.2", ["md4"], ".rs", rust_crypto("md4", "MD4")),
    "RustCrypto blowfish": ("RustCrypto/block-ciphers", "blowfish-v0.10.0-rc.3", ["blowfish"], ".rs", rust_crypto("blowfish", "BLOWFISH")),
    "PHP (old ciphers)": ("php/php-src", "php-8.5.14", ["ext/openssl/openssl.stub.php", "ext/hash/hash.c"], ".php", php_old),
    "PHP mcrypt": ("php/pecl-encryption-mcrypt", "1.0.9", ["mcrypt.c"], ".php", mcrypt),
    "GnuTLS (old ciphers)": ("gnutls/gnutls", "3.8.14", ["lib/includes/gnutls", "lib/algorithms/ciphers.c", "lib/algorithms/mac.c"], ".c", gnutls_old),
    "Libgcrypt (old ciphers)": ("gpg/libgcrypt", "libgcrypt-1.12.5", ["src/gcrypt.h.in"], ".c", old_words(["src/gcrypt.h.in"], r"\bGCRY_\w+")),
    "NSS (old ciphers)": ("nss-dev/nss", "NSS_3_135_RTM", ["lib/freebl/blapi.h", "lib/util/secoidt.h"], ".c", nss_old),
    "Nettle (old ciphers)": ("gnutls/nettle", "nettle_4.0_release_20260205", ["*.h"], ".c", nettle_old),
    "LibTomCrypt (old ciphers)": ("libtom/libtomcrypt", "v1.18.2", ["src/headers"], ".c", libtomcrypt_old),
    "Botan (old ciphers)": ("randombit/botan", "3.14.1", ["src/lib/hash", "src/lib/block"], ".cpp", cpp_old([("src/lib/hash/md4", "MD4"), ("src/lib/block/blowfish", "BLOWFISH")], prefix="Botan::")),
    "Crypto++ (old ciphers)": ("weidai11/cryptopp", "CRYPTOPP_8_9_0", ["*.h"], ".cpp", cpp_old([("arc4.h", "RC4"), ("md4.h", "MD4"), ("blowfish.h", "BLOWFISH")], prefix="CryptoPP::")),
    "phpseclib (old ciphers)": ("phpseclib/phpseclib", "3.0.60", ["phpseclib/Crypt"], ".php", phpseclib_old),
    "Ruby OpenSSL (old ciphers)": ("ruby/openssl", "v4.1.0", ["lib/openssl"], ".rb", ruby_old),
    "IPsec (old ciphers)": ("strongswan/strongswan", "6.2.0", ["src/libstrongswan/crypto/proposal/proposal_keywords_static.txt"], ".conf", strongswan_old),
    "OpenPGP (old ciphers)": ("openpgpjs/openpgpjs", "v6.3.3", ["src/enums.js"], ".js", openpgp_old),
}
LISTS = {"names": LIBRARIES, "names2": SECOND, "names3": STANDARDS}          # OLD joins them once the scanner has been asked


def folder(cache, repo, tag):
    return os.path.join(cache, repo.replace("/", "__") + "@" + tag.replace("/", "_"))


def fetch(cache):
    for repo, tag, paths, _, _ in [x for lib in LISTS.values() for x in lib.values()]:
        d = folder(cache, repo, tag)
        if all(os.path.exists(os.path.join(d, ".git", "done " + p.replace("/", "_"))) for p in paths):
            continue
        os.makedirs(d, exist_ok=True)
        git = lambda *a: subprocess.run(["git", "-C", d, *a], check=True, stdout=subprocess.DEVNULL)
        git("init", "-q")
        git("fetch", "-q", "--depth", "1", "--filter=blob:none", "https://github.com/" + repo, tag)
        git("-c", "remote.origin.url=https://github.com/" + repo, "-c", "remote.origin.promisor=true", "checkout", "-q", "FETCH_HEAD", "--", *paths)
        for p in paths:
            open(os.path.join(d, ".git", "done " + p.replace("/", "_")), "w").close()
        print("fetched", repo, tag)
