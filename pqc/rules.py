"""Detection rules for quantum-vulnerable cryptography.

Each rule maps a pattern (regex) to an algorithm, a threat family and a migration
recommendation aligned with the NIST standards (FIPS 203/204/205). Threats and
recommendations exist in English and French (see pqc.i18n); risk levels are stable codes.
"""
from dataclasses import dataclass
import re

from .i18n import pick

# Risk levels
CRITICAL = "CRITICAL"   # broken by Shor's algorithm (asymmetric)
HIGH = "HIGH"           # already weak classically (MD5, SHA-1, DES...)
MEDIUM = "MEDIUM"       # weakened by Grover (short symmetric key)
INFO = "INFO"           # already quantum-resistant


@dataclass(frozen=True)
class Rule:
    id: str
    algorithm: str
    risk: str
    threat_i18n: tuple
    recommendation_i18n: tuple
    pattern: re.Pattern

    @property
    def threat(self):
        return pick(dict(zip(("en", "fr"), self.threat_i18n)))

    @property
    def recommendation(self):
        return pick(dict(zip(("en", "fr"), self.recommendation_i18n)))


def _r(id, algorithm, risk, threat, recommendation, regex):
    return Rule(id, algorithm, risk, threat, recommendation, re.compile(regex, re.IGNORECASE))


SHOR = ("Shor: factoring and discrete logarithm broken in polynomial time",
        "Shor : factorisation / log discret cassés en temps polynomial")
GROVER = ("Grover: effective security halved (in bits)", "Grover : sécurité effective divisée par 2 (en bits)")
CLASSIC = ("Already broken or deprecated without a quantum computer", "Déjà cassé ou déconseillé sans ordinateur quantique")

# rsaHelp: "Your key was generated…": the label of a text in the interface
UI_WORD = "Help|Done|Label|Title|Text|Desc|Button|Page|Link|Message|Hint|Tooltip|Placeholder|Tab|Menu|Icon|Section|Heading|Caption|Toast|Modal|Dialog|Route|Guide|Tutorial"

RULES = [
    # --- Asymmetric: encryption / key exchange -> ML-KEM (FIPS 203)
    _r("RSA", "RSA", CRITICAL, SHOR,
       ("Key exchange: ML-KEM-768 (hybrid X25519+ML-KEM). Signatures: ML-DSA-65.",
        "Échange de clés : ML-KEM-768 (hybride X25519+ML-KEM). Signature : ML-DSA-65."),
       r"(?<![A-Za-z0-9À-ɏ])RSA(?![A-Za-z0-9À-ɏ]|-MD(?![A-Za-z0-9À-ɏ])| Message-Digest)|withRSA|RSA/ECB|RSASignaturePadding|(?-i:Rsa(?![a-z]))|Pkcs1v15"           # RsaKey, isRsa, Rsa2048
       r"|(?<![A-Za-z0-9À-ɏ])RSA[-_]?(?:1024|2048|3072|4096|8192)(?![0-9])|(?-i:(?<![A-Za-z0-9À-ɏ])RSA(?=SHA\d)|(?<=_)pkcs1(?=[_(]))"   # rsa4096, RSASHA1, to_pkcs1_der()
       r"|(?-i:RSA(?=[A-Z][a-z])|(?<=[a-z])RSA(?![a-z])|(?<=md5|ha1|256|384|512)RSA(?![A-Za-z0-9])|(?<=[A-Za-z_])PKCS#?1(?![0-9])|(?<![A-Za-z])rsa(?=[A-Z][a-z])(?!" + UI_WORD + "))"   # RSAKeyPairGenerator, withRSA, ParsePKCS1PublicKey, rsaCipher; not rsaHelp: "…"
       r"|PKCS1_OAEP|pkcs1_15|pkcs1_?pad"
       r"|(?-i:(?<![A-Za-z0-9À-ɏ])[RP]S(?:256|384|512)(?![A-Za-z0-9À-ɏ])|SigningMethod[RP]S(?:256|384|512)\b|RSASSA)"   # "RS256", Algorithm::RS256, jwt-go, Nimbus RSASSAVerifier
       r"|\bgenrsa\b|(?<![A-Za-z0-9À-ɏ])rsa:\d{3,5}\b"),                       # shell: openssl genrsa, openssl req -newkey rsa:2048
    _r("ECDH", "ECDH / X25519", CRITICAL, SHOR,
       ("Move to hybrid X25519 + ML-KEM-768 (ANSSI recommends hybridisation).",
        "Passer en hybride X25519 + ML-KEM-768 (recommandation ANSSI : hybridation)."),
       r"(?<![A-Za-z0-9À-ɏ])ECDHE?(?![A-Za-z0-9À-ɏ])|(?-i:(?<![A-Za-z0-9À-ɏ])[ak]E?ECDHE?(?:PSK|[er])?(?![A-Za-z0-9À-ɏ])|(?<=[a-z])ECDH(?![a-z])|Ecdh(?=[A-Z]))"             # aECDH, kEECDH, kECDHEPSK: OpenSSL cipher strings
       r"|(?<!mlkem768)(?<!sntrup761)(?<!0)X25519(?![-_]?ML[-_]?KEM|Kyber)|(?-i:ecdh(?=[A-Z])(?!Curve))"
       r"|(?<![A-Za-z0-9À-ɏ\\])X448(?![0-9]|[0-9a-f]+(?![A-Za-z0-9])|MLKEM)|(?-i:(?<=[a-z])X448)|"                 # not the hexadecimal 0x4489 or "\x448f"
       r"curve25519|Curve25519\.KeyAgreement|P(?:256|384|521)\.KeyAgreement|ec\.ECDH|KeyAgreement\.getInstance\(\"EC|createECDH|ECDiffieHellman|(?-i:[\"']XDH[\"'])"
       r"|(?-i:CurveP(?:256|384|521))"),
    _r("DH", "Diffie-Hellman", CRITICAL, SHOR,
       ("Replace with ML-KEM-768 in hybrid mode.", "Remplacer par ML-KEM-768 en mode hybride."),
       r"\bDiffie.?Hellman\b|(?-i:(?<![A-Za-z0-9À-ɏ])(?:[ak]?(?:DHE|EDH)|[ak]DH[dr]?)(?![A-Za-z0-9À-ɏ])|(?<![A-Za-z0-9À-ɏ])A?DH[-_](?:anon|RSA|DSS|AES|DES)|(?<![A-Za-z0-9À-ɏ])DH(?:Gen)?(?:Parameter|Public|Private))"
       r"|(?<![A-Za-z0-9À-ɏ])(?:dhe|edh)[-_](?:rsa|dss)|\bDHKEM\b|\bffdhe(?:2048|3072|4096|6144|8192)\b|createDiffieHellman|KeyAgreement\.getInstance\(\"DH"
       r"|(?<![A-Za-z0-9À-ɏ])dh(?:[-_]?param|\.(?:generate_parameters|generateKeys|computeSecret|getPublicKey|getPrime))|generateKeyPair(?:Sync)?\(\s*[\"']dh[\"']"
       r"|(?-i:PKey::DH\b)|generate_(?:key|parameters)\(\s*[\"']DH[\"']"),   # Ruby: OpenSSL::PKey::DH.new, OpenSSL::PKey.generate_parameters("DH")
    # --- Asymmetric: signatures -> ML-DSA (FIPS 204) / SLH-DSA (FIPS 205)
    _r("ECDSA", "ECDSA / EdDSA", CRITICAL, SHOR,
       ("ML-DSA-65 (FIPS 204), or SLH-DSA (FIPS 205) for long-term signatures.",
        "ML-DSA-65 (FIPS 204), ou SLH-DSA (FIPS 205) pour la signature longue durée."),
       r"(?<![A-Za-z0-9À-ɏ])ECDSA(?![A-Za-z0-9À-ɏ])|(?-i:Ecdsa[A-Z]|(?<=[a-z])ECDSA(?![a-z]))|withECDSA|(?<![A-Za-z0-9À-ɏ])ed(?:25519|448)|(?-i:(?<=[a-z])E[Dd](?:25519|448))|(?<![A-Za-z0-9À-ɏ])EdDSA(?![A-Za-z0-9À-ɏ])|(?-i:(?<=[a-z])EdDSA(?![a-z]))|ec_paramgen_curve"
       r"|(?-i:(?<![A-Za-z0-9À-ɏ])ES(?:256K?|384|512)(?![A-Za-z0-9À-ɏ])|[Ee]llipticCurve|elliptic[-_]curve|ELLIPTIC_CURVE|(?<![A-Za-z0-9À-ɏ])(?:ecc|elliptic)\.(?=[A-Z][a-z]))|nistp(?:256|384|521|(?=[\"'{$]|$))"        # "ES256", COSEAlgorithm::ES256, f"nistp{size}"
       r"|sec(?:p\d|t[1245])\d\d[kr]\d(?!MLKEM)|prime(?:192|239|256)v\d|brainpoolp\d{3}[rt]1|(?-i:\bEVP_EC_gen\b|\bEVP_PKEY_EC\b)|getInstance\(\"EC\"\)|elliptic\.P(?:224|256|384|521)\b|generateKeyPair(?:Sync)?\(\s*[\"']ec[\"']"
       r"|(?-i:OPENSSL_KEYTYPE_EC\b|EllipticCurve(?:Private|Public)Key|EllipticCurveSignatureAlgorithm)"   # PHP openssl_pkey_new, pyca types
       r"|(?-i:PKey::EC\b)|(?:generate_key|_keygen|_new_from_name)\([^)]*[\"']EC[\"']"   # Ruby OpenSSL::PKey::EC / generate_key("EC"), OpenSSL 3 EVP_PKEY_Q_keygen(…, "EC", …)
       r"|(?-i:\bECDSA(?=[A-Z][a-z])|\b(?:X9)?EC(?:KeyPairGenerator|KeyGenerationParameters|(?:Named)?DomainParameters|NamedCurveTable"
       r"|NamedCurve(?:Parameter)?Spec|ParameterSpec|Parameters|(?:Private|Public)KeyParameters|Point|Curve)\b)"   # Bouncy Castle lightweight API, ECDSASigner
       r"|(?-i:EC(?:Private|Public)Key|ECGenParameterSpec)"
       r"|(?-i:BEGIN EC (?:PRIVATE KEY|PARAMETERS))|(?-i:(?<![A-Za-z])ecdsa(?=[A-Z][a-z])(?!" + UI_WORD + r")|ECSECPrimeRandom|P(?:256|384|521)\.Signing|Curve25519\.Signing)"   # Apple
       r"|\bEC_SIGN_|(?<![A-Za-z0-9À-ɏ])ECC_(?:NIST|SECG)_|\bEC-HSM\b"
       r"|(?-i:SigningMethodES(?:256|384|512)\b|ECDSAWith|KEY_ALGORITHM_EC\b)"),   # jwt-go, Go x509.ECDSAWithSHA1, Android KeyProperties, JWT_ALGORITHM=ES256                           # cloud KMS key specs   # SignatureAlgorithm.ES256, ParseECPrivateKey
    _r("DSA", "DSA", CRITICAL, SHOR,
       ("ML-DSA-65 (FIPS 204).", "ML-DSA-65 (FIPS 204)."),
       r"withDSA|(?<![A-Za-z0-9À-ɏ])ssh-dss\b"
       # the word that follows tells the signature from the European Digital Services Act (dsa_statements, Dsa::Notice)
       r"|(?<!ML[-_])(?<!SLH[-_])(?<![A-Za-z0-9À-ɏ])DSA(?![A-Za-z0-9À-ɏ])(?![-_: ]{1,2}(?:statement|notice|report|moderat|classif|appeal|communit|complian|transparen|regulat|obligat|illegal|trusted|complain|trader|risk|audit"
       # …and from PostgreSQL's dynamic shared memory areas (dsa_pointer, dsa_allocate)
       r"|area|pointer|allocat|segment|attach|detach|pin\b|unpin))"
       r"|(?-i:(?<![A-Za-z0-9À-ɏ])DSA(?=[A-Z][a-z])|(?<=[a-z])DSA(?![a-z])|(?<![A-Za-z])dsa(?=(?:Key|Sign|Pub|Priv|Param|Verif)))"      # DSAPublicKey, EVP_PKEY_DSA
       # DSS, the standard that defines DSA: only next to a word of cryptography ("PCI DSS" is a payment standard)
       r"|(?-i:(?:KEY_?TYPE|KHTYPE|HOSTKEY|SSH|PROV|CALG|SRP|DHE?|EDH|WITH|SIGN|[Aa]uth\w*)[-_.]DSS|[Aa]uth_dss|(?<![A-Za-z0-9À-ɏ])DSS[-_](?:SHA|DH|WITH|AES|SIGN|KEY|PUBLIC|PRIVATE)|[\"']DSS[\"']|(?<=[:\"'][!+])DSS(?![A-Za-z0-9À-ɏ]))"),
    # --- Weak hashes / symmetric
    _r("MD5", "MD5", HIGH, CLASSIC, ("SHA-256 at least, SHA3-256 / SHA-384 advised.", "SHA-256 minimum, SHA3-256 / SHA-384 conseillés."),
       r"(?<![A-Za-z0-9À-ɏ])md5(?![0-9])|(?<=hmac|cram)md5(?![0-9])|(?-i:(?<=[a-z])MD5|(?<=[a-z]{3})md5(?![A-Za-z0-9+/=])|(?<=[a-z0-9])Md5(?![a-z0-9])|\bmd51(?:_array)?\()"),        # HmacMD5, HMACMD5, createMd5()
    _r("SHA1", "SHA-1", HIGH, CLASSIC, ("SHA-256 at least, SHA-384 for a quantum margin.", "SHA-256 minimum, SHA-384 pour la marge quantique."),
       r"(?<![A-Za-z0-9À-ɏ])(?<!CIRCLE_)(?<!git[-_])(?<!commit[-_])S?SHA-?1(?![0-9])|(?<=hmac)sha1(?![0-9])"           # CIRCLE_SHA1, commit_sha1: a commit id
       r"|(?-i:(?<=[a-z])(?<![Gg]it)(?<!ommit)SHA1(?![0-9])|(?<=[DR]SA)SHA1(?![0-9])|(?<=[a-z0-9])Sha1(?![a-z0-9]))"  # withSHA1, RSASHA1, createSha1()
       r"|(?-i:(?<![A-Za-z0-9À-ɏ])SHA_1(?![A-Za-z0-9À-ɏ])|(?<![A-Za-z0-9À-ɏ])SHA_(?:CTX|DIGEST_LENGTH|Init|Update|Final|CBLOCK)(?![A-Za-z0-9À-ɏ])|(?<=[Ww]ith)SHA-?1(?![0-9])|getInstance\(\s*\"SHA\"\s*[,)])"                                         # OAEPWithSHA-1AndMGF1Padding; "SHA" is SHA-1 in Java
       # a bare "SHA" means SHA-1 only at the end of a cipher-suite name (TLS_RSA_WITH_AES_128_CBC_SHA, DES-CBC3-SHA, RC4-SHA);
       # elsewhere (head_sha, GITHUB_SHA, NULL_SHA) it is a git commit id
       r"|(?<![A-Za-z0-9À-ɏ])(?:(?:CBC3?(?:[-_]40)?|RC4|SEED|3?DES(?:[-_]EDE)?|(?:AES|CAMELLIA|ARIA|RC4)[-_]?(?:40|56|128|256)|(?:WITH|ECDSA|ECNRA)_NULL|NULL_WITH|SRP)[-_]|NULL-)"
       r"SHA(?![A-Za-z0-9-]|_\d)"),
    _r("DES", "DES / 3DES", HIGH, CLASSIC, ("AES-256-GCM.", "AES-256-GCM."),
       # "des" in lower case is a French, German and Catalan word and a common variable name: only capitals, a mode
       # (des-cbc, des_ede3) or a cipher call count, and not "LISTE DES TÂCHES"
       r"(?-i:(?<![A-Za-z0-9À-ɏ])(?<![A-ZÀ-Ý] )(?:3|Triple)?DES(?:40)?(?![A-Za-z0-9À-ɏ])(?! [A-ZÀ-Ý]{2}))"
       r"|(?-i:(?<![A-Za-z0-9À-ɏ])(?:3?DES(?:ede|3(?![0-9])|(?=[A-Z][a-z]))|T?Des(?=::)|Tdes(?:Ede|Eee)[23](?![A-Za-z0-9À-ɏ])|t?des(?=::))|TripleD(?:ES|es)|KEY_ALGORITHM_3DES\b|Algorithm3?DES)"
       r"|(?<![A-Za-z0-9À-ɏ])(?:3des|t(?:riple[-_]?)?des|des3|desede|des[-_](?:cbc|ecb|cfb|ofb|ctr|ede)3?)(?![A-Za-z0-9À-ɏ])|\bEVP_des_|(?<=\s)-des(?:3|-ede3)?\b"
       r"|(?<![A-Za-z0-9_])des(?:\.|->)(?:set|encrypt|decrypt|create|new|key|iv|mode|padding|init|update|final|finish|block)"
       r"|(?:cipher|algo(?:rithm)?|crypt\w*)\W[^\n]{0,24}[\"']des[\"']"),
    _r("AES128", "AES-128", MEDIUM, GROVER,
       ("AES-256 (about 128-bit security against Grover).", "AES-256 (sécurité ~128 bits face à Grover)."),
       r"AES[-_]?128|AES[-_](?:GCM|CCM|CBC|CTR|XTS|SIV|OCB|CFB|OFB|ECB)[-_]128|(?-i:(?<![A-Za-z0-9À-ɏ])AES,\s?128(?![0-9]))|key_?size\s*=\s*128|AES/.*/.*128|algorithms\.AES\(os\.urandom\(16\)"
       r"|AES-(?:GCM|CBC|CTR|KW)[\"']?\s*,\s*length\s*:\s*128"),
    # --- Already post-quantum (detected for the inventory)
    _r("PQC", "ML-KEM / ML-DSA / SLH-DSA", INFO, ("Quantum-resistant", "Résistant au quantique"),
       ("Nothing to do: check that the implementation is FIPS-compliant.", "RAS — vérifier la conformité FIPS de l'implémentation."),
       r"ML[-_]?KEM|ML[-_]?DSA|SLH[-_]?DSA|Kyber|Dilithium|SPHINCS|sntrup\d+"),   # sntrup761x25519 (OpenSSH)
]

# Literal parts, in lower case: a rule can only match a text that contains one of them. Checking them first avoids trying
# ten patterns on every line (tests/test_rules_speed.py proves that no alternative of a pattern escapes its list).
NEEDLES = {
    "RSA": ("rsa", "pkcs", "s256", "s384", "s512"),
    "ECDH": ("ecdh", "x25519", "x448", "curve25519", "keyagreement", "ecdiffie", "xdh", "curvep"),
    "DH": ("dh", "diffie"),
    "ECDSA": ("ecdsa", "ed25519", "eddsa", "ec_param", "es256", "es384", "es512", "elliptic", "ecc.", "nistp", "secp",
              "sect1", "sect2", "sect4", "sect5", "prime192", "prime239", "prime256", "brainpool", "evp_ec_gen", "evp_pkey_ec", "getinstance", "generatekeypair", "generate_key", "_keygen", "_new_from_name", "keytype_ec",
              "pkey::ec", "eckey", "ecdomain", "ecnamed", "ecparam", "ecpriv", "ecpub", "ecpoint", "eccurve", "ecgen", "begin ec", "ed448",
              ".signing", "ec_sign_", "ecc_", "ec-hsm", "key_algorithm_ec"),
    "DSA": ("dsa", "dss"),
    "MD5": ("md5",),
    "SHA1": ("sha",),
    "DES": ("des",),
    "AES128": ("128", "urandom(16"),
    "PQC": ("kem", "dsa", "kyber", "dilithium", "sphincs", "sntrup"),
}
_PLAN = [(r.id, r.pattern.search, NEEDLES[r.id]) for r in RULES]


def matching(text: str) -> list:
    """Ids of the rules that match a piece of code, in RULES order."""
    low, out = text.lower(), []
    for rule_id, search, needles in _PLAN:
        for n in needles:
            if n in low:
                if search(text):
                    out.append(rule_id)
                break
    return out


def may_match(text: str) -> bool:
    """False when no rule can match: the line needs no further work."""
    low = text.lower()
    for _, _, needles in _PLAN:
        for n in needles:
            if n in low:
                return True
    return False


RISK_ORDER = {CRITICAL: 0, HIGH: 1, MEDIUM: 2, INFO: 3}
RULES_BY_ID = {r.id: r for r in RULES}

# Family: on a given line, only one finding per family is kept.
# All asymmetric primitives form a single family: `createECDH('prime256v1')` must not count
# both as ECDH and as ECDSA. The first rule in RULES wins.
FAMILY = {"RSA": "asym", "ECDH": "asym", "DH": "asym", "ECDSA": "asym", "DSA": "asym"}


def family(rule_id: str) -> str:
    return FAMILY.get(rule_id, rule_id)


# A URL or a route path in a string ("/admin/audit/md5-usage", "https://x.example/rsa/keys") names a page, not a use
# of the algorithm. Paths to key and certificate files ("/etc/ssh/ssh_host_rsa_key", "certs/rsa.pem") stay readable.
ROUTE = re.compile(r"(?:https?://[^\s\"'`]*|/[\w.~%{}:*?()\[\]|-]+(?:/[\w.~%{}:*?()\[\]|-]*)+/?)")
KEY_FILE = re.compile(r"\.(?:pem|key|crt|cer|der|p12|pfx|jks|pub)\b|id_(?:rsa|dsa|ecdsa|ed25519)|host_\w+_key|_key\b", re.IGNORECASE)


def route_like(text: str) -> bool:
    """True for a whole string that is a URL or a route path, not a key or certificate file."""
    return bool(ROUTE.fullmatch(text)) and not KEY_FILE.search(text)

