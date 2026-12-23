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

RULES = [
    # --- Asymmetric: encryption / key exchange -> ML-KEM (FIPS 203)
    _r("RSA", "RSA", CRITICAL, SHOR,
       ("Key exchange: ML-KEM-768 (hybrid X25519+ML-KEM). Signatures: ML-DSA-65.",
        "Échange de clés : ML-KEM-768 (hybride X25519+ML-KEM). Signature : ML-DSA-65."),
       r"(?<![A-Za-z0-9])RSA(?![A-Za-z0-9]|-MD(?![A-Za-z0-9]))|withRSA|RSA/ECB|RSASignaturePadding|(?-i:Rsa(?=[A-Z]))|Pkcs1v15"
       r"|(?-i:RSA(?=[A-Z][a-z])|(?<=[a-z])RSA(?![a-z])|(?<=[A-Za-z_])PKCS#?1(?![0-9])|(?<![A-Za-z])rsa(?=(?:Signature|Encryption|Key|Public|Private|Pss|Oaep)))"   # RSAKeyPairGenerator, withRSA, ParsePKCS1PublicKey, .rsaSignatureMessage…
       r"|PKCS1_OAEP|pkcs1_15|\"[RP]S(?:256|384|512)\"|'[RP]S(?:256|384|512)'|\b[RP]S(?:256|384|512)\s*$"
       r"|(?-i:\.[RP]S(?:256|384|512)\b|SigningMethod[RP]S(?:256|384|512)\b|RSASSA)"   # SignatureAlgorithm.RS256, jwt-go, Nimbus RSASSAVerifier
       r"|\bgenrsa\b|(?<![A-Za-z0-9])rsa:\d{3,5}\b"),                       # shell: openssl genrsa, openssl req -newkey rsa:2048
    _r("ECDH", "ECDH / X25519", CRITICAL, SHOR,
       ("Move to hybrid X25519 + ML-KEM-768 (ANSSI recommends hybridisation).",
        "Passer en hybride X25519 + ML-KEM-768 (recommandation ANSSI : hybridation)."),
       r"(?<![A-Za-z0-9])ECDHE?(?![A-Za-z0-9])|(?<!mlkem768)(?<!sntrup761)X25519(?![-_]?ML[-_]?KEM|Kyber)|(?-i:ecdh(?=[A-Z])(?!Curve))|X448(?!MLKEM)|curve25519|Curve25519\.KeyAgreement|P(?:256|384|521)\.KeyAgreement|ec\.ECDH|KeyAgreement\.getInstance\(\"EC|createECDH|ECDiffieHellman|[\"']XDH[\"']"
       r"|(?-i:CurveP(?:256|384|521))"),
    _r("DH", "Diffie-Hellman", CRITICAL, SHOR,
       ("Replace with ML-KEM-768 in hybrid mode.", "Remplacer par ML-KEM-768 en mode hybride."),
       r"\bDiffie.?Hellman\b|\bDHE\b|\bDHKEM\b|\bffdhe(?:2048|3072|4096|6144|8192)\b|createDiffieHellman|KeyAgreement\.getInstance\(\"DH"
       r"|(?<![A-Za-z0-9])dh(?:[-_]?param|\.(?:generate_parameters|generateKeys|computeSecret|getPublicKey|getPrime))|generateKeyPair(?:Sync)?\(\s*[\"']dh[\"']"
       r"|(?-i:PKey::DH\b)|generate_(?:key|parameters)\(\s*[\"']DH[\"']"),   # Ruby: OpenSSL::PKey::DH.new, OpenSSL::PKey.generate_parameters("DH")
    # --- Asymmetric: signatures -> ML-DSA (FIPS 204) / SLH-DSA (FIPS 205)
    _r("ECDSA", "ECDSA / EdDSA", CRITICAL, SHOR,
       ("ML-DSA-65 (FIPS 204), or SLH-DSA (FIPS 205) for long-term signatures.",
        "ML-DSA-65 (FIPS 204), ou SLH-DSA (FIPS 205) pour la signature longue durée."),
       r"(?<![A-Za-z0-9])ECDSA(?![A-Za-z0-9])|(?-i:Ecdsa[A-Z])|withECDSA|Ed25519|\bEdDSA\b|ec_paramgen_curve|\"ES(?:256K?|384|512)\"|'ES(?:256K?|384|512)'"
       r"|secp(?:192|224|256|384|521)[kr]1(?!MLKEM)|prime256v1|(?-i:\bEVP_EC_gen\b|\bEVP_PKEY_EC\b)|getInstance\(\"EC\"\)|elliptic\.P(?:224|256|384|521)\b|generateKeyPair(?:Sync)?\(\s*[\"']ec[\"']"
       r"|(?-i:OPENSSL_KEYTYPE_EC\b|EllipticCurve(?:Private|Public)Key|EllipticCurveSignatureAlgorithm)"   # PHP openssl_pkey_new, pyca types
       r"|(?-i:PKey::EC\b)|(?:generate_key|_keygen|_new_from_name)\([^)]*[\"']EC[\"']"   # Ruby OpenSSL::PKey::EC / generate_key("EC"), OpenSSL 3 EVP_PKEY_Q_keygen(…, "EC", …)
       r"|(?-i:\bECDSA(?=[A-Z][a-z])|\b(?:X9)?EC(?:KeyPairGenerator|KeyGenerationParameters|(?:Named)?DomainParameters|NamedCurveTable"
       r"|NamedCurve(?:Parameter)?Spec|ParameterSpec|Parameters|(?:Private|Public)KeyParameters|Point|Curve)\b)"   # Bouncy Castle lightweight API, ECDSASigner
       r"|(?-i:\.ES(?:256|384|512)\b|EC(?:Private|Public)Key|ECGenParameterSpec)"
       r"|(?-i:BEGIN EC (?:PRIVATE KEY|PARAMETERS))|Ed448|(?-i:(?<![A-Za-z])ecdsa(?=(?:Signature|Key|Public|Private))|ECSECPrimeRandom|P(?:256|384|521)\.Signing|Curve25519\.Signing)"   # Apple
       r"|\bEC_SIGN_|(?<![A-Za-z0-9])ECC_(?:NIST|SECG)_|\bEC-HSM\b"
       r"|(?-i:SigningMethodES(?:256|384|512)\b|ECDSAWith|KEY_ALGORITHM_EC\b)|\bES(?:256K?|384|512)\s*$"),   # jwt-go, Go x509.ECDSAWithSHA1, Android KeyProperties, JWT_ALGORITHM=ES256                           # cloud KMS key specs   # SignatureAlgorithm.ES256, ParseECPrivateKey
    _r("DSA", "DSA", CRITICAL, SHOR,
       ("ML-DSA-65 (FIPS 204).", "ML-DSA-65 (FIPS 204)."),
       r"\bdsa\.generate_private_key|withDSA|(?<![A-Za-z0-9])ssh-dss\b|(?<!ML[-_])(?<!SLH[-_])\bDSA\b|(?-i:(?<![A-Z])DSAWith)"),   # Go x509.DSAWithSHA1
    # --- Weak hashes / symmetric
    _r("MD5", "MD5", HIGH, CLASSIC, ("SHA-256 at least, SHA3-256 / SHA-384 advised.", "SHA-256 minimum, SHA3-256 / SHA-384 conseillés."),
       r"(?<![A-Za-z0-9])md5(?![0-9])|(?-i:(?<=[a-z])MD5|(?<=HMAC)MD5|(?<=[a-z])Md5(?![a-z0-9]))"),        # HmacMD5, HMACMD5, createMd5()
    _r("SHA1", "SHA-1", HIGH, CLASSIC, ("SHA-256 at least, SHA-384 for a quantum margin.", "SHA-256 minimum, SHA-384 pour la marge quantique."),
       r"(?<![A-Za-z0-9])(?<!CIRCLE_)SHA-?1(?![0-9])|(?-i:(?<=[a-z])SHA1(?![0-9])|(?<=HMAC)SHA1(?![0-9])|(?<=[a-z])Sha1(?![a-z0-9]))"   # HmacSHA1, createSha1(); CIRCLE_SHA1 is a commit id
       # a bare "SHA" means SHA-1 only at the end of a cipher-suite name (TLS_RSA_WITH_AES_128_CBC_SHA, DES-CBC3-SHA, RC4-SHA);
       # elsewhere (head_sha, GITHUB_SHA, NULL_SHA) it is a git commit id
       r"|(?<![A-Za-z0-9])(?:(?:CBC3?(?:[-_]40)?|RC4|SEED|3?DES(?:[-_]EDE)?|(?:AES|CAMELLIA|ARIA|RC4)[-_]?(?:40|56|128|256)|(?:WITH|ECDSA|ECNRA)_NULL|NULL_WITH|SRP)[-_]|NULL-)"
       r"SHA(?![A-Za-z0-9-]|_\d)"),
    _r("DES", "DES / 3DES", HIGH, CLASSIC, ("AES-256-GCM.", "AES-256-GCM."),
       r"\b(3|Triple)?DES(ede)?\b|(?<![A-Za-z0-9])DES_EDE3?(?![A-Za-z0-9])|\bEVP_des_|DESede|TripleDES|\btdes\b|DES-CBC3|(?-i:KEY_ALGORITHM_3DES\b|3DES_EDE)|(?<=\s)-des(?:3|-ede3)?\b"),   # Go TLS_RSA_WITH_3DES_EDE_CBC_SHA, shell openssl -des3   # Android KeyProperties
    _r("AES128", "AES-128", MEDIUM, GROVER,
       ("AES-256 (about 128-bit security against Grover).", "AES-256 (sécurité ~128 bits face à Grover)."),
       r"AES[-_]?128|key_?size\s*=\s*128|AES/.*/.*128|algorithms\.AES\(os\.urandom\(16\)"
       r"|AES-(?:GCM|CBC|CTR|KW)[\"']?\s*,\s*length\s*:\s*128"),
    # --- Already post-quantum (detected for the inventory)
    _r("PQC", "ML-KEM / ML-DSA / SLH-DSA", INFO, ("Quantum-resistant", "Résistant au quantique"),
       ("Nothing to do: check that the implementation is FIPS-compliant.", "RAS — vérifier la conformité FIPS de l'implémentation."),
       r"ML[-_]?KEM|ML[-_]?DSA|SLH[-_]?DSA|Kyber|Dilithium|SPHINCS|sntrup\d+"),   # sntrup761x25519 (OpenSSH)
]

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
ROUTE = re.compile(r"(?:https?://[^\s\"'`]*|/[\w.~%{}:-]+(?:/[\w.~%{}:-]*)+/?)")
KEY_FILE = re.compile(r"\.(?:pem|key|crt|cer|der|p12|pfx|jks|pub)\b|id_(?:rsa|dsa|ecdsa|ed25519)|host_\w+_key|_key\b", re.IGNORECASE)


def route_like(text: str) -> bool:
    """True for a whole string that is a URL or a route path, not a key or certificate file."""
    return bool(ROUTE.fullmatch(text)) and not KEY_FILE.search(text)

