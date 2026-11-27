"""Règles de détection des usages cryptographiques vulnérables au quantique.

Chaque règle associe un motif (regex) à un algorithme, une famille de menace
et une recommandation de migration alignée sur les standards NIST (FIPS 203/204/205).
"""
from dataclasses import dataclass
import re

# Niveaux de risque
CRITICAL = "CRITIQUE"   # cassé par l'algorithme de Shor (asymétrique)
HIGH = "ÉLEVÉ"          # déjà faible en classique (MD5, SHA-1, DES...)
MEDIUM = "MOYEN"        # affaibli par Grover (clé symétrique courte)
INFO = "INFO"           # déjà résistant au quantique


@dataclass(frozen=True)
class Rule:
    id: str
    algorithm: str
    risk: str
    threat: str
    recommendation: str
    pattern: re.Pattern


def _r(id, algorithm, risk, threat, recommendation, regex):
    return Rule(id, algorithm, risk, threat, recommendation, re.compile(regex, re.IGNORECASE))


SHOR = "Shor : factorisation / log discret cassés en temps polynomial"
GROVER = "Grover : sécurité effective divisée par 2 (en bits)"
CLASSIC = "Déjà cassé ou déconseillé sans ordinateur quantique"

RULES = [
    # --- Asymétrique : chiffrement / échange de clés -> ML-KEM (FIPS 203)
    _r("RSA", "RSA", CRITICAL, SHOR,
       "Échange de clés : ML-KEM-768 (hybride X25519+ML-KEM). Signature : ML-DSA-65.",
       r"\bRSA\b|withRSA|rsa\.generate_private_key|RSA/ECB|RSAPublicKey|RSA_PKCS1|PKCS1_OAEP|\"RS256\"|'RS256'"),
    _r("ECDH", "ECDH / X25519", CRITICAL, SHOR,
       "Passer en hybride X25519 + ML-KEM-768 (recommandation ANSSI : hybridation).",
       r"\bECDH\b|X25519|x25519|ec\.ECDH|KeyAgreement\.getInstance\(\"EC|createECDH"),
    _r("DH", "Diffie-Hellman", CRITICAL, SHOR,
       "Remplacer par ML-KEM-768 en mode hybride.",
       r"\bDiffie.?Hellman\b|\bdh\.generate_parameters|\bDHE\b|createDiffieHellman|KeyAgreement\.getInstance\(\"DH"),
    # --- Asymétrique : signature -> ML-DSA (FIPS 204) / SLH-DSA (FIPS 205)
    _r("ECDSA", "ECDSA / EdDSA", CRITICAL, SHOR,
       "ML-DSA-65 (FIPS 204), ou SLH-DSA (FIPS 205) pour la signature longue durée.",
       r"\bECDSA\b|ec\.ECDSA|Ed25519|ed25519|SHA256withECDSA|\"ES256\"|'ES256'|secp256[kr]1|prime256v1"),
    _r("DSA", "DSA", CRITICAL, SHOR,
       "ML-DSA-65 (FIPS 204).",
       r"\bdsa\.generate_private_key|SHA256withDSA|\bDSA\b"),
    # --- Hash / symétrique faibles
    _r("MD5", "MD5", HIGH, CLASSIC, "SHA-256 minimum, SHA3-256 / SHA-384 conseillés.",
       r"\bmd5\b|MessageDigest\.getInstance\(\"MD5"),
    _r("SHA1", "SHA-1", HIGH, CLASSIC, "SHA-256 minimum, SHA-384 pour la marge quantique.",
       r"\bsha1\b|SHA-1\b|\"SHA1\"|SHA1withRSA"),
    _r("DES", "DES / 3DES", HIGH, CLASSIC, "AES-256-GCM.",
       r"\b(3|Triple)?DES(ede)?\b|DESede|TripleDES"),
    _r("AES128", "AES-128", MEDIUM, GROVER,
       "AES-256 (sécurité ~128 bits face à Grover).",
       r"AES-?128|aes128|key_size\s*=\s*128|AES/.*/.*128|algorithms\.AES\(os\.urandom\(16\)"),
    # --- Déjà post-quantique (détecté pour l'inventaire)
    _r("PQC", "ML-KEM / ML-DSA / SLH-DSA", INFO, "Résistant au quantique",
       "RAS — vérifier la conformité FIPS de l'implémentation.",
       r"ML[-_]KEM|ML[-_]DSA|SLH[-_]DSA|Kyber|Dilithium|SPHINCS"),
]

RISK_ORDER = {CRITICAL: 0, HIGH: 1, MEDIUM: 2, INFO: 3}
RULES_BY_ID = {r.id: r for r in RULES}

# Famille : sur une même ligne, on ne garde qu'un constat par famille.
# Toutes les primitives asymétriques forment une seule famille : `createECDH('prime256v1')`
# ne doit pas compter à la fois comme ECDH et comme ECDSA. La 1re règle de RULES l'emporte.
FAMILY = {"RSA": "asym", "ECDH": "asym", "DH": "asym", "ECDSA": "asym", "DSA": "asym"}


def family(rule_id: str) -> str:
    return FAMILY.get(rule_id, rule_id)
