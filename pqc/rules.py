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
HIGH = "HIGH"           # already weak classically (MD5, SHA-1, DES, RC4...)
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

# Names that say their algorithm only in a file that speaks of it: "EC" is also the code of Ecuador, dh a directory handle, DSS a payment standard, pss a share of memory,
# crv the curve of a drawing, desKey the key of a destination. The scanner looks for the subject in the whole file (SUBJECTS, below) and adds a mark at the end of the lines
# that hold the name: the rule asks for both.
CURVES_HERE, DH_HERE, DSS_HERE, PSS_HERE, DES_HERE, BF_HERE = "␟", "␝", "␜", "␛", "␚", "␙"
# The name of a list of curves says nothing when the list opens there, since its values are read on the next lines, nor when it holds a post-quantum hybrid
ELSEWHERE = r"(?![^\n]*(?:ML[-_]?KEM|Kyber))(?!(?:\s*:|[\[{(]|\s*:?[:=](?!\s*range\s)[\s&*\w.\[\]]*[\[{(])\s*[␙-␟]*$)"
EC_NAMES = (r"\"(?:EC|ec|crv|OKP)\"|'(?:EC|ec|crv|OKP)'|(?<![A-Za-z0-9_])(?:crv|OKP|SM2|ecc)(?![A-Za-z0-9])|(?<![A-Za-z0-9_\"'])CRV(?![A-Za-z0-9\"'])|\"sm2\"|'sm2'|[gs]etCrv(?![a-z])|OKP(?=Public|Private)|Okp(?=[A-Z])|(?<![A-Za-z0-9_])okp(?![a-z0-9_])"     # a key type, the members of a web key
            r"|(?<=[A-Za-z]\.)EC(?![A-Za-z0-9_])|(?<=::)E[Cc](?![A-Za-z0-9])|(?<![A-Za-z0-9_$\"'./-])EC(?=\s*(?:=(?!=)|:(?!:)))"      # KeyAlgorithm.EC, AsymmetricPublicKey::Ec, EC = 2
            r"|(?<=[A-Z]_)EC(?![A-Za-z0-9]|_(?:OK|SUCCESS)|_[A-Z_]{0,40}(?:ERR|FAIL|INVALID|UNKNOWN|MISSING|TIMEOUT|UNSUPPORTED|DENIED|NOT_|NO_|TOO_|WRONG))|(?<=[A-Z]_)ECC(?![A-Za-z0-9])|(?<![A-Za-z0-9])EC_(?!NOT|EXIST|INVALID|MISSING|UNKNOWN|ERR|FAIL)(?=[A-Z])"            # ENGINE_METHOD_EC, HAVE_ECC, EC_OID; not MUMBLE_EC_INVALID_SAMPLE, an error code
            r"|(?<=[a-z]_)ecc?(?![A-Za-z0-9])|(?<![A-Za-z0-9])ec_(?=[A-Za-z])|(?<![A-Za-z0-9])ec(?=Jw[ak]|Param|Coordinate|Point|Sign|Verif|Spec|Pub|Priv|Curve|Key|Gen(?![a-z])|Generat|Recover|MinBits|In(?:Nist|Sec)|Adaptor|Partial|Pkcs8|Spki)|(?<=\.)ec(?=\()|(?<=[.>])ec(?=(?:\.|->)(?:curve|group|key|nid|pub|priv|point))"
            r"|(?<![A-Za-z0-9_])Ec(?=\s*[{(])|(?<=[a-z])ECC(?![A-Za-z0-9])|(?<=[a-z])Ec(?=Der(?![a-z])|Pem)|(?<=[\"'])EC(?=%d)|(?:[Cc]urrent|Bits|Public|Private|Jwk|JWK|Key|Type|Curve|Alg|Algorithm|Size|Exchange|Sig|[Gg]enerate|[Ss]ign|[Vv]erify|[Ii]s)E[Cc](?![A-Za-z0-9+/])"      # _sign_ec, ec_attributes, ecSpec, minBitsEC, JwkPublicEc
            r"|(?<![A-Za-z])curve_(?:name|id|nid|oid|type|size|bits|param)s?(?![a-z])|(?<![A-Za-z])[Cc]urve(?:Name|I[Dd]|N[Ii][Dd]|O[Ii][Dd]|Type|Size|Bits|Param)s?(?![a-z])" + ELSEWHERE + r"|[Gg]etCurves(?![a-z])|get_curves(?![a-z])"
            r"|(?:[Uu]nc|[Cc])ompressed(?:_p|P)oint(?![a-z])|(?<=\.)curve\.name(?![A-Za-z0-9_])")          # pyca's key.curve.name
# …the variable that holds a key, unless the file has another `ec`: the context of a computation in Scala, an error or exit code
EC_ALONE = r"(?<![A-Za-z0-9_$.'\"/-])(?<![0-9a-f] )ec(?![A-Za-z0-9_'\"/-])"
DH_NAMES = (r"(?<![A-Za-z0-9_%])[ae]?dh(?![A-Za-z0-9_])|(?<![A-Za-z0-9%])a?dh_(?!_)|(?<![A-Za-z0-9])dh(?=[A-Z][a-z])|(?<=[a-z])DH(?=Nonce)|(?<![A-Za-z0-9])ADH(?![A-Za-z0-9])|(?<![A-Za-z0-9])Dh(?![a-z0-9À-ɏ])|\"(?:DH|DHE|EDH)\"|'(?:DH|DHE|EDH)'|(?<![A-Za-z0-9+/])DH[dr](?![A-Za-z0-9+/])|(?<![A-Za-z0-9_])SRP(?![A-Za-z0-9_])")
PSS_NAMES = r"(?<![A-Za-z0-9+/])(?:pss(?![a-z0-9+/=]|_?[KMkm][Bb])|PSS(?:PAD|(?=[A-Z][a-z])|(?![A-Za-z0-9+/=])))|(?<=[a-z])P(?:ss|SS)(?![a-z])|(?<![A-Za-z])Pss(?=[A-Z])"
DES_NAMES = (r"(?<![A-Za-z0-9À-ɏ])des(?=Key|Func|Cipher|I[Vv](?![a-z])|Strategy|Engine|_state|_permute)|(?<![A-Za-z0-9À-ɏ_$'\"./-])_?des(?=\s*(?:->|\.[A-Za-z]|=(?!=)|[;)\[]|\|\|))")
BF_NAMES = r"(?<![A-Za-z0-9_])(?:bf|BF)_(?=[A-Za-z])"
DSS_NAMES = r"(?<![A-Za-z0-9])(?<!PCI[ _-])DSS(?![A-Za-z0-9])|\"dss\"|'dss'"

RULES = [
    # --- Asymmetric: encryption / key exchange -> ML-KEM (FIPS 203)
    _r("RSA", "RSA", CRITICAL, SHOR,
       ("Key exchange: ML-KEM-768 (hybrid X25519+ML-KEM). Signatures: ML-DSA-65.",
        "Échange de clés : ML-KEM-768 (hybride X25519+ML-KEM). Signature : ML-DSA-65."),
       r"(?<![A-Za-z0-9À-ɏ])(?!(?-i:rSA))RSA(?![A-Za-z0-9À-ɏ]|-MD(?![A-Za-z0-9À-ɏ])| Message-Digest)|withRSA|RSA/ECB|RSASignaturePadding|(?-i:Rsa(?![a-z])|Pkcs1(?![0-9]))|Pkcs1v15"           # RsaKey, isRsa, Rsa2048
       r"|(?<![A-Za-z0-9À-ɏ])RSA[-_]?(?:1024|2048|3072|4096|8192)(?![0-9])|(?-i:(?:(?<![A-Za-z0-9À-ɏ])|(?<=NSEC3))RSA(?=SHA\d|MD5|15(?![0-9]))|(?<=_)pkcs1(?=[_(]))"   # rsa4096, RSASHA1, to_pkcs1_der()
       r"|(?-i:RSA(?=[A-Z][a-z])|(?<=[a-z])RSA(?![a-z])|(?<=md5|ha1|256|384|512)RSA(?![A-Za-z0-9])|(?<=[A-Za-z_])PKCS#?1(?![0-9])|(?<![A-Za-z])rsa(?=[A-Z][a-z])(?!" + UI_WORD + "))"   # RSAKeyPairGenerator, withRSA, ParsePKCS1PublicKey, rsaCipher; not rsaHelp: "…"
       r"|PKCS1_OAEP|pkcs1_15|pkcs1_?pad"
       r"|(?-i:(?<![A-Za-z0-9À-ɏ])[RP]S(?:256|384|512)(?![A-Za-z0-9À-ɏ])|SigningMethod[RP]S(?:256|384|512)\b|RSASSA|[\"'][rp]s(?:256|384|512)[\"'])"   # "RS256", Algorithm::RS256, jwt-go, Nimbus RSASSAVerifier, 'rs256'
       r"|\bgenrsa\b|(?<![A-Za-z0-9À-ɏ])rsa:\d{3,5}\b"                       # shell: openssl genrsa, openssl req -newkey rsa:2048
       # names used by the main libraries (bench/api.py): RSAPSS, RSAOAEP, RSAES_OAEP_SHA_256, JOSE's RSA1_5, JWKRSA
       r"|(?-i:(?<![A-Za-z0-9À-ɏ])RSA(?=OAEP|PSS|PSK|PKCS|ES(?![A-Za-z])|1(?:_5)?(?![A-Za-z0-9]))|(?<=JWK)RSA(?![A-Za-z0-9])|(?<=SSH)RSA(?![A-Za-z0-9])"
       # PSS, OAEP and PKCS #1 v1.5 are RSA paddings; ISO 9796-2, X9.31 and Naccache-Stern rest on factoring as well
       r"|(?<![A-Za-z0-9])(?:PKCS1|PSS)WithSHA|(?:PSS|OAEP)ParameterSpec|OAEP[Pp]arams|PSSSigner|(?:OAEP|PKCS1)Encoding|ISO9796d2|X931(?:Signer|Verif)|NaccacheStern|PKCS1_MGF1"
       # Node's publicEncrypt(), PHP's openssl_public_encrypt(), Ruby's public_encrypt(): RSA only
       r"|(?<![A-Za-z0-9])(?:public|private)(?:En|De)crypt(?![a-z])|(?<![A-Za-z0-9])RSASS(?![A-Za-z])"
       # OAEP, PSS with a verb or a salt, and the names of certificates: rsaesOaep, rsassaPss, id-rsassa-pkcs1-v1_5-with-sha3-256
       r"|(?<![A-Za-z])(?:OAEP|[Oo]aep)(?![a-z])|(?<=[a-z])O(?:AEP|aep)(?![a-z])|(?:sign|verify)_pss(?![a-z])|(?<![A-Za-z0-9])pss_salt|(?<![A-Za-z0-9])Pss(?=::)|(?<![A-Za-z])rsa(?:(?:es|ssa)(?![a-z])|(?=OAEP|PSS))|(?<=[a-z])[RP]S(?:256|384|512)(?![A-Za-z0-9])"
       # JSEncrypt, a browser library that does RSA only; PKCS in the settings of Windows' TLS
       r"|JSEncrypt|KeyExchangeAlgorithms[\\/]+PKCS(?![A-Za-z0-9])|(?-i:(?<![A-Za-z0-9])PKCS1(?=_?(?:PRIVATE|PUBLIC|Private|Public)_?(?:KEY|Key)))"          # PKCS1_PRIVATE_KEY_HEADER
       # the keys of node-forge's pki are RSA keys: forge.pki.privateKeyFromPem()
       r"|(?<![A-Za-z0-9_])pki\.(?:private|public)Key(?=From|To|Info))|(?<![A-Za-z0-9])(?:public|private)_(?:en|de)crypt(?![A-Za-z0-9])"
       # the names of pointycastle (Dart) and Bouncy Castle: Signer('SHA-256/PSS')
       r"|SHA-?(?:1|224|256|384|512)/PSS(?![A-Za-z0-9])"
       # MGF1, the mask of PSS and OAEP; PSS next to a word that says it is the padding, since it is also a share of memory; RSAwithSHA256, COSE's rs256, a TPM's rsapss
       r"|(?<![A-Za-z0-9])mgf1(?![0-9])|(?-i:(?<=padding\.)PSS(?![A-Za-z])|BCRYPT_(?:PAD_)?PSS|(?<=PARAM_)PSS|(?<=/)PSS(?=[\"'])|(?<=[=!]=\s[\"'])PSS(?=[\"'])|(?<![A-Za-z0-9])PSS_?SHA"
       r"|(?<![A-Za-z0-9])[RrPp]s(?:256|384|512)(?![0-9a-z])|(?<![A-Za-z0-9])rsap(?![A-Za-z0-9])|(?<![A-Za-z])rsa(?=pss|oaep|pkcs1|[NED](?![A-Za-z])|KEM)|(?<![A-Za-z0-9])RSA(?=with[A-Z])|(?:" + PSS_NAMES + r")(?=[^\n]*␛))"),
    _r("ECDH", "ECDH / X25519", CRITICAL, SHOR,
       ("Move to hybrid X25519 + ML-KEM-768 (ANSSI recommends hybridisation).",
        "Passer en hybride X25519 + ML-KEM-768 (recommandation ANSSI : hybridation)."),
       r"(?<![A-Za-z0-9À-ɏ])ECDHE?(?![A-Za-z0-9À-ɏ])|(?-i:(?<![A-Za-z0-9À-ɏ])(?:[ak]E?ECDHE?(?:PSK|[er])?|ECDHr)(?![A-Za-z0-9À-ɏ])|(?<=[a-z])ECDH(?![a-z])|Ecdhe?(?![a-z]))"             # aECDH, kEECDH, kECDHEPSK: OpenSSL cipher strings
       r"|(?<!mlkem768)(?<!sntrup761)(?<!0)X25519(?![-_]?ML[-_]?KEM|Kyber)|(?-i:ecdhe?(?=[A-Z])(?!Curve))"
       r"|(?<![A-Za-z0-9À-ɏ\\])(?<!&#)X448(?![0-9]|[0-9a-f]+(?![A-Za-z0-9])|MLKEM)|(?-i:(?<=[a-z])X448)|"                 # not the hexadecimal 0x4489 or "\x448f", nor &#x448;, a Russian letter
       r"curve[-_]?25519|Curve25519\.KeyAgreement|P(?:256|384|521)\.KeyAgreement|ec\.ECDH|KeyAgreement\.getInstance\(\"EC|createECDH|ECDiffieHellman|(?-i:[\"']XDH[\"'])"
       r"|(?-i:Curve(?:Name)?P(?:256|384|521))|(?<![A-Za-z0-9])ecp[-_]?(?:192|224|256|384|512|521)(?![0-9])"          # tls.CurveP256, azkeys.CurveNameP256; IPsec's ecp256
       # AECDH (OpenSSL), ECDHES (JOSE), CKM_ECDH1_DERIVE (PKCS #11), ECDHBasicAgreement (Bouncy Castle), Signal's X3DH, ECMQV, ECIES (encryption to an elliptic-curve key)
       r"|(?-i:(?<![A-Za-z0-9À-ɏ])(?:[AE]ECDH(?![A-Za-z])|X3DH(?![A-Za-z])|ECDHE?(?:PSK|ES|SS)(?![A-Za-z])|ECDH(?=1_|[CU]?[A-Z][a-z])|ECMQV(?![a-z])|XDH(?=U?[A-Z][a-z]))"
       r"|(?<=[a-z])ECIES|(?<![A-Z])Ecies(?![a-z])|(?:Ethereum|(?<![A-Za-z0-9]))IES(?:Engine|Parameters|WithCipher)|KEY_ALGORITHM_XDH|SM2KeyExchange|(?<![A-Za-z])(?:ecies(?=[A-Z])|ECIES(?=With)|ecMQV))|(?<![A-Za-z0-9])ecies(?![a-z])"
       # NaCl and libsodium do not name the curve: crypto_box, crypto_kx and PyNaCl's nacl.public are X25519, crypto_sign and nacl.signing (below) are Ed25519
       r"|(?<![A-Za-z0-9])crypto_(?:box|kx|scalarmult)(?![a-z])|(?-i:(?<![A-Za-z0-9])nacl\.(?:box|public)(?![a-z]))|curve[-_]?448|ristretto255"
       # …Sodium.cryptoBoxSeal(), sodium.crypto.box.seal() in Dart, sodium.box.seal() in Swift; and libsignal's class Curve is Curve25519
       r"|(?-i:[Ss]odium\.(?:crypto\.?)?(?:[Bb]ox|[Kk]x|keyExchange|[Ss]calar[Mm]ult)(?![a-z])|(?<![A-Za-z0-9_])Curve\.(?:generateKeyPair|calculate(?:Agreement|Signature|Vrf)|verify(?:Signature|Vrf)|decode(?:Private)?Point))"
       # the key of a browser that receives notifications (Web Push); NaCl's sealed boxes (AES.GCM.SealedBox is symmetric: see SYMMETRIC_BOX); the points of Curve25519
       r"|(?<![A-Za-z0-9])p256_?dh(?![a-z])|(?-i:(?<!GCM\.)(?<!Poly\.)(?<![A-Za-z])(?:[Ss]ealed[-_]?[Bb]ox|SEALED_?BOX)(?![a-z])|(?<![A-Za-z])(?:ge_|sc_)?scalarmult(?![a-z])|Scalar(?:Base)?Mult(?:Base)?(?![a-z]))"
       r"|(?:montgomery|edwards)_?point(?![a-z])|edwards_to_montgomery"
       # sodium_compat, the PHP version of libsodium, and the keys of WireGuard, always on Curve25519
       r"|(?-i:Sodium_Crypto(?:32)?::(?:box|kx)(?![a-z])|(?<=::)box_(?:seal|open|keypair|seed_keypair|publickey|secretkey|beforenm|afternm)|WG(?:PEER|DEVICE)_A_P(?:UBLIC|RIVATE)_KEY|(?i:p(?:ublic|rivate)_key)[^\n]{0,40}WG_KEY_LEN|wgtypes\.|(?<![A-Za-z0-9])(?:wg|Wg|WG)_?(?:[Pp]rivate|[Pp]ublic|PRIVATE|PUBLIC)_?(?:[Kk]ey|KEY)(?![a-z])|(?<![\w-])wg (?:gen|pub)key(?![a-z]))"
       r"|(?<![a-z])wireguard[-_.]?(?:(?:private|public)[-_]?key|(?:gen|pub)key)(?![a-z])|(?<![A-Za-z0-9])cv25519(?![0-9])"          # GnuPG's name of the curve
       # the curves that a TLS server offers. Not a list that opens there, whose values are on the next lines, nor the name of a hybrid: ecdhCurve: 'X25519MLKEM768'
       r"|(?:(?<![a-z])ecdhcurve|(?-i:ECDHCurve)|curve_?preferences?|tls\.curveids?|(?<![a-z])(?:ssl|tls)_(?:[a-z0-9]{1,8}_){0,3}curves|curves_list)(?![a-z])" + ELSEWHERE),
    _r("DH", "Diffie-Hellman", CRITICAL, SHOR,
       ("Replace with ML-KEM-768 in hybrid mode.", "Remplacer par ML-KEM-768 en mode hybride."),
       r"(?<![A-Za-z0-9])Diffie.?Hell?man|(?-i:(?<=[a-z])DiffieHellman|(?<=[A-Z])DIFFIEHELLMAN|(?<![A-Za-z0-9À-ɏ])(?!(?<=[\"'])(?:DHE|EDH)[\"'])(?:[ak]?(?:DHE|EDH)|[ak]DH[dr]?)(?![A-Za-z0-9À-ɏ])|(?<![A-Za-z0-9À-ɏ])A?DH[-_](?:anon|RSA|DSS|AES|DES)|(?<![A-Za-z0-9À-ɏ])DH(?:Gen)?(?:Parameter|Public|Private))"
       r"|(?<![A-Za-z0-9À-ɏ])(?:dhe|edh)[-_](?:rsa|dss)|(?<![A-Za-z0-9])DHKEM|(?<![A-Za-z0-9])ffdhe(?:2048|3072|4096|6144|8192)(?![0-9])|createDiffieHellman|KeyAgreement\.getInstance\(\"DH"
       r"|(?<![A-Za-z0-9À-ɏ])dh(?:[-_]?param|xparam|\.(?:generate_parameters|generateKeys|computeSecret|getPublicKey|getPrime))|generateKeyPair(?:Sync)?\(\s*[\"']dh[\"']"
       r"|(?-i:PKey::DH\b)|generate_(?:key|parameters)\(\s*[\"']DH[\"']"   # Ruby: OpenSSL::PKey::DH.new, OpenSSL::PKey.generate_parameters("DH")
       # the groups of IPsec (modp2048) and the names of certificates
       r"|(?<![A-Za-z0-9])modp[-_]?\d{1,4}(?![0-9])|(?-i:(?<![A-Za-z])dh(?=KeyAgreement|publicnumber|SinglePass))"
       # DH in capitals, alone or in a name (DH *dh, DH_new, EVP_PKEY_DH, SSL_OP_SINGLE_DH_USE). "DH" in quotes can be the code of a region: only where Java
       # takes the name of an algorithm. TPMI_DH_: the TPM's data handles
       r"|(?-i:(?<![A-Za-z0-9À-ɏ\"'`])(?<!TPMI_)DHX?(?![A-Za-z0-9À-ɏ\"'`])|(?<![A-Za-z0-9À-ɏ])DH(?=(?:768|1024|1536|2048|3072|4096|8192)(?![0-9]))|(?<=[a-z]{3})DH(?![A-Za-z0-9+/=_-])|(?<=[Kk]ex)DH(?![a-z])|(?<=getInstance\()\"DH\"|(?<=[\"'])DH_(?=[a-z])|(?<![A-Za-z0-9])FFDHE?(?![A-Za-z0-9])"
       r"|(?<![A-Za-z0-9À-ɏ])DH(?=(?:MQV|U)?(?:Key|Param|Public|Private|Basic|Group|Agreement|Gen|Exchange|Standard|Unified|Validation|Secret|Error|Functions?|State)(?![a-z])|Param|Gen|Compute)"
       r"|(?<![A-Z])Dh(?=(?:Key|Param|Pub|Priv|Group|Bits|Prime|Secret|Generat|Exchange|Spki|Agree|Ietf))|(?<=wc_)Dh(?=[A-Z_])|(?<![A-Za-z0-9])Dh(?=::)|(?<=::)Dh(?![a-z])"
       # dh in lower case only inside a longer name (SSL_CTX_set_tmp_dh, dh_params): alone it is a directory handle or a height
       r"|(?<=_)dh[me]?(?![A-Za-z0-9])|(?<![A-Za-z0-9_])dh_(?=param|group|key|gen|comp|pub|priv|secret|shared|prime|nid|bits|check|agree|set_(?:key|pg)|get_group|(?:im|ex)port))|(?<=_)DHM(?=_)"
       # ElGamal, MQV, Cramer-Shoup and the keys agreed from a password (SRP, J-PAKE, SPAKE2): the same discrete logarithm
       r"|(?-i:El_?[Gg]amal|ELGAMAL|(?<=[_.:])elgamal|elgamal(?=[_.:(A-Z])|(?<![A-Za-z0-9])MQV(?=[A-Z][a-z]|[_<])|(?<=[_:])MQV(?![A-Za-z])|(?<![A-Za-z0-9])(?:EC)?F?HMQV(?![a-z])|CramerShoup"
       r"|(?<![A-Za-z0-9])DL_(?:Group|Keys|PrivateKey|PublicKey)(?![a-z])|(?<![A-Za-z0-9])(?:EC)?J-?PAKE|SPAKE2(?![a-z])|(?<![A-Za-z])SPAKE(?![A-Za-z])|(?<![A-Za-z])spake(?=[_2\"'])|(?<=pa_)spake|Spake(?=[MN][A-Z])|mqvSinglePass"
       r"|TLS(?:AUTH)?[-_]SRP(?![A-Za-z0-9])|(?<![A-Za-z0-9])SRP[-_](?:SHA|RSA|DSS|6a?)(?![A-Za-z0-9])|(?<![A-Za-z0-9])[ak]SRP(?![A-Za-z0-9])|(?:KeyExchange|Authentication)\.SRP|(?:USER|DEVICE|PASSWORD|AUTH_WITH)_SRP(?![A-Za-z0-9])|(?:[Ww]ith|[Pp]assword|[Uu]ser|[Dd]evice)Srp(?![a-z])|(?<![A-Za-z0-9])SRP6a?(?=[A-Z][a-z])|(?<![A-Za-z0-9])SRP_[AB](?![A-Za-z0-9])|(?<![A-Za-z0-9])srp_(?=user|pass|client|server|verif|init|helper|error|device|util|salt|group|proof|session|auth|key|v(?:base|file)|unknown|cb(?![a-z])|ctx|method)"
       # SrpClient, newSRPClient, srpInitResponse, user_id_for_srp (SRP_POLICY is Windows', srpms are packages, Srp a month in Croatian)
       r"|(?<![A-Za-z0-9])(?:S(?:rp|RP6?)|srp)(?=[A-Z][a-z]{2})|(?<![A-Za-z0-9])srp(?=[NG](?![a-z])|_[abAB](?![A-Za-z0-9_]))|(?<=[a-z])Srp(?=Auth)|(?<=[a-z]{2})S(?:rp|RP)(?=[A-Z][a-z]{2}|[AB](?![A-Za-z])|(?![A-Za-z0-9+/=]))|(?<=for_)srp(?![a-z])|(?<=(?:FOR|OUT)_)SRP(?![A-Z])|(?<=NO_)SRP(?=_AUTH)|(?<=SSL_)SRP_"
       # SRP in the interface of OpenSSL and in the options of a build: SRP_VBASE_new, SSL_CTRL_SET_TLS_EXT_SRP_USERNAME_CB, HAVE_SRP, OPENSSL_NO_SRP. Not USE_SRP: Unity's Scriptable Render Pipeline
       r"|(?<![A-Za-z0-9])SRP_(?=VBASE|user_pwd|NO_ERROR|USER(?:NAME|INFO)?(?![A-Za-z])|gN|Calc|Verify|create_verifier|get_default)|(?:(?<=HAVE_)|(?<=SSL_NO_))SRP(?![A-Za-z0-9])"
       # ElGamal in OpenPGP, dhpkey, dh2048_p, a server's minDHSize, SSH's KeyExchangeDhReply, and `dh` in a file that speaks of Diffie-Hellman
       r"|(?<=PUB_)ELG(?![A-Za-z])|(?<=(?:pub|sec)\.)elg(?![a-z])|(?<![A-Za-z0-9])dh(?:pkey|file|gex|pubkey|privkey)(?![a-z])|(?<![A-Za-z0-9])dh(?:768|1024|1536|2048|3072|4096|8192)(?![0-9])"
       r"|(?<![A-Z0-9])DHEPSK|KEX_?DH(?![A-Za-z])|(?<=PARAM_)FFC_|(?<=[a-z])DH(?=Size|Key|Param|Group|Prime|Exchange|Public|Private|Secret)|(?<=[a-z]{2})Dh(?=[A-Z][a-z]{2})|(?:" + DH_NAMES + r")(?=[^\n]*␝))"
       # the groups of RFC 2409 and 3526 in OpenSSL
       r"|rfc(?:2409|3526)_(?:prime|group)|(?<![A-Za-z])ec-?j-?pake"),
    # --- Asymmetric: signatures -> ML-DSA (FIPS 204) / SLH-DSA (FIPS 205)
    _r("ECDSA", "ECDSA / EdDSA", CRITICAL, SHOR,
       ("ML-DSA-65 (FIPS 204), or SLH-DSA (FIPS 205) for long-term signatures.",
        "ML-DSA-65 (FIPS 204), ou SLH-DSA (FIPS 205) pour la signature longue durée."),
       r"(?<![A-Za-z0-9À-ɏ])(?:p(?:256|384|521))?ECDSA(?![A-Za-z0-9À-ɏ])|(?-i:Ecdsa(?![a-z])|ECDSA(?![a-z])|ECDSAwith|(?<![A-Za-z0-9])ECDsa(?=[A-Z])|(?<=[a-z])ECDsa(?![a-z]))|(?<![A-Za-z0-9])ecdsa(?=p?(?:256|384|521)(?![0-9]))|withECDSA|(?-i:(?<=\d)[Ww]ithEC(?![A-Za-z]))|(?<![A-Za-z0-9À-ɏ])ed(?:25519|448)|(?-i:(?:(?<=[a-z])|(?<=[A-Z]{3}))E[Dd](?:25519|448))|(?<![A-Za-z0-9À-ɏ])EdDSA(?![A-Za-z0-9À-ɏ])|(?-i:E[Dd]DSA(?![a-z])|(?<![A-Za-z])eddsa(?=[A-Z]))|ec_paramgen_curve"
       r"|(?-i:(?<![A-Za-z0-9À-ɏ])ES(?:256K?|384|512)(?![A-Za-z0-9À-ɏ])|[\"']es(?:256k?|384|512)[\"']|[Ee]llipticCurve|elliptic[-_]curve|ELLIPTIC_CURVE|(?<![A-Za-z0-9À-ɏ])(?:ecc|elliptic)\.(?=[A-Z][a-z]))|nist(?:[pkbt]\d{3}(?!\d)|p(?=[\"'{$]|$))"        # "ES256", COSEAlgorithm::ES256, f"nistp{size}"
       r"|sec(?:p_?\d|t[1245])\d\d[kr]\d(?!MLKEM)|(?-i:SECP|[Ss]ec[Pp])\d{3}(?![0-9kr])|prime(?:192|239|256)v\d|brainpoolp\d{3}[rt]1|(?-i:\bEVP_EC_gen\b|(?<![A-Za-z0-9])EVP_PKEY_EC(?![A-Za-z0-9]))|getInstance\(\"EC\"\)|elliptic\.P(?:224|256|384|521)\b|generateKeyPair(?:Sync)?\(\s*[\"']ec[\"']"
       # the curves of FIPS 186 as web keys and Web Cryptography name them ("crv": "P-256"), RustCrypto's crates (p256::SecretKey), and the key type "EC" or "OKP"
       # (not in the name of a hybrid: MLKEM768-P256)
       r"|(?-i:(?<![A-Za-z0-9])(?<!KEM768[-_])(?<!KEM1024[-_])P-?(?:192|224|256K?|384|521)(?![A-Za-z0-9])(?![-_]?(?:ML[-_]?KEM|Kyber))|(?<![A-Za-z0-9_])(?:p(?:192|224)|k256)::|(?<![A-Za-z0-9/\"'-])(?<![A-Za-z0-9]_)_?p(?:256|384|521)(?![A-Za-z0-9-])(?!_?(?:ml|ky)))|(?<!class=)(?<!className=)[\"']p-?(?:256k?|384|521)[\"']"
       r"|(?-i:(?<![A-Za-z])kty(?![a-z])[^\n]{0,30}(?:\"(?:EC|OKP)\"|'(?:EC|OKP)')|KTY_(?:EC|OKP)(?![A-Za-z0-9])|(?:[Kk]ey_?[Tt]ype|KEY_?TYPE)(?:(?:\.|::|_)?EC(?:-?HSM)?(?![A-Za-z0-9])|[\"'\])]{0,2}\s*(?:[!=]==?|[:=]|=>|,)\s*(?:\"(?:EC|ec)\"|'(?:EC|ec)')))"
       r"|(?-i:OPENSSL_KEYTYPE_EC\b|EllipticCurve(?:Private|Public)Key|EllipticCurveSignatureAlgorithm)"   # PHP openssl_pkey_new, pyca types
       r"|(?-i:PKey::EC\b|(?<![A-Za-z0-9:\\])EC::(?:create|load|convertPoint))|(?:generate_key|_keygen|_new_from_name)\([^)]*[\"']EC[\"']"   # Ruby OpenSSL::PKey::EC / generate_key("EC"), OpenSSL 3 EVP_PKEY_Q_keygen(…, "EC", …)
       r"|(?-i:(?<![A-Za-z0-9À-ɏ])(?:[Xx]9)?EC(?:KeyPairGenerator|KeyGenerationParameters|(?:Named)?DomainParameters?(?:Spec)?|NamedCurveTable"
       r"|NamedCurve(?:Parameter)?Spec|ParameterSpec|(?:PK)?Parameters|(?:Private|Public)?KeyParameters|Point(?:Base)?|Curve(?:Type|Base)?|Key|Field(?:Fp|F2m)?|FieldElement(?:Base)?|DomainParametersImpl|AsymmetricKey|KeyGenerator(?:Parameters)?|(?:Digital|Adaptor)?Signature|Multiplier|Encryptor|Decryptor|Algorithm|KeyXmlFormat)(?![A-Za-z0-9])"   # Bouncy Castle, Java, .NET
       r"|(?<![A-Za-z0-9])EC(?:PK)?PARAMETERS|XEC(?:Key|Point|Private|Public)|(?<![A-Za-z])EdEC(?![a-z]))"
       r"|(?-i:EC(?:Private|Public)Key|(?<![A-Z])EC(?:Pair|(?:Private|Public)(?:Info)?)(?![a-z])|ECGenParameterSpec|ECKeyPair|(?<![A-Za-z0-9])EC(?:Key|Signature)(?=[A-Z][a-z])|(?<![A-Za-z])ec(?:(?:Private|Public)Key|(?:Key|Signature|Algorithm|(?:Domain)?Parameters)(?![a-z])))"          # ecPublicKey: the name inside certificates
       r"|(?-i:BEGIN EC (?:PRIVATE KEY|PARAMETERS)|(?<=[\"'])EC (?:PRIVATE|PUBLIC) KEY(?=[\"'])|(?<![A-Za-z0-9])ec_(?:\w{1,8}_)?(?:public|private)(?=\.(?:pem|der|key|pub)(?![a-z]))|(?<=[a-z][-_])ec\.(?:pem|der|key|crt|cer)(?![a-z]))|(?-i:(?<![A-Za-z])ecdsa(?=[A-Z][a-z])(?!" + UI_WORD + r")|ECSECPrimeRandom|P(?:256|384|521)\.Signing|Curve25519\.Signing)"   # Apple
       r"|\bEC_SIGN_|(?<![A-Za-z0-9À-ɏ])ECC_(?:NIST|SECG)_|\bEC-HSM\b"
       r"|(?-i:SigningMethodES(?:256|384|512)\b|KEY_ALGORITHM_EC\b)"   # jwt-go, Android KeyProperties
       # the elliptic-curve interface of OpenSSL (EC_KEY, EC_GROUP, EC_POINT), of its Rust binding and of WebCrypto (EcKey, EcGroup, EcKeyGenParams). EC_KEY_NOT_FOUND is an error code
       r"|(?-i:(?<![A-Za-z0-9À-ɏ])(?:EC_(?:P?KEY|GROUP|POINTs?|PUBKEY|METHOD|GF2m|GFp|curve|builtin|get_builtin|EDWARDS|MONTGOMERY)(?![A-Za-z0-9])(?!_(?:NOT|EXIST|INVALID|MISSING|UNKNOWN|ERR|FAIL))"
       r"|ec_(?:keys?|jwk|point|curves?|pubkey|privkey|pkey|(?:public|private)_keys?|param(?:eter)?s)(?![A-Za-z0-9])|CK[AFK]_EC(?![A-Za-z0-9])|EC_(?:PUBLIC|PRIVATE|CURVES?|PARAMS?|PUB|PRIV)(?![A-Za-z])|(?:SEC1|JW[EKS])_EC_)|(?<=_)key_ec(?![A-Za-z0-9])|(?<![A-Z])EcJwk|(?<![A-Z])Ec(?:Key|Point|Curve|NamedCurve|Private|Public)(?![a-z])|(?<![A-Za-z0-9])EcGroup(?![a-z])"
       # the same of NSS and Botan (EC_NewKey, EC_Group), Libgcrypt's gcry_mpi_ec_mul_point, GnuTLS's GNUTLS_PK_ECC, Crypto++'s ECPPoint, and the format of points of ANSI X9.62
       r"|(?-i:(?<![A-Za-z0-9])EC_(?:[A-Z][a-z]+){0,3}(?:Key|Point|Params|Scalar|Group)(?![a-z])|(?<=_)PK_EC(?:C|KEY|DHX)?(?![A-Za-z0-9])|gcry_(?:ecc|mpi_ec)_|GCRY_KEM_(?:ECC|RAW_(?:BP|P\d))"
       r"|(?<![A-Za-z0-9])(?:ECPPoint|EC2N(?:Point)?(?![A-Za-z0-9]))|CryptoPP::ECP(?![A-Za-z])|(?:ANSI_?X9_?|ansi_x9|Encoding\.X9|(?<![A-Za-z0-9])X9\.)6[23](?![0-9]))"
       # ECC stands for elliptic curves next to a word of cryptography; alone it can be a memory's error-correcting code
       r"|(?<![A-Za-z0-9])(?:(?:ALG(?:O|ORITHM)?|KEY|KEY_TYPE|TYPE_IS|SRK)_ECC(?![A-Za-z0-9])|TPM\w{1,2}_ECC_|ECC_(?=FAMILY|CURVE|KEY|POINT|PARAMETER|NIST|SECG|GOST|PUB|PRIV|FULL)|wc_ecc|(?:srk|alg|key)_ecc(?![A-Za-z0-9])|mbedtls_ecp_"
       r"|ecc_(?=curve|p?key|point|pub|priv|sign|make_key|shared_secret|scalar|ecdh|ecdsa|gostdsa|ansi_x|verify_hash|(?:en|de)crypt|(?:im|ex)port)|ltc_ecc_|(?:(?:im|ex)port|get_pk)_ecc(?![A-Za-z0-9])|ECC(?=(?:FULL)?(?:KEY|PUBLIC|PRIVATE)|Key|Public|Private|Cert)|ecc(?=Key|Curve|Point|Detail|Public|Private|Cert|Auth)|PSA_WANT_ECC_)|(?<![A-Z])Ecc(?=Key|Curve|Point|Public|Private|Cert|Csr|Pem))|(?-i:[\"']ECC[\"'])"
       # Ed25519 behind NaCl's generic name, and the other signatures that rest on elliptic curves or discrete logarithms
       r"|(?-i:Sodium_Crypto(?:32)?::sign(?![a-z]))|(?<![A-Za-z0-9])(?<!ERR_)crypto_sign(?![a-z])|(?-i:[Ss]odium\.(?:crypto\.?)?[Ss]ign(?![a-z])"
       # …@noble/ed25519 and Dart's ed25519_edwards, imported under the name `ed`
       r"|(?<![A-Za-z0-9_.$])ed\.(?:(?:P(?:rivate|ublic)Key|KeyPair|newKeyFromSeed|generateKey|getPublicKey(?:Async)?)(?![a-z])|(?:sign|verify)(?:Async)?\())|(?-i:(?<![A-Za-z0-9])nacl\.sign(?:ing)?(?![a-z]))|(?<![/\w])edwards(?:25519|448)|(?-i:Schnorr|SCHNORR|(?<=[_.:])schnorr|schnorr(?=[_.:(A-Z]))|(?<![A-Za-z0-9])(?:bls12(?![0-9]|[-_][0-9])|bls12[-_]?3(?:77|81)|alt_?bn128(?![0-9])|bn254(?![0-9])|bn256(?=_?Groth|\.(?:G1|G2|GT|Pair)))"
       # the signatures of these curves: BlsPublicKey, blsSignature, bls_secret_key
       r"|(?-i:(?<![A-Za-z])(?:BLS|[Bb]ls)(?:(?:Public|Private|Secret)?Key(?:Pair)?|(?:Aggregate)?Sig(?:nature|ner)?|P[kK]s?|S[kK]|K[pP])(?![a-z])|(?<![A-Za-z])Bls(?=[A-Z][a-z])|(?<![A-Za-z0-9])bls_(?:(?:pub(?:lic)?|priv(?:ate)?|secret)_?key|sig(?:n(?:ature)?)?|verify|aggregate)(?![a-z]))"
       # the binary curves of ANSI X9.62, as certificates name them, and the Chinese signature with its hash
       r"|(?<![A-Za-z0-9])c2(?:pnb|tnb|onb)\d{3}[vwr]\d|(?-i:SM2[-_](?:SM3|with)|sm2(?=\.(?:do[A-Z]|generate|sign|verify|encrypt|decrypt))|(?<![A-Za-z])eccrypto(?![a-z])|sm2sig|curveSM2(?!MLKEM)|NID_sm2|(?<=[a-z])ES(?:256K?|384|512)(?![A-Za-z0-9])|(?<![A-Za-z])eccsi_|(?<![A-Za-z])(?:ecc|ECC)-(?:nist|NIST|sec)(?![a-z]))"
       # "EC" in a file that speaks of elliptic curves (see CURVES below), the other names of X9.62 (Encoding.X962, X962Parameters) and Bouncy Castle's package
       r"|(?-i:(?:" + EC_NAMES + "|" + EC_ALONE + r")(?=[^\n]*␟)|X962(?![0-9])|(?<![0-9A-Za-z])x962(?![0-9A-Fa-f])|Math\.EC\.(?=[A-Z]))"
       # GOST R 34.10, the Russian signature, and its curves in TLS (GC256A); GOST alone is also a hash and a cipher
       r"|GOST[-_ ]?(?:R[-_ ]?)?34[-_.]?10|(?<![A-Za-z])gost(?:dsa|2001|2012_(?:256|512))|ECC-?GOST|(?<![A-Za-z0-9])gc(?:256[a-d]|512[a-c])(?![A-Za-z0-9])|(?-i:(?:PK|SIGN|VKO|Authentication|KeyExchange)[._]GOST(?![a-z])|(?<![A-Za-z0-9])[ak]GOST(?![A-Za-z])|gost(?=PublicKey|Signature)|(?:(?:im|ex)port|get_pk)_gost_|gost_(?:paramset|rs_value))"
       r"|(?-i:DSTU4145|BIP340|EC(?:G|KC)DSA|(?<![A-Za-z0-9])(?:ECDAA|ECNRA?(?![a-z])|ECVKO|ECCSI|SAKKE|BLS(?:Signer|Key|Private|Public))|Eccsi(?=[A-Z])|SM[29]_?(?:Engine|Signer|Key|Private|Public|Enc|Sig|DSA|PKE|P256)|(?<=_)SM2(?![A-Za-z0-9])|(?<![A-Za-z0-9])SM2_(?=DOMAIN|CURVE|DEFAULT)|[Ss]m2(?=(?:Public|Private)?Params)|(?<![A-Za-z0-9])sm2p256v1|(?<![A-Za-z0-9])Id::(?:EC|SM2)(?![A-Za-z0-9])|kSec(?:Attr)?KeyTypeEC)|(?-i:[\"']SM2[\"'])"
       # EC256 (lego), P256SigningKey, COSE's es256, KeyAlgoSKED25519 (a security key); the points of X9.62 (writeECPoint, to_encoded_point) and SEC 1
       r"|(?-i:(?<![A-Za-z0-9])EC(?:256|384)(?![0-9A-Za-z])|(?<=[a-z])EC(?:Point|Curve|Key|Domain|Group|Param|Signature|Jwk|JWK|JavaAlg)|(?<=[a-z])EC(?:Address|Mult|Type)(?![a-z])|(?<=Fips)EC(?![a-z])|(?<![A-Za-z0-9])EC(?:Encryption|Parameters)|(?<=[a-z])Ec(?:Algorithm|Signature|Curve|Parameters|Spki)s?(?![a-z])"
       # a length of key in ACME clients: ec-256
       r"|(?<![A-Za-z0-9-])ec-(?:256|384|521|\*)(?![A-Za-z0-9-])"
       # …Tom Wu's library for JavaScript, under the name of its module
       r"|(?<![A-Za-z0-9_$])ec\.(?:Curve|Point|FieldElement)Fp(?![a-z])"
       r"|(?<![A-Za-z0-9])P(?:256|384|521)(?=[A-Z][a-z])|(?<=[a-z])P(?:256|384|521)(?![0-9a-z])|(?<![A-Za-z0-9])p256(?=[Vv]erif)|(?<=alg_)p(?:256|384|521)(?![0-9a-z])|ellipticBits|(?<![A-Za-z0-9])[Ss]ecp(?=[A-Z][a-z])|(?<![A-Z])Eddsa(?![a-z])|(?<![A-Za-z0-9])[Ee]s(?:256[Kk]?|384|512)(?![0-9a-z])|SK(?:ED25519|ECDSA)"
       r"|(?:from|to)_sec1_|(?<=::)Sec1(?![0-9a-z])|(?:to|from)_encoded_point|(?<![A-Za-z])EncodedPoint(?![a-z])"
       r"|(?<=QSsl::)Ec(?![a-z])|(?<=AIDX_)ECC|(?<=[\"'])\.E[Cc](?=[\"'])|(?<=[\"'])\.ec(?=[\"'])|(?<=[\"'])EC PARAMETERS(?=[\"'])"
       # the parameter that names a curve; Bitcoin's keys of BIP 340; and the keys of a server that sends notifications (VAPID, RFC 8292), always on P-256
       r"|[Nn]amed_?[Cc]urve|NAMED_CURVE|[Xx]_?[Oo]nly_?[Pp]ub(?:lic)?_?[Kk]ey"
       r"|[Vv]apid(?=_?(?:[Kk]eys?|[Pp]ublic|[Pp]rivate|[Dd]etails|Service)(?![a-z]))|VAPID(?=_?(?:KEY|PUBLIC|PRIVATE|Key|Public|Private))|(?<=[a-z])Vapid(?![a-z])|(?<![A-Za-z\"',])vapid(?=\.(?:public|private)|\s*:\s*\{))"),
    _r("DSA", "DSA", CRITICAL, SHOR,
       ("ML-DSA-65 (FIPS 204).", "ML-DSA-65 (FIPS 204)."),
       r"withDSA|(?<![A-Za-z0-9À-ɏ])ssh-dss\b"
       # the word that follows tells the signature from the European Digital Services Act (dsa_statements, Dsa::Notice)
       r"|(?<!ML[-_])(?<!SLH[-_])(?<![A-Za-z0-9À-ɏ])DSA(?![A-Za-z0-9À-ɏ])(?![-_: ]{1,2}(?:statement|notice|report|moderat|classif|appeal|communit|complian|transparen|regulat|obligat|illegal|trusted|complain|trader|risk|audit"
       # …and from PostgreSQL's dynamic shared memory areas (dsa_pointer, dsa_allocate)
       r"|area|pointer|allocat|segment|attach|detach|pin\b|unpin))"
       r"|(?-i:(?<![A-Za-z0-9À-ɏ])DSA(?=[A-Z][a-z])|(?<=[a-z])DSA(?![a-z])|(?<![A-Za-z])dsa(?=(?:Key|Sign|Pub|Priv|Param|Verif|With|Encryption))|NSEC3DSA|(?<![A-Za-z0-9À-ɏ])DSAparam"      # DSAPublicKey, EVP_PKEY_DSA
       # InvalidDsaKey, wc_DsaSign; not MlDsaKey nor SlhDsaSignature, which are post-quantum
       r"|(?<![A-Z])(?<!Ml)(?<!ml)(?<!Slh)(?<!slh)Dsa(?=(?:Key|Sig|Pub|Priv|Param|Verif)|::(?:generate|from_|params))|(?<=wc_)Dsa(?=[A-Z]))"
       # DSS, the standard that defines DSA: only next to a word of cryptography ("PCI DSS" is a payment standard)
       r"|(?-i:(?:KEY_?TYPE|KHTYPE|HOSTKEY|SSH|PROV|CALG|SRP|DHE?|EDH|WITH|SIGN|[Aa]uth\w*)[-_.]DSS|[Aa]uth_dss|(?<![A-Za-z0-9À-ɏ])DSS[-_](?:SHA|DH|WITH|AES|SIGN|KEY|PUBLIC|PRIVATE)|[\"']DSS[\"']|(?<=[:\"'A-Z]\+)DSS(?![A-Za-z0-9À-ɏ])"
       # aDSS, SSHDSS, ssh_dss, decode_dss_signature (pyca), MalformedDssPublicKey; DSS alone in a file that speaks of RSA
       r"|(?<![A-Za-z0-9])[ak]DSS(?![A-Za-z0-9])|(?<=[Ww]ith)DSS(?![a-z])|(?:SSH|ssh)_?(?:DSS|dss)(?![A-Za-z0-9])|(?<=ALG_TYPE_)DSS|(?<=ALG_SID_)DSS|(?<![A-Za-z0-9])dss_sig|Dss(?=PublicKey|Signature|Sign|Param)|DETDSA|(?<![A-Za-z0-9])dss1(?![A-Za-z0-9])"
       r"|(?<=QSsl::)Dsa(?![a-z])|(?:" + DSS_NAMES + r")(?=[^\n]*␜))"),
    # --- Weak hashes / symmetric
    _r("MD5", "MD5", HIGH, CLASSIC, ("SHA-256 at least, SHA3-256 / SHA-384 advised.", "SHA-256 minimum, SHA3-256 / SHA-384 conseillés."),
       r"(?<![A-Za-z0-9À-ɏ])md5(?![0-9])|(?<=hmac|cram)md5(?![0-9])|(?-i:(?<=[a-z])MD5|(?<=[A-Z])MD5(?![0-9])|(?<=[a-z]{3})md5(?![A-Za-z0-9+/=])|(?<![A-Za-z0-9+/=])[a-z]?[abd-z]md5(?![A-Za-z0-9+/=])|(?<=[a-z0-9])Md5s?(?![a-z0-9])|X509_(?:issuer|subject)_name_hash_old|\bmd51(?:_array)?\()"
       r"|(?<![A-Za-z0-9])apr1(?![0-9a-z])|(?<=\\\d)md5(?![0-9a-z])"),        # HmacMD5, HMACMD5, createMd5(); sed "s/(host .*) trust/\1md5/"
    _r("SHA1", "SHA-1", HIGH, CLASSIC, ("SHA-256 at least, SHA-384 for a quantum margin.", "SHA-256 minimum, SHA-384 pour la marge quantique."),
       r"(?<![A-Za-z0-9À-ɏ])(?<!CIRCLE_)(?<!git[-_])(?<!commit[-_])(?<!extended[-_])(?<!tip[-_])(?<!reachable[-_])S?SHA-?1(?![0-9])|(?<=hmac)sha1(?![0-9])|(?<=prf)sha1(?![0-9])|(?<![a-z])mssha1(?![0-9])"           # CIRCLE_SHA1, commit_sha1, extended_sha1: a commit id; Git's allow-tip-sha1-in-want too
       r"|(?-i:(?<=[a-z])(?<![Gg]it)(?<!ommit)SHA1(?![0-9])|(?<=[A-Z5])SHA1(?![0-9])|(?<=wc_)(?:Init)?Sha(?![a-z0-9])|(?<=[a-z0-9])(?<![Gg]it)(?<!ommit)Sha1s?(?![a-z0-9])|(?<=[0-9])sha1(?=[A-Z][a-z]))"  # x509sha1Thumbprint, withSHA1, RSASHA1, createSha1()
       r"|(?-i:(?<![A-Za-z0-9À-ɏ])SHA_1(?![A-Za-z0-9À-ɏ])|(?<![A-Za-z0-9À-ɏ])SHA_(?:CTX|DIGEST_LENGTH|Init|Update|Final|CBLOCK)(?![A-Za-z0-9À-ɏ])|(?<=[Ww]ith)SHA-?1(?![0-9])|getInstance\(\s*\"SHA\"\s*[,)]"
       r"|(?<![A-Za-z0-9])CALG_SHA(?![A-Za-z0-9_])|SCHANNEL[\\/]+Hashes[\\/]+SHA(?![A-Za-z0-9])|GNUTLS_(?:DIG|MAC|SIGN_(?:RSA|DSA))_SHA(?![A-Za-z0-9_]))"                                         # OAEPWithSHA-1AndMGF1Padding; "SHA" is SHA-1 in Java, Windows and GnuTLS
       # a bare "SHA" means SHA-1 only at the end of a cipher-suite name (TLS_RSA_WITH_AES_128_CBC_SHA, DES-CBC3-SHA, RC4-SHA);
       # elsewhere (head_sha, GITHUB_SHA, NULL_SHA) it is a git commit id
       r"|(?<![A-Za-z0-9À-ɏ])(?:(?:CBC3?(?:[-_]40)?|RC4|SEED|3?DES(?:[-_]EDE)?|(?:AES|CAMELLIA|ARIA|RC4)[-_]?(?:40|56|128|256)|(?:WITH|ECDSA|ECNRA)_NULL|NULL_WITH|SRP)[-_]|NULL-)"
       r"SHA(?![A-Za-z0-9-]|_\d)"
       # the passwords of LDAP and of an htpasswd file: "{SHA}…", "{SSHA}…". Not "${SHA}", nor f"{SHA}", which insert a commit id
       r"|(?-i:(?<![$#%A-Za-z0-9/._ -])(?<!f[\"'])(?<!\$\")\{S?SHA\}|(?<![A-Za-z0-9])(?:ssha|SSHA)(?![A-Za-z0-9])|(?<=GIT_)SHA1(?=_(?:RAWSZ|HEXSZ|BLKSZ|FORMAT|BUILTIN|OPENSSL|MBEDTLS|WIN32|CNG|COMMON_?CRYPTO|COLLISIONDETECT|HTTPS|CERTIFICATE|GENERIC)(?![A-Za-z])))"),
    _r("DES", "DES / 3DES", HIGH, CLASSIC, ("AES-256-GCM.", "AES-256-GCM."),
       # "des" in lower case is a French, German and Catalan word and a common variable name: only capitals, a mode
       # (des-cbc, des_ede3) or a cipher call count, and not "LISTE DES TÂCHES"
       r"(?-i:(?<![A-Za-z0-9À-ɏ])(?<![A-ZÀ-Ý] )(?:3|Triple)?DES(?:40|X|2)?(?![A-Za-z0-9À-ɏ])(?! [A-ZÀ-Ý]{2})|(?<=[a-z])3?DES(?![A-Za-z0-9])|(?<=[a-z]{4})3des(?![A-Za-z0-9+/=]))"
       r"|(?-i:(?<![A-Za-z0-9À-ɏ])(?:3?DES(?:ede|3(?![0-9])|(?=[A-Z][a-z]))|T?Des(?=::)|Tdes(?:Ede|Eee)[23](?![A-Za-z0-9À-ɏ])|t?des(?=::))|TripleD(?:ES|es)|KEY_ALGORITHM_3DES\b|(?<![A-Za-z])DesEde|(?<=wc_)Des3?(?=_|[A-Z]))"
       r"|(?<![A-Za-z0-9À-ɏ])(?:3des|t(?:riple[-_]?)?des|des3|desede|des[-_](?:cbc|ecb|cfb|ofb|ctr|ede)3?)(?![A-Za-z0-9À-ɏ])|\bEVP_desx?_|(?<=mbedtls_)des3?_|(?<=\s)-des(?:3|-ede3)?\b"
       r"|(?<![A-Za-z0-9])des3?_(?:init|encrypt|decrypt|set_?key|setup|keysize|(?:check|fix)_(?:key_)?parity|cipher|crypt|c?block|encdec|round(?:s|_key)?|ks_struct|keys?_(?:sched(?:ule)?|from_\w+)|make_(?:key_)?sched|string_to_key|initiali[sz]ed)(?![a-z])"
       r"|(?-i:(?<![A-Za-z0-9_])(?:des[23]D?key|desDkey|D[23]des|deskey(?=\s*\())|(?<![A-Za-z0-9/])msdes[._](?=des)|(?<![A-Za-z0-9])MsDes(?=[A-Z]))"
       r"|(?<=mit_)des_|(?<=int_)des_|(?<![A-Za-z0-9])(?:av|do)_des(?![a-z])|crypt_des(?![a-z])|weak_des_key|(?-i:(?<=[a-z])DES(?=Key|Layer|Cipher|Encrypt|Decrypt|Engine)|(?<=KRB5)DES(?=_)|(?:en|de)cryptDes(?![a-z])"
       # the names of object identifiers, desCBC; and desKey in a file that names the cipher
       r"|(?<![A-Za-z0-9])des(?:EDE[23]?)?(?:ECB|CBC|OFB|CFB|MAC|CDMF|Cbc|Ecb)|(?<![A-Za-z0-9])des3(?=ECB|CBC|OFB|CFB|cbc)|(?:" + DES_NAMES + r")(?=[^\n]*␚))|(?<![A-Za-z0-9])forge\.des(?![A-Za-z])"
       r"|(?<![A-Za-z0-9_])des(?:\.|->)(?:set|encrypt|decrypt|create|new|key|iv|mode|padding|init|update|final|finish|block)"
       r"|(?:cipher|algo(?:rithm)?|crypt\w*)\W[^\n]{0,24}[\"']des[\"']"),
    _r("RC4", "RC4", HIGH, CLASSIC, ("AES-256-GCM or ChaCha20-Poly1305. RC4 has been forbidden in TLS since 2015 (RFC 7465) and in SSH since 2020 (RFC 8758).",
                                     "AES-256-GCM ou ChaCha20-Poly1305. RC4 est interdit dans TLS depuis 2015 (RFC 7465) et dans SSH depuis 2020 (RFC 8758)."),
       # rc4 is also a release candidate (the scanner masks version numbers), a return code after rc3 or the fourth arc of a drawing (NUMBERED), and
       # arc4random() has long stopped using RC4
       r"(?-i:(?<![A-Za-z0-9])(?<![\"'][A-Z]{2}-)(?<!^[A-Z]{2}-)(?:A?RC4|AVRC4|a?rc4)(?![0-9])(?!_?(?:RANDOM|random))|(?<=[a-z])A?RC4(?![0-9])(?!Random)|(?<=[a-z])RC4(?=(?:40|56|128|256)(?![0-9]))|CryptoPP::(?:Weak1?::)?MARC4|(?<=AND)RC4(?![0-9])|(?<=BIT)RC4(?![0-9])"
       r"|(?<![A-Z])(?:Rc4|Arc4)(?![0-9a-z])(?!Random)|(?<=[a-z])Arc[Ff]our)|(?<![a-z])arc-?four"),
    _r("MD4", "MD4", HIGH, CLASSIC, ("SHA-256 at least, SHA3-256 / SHA-384 advised. MD4 has been historic since 2011 (RFC 6150).",
                                     "SHA-256 minimum, SHA3-256 / SHA-384 conseillés. MD4 est déclaré historique depuis 2011 (RFC 6150)."),
       # not md4c, which reads Markdown, nor a column of a grid (xs12 sm6 md4), nor SIMD4
       r"(?-i:(?<![A-Za-z0-9])(?<![\"'][A-Z]{2}-)(?<!^[A-Z]{2}-)(?<!(?:xs|sm|lg)\d )(?<!(?:xs|sm|lg)\d\d )(?:MD4(?!C(?![a-zT]))|md4(?!c(?![a-z]))|MD-4)(?![0-9])|(?<=[a-z])MD4(?![0-9])|(?<=HMAC)MD4(?![0-9])"
       r"|(?<=hmac)md4(?![0-9])|(?<![A-Z])Md4(?![0-9a-z]))"),
    _r("BLOWFISH", "Blowfish", HIGH, CLASSIC, ("AES-256-GCM: Blowfish's 64-bit blocks leak data after about 32 GB under one key (Sweet32). bcrypt, which is built on it, is another matter.",
                                               "AES-256-GCM : les blocs de 64 bits de Blowfish laissent fuir des données après environ 32 Go sous une même clé (Sweet32). bcrypt, construit dessus, est un autre sujet."),
       # "blowfish" is also an emoji and, in password files, the old name of bcrypt (CRYPT_BLOWFISH): in lower case it counts next to a mode, in a call, or
       # beside a word of encryption
       r"blowfish(?:[-_/]?(?:cbc|ecb|cfb|ofb|ctr|gcm|compat)(?![a-z])|(?:128|192|256)(?![0-9]))|(?:cbc|ecb|cfb|ofb|ctr)[-_(]blowfish|(?-i:Blowfish(?!_?(?:init|expand0?)state|_stream2word|_(?:en|de)cipher|[Ss]ecret)|MCRYPT_BLOWFISH|(?<!CRYPT_)BLOWFISH(?!_NUM_ROUNDS))"
       r"|(?-i:(?<!crypt_)(?<!salt_)blowfish(?:_(?:set|init|start|setup|encrypt|decrypt|crypt|ctx|context|key|block|done|enc|dec|free|mode|state|alloc|self_test|test(?![a-z]))|\.(?:[Nn]ew|encrypt|decrypt|mode|[Bb]lock|Cipher|KeySize)|::|\(|(?=[A-Z])(?!Secret))|(?<=[a-z0-9]_)(?<!crypt_)(?<!salt_)blowfish(?![A-Za-z0-9_]))"
       r"|(?:cipher|algo|(?<![a-z])alg(?![a-z])|encrypt|decrypt|twofish|cast5|serpent|camellia|[\"'](?:3?des|aes|idea|rc4))[^\n]{0,60}[\"']blowfish[\"']|[\"']blowfish[\"'][^\n]{0,60}(?:cipher|encrypt|decrypt|twofish|cast5|serpent|camellia|[\"'](?:3?des|aes|idea|rc4))"
       # .name = "blowfish", in a file about ciphers (CIPHERS_HERE)
       r"|[\"']blowfish[\"'][^␞]*␞"
       # OpenSSL's short name: bf-cbc, EVP_bf_cbc, BF_set_key, openssl enc -bf
       r"|(?<![a-z0-9])bf[-_](?:cbc|ecb|cfb(?:64)?|ofb(?:64)?)(?![a-z0-9])|EVP_bf_|(?-i:(?<![A-Za-z0-9])(?:BF_(?:set_key|encrypt|decrypt|KEY|options|(?:cbc|ecb|cfb64|ofb64)_encrypt)|bf_(?:set_?key|encrypt|decrypt))(?![A-Za-z0-9]))"
       r"|openssl\s+(?:enc\s+)?-bf(?![a-z0-9])|(?-i:(?:" + BF_NAMES + r")(?=[^\n]*␙))"                 # bf_key, bf_enc in a file that names the cipher
       # Ruby's class, OpenPGP.js, and the proposals of an IPsec connection
       r"|Cipher::BF(?![A-Za-z0-9])|symmetric\.blowfish|(?<![a-z])(?:proposals?|ike|esp|ah|phase2(?:alg)?)\s*=[^\n]{0,80}(?<![a-z])blowfish(?![a-z])"),
    _r("AES128", "AES-128", MEDIUM, GROVER,
       ("AES-256 (about 128-bit security against Grover).", "AES-256 (sécurité ~128 bits face à Grover)."),
       r"(?<!kCCBlockSize)AES[-_]?128|AES[-_]?(?:XPN|GCM|CCM|CBC|CTR|XTS|SIV|OCB|CFB|OFB|ECB|CMAC|GMAC|KEY(?:_?(?:SIZE|LEN(?:GTH)?))?)[-_]?128(?![0-9])|AES\w{0,8}\.with128bits|(?-i:(?<![A-Za-z0-9À-ɏ])AES,\s?128(?![0-9]))|key_?size\s*=\s*128|AES/.*/.*128|algorithms\.AES\(os\.urandom\(16\)"
       r"|AES-(?:GCM|CBC|CTR|KW)[\"']?\s*,\s*length\s*:\s*128"
       # aesKeyLength: 128, .keyBits.aes = 128 (TPM); AES_set_encrypt_key(key, 128, …); JOSE's A128GCM, A128KW and A128CBC-HS256
       r"|(?<![A-Za-z0-9])aes\w{0,12}\s*[=:]\s*128(?![0-9])|AES_set_(?:en|de)crypt_key\([^,()]+,\s*128(?![0-9])|(?-i:(?:(?<![A-Za-z0-9])|(?<=Algorithm))A128(?:GCM(?:KW)?|KW(?:PAD)?|CTR|OCB|CBC(?:PAD|[-_]?HS256)?|_HS256)(?![A-Za-z0-9])|(?<![A-Za-z0-9])AES_?KEY_?(?:SIZE|LEN(?:GTH)?|BITS)(?:_?(?:IN_?)?BITS)?[ \t=:(]{1,4}128(?![0-9])"          # A128_HS256, #define AES_KEY_SIZE_BITS 128; kCCBlockSizeAES128 is the size of a block
       # Libgcrypt's GCRY_CIPHER_AES has a 128-bit key. MCRYPT_RIJNDAEL_128 speaks of the block, not of the key
       r"|GCRY_CIPHER_(?:AES|RIJNDAEL)(?![A-Za-z0-9_])|(?:GCRY|GNUTLS)_CIPHER_RIJNDAEL_?128(?![0-9]))"),
    # --- Already post-quantum (detected for the inventory)
    _r("PQC", "ML-KEM / ML-DSA / SLH-DSA", INFO, ("Quantum-resistant", "Résistant au quantique"),
       ("Nothing to do: check that the implementation is FIPS-compliant.", "RAS — vérifier la conformité FIPS de l'implémentation."),
       r"ML[-_]?KEM|ML[-_]?DSA|SLH[-_]?DSA|Kyber|Dilithium|SPHINCS|sntrup\d+"    # sntrup761x25519 (OpenSSH)
       # AWS-LC's PqdsaKeyPair, Rust's fips205::, and the words of FIPS 203
       r"|pqdsa|(?<![A-Za-z0-9])fips[-_]?20[345](?![0-9])|(?:en|de)capsulation_?keys?(?![a-z])"),
]

# Literal parts, in lower case: a rule can only match a text that contains one of them. Checking them first avoids trying
# ten patterns on every line (tests/test_rules_speed.py proves that no alternative of a pattern escapes its list). Short and
# few: each one is searched for in every file. The names that need their file (minBitsEC) are looked for apart, by the scanner: their mark stands for them here.
NEEDLES = {
    "RSA": ("rsa", "pkcs", "s256", "s384", "s512", "pss", "oaep", "iso9796d2", "x931", "naccache", "encrypt", "decrypt", "pki.p", "mgf1"),
    "ECDH": ("ecdh", "x25519", "x448", "curve", "keyagreement", "ecdiffie", "xdh", "x3dh", "ecmqv", "ecies", "iesengine", "iesparam", "ieswith", "sm2", "crypto_", "nacl.",
             "ristretto255", "ecp", "sodium.", "p256dh", "p256_dh", "sealedbox", "sealed_box", "sealed-box", "scalarmult", "scalarbasemult", "montgomery", "edwardspoint", "edwards_", "sodium_crypto", "::box_", "wgpeer_a", "wgdevice_a", "wg_key_len", "wireguard", "wgtypes.", "wg_p", "wgp", "wg gen", "wg pub", "cv25519"),
    "DH": ("dh", "diffie", "gamal", "mqv", "cramershoup", "srp", "pake", "dl_group", "dl_keys", "dl_private", "dl_public", "modp", "elg", "rfc2409", "rfc3526", "ffc_"),
    "ECDSA": ("ecdsa", "ed25519", "ed448", "eddsa", "ec_", "es256", "es384", "es512", "elliptic", "ecc", "nistp", "nistk", "nistb", "nistt", "secp", "sect1", "sect2", "sect4", "sect5", "prime", "brainpool",
              "getinstance", "generatekeypair", "_keygen", "generate_key", "_new_from_name", "keytype_ec", "pkey_ec", "pkey::ec", "eckey", "ecdomain", "ecnamed", "ecasym", "ecmult", "ecencr", "ecdecr", "ecsig", "ecdigital", "ecadaptor", "ecp", "ecg", "ecfield",
              "ecalgorithm", "begin ec", "ec pr", "ec pu", "ec-hsm", ".signing", "algorithm_ec", "ckk_ec", "keytypeec", "id::ec", "crypto_", "nacl.", "edwards", "schnorr", "bls", "gost", "dstu4145",
              "bip340", "x962", "math.ec.", "ecdaa", "ecnr", "ecvko", "sakke", "sodium.", "ed.private", "ed.public", "ed.keypair", "ed.newkey", "ed.generatekey", "ed.getpublickey", "ed.sign", "ed.verify", "bn128", "bn254", "bn256", "sm2", "sm9", "pk_ec", "gcry_", "ec2n", "x9.6", "ansix9", "ansi_x9", "encoding.x9", "gc256", "gc512", "kcdsa", "ec::create",
              "ec::load", "ec::convert", "p-192", "p-224", "p-256", "p-384", "p-521", "p192", "p224", "p256", "p384", "p521", "k256::", "'ec'", '"ec"', "'okp'", '"okp"', "kty_", "type.ec",
              "type::ec", "type_ec", "typeec", "key_ec", "ecjwk", "cka_ec", "ckf_ec", "withec", "c2pnb", "c2tnb", "c2onb",
              "curve", "ec256", "ec384", "ecpoint", "eccurve", "ecgroup", "ecparam", "ecjava", "ecencryption", "sked25519", "skecdsa", "ecaddress", "pointfp", "elementfp", "ectype", "ecspki", "fipsec", "edec", "-ec.", "_ec.", "ec-*", "ec-256", "ec-384", "ec-521",
              "sec1", "encoded_point", "encodedpoint", "qssl::ec", "aidx_ecc", '".ec', "'.ec", "ec par", "onlypub", "only_pub", "vapid", "crv", "okp", "sodium_crypto", CURVES_HERE),
    "DSA": ("dsa", "dss"),
    "MD5": ("md5", "name_hash_old", "apr1"),
    "SHA1": ("sha",),
    "DES": ("des",),
    "RC4": ("rc4", "arcfour", "arc-four"),
    "MD4": ("md4", "md-4"),
    "BLOWFISH": ("blowfish", "bf-", "bf_", "-bf", "::bf"),
    "AES128": ("128", "urandom(16", "gcry_cipher"),
    "PQC": ("kem", "dsa", "kyber", "dilithium", "sphincs", "sntrup", "fips", "capsulation"),
}
# Those that name no algorithm by themselves: never offered as a word to ignore (docs/scan-engine.js, wordFor)
VAGUE = ("encrypt", "decrypt", "curve", "crypto_", "nacl.", "sodium.", "ed.private", "ed.public", "ed.keypair", "ed.newkey", "ed.generatekey", "ed.getpublickey", "ed.sign", "ed.verify", "ec_", "prime", "getinstance", "generatekeypair", "generate_key", "_keygen", "_new_from_name", "keyagreement",
         ".signing", "algorithm_ec", "keytype_ec", "keytypeec", "pkey_ec", "pkey::ec", "begin ec", "ckk_ec", "id::ec", "128", "urandom(16", "name_hash_old", "ecp", "ecg", "pki.p", "pk_ec", "gcry_", "gcry_cipher", "ansix9",
         "ansi_x9", "encoding.x9", "math.ec.", "ec::create", "ec::load", "ec::convert", "'ec'", '"ec"', "'okp'", '"okp"', "kty_", "type.ec", "type::ec", "type_ec", "typeec", "key_ec", "cka_ec", "ckf_ec", "withec", "modp", "bf-", "bf_", "-bf", "::bf", "ec par", '".ec', "'.ec", "fips", "capsulation", CURVES_HERE)


def _least(words) -> tuple:
    """Without the words that hold another one: a text with "ecdsa" has "dsa" too."""
    return tuple(w for w in dict.fromkeys(words) if not any(o != w and o in w for o in words))


_PLAN = [(r.id, r.pattern.search, _least(NEEDLES[r.id])) for r in RULES]
EVERY_NEEDLE = _least([n for r in RULES for n in NEEDLES[r.id]])


def needles_in(text: str) -> tuple:
    """The literal parts a whole file holds, looked for once: most files hold none, and the lines of the others are
    searched for these only."""
    low = text.lower()
    return tuple(n for n in EVERY_NEEDLE if n in low)


# A minified file can hold a megabyte on one line. There a rule is only tried around its literal parts: the longest name it knows is far shorter than AROUND
LONG, AROUND = 5000, 300


def _near(text: str, low: str, search, needles) -> bool:
    """search() on a very long line, around the literal parts that it holds."""
    start, stop = 0, -1
    for a, b in places(low, needles):
        if a - AROUND > stop:
            if stop >= 0 and search(text, start, stop):
                return True
            start = max(0, a - AROUND)
        stop = max(stop, b + AROUND)
    return stop >= 0 and bool(search(text, start, stop))


def matching(text: str) -> list:
    """Ids of the rules that match a piece of code, in RULES order."""
    low, out = text.lower(), []
    for rule_id, search, needles in _PLAN:
        for n in needles:
            if n in low:
                if _near(text, low, search, needles) if len(text) > LONG and len(low) == len(text) else search(text):
                    out.append(rule_id)
                break
    return out


def may_match(text: str, needles=EVERY_NEEDLE) -> bool:
    """False when no rule can match: the line needs no further work. `needles`: those of its file."""
    low = text.lower()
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


# A URL or a route path in a string ("/admin/audit/md5-usage", "https://x.example/rsa/keys", "github.com/x448/float16") names a page, not a use
# of the algorithm. Paths to key and certificate files ("/etc/ssh/ssh_host_rsa_key", "certs/rsa.pem") stay readable.
ROUTE = re.compile(r"(?:https?://[^\s\"'`]*|(?:[A-Za-z0-9-]+\.)+(?:[a-z]{2,}/[\w.~/@+-]+|com|net|org|edu|gov)|(?:[A-Za-z0-9-]+\\{1,2}\.)+[a-z]{2,}\\{0,2}/\S*|/[\w.~%{}:*?()\[\]|-]+(?:/[\w.~%{}:*?()\[\]|-]*)+/?)")
KEY_FILE = re.compile(r"\.(?:pem|key|crt|cer|der|p12|pfx|jks|pub)\b|id_(?:rsa|dsa|ecdsa|ed25519)|host_\w+_key|_key\b|MachineKeys", re.IGNORECASE)

# The subject that gives their meaning to the names above (EC_NAMES to DSS_NAMES). "EC" is the name of elliptic-curve keys in Java, in web keys and in Bouncy
# Castle, and the code of Ecuador; `dh` holds the parameters of Diffie-Hellman, or a directory; DSS is the standard that defines DSA, a payment standard or a sound format; PSS a
# padding of RSA, or a share of memory. The rest of the file settles it: when it speaks of the subject, the scanner adds the mark at the end of the lines that hold the name,
# unless they are about a country.
CURVES = re.compile(r"(?<![A-Za-z0-9])(?:EdDSA|KeyPairGenerator|KeyFactory)(?![a-z0-9])|(?:(?<![A-Za-z0-9])(?:kty|[Jj]wk)|(?<![\"'])JWK)(?![a-z0-9])(?=[^\S\n]*\S)|[Ee][Cc][Dd][Ss][Aa]|(?<![a-z])ecdh|(?<![A-Z])ECDH|(?:ED|[Ee]d)25519"
                    r"|(?:SECP|[Ss]ec[Pp])\d{3}|[Pp]rime256|[Ee]lliptic(?!al)|(?<![A-Za-z0-9])ES(?:256K?|384|512)(?![A-Za-z0-9])|(?<![A-Za-z0-9])[Pp]-(?:256|384|521)(?![0-9])|(?<![A-Za-z])RSA(?:SSA|Private|Public|Key)|(?<![A-Za-z])EC(?:Key|Point|Private|Public|Curve|Domain|_(?:KEY|GROUP|POINT)S?(?![A-Za-z]|_(?:NOT|EXIST|INVALID|MISSING|UNKNOWN|ERR|FAIL)))"
                    r"|(?:\"RSA\"|'RSA')(?!, ?[\"']RSA)")
HELLMAN = re.compile(r"[Dd]iffie|DIFFIE|(?<![A-Za-z])(?:DHE|EDH|FFDHE|DHKEM)(?=[-_])|(?<![A-Za-z\"'])(?:DHE|EDH|FFDHE|DHKEM)(?![A-Za-z\"'])|(?<![A-Za-z0-9])DH(?:::|_?(?:[Pp]ublic|[Pp]rivate|[Pp]aram|PARAM|[Kk]ey|new|free))"
                     r"|(?<![A-Za-z])dh_?param|_tmp_dh|PKEY_DH|[Kk]ex_?D[Hh]|KEX_?DH|dhpublicnumber|DHNonce|(?<![A-Za-z0-9_\"'])DH,(?!\w|\s*BH)")
RSA_NAMED = re.compile(r"(?<![A-Za-z0-9\"'])RSA(?![a-z0-9])")
PADDING = re.compile(r"(?<![A-Za-z0-9\"'])RSA(?![a-z0-9])|(?<![A-Za-z])rsa(?=[_:.])|(?<=[a-z])R(?:SA|sa)(?![a-z])|(?i:rsassa|oaep|mgf1|salt_?len)")
DES_CIPHER = re.compile(r"(?<![a-z0-9])(?:3des|triple[-_ ]?des|desede|avdes|des[-_](?:ede3?[-_]?)?(?:ecb|cbc|ofb|cfb)|des_(?:init|setkey|cipher))", re.IGNORECASE)
# Another `ec` in the file: Scala's ExecutionContext, an error code, the exit code of a command
OTHER_EC = re.compile(r"ExecutionContext|(?i:err(?:or)?_?code|exit[-_ ]?(?:code|status)|return_?code|retcode)|(?<![A-Za-z])ec=\$|\berrno\b")
# …another fish: an emoji among its fellows, or bcrypt, which is built on the cipher
OTHER_FISH = re.compile("🐡|(?<![0-9A-Za-z])1[Ff]421(?![0-9A-Za-z])|(?i:octopus|tropical[ _]?fish)|(?<![Ll]i)[Bb][Cc]rypt|(?<!LI)BCRYPT|gensalt|[\"'$]2[aby][\"'$]")
COUNTRY = re.compile(r"countr(?:y|ies)|(?<![a-z])(?:nation|region|territor|locale)|ecuador", re.IGNORECASE)


@dataclass(frozen=True)
class Subject:
    name: re.Pattern                    # the names it explains
    about: re.Pattern                   # …in a file that says one of these words
    mark: str
    words: tuple                        # literal parts, one of which is in every such text, or in every such name: most files are set aside without trying a pattern on them
    family: str
    unless: re.Pattern | None = None    # …and none of these


_ABOUT_CURVES = ("dsa", "ecdh", "25519", "secp", "prime256", "elliptic", "p-256", "p-384", "p-521", "es256", "es384", "es512", "rsassa", "rsap", "rsakey", '"rsa"', "'rsa'",
                 "eckey", "ecp", "eccurve", "ecdomain", "ec_key", "ec_group", "ec_point", "kty", "jwk", "keypairgenerator", "keyfactory")
SUBJECTS = (Subject(re.compile(EC_NAMES), CURVES, CURVES_HERE, _ABOUT_CURVES, "asym"),
            Subject(re.compile(EC_ALONE), CURVES, CURVES_HERE, _ABOUT_CURVES, "asym", OTHER_EC),
            Subject(re.compile(DH_NAMES), HELLMAN, DH_HERE, ("diffie", "dhe", "edh", "dhkem", "dh_", "dhp", "dhk", "dhn", "dhf", "_dh", "kexdh", "dh,", "dh::"), "asym"),
            Subject(re.compile(DSS_NAMES), RSA_NAMED, DSS_HERE, ("dss",), "asym"),
            Subject(re.compile(PSS_NAMES), PADDING, PSS_HERE, ("pss",), "asym"),
            Subject(re.compile(DES_NAMES), DES_CIPHER, DES_HERE, ("3des", "tripledes", "triple-des", "triple_des", "triple des", "desede", "avdes", "des-e", "des-c", "des-o", "des_e", "des_c", "des_o", "des_i", "des_s"), "DES"),
            Subject(re.compile(BF_NAMES), re.compile("blowfish", re.IGNORECASE), BF_HERE, ("blowfish",), "BLOWFISH", OTHER_FISH))


def subjects(text: str) -> list:
    """What a file is about, among the subjects whose names it holds."""
    low, about, out = text.lower(), {}, []
    for s in SUBJECTS:
        if s.words not in about:
            about[s.words] = any(w in low for w in s.words) and bool(s.about.search(text))
        if about[s.words] and s.name.search(text) and not (s.unless and s.unless.search(text)):
            out.append(s)
    return out


def in_context(code: str, about: list) -> str:
    """The line, with the marks of the subjects that give their meaning to its names. Not when it names an algorithm by itself ("crv": "P-256"): one word is then enough to ignore it."""
    here = [s for s in about if s.name.search(code)]
    if not here or COUNTRY.search(code):
        return code
    said = {family(r) for r in matching(code)}
    return code + "".join(dict.fromkeys(s.mark for s in here if s.family not in said))


# In a file that calls CryptoKit's AES or ChaCha20, a sealed box holds a text encrypted with a secret key; elsewhere the name is NaCl's, and the key is on Curve25519
SYMMETRIC_BOX = re.compile(r"(?<![A-Za-z])(?:AES\.GCM|ChaChaPoly)(?![a-z])")
SEALED_BOX = re.compile(r"[Ss]ealedBox(?![a-z])")


# What only the rest of the file can tell: rc4 after rc3 is a number (return codes, release candidates, arcs of a drawing), and so is md4 after md3 (a grid);
# …and in a file about bcrypt, "blowfish" is bcrypt, BF_set_key as well
NUMBERED = re.compile(r"(?<![A-Za-z0-9])(a?rc|A?RC|Rc|Arc|md|MD|[a-z]{1,8}md)3(?![A-Za-z0-9])")
NOT_CIPHER = re.compile(r"\":?(?:i-)?(?i:blowfish):?\"|':?(?:i-)?[Bb]lowfish:?'|(?<![A-Za-z0-9])BF_[a-z]\w*")
# …and without them, in a file about ciphers, a quoted "blowfish" is the cipher: the scanner adds CIPHERS_HERE at the end of the line, the rule asks for it
FISH_NAME = re.compile(r"\"[Bb]lowfish\"|'[Bb]lowfish'")
CIPHERS = re.compile(r"cipher|encrypt|decrypt", re.IGNORECASE)
CIPHERS_HERE = "␞"
# EasyRSA is a tool that manages certificates: EasyRSAReqCity is a city. EasyRSAKeySize is about its keys
EASY_RSA = re.compile(r"easy[-_]?rsa(?![-_]?key)", re.IGNORECASE)
# …and so is debhelper, which builds Debian's packages: DH_VERBOSE=1
DEBHELPER = re.compile(r"(?<![A-Za-z0-9])DH_(?:VERBOSE|QUIET|COMPAT|OPTIONS|NO_ACT|ALWAYS_EXCLUDE|EXTRA_ADDONS|MISSING)(?![A-Za-z0-9])")
# …and DH among AH, BH and CH is a register of the processor, or the letter of a coefficient
REGISTERS = re.compile(r"(?<![a-z0-9])(?:bh(?![a-z0-9])[^\n]{1,24}?(?<![a-z0-9])ch(?![a-z0-9])[^\n]{1,24}?(?<![a-z0-9])dh(?![a-z0-9])|ch(?![a-z0-9])[^\n]{1,24}?(?<![a-z0-9])dh(?=[^a-z0-9\n][^\n]{0,24}?(?<![a-z0-9])bh(?![a-z0-9])))", re.IGNORECASE)
# The signature of a JAR, which a build leaves out of its package: exclude 'META-INF/*.RSA', 'META-INF/*.DSA'; and a country
# …the layout of a file of checksums, whatever their algorithm: ant.checksum(algorithm: 'SHA-256', format: 'MD5SUM'); and a letter in the names of Unicode, AVESTAN LETTER DHE
PACKAGING = re.compile(r"META-INF/services/[\w.$-]+|META-INF/[\w.*{},/-]*\.(?:RSA|DSA|EC)(?![A-Za-z0-9])|\bformat\s*[:=]\s*[\"']MD5SUM[\"']|\b(?:letter|syllable) (?:[a-z]+ )?DHE(?![a-z])", re.IGNORECASE)
# The name of a kind of key, written for people: { name: 'RSA Private Key', regex: … }. In the header of a key it is in capitals
KEY_TITLE = re.compile(r"([\"'`])(?:RSA|DSA|EC|ECC|ECDSA|Ed25519|DH|SSH|OpenSSH) (?:[Pp]rivate|[Pp]ublic|[Hh]ost) [Kk]eys?\1")
SOUTH_AFRICA = re.compile(r"(?<=south.africa)([^\n]{0,60}?)(?-i:(?<![A-Za-z0-9])RSA(?![A-Za-z0-9]))|(?-i:(?<![A-Za-z0-9])RSA(?![A-Za-z0-9]))(?=[^\n]{0,60}south.africa)", re.IGNORECASE)
# a version number: 2.5.0-rc4, v5rc4, Updates_2_5_0_rc4
RELEASE = re.compile(r"(?<![A-Za-z0-9])(?:v?\d+(?:[._]\d+)+|v\d+)[-._+ ]?rc[-._]?\d+(?![0-9])", re.IGNORECASE)
# What a list rules out is not used: HIGH:!aNULL:!MD5, NORMAL:-ARCFOUR-128, sshd's "Ciphers -arcfour*,3des-cbc" (the dash is for the whole list),
# jdk.tls.disabledAlgorithms=SSLv3, RC4; excludeCipherSuites("SSL_RSA_WITH_RC4_128_MD5"); Disable-TlsCipherSuite -Name …
# FORBIDDEN is the name of such a list: BLACKLISTED_CIPHERS, weak_hashes, unsupportedAlgorithms, cipherDenylist (allowWeakCiphers says the opposite)
FORBIDDEN = (r"(?i:(?<!allow)(?<!enable)(?<!allow[-_])(?<!enable[-_])(?:disabled?|exclud(?:ed?|ing)|black[-_]?list(?:ed)?|den(?:y|ied)|forbidden|banned|blocked|bad|weak|insecure|unsafe|unsupported|disallowed"
             r"|rejected|prohibited)[-_. ]?(?:(?:tls|ssl|ssh|hash(?:ing)?|sign(?:ing|ature)?|crypto(?:graphic)?|encryption|key|kex|mac|jwt)[-_. ]?){0,2}(?:algorithms|algos|algs|ciphers|(?:cipher[-_. ]?)?suites"
             r"|hashes|digests|macs|key[-_ ]?types|curves)|(?:ciphers?|suites?|algorithms?|algos?|hash(?:es)?)[-_]?(?:black|deny|block)[-_]?list(?:ed)?)")
RULED_OUT = re.compile(r"(?:^|(?<=[\s\"'`:,=]))!(?:[ake][A-Z]|[A-Z0-9])[A-Za-z0-9.+-]*(?=[\s\"'`:,;@]|$)|(?<=:)-[A-Z0-9][A-Za-z0-9.+-]*(?=[\s\"'`:,;]|$)"
                       r"|(?:Ciphers|MACs|KexAlgorithms|HostKeyAlgorithms|(?:Pubkey|Hostbased)Accepted\w+|CASignatureAlgorithms)[ =]+-[^\s\"']+"
                       r"|" + FORBIDDEN + r"[\"'\]>]*\s*(?:\[\]\s*)?(?:[=:,({]|(?<=\s)[\"']|\.(?:add|push|append|contains|includes|has)\w*\().*|[Dd]isable-TlsCipherSuite\s.*")
# …and such a list over several lines: BLACKLISTED_CIPHERS = listOf( then one name or a few on each line; or lines that end with a backslash
_ITEM = (r"(?:[ubL]?(?:\"[^\"\n]*\"|'[^'\n]*'|`[^`\n]*`)(?:_s|\.(?:into|to_string|to_owned)\(\))?|[\w.$][\w.$/+-]*(?:::?[\w.$/+-]+)*)(?:[ \t]*(?::|=>)[ \t]*(?:[Tt]rue|1|\{\}|struct\{\}\{\}|\(\)))?")
_REMARK = r"(?:(?://|#|/\*)[^\n]*)?"
_ITEMS = r"(?:\n[ \t]*(?:(?:-[ \t]+)?" + _ITEM + r"(?:[ \t]*,[ \t]*" + _ITEM + r")*[ \t]*,?[ \t]*)?" + _REMARK + r"(?=\n|$))+"
# …or that a comment announces: /* Black Listed Ciphers from RFC 7540 Appendix A */ static const char *names[] = {. Not "// None of the forbidden ciphers"
_ANNOUNCED = (r"(?i:(?:(?://|#|\*)[ \t]?(?![^\n]{0,120}\b(?:not|no|none|non|never|without|except|excluding|unless|other|avoids?|removed?|but)\b)[^\n]{0,80}(?:black[- ]?listed|forbidden|prohibited|banned)[ -](?:(?:tls|ssl|ssh|weak|cipher)[ -]){0,2}(?:ciphers|suites|algorithms)\b[^\n]{0,120}\n)"
              r"(?:[ \t]*(?:(?://|#|/?\*)[^\n]{0,200})?\n){0,6}[^\n;]{0,160}[\[({][ \t]*" + _REMARK + ")")
LISTED = re.compile("(" + FORBIDDEN + r"[^\n;]*[\[({:=][ \t]*" + _REMARK + "|" + _ANNOUNCED + ")" + _ITEMS + "|(" + FORBIDDEN + r"[^\n;]*\\)(?:\n[^\n]*\\)*\n[^\n]*")


# One of these words is in every such list. Looked for first: tried on every file, the pattern alone took a quarter of the time of a scan
LIST_WORDS = ("algorithms", "algos", "algs", "ciphers", "suites", "hashes", "digests", "macs", "keytypes", "key_types", "key-types", "key types", "curves", "blacklist", "black-list", "black_list", "denylist", "deny-list", "deny_list", "blocklist", "block-list", "block_list")


def allowed(line: str) -> str:
    """Without the version numbers, the tools and the country named like an algorithm, the signature of a JAR, the names of keys written for people and what a list of ciphers rules out."""
    return RULED_OUT.sub("_", RELEASE.sub("_", SOUTH_AFRICA.sub("_", KEY_TITLE.sub("_", PACKAGING.sub("_", REGISTERS.sub("_", DEBHELPER.sub("_", EASY_RSA.sub("_", line))))))))


def without_lists(text: str) -> str:
    """The same lines, those of a list of forbidden algorithms emptied; the first one, which names the list, is for allowed(). And a list of the functions of a language without the hashes."""
    low = text.lower()
    if any(w in low for w in LIST_WORDS) and len(text) <= DENSE * (text.count("\n") + 1):          # minified, it holds no list over several lines
        text = LISTED.sub(lambda m: (head := m.group(1) or m.group(2)) + "\n" * m.group(0).count("\n", len(head)), text)
    return without_functions(text) if "md5" in low or "sha" in low else text


DENSE = 300
FUNCTION_WORDS = ("ltrim", "lcase", "lpad", "sqrt", "median")          # one of them is in every list of functions
# The functions of SQL, of a template or of an editor that colours them, in a list: "MAX", "MD5", "MEDIAN"; md5|mid|min. Their names are sorted, more or less, and md5 falls among the same ones everywhere
_FUNCTION = (r"(?:abs|ascii|avg|ceil(?:ing)?|coalesce|concat(?:_ws)?|cos|degrees|extractvalue|floor|greatest|ifnull|initcap|instr|last_?day|lcase|least|ln|locate|log(?:10|2)|lower|lpad|ltrim|make_?(?:date|time|set)|max|mean|median"
             r"|microsecond|mid|min(?:ute)?|mod|monthname|nullif|octet_length|pi|power|radians|rand|reverse|rpad|rtrim|sec_to_time|session_user|sign|sin|sleep|sqrt|std(?:dev)?|substr(?:ing)?|sysdate|tan|translate|trunc(?:ate)?|ucase|unhex|upper|variance)")
_NEXT = r"[\"'`]?(?:[ \t]*[,|][ \t]*\n?[ \t]*|[ \t]+)[\"'`]?"
_NEXT = _NEXT + "(?:sha[12]?" + _NEXT + ")*"
HASH_NAME = re.compile(r"(?<![\w.$])(?:md5|sha-?1?)(?![\w(])", re.IGNORECASE)
BEFORE = [re.compile(r"(?<![\w.$])" + (_FUNCTION + _NEXT) * n + "$", re.IGNORECASE) for n in (1, 2, 3)]
AFTER = [re.compile((_NEXT + _FUNCTION) * n + r"(?!\w)", re.IGNORECASE) for n in (1, 2, 3)]


def places(low: str, words) -> list:
    """Where each of these words is, and where it ends."""
    out = []
    for w in words:
        i = low.find(w)
        while i >= 0:
            out.append((i, i + len(w)))
            i = low.find(w, i + 1)
    return sorted(out)


def without_functions(text: str) -> str:
    """The same text without md5 nor sha1 among the functions of a language: three others next to them at least, since (length, md5, sha1) are columns."""
    low, out, last = text.lower(), [], 0
    if len(low) != len(text) or not any(w in low for w in FUNCTION_WORDS):
        return text
    for i, _ in places(low, ("md5", "sha")):
        m = HASH_NAME.match(text, i)
        if m and i >= last:
            around = sum(max((n for n, rx in enumerate(side, 1) if find(rx)), default=0) for side, find in ((BEFORE, lambda rx: rx.search(text, max(0, i - 150), i)), (AFTER, lambda rx: rx.match(text, m.end()))))
            if around > 2:
                out += [text[last:i], "_"]
                last = m.end()
    return "".join(out) + text[last:] if out else text


def numbered(text: str) -> list:
    """rc4, arc4, md4, when the file has the third of the series; and gmd5, cmd5 after gmd3, cmd3 (not md5 after md3, the third version of a design)."""
    return sorted({m.group(1) + n for m in NUMBERED.finditer(text) for n in ("45" if len(m.group(1)) > 2 and m.group(1).endswith("md") else "4")})


def route_like(text: str) -> bool:
    """True for a whole string that is a URL or a route path, not a key or certificate file."""
    return bool(ROUTE.fullmatch(text)) and not KEY_FILE.search(text)

