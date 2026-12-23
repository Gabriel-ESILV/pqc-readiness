"""Names of the standards and of the cloud services (bench/api_names/names3.json: web keys, IPsec, DNSSEC, certificates, XML security, Azure), and what the same
letters mean elsewhere. "P-256", the curve of nearly every web key, was unknown to every rule until then."""
import pytest

from pqc.pyast import python_hits
from pqc.rules import matching
from pqc.scanner import scan_file


@pytest.mark.parametrize("code, rule", [
    ('"crv": "P-256",', "ECDSA"), ("namedCurve: 'P-384',", "ECDSA"), ("crv: z.enum(['P-256', 'P-384', 'P-521']),", "ECDSA"), ('curve = "P-521"', "ECDSA"), ('case "P256":', "ECDSA"), ('return "NIST_P384";', "ECDSA"),
    ("CryptoNamedCurve::P256 => {", "ECDSA"), ("let k = p256::SecretKey::random(&mut rng);", "ECDSA"), ("k256::PublicKey::from_sec1_bytes(d)?", "ECDSA"), ("algorithms := []string{'p256'}", "ECDSA"),
    ('"kty": "EC",', "ECDSA"), ("kty: 'OKP';", "ECDSA"), ('if (key.kty === "EC") {', "ECDSA"), ("kty: z.literal('OKP', EXPECTED),", "ECDSA"), ("case JWK_KTY_EC:", "ECDSA"), ("if key_type == x509.KEY_TYPE.EC:", "ECDSA"),
    ("KeyType.EC.equals(k)", "ECDSA"), ('val keyType = "EC"', "ECDSA"), ("if (keyType !== 'ec') {", "ECDSA"), ("case azkeys.KeyTypeECHSM:", "ECDSA"), ("azkeys.SignatureAlgorithmES256K", "ECDSA"),
    ('curl_strequal(algo, "ecPublicKey")', "ECDSA"), ("DerElement.of(ecPrivateKey.getContents());", "ECDSA"), ("return opts.ecKey()", "ECDSA"), ("OID_SIG_EC_PUBLIC_KEY,", "ECDSA"), ("case CURLOPT_SSL_EC_CURVES:", "ECDSA"),
    ("{ CKA_EC_PARAMS, NULL_PTR, 0 },", "ECDSA"), ("options: ECKeyPairOptions<'pem'>", "ECDSA"), ("Err(EcJwkError::Bad)", "ECDSA"), ('"c2pnb163v1"', "ECDSA"), ("Literal('ecc-nist-p256')", "ECDSA"), ('{ "sm2sig_sm3", 0x0708 },', "ECDSA"),
    ('"ECDSAP256SHA256"', "ECDSA"), ("ecdsap256", "ECDSA"), ("ECCGOST", "ECDSA"), ("gost2012_256", "ECDSA"),
    ("esp_proposals = aes256-sha256-ecp384", "ECDH"), ("case ECP_256_BIT:", "ECDH"), ("CURVE_25519", "ECDH"), ("azkeys.CurveNameP256", "ECDH"),
    ("proposals = aes256-sha256-modp2048", "DH"), ("ike=3des-sha1-modp1024!", "DH"), ("dh::Modp2048::GENERATOR,", "DH"), ("case MODP_2048_BIT:", "DH"), ('"dhpublicnumber"', "DH"), ("dhKeyAgreement", "DH"),
    ('openssl_h.findOrThrow("DH_new");', "DH"), ("const secret = statelessDH(a, b);", "DH"), ("#define FILE_DH2048 1", "DH"), ("KeyExchange.SRP,", "DH"), ("AuthFlow: 'USER_SRP_AUTH',", "DH"), ("AuthParameters: { SRP_A: a },", "DH"),
    ('"encryption_algorithm": "OAEP-SHA1",', "RSA"), ("oaepHash,", "RSA"), ("Oaep::new::<Sha256>()", "RSA"), ("oaep_params_sha256", "RSA"), ('pubkey.verify_pss("SHA512", s, d)', "RSA"), ("Pss::new_with_salt::<Sha256>(n)", "RSA"),
    ('"id-rsassa-pkcs1-v1_5-with-sha3-256"', "RSA"), ('Some("rsassaPss")', "RSA"), ("NSEC3RSASHA1", "RSA"), ("RSAMD5", "RSA"), ("ALGO_ID_KEYTRANSPORT_RSA15", "RSA"), ("azkeys.SignatureAlgorithmPS512", "RSA"),
    ("dsaEncryption", "DSA"), ("NSEC3DSA", "DSA"), ("prfsha1", "SHA1"), ('"A128CBC"', "AES128"), ("azkeys.EncryptionAlgorithmA128GCM", "AES128"), ("A128CBCHS256::class", "AES128")])
def test_names_of_the_standards(code, rule):
    assert rule in matching(code), code


@pytest.mark.parametrize("code", [
    "['EC', 'Ecuador'],", '"EC": "Ecuador",', "country: 'EC',", "alpha2: 'EC',", "'Pacific/Galapagos' => 'EC',", "es_EC", "EC: 'Not found'", "x-P2560", "GP-256", "HP-384dn", "MP3-256", "<td class=\"p256\">", ".p-256 { padding: 1px }",
    "pss = proc.memory_full_info().pss", "SpinLockAcquire(&slot->pss_mutex);", "('AR-PSS', 'AR-PSS (Posadas)'),", "modp_b64_encode(d, s, n);", "int ecp5 = 5;", "MULTICAST_ECP 1", "ecPosition", "ecCount = 0", "recKey", "isM2MOnly", "git -C sm2 log",
    '"sm2"', "keyType: 'string'", "key_type = 'echo'", "type_echo(x)", "NSEC3_ITERATIONS_MAX", "DNS_TYPE_NSEC3PARAM", "gost94", "BACKUPS3_A128", "'&#x41e;&#x448;&#x438;&#x431;&#x43a;&#x430;'"])
def test_the_same_letters_with_another_meaning(code):
    assert matching(code) == [], code


@pytest.mark.parametrize("name", ["MLKEM768-P256", "MLKEM1024_P384", "P256MLKEM768", "curveSM2MLKEM768", "SecP384r1MLKEM1024", "X25519MLKEM768"])
def test_a_hybrid_is_post_quantum(name):
    assert matching(name) == ["PQC"], name


def test_addresses_of_xml_encryption_1_1(tmp_path):
    """The namespaces of 2009 have a year and no month."""
    lines = ['a = "http://www.w3.org/2009/xmlenc11#rsa-oaep"', 'b = "http://www.w3.org/2009/xmldsig11#dsa-sha256"', 'c = "http://www.w3.org/2009/xmlenc11#aes128-gcm"', 'd = "http://www.w3.org/2009/xmlenc11#"',
             'e = "http://www.w3.org/2009/blog/rsa-oaep"']
    assert sorted((l, r) for r, l, _ in python_hits("\n".join(lines) + "\n")) == [(1, "RSA"), (2, "DSA"), (3, "AES128")]
    (tmp_path / "a.js").write_text("\n".join("const " + x for x in lines) + "\n")
    assert sorted((f["line"], f["rule"]) for f in scan_file(str(tmp_path / "a.js"), str(tmp_path))) == [(1, "RSA"), (2, "DSA"), (3, "AES128")]
