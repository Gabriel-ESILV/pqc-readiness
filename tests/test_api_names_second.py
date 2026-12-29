"""Names learned from the second list of libraries (bench/api_names/names2.json: GnuTLS, Libgcrypt, NSS, Nettle, LibTomCrypt, Botan, Crypto++, phpseclib,
node-forge, PyNaCl, Tink), and what the same letters mean elsewhere."""
import pytest

from pqc.ignore import entry
from pqc.pyast import python_hits
from pqc.rules import matching


@pytest.mark.parametrize("code, rule", [
    ("gnutls_privkey_export_ecc_raw(key, &c, &x, &y, &k);", "ECDSA"), ("gnutls_pubkey_import_ecc_x962(k, &p, &e);", "ECDSA"), ("if (pk == GNUTLS_PK_ECC)", "ECDSA"),
    ("case GNUTLS_GROUP_GC256A:", "ECDSA"), ('{ "gostr34102012_256a", 0x0709 },', "ECDSA"), ("NID_id_GostR3410_2001", "ECDSA"), ("alg = GOST_3410_PublicKey", "ECDSA"), ("new ECGOST3410Signer()", "ECDSA"),
    ("gcry_mpi_ec_mul(w, u, p, ctx);", "ECDSA"), ("case GCRY_KEM_RAW_P256R1:", "ECDSA"), ("rv = EC_NewKeyFromSeed(p, &k, s, n);", "ECDSA"), ("SEC_OID_ANSIX962_EC_PUBLIC_KEY,", "ECDSA"),
    ("MBEDTLS_PK_ECKEY)))", "ECDSA"), ("encoding=serialization.Encoding.X962,", "ECDSA"), ("ecc_make_key(&prng, idx, 32, &key);", "ECDSA"), ("ltc_ecc_mulmod(k, g, r, m, 1);", "ECDSA"),
    ("ecc_scalar_random(&s, ctx, f);", "ECDSA"), ("nettle_get_secp_256r1()", "ECDSA"), ("std::unique_ptr<Botan::EC_Group> g;", "ECDSA"), ("ECKCDSA_PrivateKey k(rng, g);", "ECDSA"), ("SM2_PrivateKey k(rng, g);", "ECDSA"),
    ("CryptoPP::ECPPoint q;", "ECDSA"), ("EC2N ec(f, a, b);", "ECDSA"), ("EC::loadPrivateKey($pem)", "ECDSA"), ("'nistk283'", "ECDSA"), ("PROV_EC_ECNRA_SIG = 14,", "ECDSA"), ("nacl.signing.SigningKey(seed)", "ECDSA"),
    ('return "SM2_P256";', "ECDSA"), ("case GNUTLS_GROUP_FFDHE2048:", "DH"), ("GCRY_KEM_DHKEMP256R1", "DH"), ("dh_set_pg_groupsize(256, &key);", "DH"), ('Botan::DL_Group g("modp/ietf/2048");', "DH"), ("DL_PrivateKey_EC<ECP> k;", "DH"),
    ("ECHMQV256 domain(oid);", "DH"), ("CryptoPP::MQV mqv(p, g);", "DH"), ("SEC_OID_X942_DIFFIE_HELMAN_KEY", "DH"), ('"SRP-AES-256-CBC-SHA",', "SHA1"),
    ("TLS_SRP_SHA_WITH_AES_256_CBC_SHA(", "DH"), ('kSRP = "kSRP";', "DH"), ("CURL_TLSAUTH_SRP", "DH"), ("c->srp_password[0] = 0;", "DH"), ("TLS_ECJPAKE_WITH_AES_128_CCM_8", "DH"), ("SPAKE2_CTX_new(role)", "DH"),
    ("nacl.public.SealedBox(k)", "ECDH"), ("EciesPrivateKey k = p;", "ECDH"), ("RSASS<PKCS1v15, SHA256>::Signer s(k);", "RSA"), ("forge.pki.privateKeyFromPem(pem)", "RSA"), ("pki.publicKeyToPem(keys.publicKey)", "RSA"),
    ("CIPHEROPTION(CALG_SHA),", "SHA1"), ("gnutls_hash_fast(GNUTLS_DIG_SHA, d, n, o);", "SHA1"), ("des_set_key(&ctx, key);", "DES"), ("ossl_des_init,", "DES"), ("forge.des.startEncrypting(k, iv)", "DES"),
    ("gcry_cipher_open(&h, GCRY_CIPHER_AES, m, 0);", "AES128"), ("GNUTLS_MAC_AES_CMAC_128", "AES128"), ("GCRY_CIPHER_RIJNDAEL128", "AES128")])
def test_names_the_libraries_use(code, rule):
    assert rule in matching(code), code


@pytest.mark.parametrize("code", [
    "('MQV', 'MQV (Mostaganem, Mostaganem, DZ)'),", "kind: EC2NodeClass", "var HAS_SPECIES_SUPPORT = f('slice');", "chip->ecc_size = 512;", "ecc_test(mem);", "EC_KeyboardState s;", "EC_FLAGS_QUERY_PENDING",
    "dh_test a b", "dh_pool.pop_back();", "req.GoString()", "C.GoStringN(p, n)", "('PL-GTY', 'PL-GTY (Gostyn, Poland)'),", "self._psrp_user = u", "SRP: Single Responsibility", "using UnityEngine.Rendering.SRP;",
    "mcrypt_encrypt(MCRYPT_RIJNDAEL_128, $k, $d, MCRYPT_MODE_CBC, $iv);", "DIGEST_SHA: ${{ env.DIGEST_SHA }}", "opaque_data *p;", "tenant = azurerm_disk_encryption_set.des.identity", "des_keywords = []", "liste_des_initiales",
    "Vec::createKey()", "Codec::loadFrom(x)", "pki.example.com/ca", "pki.seccat", "GL_MAX_VIEWS_OVR 0x9631", "KeyExchange.PSK,", "MessageDigest.GOST89MAC", "GOST28147_89", "nacl.secret.SecretBox(k)", "nacl.encoding.HexEncoder",
    "DL_IteratePhdr(cb)", "GCRY_CIPHER_AES256", "DISPAKER_ID"])
def test_the_same_letters_with_another_meaning(code):
    assert matching(code) == [], code


def test_a_python_class_is_known_by_the_package_it_comes_from():
    """`from nacl.public import SealedBox`: the class does not say X25519, its package does."""
    src = ("from nacl.public import PrivateKey, SealedBox\nfrom nacl.secret import SecretBox\nfrom ecdsa import VerifyingKey as VK\nimport coincurve\nfrom rsa import newkeys\nfrom myapp.models import PrivateKey as Mine\n"
           "k = PrivateKey.generate()\nb = SealedBox(k)\ns = SecretBox(k)\nv = VK.from_pem(p)\nc = coincurve.PrivateKey()\nr = newkeys(2048)\nm = Mine.generate()\n")
    assert sorted({(line, rule) for rule, line, _ in python_hits(src)}) == [(7, "ECDH"), (8, "ECDH"), (10, "ECDSA"), (11, "ECDSA"), (12, "RSA")]
    # an import alone uses nothing, and a class of the same name defined here is not the package's
    assert python_hits("from nacl.public import SealedBox\nclass Box: pass\nb = Box(1)\n") == []


def test_the_projects_list_of_names_to_ignore_covers_the_package():
    hits = python_hits("from nacl.public import SealedBox\nb = SealedBox(k)\n", [entry("nacl.public")])
    assert {(r, l, by) for r, l, by in hits} == {("ECDH", 2, "nacl.public")}              # by its package and by its own name: the entry covers both
