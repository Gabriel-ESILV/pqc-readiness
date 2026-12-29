"""Names that no pattern knew, found by reading the lines close to cryptography of the 104 projects of rounds 1 to 4 (bench/real_code, "second look")."""
import json
import os
import shutil
import subprocess

import pytest

from pqc.rules import SUBJECTS, subjects
from pqc.scanner import scan_file

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NODE = shutil.which("node")

CASES = [
    # --- names that say their algorithm by themselves
    ("rsa.c", "\n".join([
        ".details.rsapss.hashAlg = TPM2_ALG_SHA256,", ".mgf = CKG_MGF1_SHA256,", "BCRYPT_PSS_PADDING_INFO info = { alg, len };", "p = locate(params, OSSL_SIGNATURE_PARAM_PSS_SALTLEN);",
        "else if (!strcmp(sigalg.padmode, \"pss\"))"]), [(1, "RSA"), (2, "RSA"), (3, "RSA"), (4, "RSA"), (5, "RSA")]),
    # …a share of memory elsewhere, and in the same file with a unit
    ("lint.ps1", '$rsa = New-Rsa\n[Suppress("PSUseOutput", Justification = "PSSA Rule")]\n', [(1, "RSA")]),
    ("smaps.c", "size_t PSS = smaps[i];\nlong pss_pid = 0;\n", []),
    ("smaps.ts", "const rsaKey = load();\nconst grouped = { rssKB, pssKB: number };\nconst pssSaltLength = getSaltLength(k);\n", [(1, "RSA"), (3, "RSA")]),
    ("rsa.kt", 'val oid = RSAwithSHA256Encryption\nval md = MGF1ParameterSpec.SHA256\nenum class Alg(val cose: Int) { rs256(-257), ps512(-39) }\nif (name == "PSS") {\n', [(1, "RSA"), (2, "RSA"), (3, "RSA"), (4, "RSA")]),
    ("rsa.py", "pad = padding.PSS(mgf=m, salt_length=padding.PSS.MAX_LENGTH)\nPSS_SHA256 = 1\n", [(1, "RSA"), (2, "RSA")]),
    ("mem.py", "PSS_SHA256 = 1\npss = read_smaps()\n", [(1, "RSA")]),
    ("curves.go", "\n".join([
        "cfg.CurvePreferences = append(cfg.CurvePreferences, id)", "CurvePreferences: []tls.CurveID{", "\ttls.X25519MLKEM768,", "\ttls.X25519,", "}", 'case "tls_curves":',
        "CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},", "func f(curves []string) {}", 'case "EC256":', "case ssh.KeyAlgoSKED25519:",
        "for _, c := range cfg.CurvePreferences {", "if cfg.CurvePreferences == nil {", "var known = map[string]tls.CurveID{", "cfg.CurvePreferences = curves", "for _, curveName := range t.Curves {"]),
     [(1, "ECDH"), (3, "PQC"), (4, "ECDH"), (6, "ECDH"), (7, "PQC"), (9, "ECDSA"), (10, "ECDSA"), (11, "ECDH"), (12, "ECDH"), (14, "ECDH"), (15, "ECDSA")]),
    # in a list written in YAML too, the values are on the next lines
    ("tls.yml", "curvePreferences:\n  - X25519MLKEM768\n  - CurveP521\n", [(2, "PQC"), (3, "ECDH")]),
    ("tls.ts", "const o = { ecdhCurve: 'X25519MLKEM768' };\nif (options.ecdhCurve != null) {\nconst minDHSize = 1024;\nconst { dsaEncoding = 'der' } = options;\n", [(1, "PQC"), (2, "ECDH"), (3, "DH")]),
    ("nginx.c", "#ifdef SSL_CTRL_GET_CURVES\nn = SSL_get1_curves(c, NULL);\n{ ngx_string(\"ssl_curves\"), NULL },\nSSL_CTX_set1_curves_list(ctx, list);\ndraw_curves(ctx);\n", [(1, "ECDH"), (2, "ECDH"), (3, "ECDH"), (4, "ECDH")]),
    ("push.rb", "keys.permit(:p256dh, :auth)\npublic_key: SiteSetting.vapid_public_key,\nvapid: { subject: s }\nwords = %w[vapid vapor]\n", [(1, "ECDH"), (2, "ECDSA"), (3, "ECDSA")]),
    ("push.js", "const { vapidPublicKey } = config;\nwebpush.setVapidDetails(subject, a, b);\nconst list = ['basic', 'vapid', 'hoba'];\n", [(1, "ECDSA"), (2, "ECDSA")]),
    (".env", "VAPID_PRIVATE_KEY=\nVAPIDIR=/var\n", [(1, "ECDSA")]),
    ("keys.rs", "\n".join([
        "let k = P256SigningKey::from(secret);", "let p = pk.to_encoded_point(false);", "let d = SecretDocument::from_sec1_der(bytes)?;", "keys.map(PrivateKeyDer::Sec1)", "let point = MontgomeryPoint(b);",
        "let pair = PqdsaKeyPair::from_seed(s);", "public_key_len: fips205::PK_LEN,", "kem::EncapsulationKey::new(alg, pk)", "let sec1 = p[1];"]),
     [(1, "ECDSA"), (2, "ECDSA"), (3, "ECDSA"), (4, "ECDSA"), (5, "ECDH"), (6, "PQC"), (7, "PQC"), (8, "PQC")]),
    ("keys.scala", "case class Path(internalKey: XonlyPublicKey)\nval k = XOnlyPubKey.fromBytes(b)\nval curve = P256Curve.verify(m, s, k)\n", [(1, "ECDSA"), (2, "ECDSA"), (3, "ECDSA")]),
    ("keys.java", "KeyPair p = KeyUtils.generateEddsaKeyPair(c);\nwriteECPoint(key.w, size);\nreturn getNamedCurveByName(c);\nString s = PSpecKey;\n", [(1, "ECDSA"), (2, "ECDSA"), (3, "ECDSA")]),
    ("sodium.php", "$q = self::ge_scalarmult_base($n);\nreturn Crypto::scalarmult($sk, $pk);\nreturn new SealedBoxKms($loader);\n$m = Matrix::scalarMultiply($a, 2);\nreturn ParagonIE_Sodium_Crypto32::box($m, $n, $k);\n"
                   "$pk = self::box_publickey($k);\nreturn ParagonIE_Sodium_Crypto::sign_detached($m, $k);\n$x = self::fe_mul($a, $b);\nreturn ParagonIE_Sodium_Crypto::secretbox($m);\n",
     [(1, "ECDH"), (2, "ECDH"), (3, "ECDH"), (5, "ECDH"), (6, "ECDH"), (7, "ECDSA")]),
    # WireGuard's preshared key is a secret, not a point of Curve25519: it even protects from a quantum computer
    ("wg.h", "uint8_t public_key[WG_KEY_LEN];\nr = sd_netlink_message_read(m, WGPEER_A_PUBLIC_KEY, x);\nint wireguard_port;\nuint8_t preshared_key[WG_KEY_LEN];\n", [(1, "ECDH"), (2, "ECDH")]),
    # CryptoKit's sealed box holds a text encrypted with a secret key
    ("box.swift", "let box = try AES.GCM.SealedBox(combined: data)\nlet sealedBox = try ChaChaPoly.seal(m, using: key)\nreturn sealedBox.combined\n", []),
    ("box.py", "from nacl.public import SealedBox\nunseal = SealedBox(private_key)\nkind = 'sealedbox'\n", [(2, "ECDH"), (3, "ECDH")]),
    ("dh.ts", 'const g = createGroup("modp14");\nif (group !== "modp5") {\n', [(1, "DH"), (2, "DH")]),
    ("dh.c", "static unsigned char dh2048_p[]={\np = BN_get_rfc3526_prime_2048(NULL);\ncase PGP_PUB_ELG_ENCRYPT:\ny = pk->pub.elg.y;\n|| kx_nid == NID_kx_dhe\n", [(1, "DH"), (2, "DH"), (3, "DH"), (4, "DH"), (5, "DH")]),
    ("spake.c", "krb5_error_code spake_prep(void);\ntype = KRB5_PADATA_SPAKE;\n/* thus spake */ x = 1;\nOSSL_PKEY_PARAM_FFC_P, p)\n_MSG_KEXDH_GEX_REPLY,\n", [(2, "DH"), (4, "DH"), (5, "DH")]),
    ("Kx.java", "enum KeyExchange {\n    DHr,\n    DHd,\n    ECDHr,\n    DHEPSK,\n    DH,\n    SRP,\n", [(2, "DH"), (3, "DH"), (4, "ECDH"), (5, "DH"), (6, "DH"), (7, "DH")]),
    ("srp.go", "client, err := newSRPClient()\nvar r srpInitResponse\nconst policy = SRP_POLICY_SCRIPT\nfiles := srpmFiles()\n", [(1, "DH"), (2, "DH")]),
    ("dss.c", "keybit = LIBSSH2_KNOWNHOST_KEY_SSHDSS;\n#define ALG_TYPE_DSS (1 << 9)\nWITNESS_RANK_DSS = 1,\n", [(1, "DSA"), (2, "DSA")]),
    ("dss.py", "r, s = decode_dss_signature(sig)\n", [(1, "DSA")]),
    # --- passwords of Apache and LDAP
    ("htpasswd.go", 'for _, magic := range []string{"$apr1$"} {\ncase strings.HasPrefix(secret, "{SHA}"):\nfmt.Sprintf("%s:{SHA}%s", user, sum)\n', [(1, "MD5"), (2, "SHA1"), (3, "SHA1")]),
    ("deploy.yml", 'run: git push origin "${SHA}:refs/heads/main"\nimage: app:${SHA}\npath: /repos/x/commits/{SHA}\nuserPassword: "{SSHA}Zm9v"\n', [(4, "SHA1")]),
    ("agent.h", "#define SSHAGENT_CHANNEL 1\ncase OBS_KEY_SSHARP:\nreturn crypt_ssha(p, salt);\n", [(3, "SHA1")]),
    ("commit.py", 'url = f"{SHA}"\nx = "{SHA}" + digest\n', [(2, "SHA1")]),
    # --- DES in PostgreSQL, Kerberos and FFmpeg; not a destination, nor a key vault called des
    ("des.c", "if (des_setkey(k)) x();\nif (des_cipher(a, b, 0L, 1))\nmit_des_cblock ivec;\nav_des_crypt(d, o, i, 1, NULL, 1);\n{\"_\", 1, run_crypt_des},\nint des_width = 3;\nchar *des_key = src_key;\n",
     [(1, "DES"), (2, "DES"), (3, "DES"), (4, "DES"), (5, "DES")]),
    # --- names that the rest of the file explains
    ("Alg.kt", 'val a = KeyAlgorithm.EC\nval b = KeyFactory.getInstance(name)\nval c = Type.ECHO\n', [(1, "ECDSA")]),
    ("Region.kt", 'val a = Region.EC\nval b = mapOf("EC" to "Ecuador")\nval crv = 2\n', []),
    ("jwk.ts", "const { kty, crv, x } = jwk;\nconst members = { EC: ['x', 'y'], OKP: ['x'] };\nconst pair = generate('ec', { curveName });\nconst speed = curve(t);\n", [(1, "ECDSA"), (2, "ECDSA"), (3, "ECDSA")]),
    ("OKPPublicJWK.java", 'public class OKPPublicJWK extends JWK {\n  public static final String OKP = KeyType.OKP;\n  private String crv;\n', [(2, "ECDSA"), (3, "ECDSA")]),
    ("chart.ts", "const pair = make('ec', { curveName });\nconst { crv } = shape;\nfor (const c of getCurves()) {\n", []),
    ("yuv.c", "int crv = table[y];\n/* an elliptical window */\nuint8_t curve_type;\nfoo(crv);\n", []),
    ("tokens.py", "ALGS = {'kty': 1}\nif algo == 'ec':\n    _sign_ec(key)\nEC = 2\ncrv = jwk['crv']\nf = PublicFormat.UncompressedPoint\n", [(2, "ECDSA"), (3, "ECDSA"), (4, "ECDSA"), (5, "ECDSA"), (6, "ECDSA")]),
    ("codes.dart", "Subtag: kty\nDescription: Kango\n%%\nSubtag: jwk\n%%\nSubtag: crv\nDescription: Chaura\n", []),
    ("airports.py", "CODES = (\n    ('RSA', 'RSA (Santa Rosa Airport, AR)'),\n    ('OKP', 'OKP (Oksapmin, PG)'),\n    ('DSS', 'DSS (Thies, SN)'),\n)\n", [(2, "RSA")]),
    ("Pool.scala", 'val defaultEC = ExecutionContext.global\nval kf = KeyFactory.getInstance("X")\nimplicit val ec: ExecutionContext = defaultEC\n', []),
    ("ssl.c", "EVP_PKEY *dh;\ndh = PEM_read_bio_Parameters(bio, NULL);\nctx = EVP_PKEY_CTX_new_from_name(NULL, \"DH\", NULL);\nSSL_CTX_set0_tmp_dh_pkey(ctx, dh);\nprintf(\"%dh\", hours);\n", [(1, "DH"), (2, "DH"), (3, "DH"), (4, "DH")]),
    ("Alias.java", 'static final String EDH = "EDH";\nadd("EDH", "DHE");\n', [(1, "DH"), (2, "DH")]),
    ("folder.php", "$dh = opendir($dir);\nwhile ($f = readdir($dh)) {\n$iso = ['DH' => 'Dhamar'];\n", []),
    ("regions.php", "$r = ['EDH' => 'Edinburgh', 'DH' => 'Dhamar', 'name' => 'Dhī Qār'];\n", []),
    ("iso.php", "$r = [\n    'JWK' =>\n    array ( 'name' => 'Jiwaka' ),\n    'EC' =>\n", []),
    # DH among AH, BH and CH: a register of the processor, the coefficients of a filter
    ("asm.c", 'static const char *regs[] = { "ah", "ch", "dh", "bh" };\nenum { R_CH, R_DH, R_BH };\nt = AH*a[0] + BH*a[1] + CH*a[2] + DH*a[3];\nSSL_CTX_set0_tmp_dh_pkey(ctx, ch, dh);\n', [(4, "DH")]),
    ("Cert.kt", "const val RSA: Byte = 1\nconst val DSS: Byte = 2\n", [(1, "RSA"), (2, "DSA")]),
    ("sound.c", "const char *dss = DSS_DEFAULT;\nAV_CODEC_ID_DSS_SP,\n", []),
    # --- …and those of the systematic check: every identifier one word of which is an algorithm
    ("words.rs", "AsymmetricPrivateKey::Dh(_) => {\n    Ec {\nErr(MissingEcParameters)\nlet k = OkpKind::Ed;\nif !valid { return Err(InvalidP256ECPoint); }\nlet secp = SecpPoint::new();\nuse(ecdsa);\n",
     [(1, "DH"), (2, "ECDSA"), (3, "ECDSA"), (4, "ECDSA"), (5, "ECDSA"), (6, "ECDSA"), (7, "ECDSA")]),
    ("Curve.java", "\n".join(["private final ECParameterSpec ecSpec;", "x9ECParameters.getCurve(),", "return builder.ec(pair.getPublic());", "EdECUtils utils = load();", "k.setCrv(size);", "String c = claim(OKPPublicJWK.CRV);",
                              "return builder.okp(k);", "generateKeys(model, ecInNistRep);", 'name.endsWith(".ec")', "maxEcCount = Math.max(a, ecCount);", "return new SM2();"]),
     [(k, "ECDSA") for k in (1, 2, 3, 4, 5, 6, 7, 8, 9, 11)]),
    # `ec` alone: a key, or the context of a computation, an error, an exit code
    ("jwe.c", "int ec = 0;\nif (!ec) return ecdsa_sign(k);\nchunk_printf(out, \"EC%d\", bits);\n", [(1, "ECDSA"), (2, "ECDSA"), (3, "ECDSA")]),
    ("Signer.scala", "def sign(k: K)(implicit ec: ExecutionContext) = future(ec)\nval s = Ecdsa.sign(k)\n", [(2, "ECDSA")]),
    ("dump.dart", "const der = '30 69 42 d0 e4 33 b8 ec a3 7f 22 4a';\nfinal s = Ecdsa.p256();\n", [(2, "ECDSA")]),
    ("run.sh", "ec=$?\nssh-keygen -t ecdsa\nexit $ec\n", [(2, "ECDSA")]),
    ("acme.ps1", "[string]$KeyLength='ec-384',\n$id = '46ec-3841'\n$ecGen.Init($p)\n$crv = \"P-$size\"\n$pubKey, $x962\n$n = 'ECDSA'\nif ($c.IsEccCertificate) {\n", [(1, "ECDSA"), (3, "ECDSA"), (4, "ECDSA"), (5, "ECDSA"), (6, "ECDSA"), (7, "ECDSA")]),
    ("keys.sh", "openssl req -keyout ca/server-ec.key -out ca/server-ec.csr\ncp spec.key /tmp\n", [(1, "ECDSA")]),
    ("tpm.c", 'template.unique.ecc.x.size = 32;\nargs = strv_new("--ecc");\nuse(TPM2_ALG_ECDSA);\n', [(1, "ECDSA"), (2, "ECDSA"), (3, "ECDSA")]),
    ("ram.vue", "<script>\nconst id = 'ecc';\nconst ecc = memory.ecc;\n</script>\n", []),
    ("bls.scala", 'val seed: BlsSeedKeyPair = k\nval n = BlsUtils.PublicKeySizeInBytes\nval (a, blsPks) = db\nlayout("bls")\n', [(1, "ECDSA"), (2, "ECDSA"), (3, "ECDSA")]),
    ("dh.java", "dh = c.newInstance();\ndh.init();\ncase SSH_MSG_KEX_DH_GEX_GROUP:\n", [(1, "DH"), (2, "DH"), (3, "DH")]),
    ("pkinit.c", "EVP_PKEY *dh_1024;\nif (choice != choice_pa_pk_as_rep_dhInfo) x();\nreply->u.dh_Info.serverDHNonce.length = 0;\nk5_free_pa_spake(c, m);\n", [(1, "DH"), (2, "DH"), (3, "DH"), (4, "DH")]),
    ("handshake.h", "if (!dh_)\nreturn *dh_;\nDH::Key key;\n", [(1, "DH"), (2, "DH"), (3, "DH")]),
    ("srp2.go", "srpN = mustParse(x)\nsrpG = big.NewInt(2)\n", [(1, "DH"), (2, "DH")]),
    ("suites.java", "Set<Cipher> camelliaWithDSS = f();\nSet<Cipher> ecdheAndDhe = g();\nString aGOST = x;\n", [(1, "DSA"), (2, "ECDH"), (3, "ECDSA")]),
    # DES: an 8-byte key in NTLM; elsewhere `des` is a destination, a description, a word
    ("ntlm.js", "var desKey = Buffer.alloc(8);\ndesKey[0] = key[0] & 0xfe;\nvar c = crypto.createCipheriv('DES-ECB', desKey, iv);\n", [(1, "DES"), (2, "DES"), (3, "DES")]),
    ("copy.js", "var desKey = src.key;\nconst des = open(path);\n", []),
    ("des3.cs", "using var des = TripleDES.Create();\n_des = des;\n_enc = _des.CreateEncryptor();\nvar months = new[] { \"nov\", \"des\" };\n", [(1, "DES"), (2, "DES"), (3, "DES")]),
    # Blowfish under its short name; B-frames elsewhere, and bcrypt, which is built on it
    ("handshake.h", "/* RTMPE type 9 uses Blowfish */\ntypedef struct bf_key { uint32_t p[18]; };\nbf_enc(d, key);\nl ^= key->p[BF_ROUNDS];\n", [(3, "BLOWFISH"), (4, "BLOWFISH")]),
    ("frames.c", "int bf_count = max_b_frames;\nbf_enc(d, key);\n", []),
    ("bcrypt.c", "/* bcrypt, by the authors of Blowfish */\nBF_word tmp4;\nbf_enc(d, key);\n", []),
    ("pem.rs", "ec_private_keys(&mut reader)\n", [(1, "ECDSA")]),
    ("tls.java", "var key = EC_KEY_new(nid);\nif (certificate.getType() == Type.EC) {\n", [(1, "ECDSA"), (2, "ECDSA")]),
    ("hash.h", "#define GIT_SHA1_RAWSZ 20\nconst char *redisGitSHA1(void);\n", [(1, "SHA1")]),
    # what a page says tells what its code is about
    ("vpn.html", '<label>Diffie-Hellman parameters</label>\n<option value="{{ .Settings.Dh }}">x</option>\n', [(2, "DH")]),
    # --- what is not code
    ("curves.js", 'md5Hex: function (text) {\n"secp256k1": function () {\nmd5: hash(text),\n', [(2, "ECDSA"), (3, "MD5")]),
    ("openssl_h.java", "public static MethodHandle EC_GROUP_free$handle() {\n    return EC_GROUP_free.HANDLE;\n", [(2, "ECDSA")]),
    ("notes.php", "<?php\n# ge_scalarmult_base(&R, nonce);\n#[Hash('md5')]\n$x = md5($y); # sha1\n", [(3, "MD5"), (4, "MD5")]),
    ("build.gradle", "exclude 'META-INF/services/org.opensaml.security.crypto.ec.NamedCurve'\n", []),
    ("Log.java", 'log.debug(sm.getString("openssl.setCustomDHParameters", n));\nString s = params.getString("dhParams");\n', [(2, "DH")]),
    # a journal: one ordinary word is enough, as in an error
    ("Kex.java", 's.getLogger().log(Logger.INFO, "SSH_MSG_KEXDH_INIT sent");\nlogger.warnf("Exception at decodeEcdhPublicKey. %s", e);\nlog.info(md5(x) + " sent");\nregister("SSH_MSG_KEXDH_REPLY");\n', [(3, "MD5"), (4, "DH")]),
]


@pytest.mark.parametrize("name, text, expected", CASES, ids=[c[0] for c in CASES])
def test_names_of_the_second_look(tmp_path, name, text, expected):
    (tmp_path / name).write_text(text, encoding="utf-8")
    assert [(f["line"], f["rule"]) for f in scan_file(str(tmp_path / name), str(tmp_path))] == expected


def test_a_line_that_no_quick_word_announces_is_still_read(tmp_path):
    """minBitsEC holds none of the words looked for first: the file, which speaks of elliptic curves, says that its names count."""
    (tmp_path / "a.go").write_text('const minBitsEC = 256\nk := ecdsa.GenerateKey(c, r)\n')
    (tmp_path / "b.go").write_text("const minBitsEC = 256\n")
    assert [f["line"] for f in scan_file(str(tmp_path / "a.go"), str(tmp_path))] == [1, 2] and scan_file(str(tmp_path / "b.go"), str(tmp_path)) == []


def test_a_file_says_what_it_is_about(tmp_path):
    assert subjects('x = {"kty": 1}; y = "EC"') == [SUBJECTS[0]] and subjects('y = "EC"') == []
    # in minified code, two letters can be any variable
    (tmp_path / "a.js").write_text("const k = jwk.x;\n" + "a=b;" * 400 + "crv=1;\ncrv=jwk.crv;\n")
    assert [f["line"] for f in scan_file(str(tmp_path / "a.js"), str(tmp_path))] == [3]


@pytest.mark.skipif(NODE is None, reason="node not installed")
def test_the_page_agrees():
    script = ("global.self = global; require(process.argv[1]); global.PQCIgnore = require(process.argv[2]); const E = require(process.argv[3]);"
              "console.log(JSON.stringify(JSON.parse(require('fs').readFileSync(0, 'utf8')).map(([n, t]) => E.scanText(t, n).map((f) => [f.line, f.rule]))));")
    cases = [c for c in CASES if not c[0].endswith(".py")]
    out = subprocess.run([NODE, "-e", script] + [os.path.join(ROOT, "docs", f"scan-{x}.js") for x in ("rules", "ignore", "engine")],
                         input=json.dumps([c[:2] for c in cases]), capture_output=True, text=True, check=True).stdout
    for c, got in zip(cases, json.loads(out)):
        assert got == [list(x) for x in c[2]], c[0]
