"""Errors found by scanning published open-source packages (bench/real): git commit ids taken for SHA-1, files the scanner
never opened, private keys pasted in Python strings, and a perfect score for a project where nothing was read."""
import json

import pytest

from pqc import dashboard, diff, pr_comment
from pqc.i18n import set_lang
from pqc.scanner import main, run, scan, scan_file, to_markdown, unread_code


def _rules(tmp_path, name, text):
    (tmp_path / name).write_text(text)
    return sorted((f["line"], f["rule"]) for f in scan_file(str(tmp_path / name), str(tmp_path)))


def test_git_commit_ids_are_not_sha1(tmp_path):
    assert _rules(tmp_path, "git.py", "ref_sha, ref_name = line.split()\nbase = os.environ['GITHUB_SHA']\nNULL_SHA = '0' * 40\n"
                  "rev = env.CIRCLE_SHA1\nif commit_sha == head_sha:\n    pass\n") == []
    assert _rules(tmp_path, "ci.yml", "env:\n  BASE_SHA: ${{ github.event.pull_request.base.sha }}\n  TAG: app-$CI_COMMIT_SHA\n") == []
    assert _rules(tmp_path, "bump.sh", 'head_sha=$(git rev-parse "${HEAD_SHA:-HEAD}")\necho "Head is $head_sha"\n') == []
    assert _rules(tmp_path, "remote.rs", "    current_sha: Cell<Option<InternedString>>,\n") == []


def test_cipher_suites_ending_in_sha_still_mean_sha1(tmp_path):
    for i, suite in enumerate(("TLS_RSA_WITH_AES_128_CBC_SHA", "TLS_RSA_WITH_RC4_128_SHA", "TLS_RSA_WITH_NULL_SHA", "SSL_RSA_FIPS_WITH_3DES_EDE_CBC_SHA",
                               "TLS_SRP_SHA_WITH_AES_128_CBC_SHA", "TLS_KRB5_EXPORT_WITH_DES_CBC_40_SHA", "DES-CBC3-SHA", "AES256-SHA", "RC4-SHA",
                               "DHE-RSA-CAMELLIA128-SHA", "NULL-SHA", "SEED-SHA", "ecdhe_rsa_aes_256_sha")):
        assert (1, "SHA1") in _rules(tmp_path, f"s{i}.go", f'x := "{suite}"\n'), suite
    for i, other in enumerate(("TLS_AES_128_GCM_SHA256", "ECDHE-RSA-AES256-GCM-SHA384", "RSA_PSS_2048_SHA256", "AES_256_SHA_384")):
        assert "SHA1" not in [r for _, r in _rules(tmp_path, f"o{i}.go", f'x := "{other}"\n')], other


def test_camel_case_hash_names(tmp_path):
    assert _rules(tmp_path, "h.js", "const h = createSha1();\nconst m = getMd5Hash(x);\nfunction createSha1() {\n}\nconst n = Sha10;\n") == [(1, "SHA1"), (2, "MD5")]


def test_licence_id_is_not_rsa(tmp_path):
    assert _rules(tmp_path, "spdx.py", "L = {'rsa-md': {'id': 'RSA-MD', 'deprecated': False}}\nD = 'RSA-MD5'\n") == [(2, "MD5"), (2, "RSA")]


def test_private_key_pasted_in_a_python_string(tmp_path):
    head = lambda k: "-----BEGIN " + k + " PRIVATE KEY-----"              # split: this file must not look like it holds a key
    text = f'A = """{head("RSA")}\nMIIE\n"""\nB = """\n{head("EC")}\nMHcC\n"""\nC = """{head("OPENSSH")}\nb3Bl\n"""\n'
    assert _rules(tmp_path, "keys.py", text) == [(1, "RSA"), (5, "ECDSA")]


@pytest.mark.parametrize("name", ["a.mjs", "a.cjs", "a.jsx", "a.tsx", "a.mts", "a.cts"])
def test_other_javascript_extensions_are_read(tmp_path, name):
    (tmp_path / name).write_text('// md5 in a comment\nconst h = crypto.createHash("md5");\n')
    n, found = scan(str(tmp_path))
    assert n == 1 and [(f["line"], f["rule"]) for f in found] == [(2, "MD5")]


def test_c_family_and_kotlin_script_extensions_are_read(tmp_path):
    for name in ("a.cc", "a.cxx", "a.hpp", "a.hh", "a.mm", "a.m", "b.kts"):
        (tmp_path / name).write_text("/* SHA-1 */\nx = EVP_sha1();\n" if name != "a.m" else "#import <RSA/RSA.h>\nCC_MD5(data, len, out);\n")
    n, found = scan(str(tmp_path))
    assert n == 7 and sorted({f["file"] for f in found}) == ["a.cc", "a.cxx", "a.hh", "a.hpp", "a.m", "a.mm", "b.kts"]
    assert [f["line"] for f in found] == [2] * 7


def test_cargo_commit_file_is_not_read(tmp_path):
    (tmp_path / ".cargo_vcs_info.json").write_text('{\n  "git": {\n    "sha1": "' + "a" * 40 + '"\n  }\n}\n')
    assert scan(str(tmp_path)) == (0, [])


# ---------------------------------------------------------------- nothing read: no score
@pytest.fixture
def elixir(tmp_path):
    p = tmp_path / "app" / "lib"
    p.mkdir(parents=True)
    (p / "a.ex").write_text("digest = :crypto.hash(:md5, b)\n"); (p / "b.ex").write_text("")
    (tmp_path / "app" / "test").mkdir(); (tmp_path / "app" / "test" / "t.exs").write_text("")
    return str(tmp_path / "app")


def test_no_score_when_nothing_was_read(elixir, tmp_path, capsys):
    out = str(tmp_path / "r")
    assert run(elixir, out, cbom=True) is None
    said = capsys.readouterr().out
    assert "No score" in said and "Elixir (2)" in said and "100/100" not in said
    rep = json.load(open(out + ".json"))
    assert rep["score"] is None and rep["grade"] is None and rep["unread"] == {"Elixir": 2} and rep["files_scanned"] == 0
    assert "/100" not in open(out + ".md").read()
    assert json.load(open(out + ".cdx.json"))["metadata"]["properties"] == []
    assert unread_code(elixir, include_tests=True) == {"Elixir": 3}


def test_min_score_fails_when_nothing_was_read(elixir, tmp_path):
    with pytest.raises(SystemExit) as e:
        main([elixir, "--out", str(tmp_path / "r"), "--min-score", "50"])
    assert e.value.code == 1


@pytest.mark.parametrize("lang", ["en", "fr"])
def test_every_page_and_comment_copes_with_no_score(elixir, tmp_path, lang):
    set_lang(lang)
    try:
        run(elixir, str(tmp_path / "none"))
        (tmp_path / "py").mkdir(); (tmp_path / "py" / "a.py").write_text("import hashlib\nhashlib.md5(b'')\n")
        run(str(tmp_path / "py"), str(tmp_path / "some"))
        none, some = (json.load(open(tmp_path / f"{n}.json")) for n in ("none", "some"))
        assert '"score": null' in dashboard.build(none)
        for a, b in ((none, some), (some, none), (none, none)):
            d = diff.compare(a, b)
            md, page = diff.to_markdown(d), diff.to_html(d, a, b)
            assert "None" not in md and "–" in md and "None" not in page.split("<script>")[0]
            c = pr_comment.render(b, base=a)
            assert "None" not in c and ("no score" in c) == (b is none)
        assert "Elixir (2)" in pr_comment.render(none) and "🎉" not in pr_comment.render(none)
    finally:
        set_lang("en")


def test_partly_covered_project_says_what_was_not_read(elixir, tmp_path):
    (tmp_path / "app" / "ci.yml").write_text("name: x\n")
    run(elixir, str(tmp_path / "r"))
    rep = json.load(open(tmp_path / "r.json"))
    assert rep["score"] == 100 and rep["unread"] == {"Elixir": 2}
    assert "Elixir (2)" in open(tmp_path / "r.md").read()
    assert "Elixir" not in to_markdown("x", 1, [], 100)


# ---------------------------------------------------------------- errors measured on real projects (bench/real_code, round 1)
def _hits(tmp_path, name, text):
    return [r for _, r in _rules(tmp_path, name, text)]


def test_the_word_des_is_not_the_cipher(tmp_path):
    assert _hits(tmp_path, "fr.json", '{"a": "Liste des tâches", "b": "Ouverture des fichiers", "c": "des", "D": "LISTE DES TÂCHES"}\n') == []
    assert _hits(tmp_path, "de.yml", "title: Name des Projekts\nhint: Inhalt des Ordners\n") == []
    assert _hits(tmp_path, "a.php", "<?php\n$des = $src . '/x';\ncopy($src, $des);\n") == []
    assert _hits(tmp_path, "a.rs", "let des = &mut serde_json::Deserializer::from_str(s);\nT::deserialize(des)\n") == []
    for i, use in enumerate(('c.NewCipher("DES")', 'x = "des-cbc"', 'x = "DES-EDE3-CBC"', "des::Des::new(key)", "x = TdesEde3::new(k)", "type C = cbc::Encryptor<TdesEde3>;", "DES_set_key(&k, &ks)",
                             "TripleDES.Create()", "EVP_des_ede3_cbc()", "des.encrypt(block)", 'Cipher.getInstance("DESede/CBC/PKCS5Padding")',
                             'openssl_encrypt($d, "des-ede3", $k)', 'cipher = "des"')):
        assert "DES" in _hits(tmp_path, f"use{i}.go", use + "\n"), use


def test_names_glued_to_other_words(tmp_path):
    for i, (use, rule) in enumerate((("x := RSA2048", "RSA"), ('a = "RSASHA1"', "RSA"), ("let der = key.to_pkcs1_der()?;", "RSA"), ("let v = isRsa;", "RSA"),
                                     ("Algorithm::RS256", "RSA"), ("x = dsa_pn;", "DSA"), ("case EVP_PKEY_DSA:", "DSA"), ("DSAPublicKey pub = k;", "DSA"),
                                     ('hash = hmacsha1(k, m);', "SHA1"), ("ssha1 = x;", "SHA1"), ("x = md51(s);", "MD5"),
                                     ('MessageDigest.getInstance("SHA");', "SHA1"), ('c("RSA/ECB/OAEPWithSHA-1AndMGF1Padding");', "SHA1"),
                                     ("var ellipticCurves = x;", "ECDSA"), ('n = "ecdsa-sha2-nistp256";', "ECDSA"), ('"ALL:aECDH:!MD5"', "ECDH"),
                                     ("TLS_DH_anon_WITH_AES_256_CBC_SHA", "DH"), ("x = kDHE & m;", "DH"))):
        assert rule in _hits(tmp_path, f"g{i}.go", use + "\n"), use
    # 0x4489 is a number, "dhe" is Albanian, "társa" is Hungarian and "boşlanırsa" Turkish
    assert _hits(tmp_path, "no.ts", 'const a = 0x4489, b = x448f;\nconst c = "dhe";\n<t>társa</t>\n<t>boşlanırsa</t>\n') == []


def test_fstring_curve_name(tmp_path):
    assert _hits(tmp_path, "a.py", "def f(k):\n    return f'nistp{k.curve.key_size}'\n") == ["ECDSA"]


def test_imports_written_over_several_lines(tmp_path):
    js = 'import {\n  md5,\n  sha1 as s,\n} from "./hash";\nconst x = md5(y);\n'
    assert _rules(tmp_path, "a.ts", js) == [(5, "MD5")]
    rs = "use crate::{\n    crypto::{rsa_key, md5},\n    db::Sha1Row,\n};\npub use crate::keys::{\n    ecdsa_key,\n};\nlet k = md5::compute(b);\n"
    assert _rules(tmp_path, "a.rs", rs) == [(8, "MD5")]
    assert _rules(tmp_path, "a.rb", 'require "digest/md5"\nrequire_relative "rsa"\nDigest::MD5.hexdigest(x)\n') == [(3, "MD5")]


def test_dependency_lines_and_file_names(tmp_path):
    assert _hits(tmp_path, "package.json", '{\n  "dependencies": {\n    "spark-md5": "^3.0.1",\n    "node-rsa": "1.1.1"\n  }\n}\n') == []
    assert _hits(tmp_path, "algo.json", '{\n  "signature": "RSA",\n  "digest": "md5"\n}\n') == ["RSA", "MD5"]
    assert _hits(tmp_path, "a.js", 'load("./md5.js");\nfiles = ["src/sha1.c"];\nread("rsa.key");\n') == ["RSA"]
    assert _hits(tmp_path, "a.py", 'FILES = ["mozilla-sha1/sha1.c", "md5.py"]\nH = "sha1"\n') == ["SHA1"]


def test_data_annotations_and_declarations(tmp_path):
    assert _hits(tmp_path, "font.js", 'const wasm = "' + "Ab9+" * 40 + "/RSA/md5+" + "x7Qz" * 10 + '";\n') == []
    assert _rules(tmp_path, "a.kt", '@Suppress("MD5")\nval h = MessageDigest.getInstance("MD5")\n') == [(2, "MD5")]
    assert _rules(tmp_path, "a.cs", '[SuppressMessage("Security", "CA5351", Justification = "MD5")]\nvar h = MD5.Create();\n') == [(2, "MD5")]
    c = "static ngx_int_t\nngx_http_md5_variable(ngx_http_request_t *r, uintptr_t data)\n{\n    ngx_md5_init(&md5);\n}\n"
    assert _rules(tmp_path, "a.c", c) == [(4, "MD5")]
    h = "[[nodiscard]] std::string tr_md5(std::string_view text);\nstd::string tr_sha1(std::string_view text)\n{\n    return md5(text);\n}\n"
    assert _rules(tmp_path, "a.h", h) == [(4, "MD5")]


def test_unquoted_sentences_in_yaml_and_properties(tmp_path):
    y = "description: The MD5 hash of the input string.\ncipher: RSA\n- Computes the sha1 of a file.\nrun: openssl dgst -md5 file\n"
    assert _rules(tmp_path, "a.yml", y) == [(2, "RSA"), (4, "MD5")]
    assert _hits(tmp_path, "m.properties", "Warn.md5=Verify that the MD5 checksum is right.\n") == []
    assert _hits(tmp_path, "s.properties", "ssl.algorithm=RSA\n") == ["RSA"]


def test_page_names_and_key_files(tmp_path):
    assert _hits(tmp_path, "a.js", 'const routes = {\n  rotateRsa: "/admin/keys/rsa/rotate",\n};\n') == []
    assert _hits(tmp_path, "b.js", 'const keys = {\n  rsaKey: "/etc/ssl/rsa.pem",\n};\n') == ["RSA"]


def test_warnings_of_the_scanned_code_are_not_printed(tmp_path, recwarn):
    assert _hits(tmp_path, "a.py", "import re\nre.compile('\\d')\nx = md5(b'')\n") == ["MD5"]
    assert not [w for w in recwarn if issubclass(w.category, (SyntaxWarning, DeprecationWarning))]


# ---------------------------------------------------------------- errors measured on 26 other projects (bench/real_code, round 2)
def test_the_digital_services_act_is_not_a_signature(tmp_path):
    law = ("Dsa::Notice.new(x)\nk = Dsa::ModerationGuideline.find(1)\nreviewable.dsa_classification_required\nget \"x\" => \"dsa_statements#show\"\n"
           "has_css?(\".dsa-classification-option\")\ndsa_community_rules_in_use = true\n")
    assert _hits(tmp_path, "a.rb", law) == []
    for i, use in enumerate(("OpenSSL::PKey::DSA.new(2048)", "k = dsa_key", "x = 'ssh-dsa'", "dsa.GenerateKey(p, r)", "KEY_TYPE_DSA", "verify_dsa(m, s)", "isDSA", "dsaPublicKey", 'alg = "DSA"')):
        assert "DSA" in _hits(tmp_path, f"d{i}.go", use + "\n"), use


def test_dss_only_next_to_cryptography(tmp_path):
    for i, use in enumerate(("case SSH_KEYTYPE_DSS:", "k = CURLKHTYPE_DSS;", "#ifdef LIBSSH2_HOSTKEY_TYPE_DSS", "Authentication.DSS,", '"SRP-DSS-AES-256-CBC-SHA",', 'String DSS = "DSS";',
                             "DSS_DH = 13,", 'parse("HIGH+DSS:!eNULL:!SEED");', "int NID_auth_dss = 1049;")):
        assert {"DSA", "RSA", "DH"} & set(_hits(tmp_path, f"d{i}.c", use + "\n")), use            # one finding per line and family
    assert _hits(tmp_path, "pay.py", "PCI_DSS = True\nlevel = 'PCI-DSS'\nif scope == 'pci_dss':\n    pass\n") == []


def test_more_names_glued_to_other_words(tmp_path):
    for i, (use, rule) in enumerate((("_rsaCryptoProvider.GenerateKeyPair();", "RSA"), ("s = rsaCipher.doFinal(b)", "RSA"), ("case *jwt.SigningMethodECDSA:", "ECDSA"), ("x := CRAMMD5Authentication", "MD5"),
                                     ("free(config->hostpubmd5);", "MD5"), ("p = pkcs1pad(m, n)", "RSA"), ("if (m & SASL_MECH_SCRAM_SHA_1)", "SHA1"), ("SHA_CTX ctx;", "SHA1"), ("char d[SHA_DIGEST_LENGTH];", "SHA1"),
                                     ("secp160k1(15),", "ECDSA"), ('c = "brainpoolP256r1"', "ECDSA"), ('c = "sect283k1"', "ECDSA"), ("ext.ELLIPTIC_CURVES.code", "ECDSA"), ('k = "kECDHEPSK";', "ECDH"),
                                     ("CS_ENTRY(0x003C, TLS,RSA,WITH,AES,128,CBC,SHA256,),", "AES128"))):
        assert rule in _hits(tmp_path, f"g{i}.c", use + "\n"), use
    # a label of the interface, an index, a hexadecimal number, random letters, the checksum of a package
    quiet = ('const t = { rsaHelp: "Your key" };\nlet cert_sha_1 = a, cert_sha_2 = b;\nconst v = ["4041fb4ded448d25", "409833dded448e14"];\nconst w = { fobufb: "xdh" };\n')
    assert _hits(tmp_path, "q.js", quiet) == []
    assert _hits(tmp_path, "lock.json", '{\n "integrity": "sha512-' + "Ab9z" * 10 + "/xmd5/" + "Ab9z" * 11 + '==",\n "old": "sha1-abc="\n}\n') == ["SHA1"]


def test_code_and_json_inside_a_string(tmp_path):
    assert _hits(tmp_path, "a.php", """<?php\n$k = '{"keys":[{"kty":"RSA","n":"abc","e":"AQAB"}]}';\n""") == ["RSA"]
    assert _hits(tmp_path, "a.rb", """t = tool(script: 'function invoke(params) { return crypto.md5("hello world"); }')\n""") == ["MD5"]
    assert _hits(tmp_path, "a.cpp", 'sock->write("auth cram-md5\\r\\n");\n') == ["MD5"]


def test_messages_need_only_two_words(tmp_path):
    assert _hits(tmp_path, "a.go", 'return errors.New("md5 not match")\nlog.Printf("wrong RSA key size")\nh := md5.Sum(b)\n') == ["MD5"]
    assert _hits(tmp_path, "a.rb", 'raise ArgumentError, "Expected OpenSSL::Digest::SHA1 or OpenSSL::Digest::MD5, got #{k.name}."\n') == []
    assert _hits(tmp_path, "a.ts", "throw new Error(`Unsupported RSA signing algorithm`);\nconst o = `Disables 'aes-128-ecb' encryption of the output file`;\n") == []
    assert _hits(tmp_path, "b.ts", "const id = `user:${md5(email)}`;\n") == ["MD5"]


def test_commit_ids_called_sha1(tmp_path):
    assert _hits(tmp_path, "a.go", "rel.Sha1 = commit.ID.String()\n") == []
    assert _hits(tmp_path, "a.sh", 'sha1=$(git rev-parse HEAD)\ngit cherry-pick -x $sha1\n') == []
    assert _hits(tmp_path, "b.sh", "git init --object-format=sha1 r && git commit -m x\n") == ["SHA1"]
    assert _hits(tmp_path, "a.rs", 'json!({ "commit": sha1(b), "x": Sha1::new() });\n') == ["SHA1"]


def test_addresses_that_name_an_algorithm(tmp_path):
    uri = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
    assert _hits(tmp_path, "a.kt", f'xmlUri = "{uri}",\n') == ["RSA"] == _hits(tmp_path, "a.py", f'ALG = "{uri}"\n')
    assert _hits(tmp_path, "b.kt", 'a = "http://www.w3.org/2000/09/xmldsig#sha1"\n') == ["SHA1"]
    assert _hits(tmp_path, "c.kt", 'a = "https://docs.example.org/why-rsa-is-broken#rsa"\n') == []


def test_qt_translations_are_not_typescript(tmp_path):
    qt = '<?xml version="1.0" encoding="utf-8"?>\n<!DOCTYPE TS>\n<TS version="2.1">\n<source>either sha-1 info hash</source>\n</TS>\n'
    assert _hits(tmp_path, "app_fr.ts", qt) == [] == _hits(tmp_path, "app_de.ts", qt.split("\n", 1)[1])
    assert _hits(tmp_path, "real.ts", 'const h = createHash("sha1");\n') == ["SHA1"]


def test_key_files_and_page_patterns(tmp_path):
    assert _hits(tmp_path, "a.rb", 'key = "#{@path}/fastlane.match.id_dsa"\n') == ["DSA"]
    assert _hits(tmp_path, "a.ts", 'export const config = { matcher: ["/api/keys/rsa/:path*", "/api/hash/sha1/[id]"] };\n') == []


def test_definitions(tmp_path):
    assert _hits(tmp_path, "a.js", "const makeRsaKey = () => {\nexport const md5Hex = async (text) => {\nconst sha1 = function (x) {\nconst k = makeRsaKey();\n") == ["RSA"]
    assert _hits(tmp_path, "a.go", "func (key rsaSigningKey) Public() any {\n") == []
    assert _hits(tmp_path, "a.c", "typedef EVP_MD_CTX *my_md5_ctx;\ntypedef struct rsa_st RSA;\n") == ["RSA"]


def test_python_docstrings_and_post_quantum_names(tmp_path):
    text = '"""Paste a key:\n\n-----BEGIN RSA PRIVATE KEY-----\n"""\ndef f():\n    "-----BEGIN RSA PRIVATE KEY-----"\n\nTYPES = (KEY_TYPE_MLDSA65,)\npub = mlkem.MLKEM768PublicKey\n'
    assert _rules(tmp_path, "a.py", text) == [(8, "PQC"), (9, "PQC")]


def test_test_code_is_left_out_unless_asked(tmp_path, capsys):
    for rel in ("a.go", "a_test.go", "pkg/testdata/x.json", "Bank.Tests/K.cs", "locale/fr.json"):
        (tmp_path / "p" / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / "p" / rel).write_text('x := "md5"\n')
    root = str(tmp_path / "p")
    assert scan(root)[0] == 1 and scan(root, include_tests=True)[0] == 4
    run(root, str(tmp_path / "r"))
    assert json.load(open(tmp_path / "r.json"))["left_out"] == {"tests": 3, "translations": 1}
    assert "Left out: 3 test files (--include-tests reads them), 1 translation file" in capsys.readouterr().out
    assert "Left out: 3 test files" in (tmp_path / "r.md").read_text()


# ---------------------------------------------------------------- errors measured on 26 more projects (bench/real_code, round 3)
def test_shared_memory_areas_and_licences(tmp_path):
    assert _hits(tmp_path, "a.c", "static dsa_pointer p;\ndsa_allocate_extended(area, n);\n(dsa_segment_header *) m;\n") == []
    assert _hits(tmp_path, "l.json", '{"name": "RSA Message-Digest License", "id": "RSA-MD"}\n') == []


def test_names_met_in_round_3(tmp_path):
    for i, (use, rule) in enumerate((("dsaPriv.PublicKey = *dsaPub", "DSA"), ('if alg == "md5RSA"', "RSA"), ('x = "sha256RSA"', "RSA"), ("f(a: EcdhKeyDeriveParams)", "ECDH"), ("m[elliptic.Curve]", "ECDSA"),
                                     ("c := ecc.FindByCurve(p)", "ECDSA"), ("verify_eddsa_jcs_2022(d, k)", "ECDSA"), ("--ed-key-file eddsa_private.key", "ECDSA"), ("PubKeyAlgoEdDSA", "ECDSA"),
                                     ("case TLS_CIPHER_AES_CCM_128:", "AES128"), ('"AES_GCM_128"', "AES128"), ('add("--elliptic-curve")', "ECDSA"))):
        assert rule in _hits(tmp_path, f"n{i}.go", use + "\n"), use


def test_interface_text_and_text_lines(tmp_path):
    assert _hits(tmp_path, "a.php", "<?php\n$x->setText($l->t('RSA private key'));\necho __(\"the MD5 checksum\");\n") == []
    assert _hits(tmp_path, "a.rb", "  desc <<~TEXT\n    Generate and broadcast new RSA keys as part of security\n  TEXT\n  key = OpenSSL::PKey::RSA.new(2048)\n") == ["RSA"]
    assert _hits(tmp_path, "b.sh", "keytool -genkeypair -keyalg RSA -alias one -keystore two three four five\n") == ["RSA"]


def test_types_where_they_are_defined(tmp_path):
    assert _hits(tmp_path, "a.ts", "export interface PublicRsaJwk {\nexport class RsaSigner extends Signer {\nconst k: PublicRsaJwk = x;\n") == ["RSA"]
    assert _hits(tmp_path, "a.c", "} MD5_CTX;\nstruct rsa_st *key;\nstruct rsa_blob {\n") == ["RSA"]
    assert _hits(tmp_path, "a.rb", "def self.verify_rsa(doc)\nend\n") == []


def test_commands_in_python_strings(tmp_path):
    text = ('run("openssl genrsa -out key.pem 2048", shell=True)\ncmd(f"gpg --print-md md5 {f} > {f}.md5")\n'
            'p.add_argument("--k", help="run openssl genrsa to create a new RSA key")\nname = "the RSA key of the bank"\n')
    assert _rules(tmp_path, "a.py", text) == [(1, "RSA"), (2, "MD5")]


def test_vendored_code_and_lock_files(tmp_path):
    for rel in ("a.go", "vendor/x/b.go", "Third_Party/c.go"):
        (tmp_path / "p" / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / "p" / rel).write_text("h := md5.New()\n")
    for lock in ("package-lock.json", "pnpm-lock.yaml"):
        (tmp_path / "p" / lock).write_text("node-rsa: 1.1.1\n")
    root = str(tmp_path / "p")
    assert scan(root)[0] == 1 and scan(root, include_vendored=True)[0] == 3
    main([root, "--out", str(tmp_path / "r"), "--include-vendored"])
    assert json.load(open(tmp_path / "r.json"))["files_scanned"] == 3
