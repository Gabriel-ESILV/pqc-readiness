"""Errors measured on the Dart, Scala and Groovy files of 26 projects (bench/real_code, round 8), and what the other lines of these files showed."""
import json
import os
import shutil
import subprocess

import pytest

from pqc.scanner import scan_file

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NODE = shutil.which("node")

CASES = [
    # the libraries that a build file names, and the modules of the project
    ("build.gradle", "\n".join([
        "implementation 'net.i2p.crypto:eddsa:0.3.0'",
        "implementation(\"org.springframework.security:spring-security-rsa:$version\")",
        "compile group: 'com.x', name: 'spring-security-rsa', version: '1.0'",
        "exclude group: 'net.i2p.crypto', module: 'eddsa'",
        "if (details.requested.group == 'org.x' && details.requested.name != 'spring-security-rsa') {",
        "api project(':crypto:rsa')",
        "ant.checksum(file: f, algorithm: 'MD5')",
        "dname = ['-keyalg', 'RSA', '-keysize', '2048']",
        "task sha1 { file('x.sha1').text = digest('SHA-1') }"]), [(7, "MD5"), (8, "RSA"), (9, "SHA1")]),
    ("build.gradle.kts", "implementation(\"net.i2p.crypto:eddsa:0.3.0\")\napi(libs.jwks.rsa)\nexclude(group = \"x\", module = \"eddsa\")\ninclude(\":rsa-utils\")\nval key = KeyPairGenerator.getInstance(\"RSA\")\n", [(5, "RSA")]),
    ("build.sbt", "\n".join([
        "\"net.i2p.crypto\"                  % \"eddsa\"                     % \"0.3.0\",",
        "val curve25519 = \"com.wavesplatform\" % \"curve25519-java\" % \"0.7.0\"",
        "lazy val `curve25519-test` = project.dependsOn(node)",
        "lazy val rsa = (project in file(\"rsa\"))", "libraryDependencies ++= Deps.secp256k1jni, Dependencies.curve25519",
        "  .exclude[DirectMissingMethodProblem](\"org.http4s.client.oauth1.package.SHA1\"),",
        "val digest = MessageDigest.getInstance(\"MD5\")",
        "\"md5\" -> \"MD5\",",
        "lazy val rsa = KeyPairGenerator.getInstance(\"RSA\")",
        "val n = md5Bits % \"8\".toInt"]), [(7, "MD5"), (8, "MD5"), (9, "RSA"), (10, "MD5")]),
    # a class alone on its line, in a list: those of a library that may be missing. Where it is loaded, it is a use
    ("audit.gradle", "ignoreMissingClasses(\n  'com.google.crypto.tink.subtle.Ed25519Sign',\n  'com.google.crypto.tink.subtle.Ed25519Sign$KeyPair',\n  'com.google.crypto.tink.subtle.X25519')\n"
                     "Class.forName('org.x.provider.asymmetric.RSA')\n  'SHA1withRSA',\n", [(5, "RSA"), (6, "RSA"), (6, "SHA1")]),
    ("settings.py", "PASSWORD_HASHERS = (\n    \"django.contrib.auth.hashers.MD5PasswordHasher\",\n)\n", [(2, "MD5")]),
    # the name of a kind of key, written for people; in the header of a key it is in capitals
    ("leaks.dart", "  kind: 'RSA Private Key',\n  pattern: _pem('RSA PRIVATE KEY'),\n  kind: 'EC Private Key',\n  pattern: _pem('EC PRIVATE KEY'),\n", [(2, "RSA"), (4, "ECDSA")]),
    ("leaks.rb", "{ name: \"DSA Private Key\", regex: /-----BEGIN DSA PRIVATE KEY-----/ },\nlabel(\"RSA public keys\")\nkey = \"RSA Private\"\n", [(1, "DSA"), (3, "RSA")]),
    # what Flutter's tools and Scala's errors say
    ("log.dart", "_logger.printTrace('Calculate SHA1: $dir/$name');\n_logger.printTrace('Content $url md5 hash: $md5Hash');\nprintError('SHA1: ' + sha1.convert(b));\n", [(2, "MD5"), (3, "SHA1")]),
    ("err.scala", "\n".join([
        "if (Set(44, 65).contains(n)) success else failure(\"Invalid RSA size. Expected 2048, 3072, or 4096\")",
        "case _ => Left(s\"Invalid MD5 value: $v. Expected 32\")",
        "key.toRight(\"Bad RSA key\")",
        "Left(\"SHA-1\")",
        "Left(RSA.sign(x))",
        "Right(\"RS256\")"]), [(4, "SHA1"), (5, "RSA"), (6, "RSA")]),
    ("err.rs", "return Err(\"invalid RSA key\".into());\nErr(rsa::Error)\n", [(2, "RSA")]),
    # a commit id: the line says it, or another line of the file
    ("Archive.scala", "val sha1 = oid.getName\nval suffix = (if (sha1.startsWith(revision)) sha1 else revision).replace('/', '-')\ndef statuses(sha1: String) = {\n", []),
    ("Protect.scala", "def contexts(sha1: String)(implicit session: Session): Set[String] = {\n  getCommitStatuses(owner, repository, sha1)\n", []),
    ("release.go", "rel.Sha1 = commit.ID.String()\nshas = append(shas, r.Sha1)\ntype Release struct {\n\tSha1 string\n", []),
    # …but not where the file computes or checks one
    ("mixed.scala", "val sha1 = oid.getName\ndef check(sha1: String) = sha1 == hash(file, \"SHA-1\")\n", [(2, "SHA1")]),
    ("upload.rb", "commit_id = x\nupload.sha1 = file_hash\n", [(2, "SHA1")]),
    ("format.sh", "sha1=$(git rev-parse HEAD)\necho $sha1\n", []),
    ("object-format.sh", "sha1=$(git rev-parse HEAD)\ntest \"$(cat format)\" = sha1\n", [(2, "SHA1")]),
    ("both.go", "rel.Sha1 = commit.ID.String()\nh := sha1.New()\nx := f.Sha1\n", [(2, "SHA1"), (3, "SHA1")]),
    ("pubspec.yaml", "dependencies:\n  x25519: ^0.1.1\n  ed25519_edwards: 0.3.1\n  rsa_encrypt: '>=2.0.0 <3.0.0'\nkey: rsa\nmd5: 9e107d9d372bb6826bd81d3542a419d6\nalg: RS256\n", [(5, "RSA"), (6, "MD5"), (7, "RSA")]),
    # names that were missing: keys of elliptic curves in bitcoin's libraries, Diffie-Hellman in the Noise protocol, curves without their last letter, pairing curves
    ("keys.dart", "final priv = ECPrivate.fromHex(hex);\nList<ECPrivateInfo>? infos,\nfinal pub = ECPublic.fromBytes(bytes);\nbitbox.ECPair.fromPrivateKey(\nfinal x = SPECPrivate;\n",
     [(1, "ECDSA"), (2, "ECDSA"), (3, "ECDSA"), (4, "ECDSA")]),
    ("keys.js", "const ECPair = ECPairFactory(ecc);\nconst pair = bitcoin.ECPair.makeRandom();\n", [(1, "ECDSA"), (2, "ECDSA")]),
    ("Noise.scala", "case class Writer(state: State, dh: DHFunctions, stream: ByteStream) extends Handshake\ntrait DHFunctions {\nval s: DHState = x\nval t: DHStatement = x\n", [(1, "DH"), (3, "DH")]),
    ("Ids.scala", "val SECP256VERIFY: Short = 903\nsecP256verify,\nval BLS12_GROTH16_VERIFY: Short = 800\nglobal.bn256Groth16Verify(vk, proof)\nuse(altBn128)\nval bn256 = layer(256)\n",
     [(1, "ECDSA"), (2, "ECDSA"), (3, "ECDSA"), (4, "ECDSA"), (5, "ECDSA")]),
    ("curves.rs", "use_curve(ark_bn254::Fr);\nlet a = bls12_381::G1;\nlet b = BLS12381G2;\nlet c = \"secp256r1MLKEM768\";\n", [(1, "ECDSA"), (2, "ECDSA"), (3, "ECDSA"), (4, "PQC")]),
    # names that do not say their algorithm: sodium in Dart and Swift, libsignal's class Curve, a library imported under the name `ed`; and BLS signatures
    ("push.dart", "return sodium.crypto.box.seal(publicKey: k);\nfinal pair = Sodium.cryptoBoxKeypair();\nsodium.crypto.secretBox.easy(m);\nfinal pair = signal.Curve.generateKeyPair();\nfinal k = ed.PrivateKey(bytes);\ned.verify(k, m, s);\nneeded.sign(x);\n"
                  "sodium.crypto.sign.detached(m);\nBezierCurve.decodePoint(x);\ned.on('sign', f);\n", [(1, "ECDH"), (2, "ECDH"), (4, "ECDH"), (5, "ECDSA"), (6, "ECDSA"), (8, "ECDSA")]),
    ("Bls.scala", "val blsSignature: BlsSignature = x\nkey: BlsPublicKey,\nbls_entry(x)\n", [(1, "ECDSA"), (2, "ECDSA")]),
    # a call inside an address, that goes on over the next line
    ("Avatar.scala", "s\"\"\"https://www.gravatar.com/avatar/${StringUtil.md5(\n    account.mailAddress.toLowerCase\n)}?s=${size}\"\"\"\ns\"https://x.org/md5/${size}\"\n", [(1, "MD5")]),
    ("avatar.js", "const a = `https://x.org/avatar/${md5(\n  mail)}?s=1`;\nconst b = `https://x.org/md5/${size}`;\n", [(1, "MD5")]),
]


@pytest.mark.parametrize("name, text, expected", CASES, ids=[c[0] for c in CASES])
def test_errors_of_round_8(tmp_path, name, text, expected):
    (tmp_path / name).write_text(text, encoding="utf-8")
    assert [(f["line"], f["rule"]) for f in scan_file(str(tmp_path / name), str(tmp_path))] == expected


@pytest.mark.skipif(NODE is None, reason="node not installed")
def test_the_page_agrees():
    script = ("global.self = global; require(process.argv[1]); global.PQCIgnore = require(process.argv[2]); const E = require(process.argv[3]);"
              "console.log(JSON.stringify(JSON.parse(require('fs').readFileSync(0, 'utf8')).map(([n, t]) => E.scanText(t, n).map((f) => [f.line, f.rule]))));")
    cases = [c for c in CASES if not c[0].endswith(".py")]
    out = subprocess.run([NODE, "-e", script] + [os.path.join(ROOT, "docs", f"scan-{x}.js") for x in ("rules", "ignore", "engine")],
                         input=json.dumps([c[:2] for c in cases]), capture_output=True, text=True, check=True).stdout
    for c, got in zip(cases, json.loads(out)):
        assert got == [list(x) for x in c[2]], c[0]
