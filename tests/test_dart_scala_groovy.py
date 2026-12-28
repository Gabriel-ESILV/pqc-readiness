"""Dart, Scala and Groovy, read since 28 December 2026 (build files of Gradle and sbt, Jenkinsfiles): what is a use, what is not, in the tool and in the page.
Most lines come from the projects that served to write this part."""
import json
import os
import shutil
import subprocess

import pytest

from pqc import coverage as C
from pqc import scanner as S

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NODE = shutil.which("node")
needs_node = pytest.mark.skipif(NODE is None, reason="node not installed")
LOAD = "global.self = global; const D = process.argv[1]; require(D + '/scan-rules.js'); global.PQCIgnore = require(D + '/scan-ignore.js'); const E = require(D + '/scan-engine.js');" \
       "const d = JSON.parse(require('fs').readFileSync(0, 'utf8'));"

# (extension, code, what is found on each line)
READ = [
    # ------------------------------------------------ Dart
    (".dart", """import 'package:crypto/crypto.dart';
import 'package:pointycastle/export.dart'
    show RSAPrivateKey, RSASigner,
        SHA1Digest;
export 'src/md5.dart';
export 'src/keys.dart'
    if (dart.library.js_interop) 'src/rsa_web.dart';
part 'src/algorithms/rsa.dart';
part of 'rsa.dart';
library impl.digest.sha1;
final digest = md5.convert(utf8.encode(text));
final tag = Hmac(sha1, key).convert(bytes);""", {11: "MD5", 12: "SHA1"}),
    (".dart", """  /// Signs with [RSASigner].
  Future<String> computeMd5(String path, {int? start}) async {
  Uint8List _rsaSign(RSAPrivateKey key, List<int> data) {
  Future<({String log, String? hash})> _sha1Of(
  String get md5 => _md5;
  await computeMd5(file.path);
  return md5(bytes);""", {3: "RSA", 5: "MD5", 6: "MD5", 7: "MD5"}),
    (".dart", """class RsaError with Base implements Exception {
  RsaError(this.message);
  const RsaError._();
  factory RsaError.decode(Uint8List data) {
  RsaError.named({required this.message, super.key});
  RsaError(
    this.message,
  RsaError({
extension RsaPem on RSAPublicKey {
typedef RsaKeys = Map<String, String>;
mixin RsaMixin on Widget {
enum Curve { p256, p384 }""", {9: "RSA", 12: "ECDSA"}),
    (".dart", """    final generator =
        RSAKeyGenerator();
    final all = foo(
      RSAKeyGeneratorParameters(BigInt.parse('65537'), 2048, 64),
      ECKeyGeneratorParameters(
          params),
    );
    RSASigner(SHA256Digest(), '0609608648016503040201');""", {2: "RSA", 4: "RSA", 5: "ECDSA", 8: "RSA"}),
    (".dart", """  Text('SHA-1 hash'),
  Text('SHA-1: $sha1'),
  DropdownMenuItem(value: 'RSA', child: Text('RSA')),
  decoration: InputDecoration(labelText: 'RSA key', hintText: 'MD5'),
  hintText: 'MD5',
  Text(AppLocalizations.of(context)!.md5Checksum),
  Text(L10n.of(context).noCurve25519KeyFound),
  title: context.l10n.sha1Hash,
  Text('keys.rsa'.tr()),
  label: LocaleKeys.keys_rsa.tr(),
  debugPrint('MD5 checksum mismatch');""", {2: "SHA1", 3: "RSA"}),
    (".dart", """  final signer = Signer('SHA-256/PSS');
  final sig = signer.generateSignature(data) as ECSignature;
  final kex = SSHKexDH.group14();
  final pair = await Ecdh.p256(length: 32).newKeyPair();
  final box = AesGcm.with128bits();
  final Cipher aesGcm128 = x;
  final List<String> partMd5s;
  this.x509sha1Thumbprint,
  AuthFactorType.passwordSrp: 'PASSWORD_SRP',
  final server = SRP6Server(group: g);
  case SSHEd25519PublicKey.type:
  testEcdh();""", {1: "RSA", 2: "ECDSA", 3: "DH", 4: "ECDH", 5: "AES128", 6: "AES128", 7: "MD5", 8: "SHA1", 9: "DH", 10: "DH", 11: "ECDSA", 12: "ECDH"}),
    # ------------------------------------------------ Scala
    (".scala", """import java.security.interfaces.{
  RSAPrivateKey,
  RSAPublicKey
}
import java.security.MessageDigest
package object rsa {
val md5 = MessageDigest.getInstance("MD5")
private def sha1MessageDigest = MessageDigest.getInstance("SHA-1")
def sha1Hex(bytes: Array[Byte]): String = toHexString(bytes)
s"$path?s=${md5Hex(salt)}" // RSA
s"Sent the hash of the file as md5 to the server"
""", {7: "MD5", 8: "SHA1", 10: "MD5"}),
    (".scala", """object Md5Util {
private[jwt] object RsaKeys {
final class RsaJwk private (
case class RsaKey(modulus: BigInt)
sealed trait Sha1CheckType
class Sha1Hasher[F[_]](x: Int) {
class RsaFilter @Inject() (cc: Components) {
case object Ed25519 extends Curve {
type RsaKeys = Map[String, String]
case "South Africa" => "RSA"
case "EC PRIVATE KEY" => load()""", {8: "ECDSA", 11: "ECDSA"}),
    (".scala", """"select md5, status from digests d order by d.created desc limit 1;"
s"insert into fingerprints (path, text, md5) values (?, ?, ?)"
"delete from servers where md5 = ?;"
"please select the RSA key from the list below"
val sig: ECDigitalSignature = sign(x)
val algorithms = Seq(JwtAlgorithm.RS256)
Messages("keys.rsa.title")""", {1: "MD5", 2: "MD5", 3: "MD5", 5: "ECDSA", 6: "RSA"}),
    # ------------------------------------------------ Groovy, Gradle, Jenkins
    (".groovy", """import java.security.interfaces.RSAPublicKey
def md5 = checksum(file)
def md5(file) {
String md5(String text) {
static String sha1(File f) {
void headSha1ThenGet() {
RSAKeys() {
println md5(file)
file.text.md5()
fingerprint: text.digest('SHA-1'),
RSAPublicKey publicKey""", {2: "MD5", 8: "MD5", 9: "MD5", 10: "SHA1", 11: "RSA"}),
    (".groovy", """exclude 'META-INF/*.RSA', 'META-INF/*.SF', 'META-INF/*.DSA'
ant.checksum(file: f, algorithm: 'SHA-256', format: 'MD5SUM')
ant.checksum(file: f, algorithm: 'MD5')
sh 'openssl genrsa -out key.pem 2048'
sh "md5sum ${artifact} > artifact.md5"
checkout([$class: 'GitSCM', branches: [[name: '${sha1}']]])
sh "git push origin ${sha1}:refs/heads/x"
def path = url =~ /https?:\\/\\/[^\\/]+\\/(.*)/ ; def sum = path.md5()
message(code: 'keys.rsa.title')
error "RSA key missing" """, {3: "MD5", 4: "RSA", 5: "MD5", 8: "MD5"}),
]
# The same declarations and names in languages read before
OTHERS = [
    (".java", "String md5(String s) {\nbyte[] md5(byte[] b) {\nKeyPairRSA(JSch.Logger logger) {\nRSA(\"rsa\") {\nreturn md5(b);\nvar md5 = md5Hex(b);\nint t = R.string.md5_hash;\nString commitSha1 = id;", {4: "RSA", 5: "MD5", 6: "MD5"}),
    (".cs", "byte[] ComputeMd5(string path);\nComputeMd5(this.path);\nGenerateRsaKey();\nobject rsa = key;", {2: "MD5", 3: "RSA", 4: "RSA"}),
    (".kt", "object RsaUtil {\ndata object Ed25519 : KeyType()\ntypealias RsaKey = ByteArray\nText(\"MD5\")\nText(text = \"RSA\")\nText(stringResource(R.string.sha1_fingerprint))\nexclude(\"META-INF/*.RSA\")", {2: "ECDSA"}),
    (".swift", "Text(\"SHA1\").tag(\"sha1\")\nText(\"SHA1\")", {1: "SHA1"}),
    (".go", "import (\n\t\"crypto/rsa\"\n)\nimport (\"crypto/md5\")\ntype rsaSigningKey struct {\nb := &pem.Block{Type: \"EC PRIVATE KEY\", Bytes: der}\nk, _ := rsa.GenerateKey(r, 2048)", {6: "ECDSA", 7: "RSA"}),
    (".ts", "export type RsaJwk = {\nconst md5s = [md5(a)];", {2: "MD5"}),
    (".rs", ".map_err(|_| KeyError::InvalidPkcs1PrivateKey)?\nlet k = p256::SecretKey::random(&mut rng);\nuse p256::ecdsa::Signature;", {1: "RSA", 2: "ECDSA"}),
    (".c", "static const uint8_t p256[] = {\n  { \"1.2.840.113549.1.1.10\", \"rsaPSS\" },", {1: "ECDSA", 2: "RSA"}),
    (".sh", "git push $2 \"$SHA1:refs/heads/$BRANCH\" -f\ngit init --object-format=sha1 repo\necho $sha1 > file.sha1", {2: "SHA1", 3: "SHA1"}),
    (".rb", "execute \"update users set email= md5(random()::text) || 'x'\"", {1: "MD5"}),
]


@pytest.mark.parametrize("ext,code,want", READ + OTHERS, ids=lambda x: x if isinstance(x, str) and len(x) < 8 else "")
def test_lines(ext, code, want):
    lines = code.split("\n")
    assert dict((n, rule) for rule, n in S.settle(S.regex_hits(lines, ext), lines)[0]) == want


@needs_node
def test_the_page_reads_them_alike():
    got = subprocess.run([NODE, "-e", LOAD + "console.log(JSON.stringify(d.map(([ext, code]) => E.scanText(code, 'a' + ext).map((f) => [f.line, f.rule]))))", os.path.join(ROOT, "docs")],
                         input=json.dumps([[e, c] for e, c, _ in READ + OTHERS]), capture_output=True, text=True, check=True).stdout
    assert [dict(map(tuple, x)) for x in json.loads(got)] == [w for _, _, w in READ + OTHERS]


NAMES = {"lib/main.dart": ".dart", "Main.scala": ".scala", "ci/upgrade.sc": ".scala", "build.sbt": ".scala", "a.groovy": ".groovy", "build.gradle": ".groovy", "build.gradle.kts": ".kt", "x.gvy": ".groovy", "x.gy": ".groovy", "x.gsh": ".groovy",
         "Jenkinsfile": ".groovy", "ci/Jenkinsfile": ".groovy", "Jenkinsfile.release": ".groovy", "Jenkinsfile-nightly": ".groovy", "deploy.Jenkinsfile": ".groovy", "deploy.jenkinsfile": ".groovy",
         "Jenkinsfile.md": ".md", "Jenkinsfile.yaml": ".yaml", "jenkinsfiles": "", "myJenkinsfile": ""}


@needs_node
def test_names_of_files():
    assert {n: S.file_kind(n) for n in NAMES} == NAMES
    got = subprocess.run([NODE, "-e", LOAD + "console.log(JSON.stringify(d.map((n) => E.fileKind(n))))", os.path.join(ROOT, "docs")], input=json.dumps(list(NAMES)), capture_output=True, text=True, check=True).stdout
    assert json.loads(got) == list(NAMES.values())


def test_they_are_read_and_no_longer_named_as_left_out(tmp_path):
    files = {"lib/main.dart": "final d = md5.convert(b);\n", "server/Main.scala": "val d = md5(x)\n", "build.sbt": "val x = 1\n", "Jenkinsfile": "sh 'md5sum a'\n", "app/build.gradle": "def md5 = f.md5()\n",
             "bin/run": "#!/usr/bin/env groovy\nprintln file.md5()\n", "bin/go": "#!/usr/bin/env -S dart run\nfinal d = md5.convert(b);\n", "bin/x": "#!/usr/bin/env -S scala-cli shebang\nval d = md5(x)\n"}
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    n, found, _, weight = S.scan_project(str(tmp_path))
    assert n == 8 and {f["file"].replace(os.sep, "/") for f in found} == set(files) - {"build.sbt"} and S.unread_files(str(tmp_path)) == ({}, 0)
    assert weight == sum(len(t) for t in files.values()) and C.share(weight, 0, {}) == (1.0, False)
    assert not {"Dart", "Scala", "Groovy"} & set(C.UNREAD.values())


def test_a_long_line_stays_fast():
    import time
    for ext, line in ((".dart", "Foo<" * 20000 + "md5"), (".dart", "String " * 20000 + "md5("), (".groovy", "@A(b) " * 20000 + "md5"), (".java", "Map<String, " * 20000 + "md5>"), (".scala", "select a, " * 20000 + "md5"),
                      (".scala", '"' + "select a, " * 20000 + 'md5"'), (".groovy", "META-INF/" * 20000 + ".RSA"), (".dart", "l10n." * 30000 + "md5"), (".dart", "Text(" * 30000 + "'md5'")):
        t = time.time()
        S.regex_hits([line, line], ext)
        assert time.time() - t < 3, (ext, line[:30], round(time.time() - t, 1))
