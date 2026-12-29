"""PQC scanner: cryptographic inventory (CBOM) of a code repository.

Usage:
    pqc scan path/to/project --out report [--lang fr]     (or: python -m pqc.scanner ...)
Writes report.json (machine-readable) and report.md (human-readable) with a readiness score and an A-F grade.

Reliability:
  - Python files: AST analysis (real calls, resolved aliases, comments/imports ignored);
  - other languages: regex, after stripping comments and import lines;
  - one finding per line and per family (e.g. `createECDH('prime256v1')` = 1 ECDH finding);
  - `# pqc: ignore` or `// pqc: ignore` at the end of a line dismisses an accepted false positive;
  - a word that means something else in the whole project goes in its `pqc-ignore.txt` (pqc/ignore.py). Both stay
    counted and listed in the reports.
"""
import argparse
import json
import math
import os
import re
from collections import Counter
from datetime import date

from . import markup
from .coverage import HEAD, NAMELESS, NEARLY_ALL, UNREAD, read_weight, script_kind, share, share_text, unread_weight
from .folders import Folders
from .rules import route_like, matching, may_match, needles_in, allowed, without_lists, numbered, subjects, in_context, SYMMETRIC_BOX, SEALED_BOX, OTHER_FISH, NOT_CIPHER, FISH_NAME, CIPHERS, CIPHERS_HERE, NEEDLES, RULES, RULES_BY_ID, RISK_ORDER, CRITICAL, HIGH, MEDIUM, INFO, family
from .ignore import EVERYTHING, MARK, Ignore, judge, load as load_ignore, rows as ignored_rows, summary as ignored_summary
from .pyast import python_hits
from .i18n import t, lang, add_lang_arg, set_lang

EXTENSIONS = {".py", ".java", ".js", ".ts", ".go", ".c", ".cpp", ".h", ".cs",
              ".kt", ".rb", ".php", ".rs", ".yaml", ".yml", ".json", ".conf", ".properties",
              ".cnf", ".tf", ".tfvars", ".hcl", ".sshconf", ".swift", ".env", ".sh", ".bash", ".zsh", ".dockerfile", ".ps1", ".dart", ".scala", ".groovy", *markup.KINDS}
# files recognised by their name rather than their extension
KNOWN_NAMES = {"sshd_config": ".sshconf", "ssh_config": ".sshconf", "openssl.cnf": ".cnf", "jenkinsfile": ".groovy",
               ".cargo_vcs_info.json": ".vcs",       # the commit a crate was published from, as {"git": {"sha1": …}}: not read
               # lock files, written by package managers: names of packages, read by the dependency check (pqc/deps.py)
               "package-lock.json": ".lock", "npm-shrinkwrap.json": ".lock", "pnpm-lock.yaml": ".lock", "packages.lock.json": ".lock"}
# other extensions of the same languages, read with the same comment syntax
ALIASES = {".mjs": ".js", ".cjs": ".js", ".jsx": ".js", ".tsx": ".ts", ".mts": ".ts", ".cts": ".ts", ".cc": ".cpp", ".cxx": ".cpp",
           ".m": ".cpp", ".mm": ".cpp", ".hpp": ".h", ".hh": ".h", ".hxx": ".h", ".kts": ".kt", ".pyw": ".py", ".psm1": ".ps1", ".htm": ".html", ".xhtml": ".html",
           ".rake": ".rb", ".gemspec": ".rb", ".podspec": ".rb", ".ru": ".rb", ".thor": ".rb", ".jbuilder": ".rb", ".phtml": ".php", ".ksh": ".sh",
           ".ino": ".cpp", ".inl": ".h", ".ipp": ".h", ".tcc": ".h", ".tpp": ".h",
           ".sc": ".scala", ".sbt": ".scala", ".gradle": ".groovy", ".gvy": ".groovy", ".gy": ".groovy", ".gsh": ".groovy"}
SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__"}        # the output of a build is another matter: folders.py
# Larger files are not read: data, or what a tool wrote. In 234 projects 3 files are, the security reports of Argo CD (26 to 57 MB); a data set would fill the memory
MAX_READ = 20 << 20
# Test code is left out unless --include-tests is given: by folder, and by file name in the usual style of each language.
# "e2e" (often end-to-end encryption), "specs", "mocks" and "examples" can hold real code: they are read.
TEST_DIR = re.compile(r"(?:.*\.)?(?:unit|integration|functional|acceptance)?[-_]?tests?|(?-i:\w*[A-Za-z0-9]Tests)|__tests__|test[-_]?(?:data|fixtures?|driver)|fixtures?|androidtest|sbt-test|multi-jvm", re.IGNORECASE)
# …and the source sets of Gradle, Maven and sbt: src/integTest/groovy, src/commonTest/kotlin, src/it/scala
TEST_SOURCES = re.compile(r"(?:^|/)src/(?:it|[a-z]\w*Test)/(?:java|kotlin|scala|groovy|resources)/")
# Copies of other people's code: like node_modules, checked as dependencies. --include-vendored reads them.
VENDOR_DIR = re.compile(r"vendor|third[-_]?party|3rd[-_]?party|bower_components|pods|carthage", re.IGNORECASE)
TEST_FILE = re.compile(r"_test\.(?:go|dart)$|[._](?:[\w-]+-)?(?:test|spec)\.[cm]?[jt]sx?$|_(?:spec|test)\.rb$|^test_.*\.py$|_test\.py$|^(?:conftest|tests)\.py$|(?:^|_)tests?\.rs$|[a-z0-9]Tests?\.(?:java|kt|cs|php|swift|mm?|scala|groovy)$|[._-][Tt]ests?\.psm?1$|(?:^|[._])tests?\.(?:html?|xhtml)$")
# Files of translated interface text name algorithms for people to read ("the SHA-1 hash is not valid"): left out too
TRANSLATION = re.compile(r"(?:^|/)(?:_{0,2}locales?|i18n|l10n|translations?|lang(?:uages?)?|nls|locali[sz]ations?)/(?:(?:.*/)?[^/]+\.(?:json|ya?ml|properties|ftl)|[a-z]{2,3}(?:[_-][a-z0-9]{2,8})?\.(?:js|ts|php|dart))$"
                         r"|(?:^|/)(?:messages?|localstrings|strings|labels|translations?|locale)(?:[._-][a-z]{2,3}(?:[_-][a-z0-9]{2,4})?)?\.(?:properties|json|ya?ml)$"
                         # Java's: Messages_ko.properties, UIConnectionMessages.properties; index_ja.properties, config_pt_BR.properties. Not kafka_eu.properties: many codes of
                         # languages are those of countries too
                         r"|_(?:cs|da|el|en|fa|he|hi|iw|ja|ko|nb|nn|sq|sr|sv|vi|zh|[a-z]{2}_(?-i:[A-Z]{2}))\.properties$|(?:^|/)\w*(?:messages?|\wresources|strings|labels|bundle)(?:_[a-z]{2}(?:_[a-z]{2,4})?)?\.properties$"
                         # Flutter's, which a tool writes: app_localizations_fr.dart, strings_pt_BR.g.dart, intl/messages_de.dart, generated/l10n.dart, locale_keys.g.dart
                         r"|(?:^|/)(?:\w+_)?(?:locali[sz]ations?|l10n|strings|messages|translations?)_(?:[a-z]{2}|all|fil)(?:_[a-z]{2,8}){0,2}(?:\.(?:g|i18n))?\.dart$"
                         r"|(?:^|/)(?:\w+_locali[sz]ations|[a-z]{2}(?:_[a-z]{2})?_translations?|(?:strings|translations|locale_keys|codegen_loader)\.g|messages\.i18n|generated/l10n)\.dart$", re.IGNORECASE)
HASH_COMMENT = {".py", ".rb", ".yaml", ".yml", ".conf", ".properties", ".cnf", ".sshconf", ".tf", ".tfvars", ".hcl", ".env", ".sh", ".bash", ".zsh", ".dockerfile"}
SLASH_COMMENT = {".java", ".js", ".ts", ".go", ".c", ".cpp", ".h", ".cs", ".kt", ".rs", ".php", ".tf", ".tfvars", ".hcl", ".swift", ".dart", ".scala", ".groovy"}
# `using X.Y;` / `using static X;` / `using A = B;` are imports in C#; `using var x = ...;` is not.
IMPORT_LINE = re.compile(r"^\s*(import\s|from\s+\S+\s+import\s|using\s+(static\s+)?[\w.]+\s*(=\s*[\w.<>]+\s*)?;"
                         r"|package\s|(?:using\s+)?namespace\s|Import-Module\s|#\s*(?:include|import)\s|(?:pub(?:\([^)]*\))?\s+)?use\s|require(?:_relative)?\s+[\"']"
                         r"|export\s+(?:type\s+)?(?:\*(?:\s+as\s+\w+)?|\{[^{}]*\})\s*from\s"             # export { md4 } from './md4';
                         r"|export\s+[\"'][^\"']*\.dart[\"']|(?:part(?:\s+of)?|library)\s+(?:[\"'][^\"']*[\"']|[A-Za-z_][\w.]*)\s*;"             # Dart
                         r"|#\s*(?:ifndef|define)\s+\w*_H(?:H|PP|XX)?_*(?:INCLUDED_*)?\s*$)")              # the guard of a header: #ifndef RC4_NATIVE_HH
# import { a, md5 } from "x"; use crate::{ crypto::{rsa_private_key}, … }; written over several lines
IMPORT_OPEN = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:use|import)\s[^;]*$")
BRACE_IMPORT_EXT = {".rs", ".js", ".ts", ".php", ".scala"}
GO_IMPORT = re.compile(r"^\s*import\s*\(")
DART_IMPORT = re.compile(r"^(?:import|export)\s+[\"'][^;]*$")               # import 'package:x/x.dart' and, on the next lines, show RSAPrivateKey, …;
IMPORT_START = re.compile(r"^\s*(?:pub\b|use\b|import\b)")
# a dependency listed with its version: "spark-md5": "^3.0.1", and in Dart's pubspec.yaml x25519: ^0.1.1
DEP_ENTRY = re.compile(r"^\s*\"[@\w./-]+\"\s*:\s*\"[\^~<>=v ]*\d+\.\d+[\w.+-]*\"\s*,?\s*$")
DEP_YAML = re.compile(r"^\s*[\w-]+\s*:\s*[\"']?[\^~<>=v ]*\d+\.\d+[\w.+-]*(?:\s*<=?\s*[\w.+-]+)?[\"']?\s*$")
# an annotation that silences a linter names the weak algorithm, the code below it uses it
LINT = re.compile(r"^\s*(?:@Suppress\w*\(|\[(?:\w+\s*:\s*)?SuppressMessage\()")
# a long run of base64 (a font, a WASM module) is data: "RSA" or "md5" in it is chance
# ({120}…* and not {120,}: a browser runs out of memory on the second one, in a line of five million characters)
BLOB = re.compile(r"[A-Za-z0-9+/=]{120}[A-Za-z0-9+/=]*|(?<=sha512-)[A-Za-z0-9+/]{80,}={0,2}"      # and the checksum of a package in a lock file
                  # a key or an identifier of 32 bytes: no word in it, capitals, small letters and digits
                  r"|(?<![A-Za-z0-9+/])(?=[A-Za-z0-9+/]{40})(?=[A-Za-z0-9+/]{0,118}[0-9])(?=[A-Za-z0-9+/]{0,118}[A-Z])(?=[A-Za-z0-9+/]{0,118}[a-z])(?![A-Za-z0-9+/]{0,111}(?:[a-z]{8}|[A-Z]{8}))[A-Za-z0-9+/]{40,119}={0,2}")
# the name of a source file: require("./md5.js"), "src/sha1.c"
SRC_FILE = re.compile(r"([\"'])(?:package:)?[\w./*@+-]*\.(?:c|cc|cpp|h|hpp|go|py|js|mjs|ts|tsx|rs|java|kt|rb|php|cs|swift|dart|scala|sbt|groovy|gradle|md|html?)\1")
# A string literal written for humans (log line, error message, UI text) names algorithms without using
# them. Heuristic: at least three all-lowercase words. Algorithm lists ("SSLv3, RC4, DES") are kept.
STRING_LIT = re.compile(r"\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'")
TEMPLATE_LIT = re.compile(STRING_LIT.pattern + r"|`(?:[^`\\]|\\.)*(?:`|$)")      # JavaScript, TypeScript and Go: `text` too, even if it goes on over the next lines
TEMPLATE_EXT = {".js", ".ts", ".go"}
# A plain word has a space on at least one side: the keys of {"kty":"RSA","n":"abc"} are not words. Articles count: "Created a new RSA key"
PROSE_WORD = re.compile(r"(?<=\s)[a-z]+(?=[\s\"'`<]|[.,;:!?)]+(?:[\s\"'`<]|$)|$)|(?:(?<=[\"'`(>])|^)[a-z]+(?=[.,;:!?)]*\s)")
# …unless the string holds code (a script, JSON): "function f(p) { return md5(p); }", '{"alg":"RS256"}'
CODE_TEXT = re.compile(r"\)\s*[;{]|(?<!=)=>|[{,]\s*\\?[\"'][\w-]+\\?[\"']\s*:"
                       # …or a substitution: sed -e 's/(host all all .*)(trust)/\1md5/'
                       r"|^[\"'`]s([/|#,@])(?:[^\\]|\\.)*?\1(?:[^\\]|\\.)*?\1[a-zA-Z0-9]{0,3}(?:;|[\"'`]$)"
                       # …or a query: "select path, md5 from files where …"; not "select the RSA key from the list"
                       r"|(?i:\bselect\s+(?:distinct\s+)?[\w.*()$:]+(?:\s+as\s+\w+)?(?:\s*,\s*[\w.*()$:]+(?:\s+as\s+\w+)?)*\s+from\s|\binsert\s+into\s+\S+\s*\(|\bupdate\s+\S+\s+set\s+\S+\s*=|\bdelete\s+from\s+\S+\s+where\s)")


# What comes before the string on the line says that it is a message: two words are enough there (errors.New("md5 not match"))
MESSAGE = re.compile(r"\b(?:raise|throw|panic|die|puts|echo|abort|print(?:f|ln|_\w+)?|debugPrint|fprintf|warn(?:ing|f|ln)?|logg?(?:er|ing)?|LOG\w*|infof?|debugf?|fatalf?|\w*_log\w*"
                     r"|\w*(?:[Ee]rror|[Ee]xception|ERROR|[Ee]rr_?[Mm]sg)\w*|(?:Left|toRight|[Ff]ailure|Err)(?=\())\b[^\"'`]*$")
# …and what an error carries, or a journal, is a text as soon as it has a space and one ordinary word: throw "Invalid RSA JWK.", Scala's Left("Bad RSA key"),
# logger.info("ssh_rsa_verify: signature " + ok) (not "AUTH CRAM-MD5", a name)
THROWN = re.compile(r"\b(?:raise|throw|panic|die|\w*(?:[Ee]rror|[Ee]xception|[Ee]rr_?[Mm]sg)\w*|(?:Left|toRight|[Ff]ailure|Err)(?=\()|(?:logg?(?:er|ing)?|LOG(?:GER)?)(?=\.\w+\(|\(|::)|\w*(?:_log|[Ll]og)(?=\())\b[^\"'`;{}]*$")
ORDINARY = re.compile(r"(?<![A-Za-z])[A-Za-z][a-z]{2,}(?![A-Za-z])")
# A build file names libraries and classes, it does not use them: implementation 'net.i2p.crypto:eddsa:0.3.0', api(libs.jwks.rsa), Dependencies.curve25519, exclude module: 'eddsa' (Gradle),
# "net.i2p.crypto" % "eddsa" % "0.3.0" (sbt), exclude[MissingClassProblem]("x.Sha1") (its check of compatibility), a class alone on its line, in a list; nor modules:
# include ':rsa-utils', project in file("rsa-utils")
BUILD_EXT = {".groovy", ".kt", ".scala"}
LIBRARY = re.compile(r"([\"'])[A-Za-z][\w-]*(?:\.[\w-]+)+:[\w.-]+(?::[^\"']*)?\1|(?<![\w.])(?:[Ll]ibs|Dependencies|Deps|[Ll]ibraries)(?:\.\w+)+|(?:^\s*(?:lazy\s+)?val\s+[\w`-]+\s*=\s*)?\"[\w.-]+\"\s*%{1,3}\s*\"[\w.-]+\""
                     r"|\bexclude\[\w+\]\(\s*\"[^\"]*\"|\bgroup\s*[:=]\s*([\"'])[^\"']*\2\s*,\s*name\s*[:=]\s*([\"'])[^\"']*\3|\b(?:module\s*[:=]|requested\.(?:name|module)\s*[!=]=)\s*([\"'])[^\"']*\4"
                     r"|^\s*([\"'])[a-z]\w*(?:\.[a-z]\w*)+\.[A-Z][\w$]*\5\s*[,)]*\s*$"
                     r"|\b(?:project|include|evaluationDependsOn)\b\s*\(?\s*(?:path\s*[:=]\s*)?([\"']):[\w:.-]+\6|\bin\s*\(?\s*file\(\s*\"[^\"]*\"\s*\)")


# What a translation function receives is a text of the interface, or its key, however short: $t('ssh.rsa.title'), _("RSA signatures")
TRANSLATED = re.compile(r"(?<![A-Za-z0-9])(?:(?:\$?tc?|tr|_|__|\$?n?gettext|trans|translate|NSLocalizedString|Messages|sm\.getString|getMessage|formatMessage)\(|message\(\s*code\s*:)\s*$")


BEFORE = 400          # characters read before a string: enough for a call, and a file on a single line stays fast


# A command given as one string is not a sentence about it: run("openssl dgst -md5 file")
TOOL = re.compile(r"\b(?:openssl|gpg2?|ssh-keygen|keytool|certtool|certutil|md5sum|sha1sum)\s+-?-?\w")


def is_prose(text: str, before: str = "") -> bool:
    """At least three plain words (two in a message, any text with a space in an error), and no code."""
    n = len(PROSE_WORD.findall(text))
    if n < 2 and not (" " in text and ORDINARY.search(text) and THROWN.search(before)):
        return False
    return (n != 2 or bool(MESSAGE.search(before))) and not CODE_TEXT.search(text) and not (n < 5 and " -" in text and TOOL.search(text))


# The name of a function where it is declared is the author's choice of words, not a use
# (`function md5Hex(text)`, `fn ecdsa_keypair(...)`); its parameters and return type still count.
DECL_NAME = re.compile(
    r"\bfun\s+(?:<[^()]*>\s*)?(?:[A-Za-z_][\w.]*(?:<[^()]*>)?\??\.)([A-Za-z_]\w*)\s*\("        # Kotlin: fun RsaJwk.toPem(), where RsaJwk is a type
    r"|\b(?:function\*?|fn|fun|def)\s+(?:self\.)?([A-Za-z_]\w*)"             # JS/TS, Rust, Kotlin, Python, Ruby
    r"|^\s*@(?:interface|implementation)\s+\w+\s*\(\s*(\w+)\s*\)|^\s*@implementation\s+([A-Za-z_]\w*)"           # Objective-C: @interface NSString (MD5)
    r"|\bfunc\s+(?=[A-Za-z_]\w*\s*[(<])([A-Za-z_]\w*)"                        # Swift
    r"|\bfunc\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)"                              # Go (with or without receiver)
    r"|^\s*([A-Za-z_$][\w$]*)\s*:\s*(?:async\s*)?function\b"                   # JS: md5Hex: function (text) {. In quotes it is the entry of a table: "secp256k1": function () {
    r"|^\s*(?:(?:public|private|protected|internal|static|final|override|async|abstract|virtual|sealed|export)\s+)+"
    r"(?:[\w<>\[\],.?]+\s+)?([A-Za-z_$][\w$]*)\s*\("                        # Java / C# / TS methods, EC_KEY_free$handle() in generated bindings
    r"|^(?:(?:static|inline|extern|const|unsigned|struct)\s+)*(?!(?:return|await|yield|throw|raise|new|delete|else|do|case|assert|puts|p|print(?:ln)?|echo|not|and|or|in|is|if|unless|while|until|when|typeof|sh|bat|error|log)\s)"
    r"[A-Za-z_][\w:]*(?:\s+|\s*\*+\s*)\**([A-Za-z_]\w*)\s*\([^;]*$"   # C: EVP_PKEY *make_rsa_key(void); C++: std::string make_md5(…)
    r"|^\s*\[\[\w+\]\]\s*(?:(?:static|inline|virtual|const|constexpr)\s+)*[A-Za-z_][\w:<>]*\s+[*&]?([A-Za-z_]\w*)\s*\("     # C++, in a header: [[nodiscard]] std::string make_md5(…);
    r"|^([A-Za-z_]\w*)\((?:const\s+|struct\s+)*\w+(?:\s+|\s*\*+\s*)\w+[,)]"   # C, return type on the line above: ngx_ssl_dhparam(ngx_conf_t *cf, …
    r"|^\s*extern\s+(?:\"C\"\s+)?(?:[A-Za-z_]\w*(?:\s+|\s*\*+\s*))+([A-Za-z_]\w*)\s*\("                    # …and announced without the names of what it takes: extern void des2key(unsigned char *, short);
    r"|^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_]\w*)\s*=\s*(?:async\s*)?(?:function\b|\([^()]*\)\s*(?::\s*[\w<>\[\], |]+)?\s*=>|\w+\s*=>)"   # JS: const makeRsaKey = () => {
    r"|^\s*(?:typedef\s[^;{]*?|\}\s*)([A-Za-z_]\w*)\s*(?:\[[^\]]*\]\s*)*;"          # C: typedef EVP_MD_CTX *my_md5_ctx;  typedef struct { … } MD5_CTX;  typedef unsigned char DES_cblock[8];
    r"|^\s*public\s+static\s+String\s+(\w+)\s*;"                                # Java: the name of a text of the interface, public static String error_md5_title;
    r"|\b(?:class|interface|enum|trait|protocol|record|mixin)\s+([A-Za-z_]\w*)(?=\s*(?:[<({:\[]|extends\b|implements\b|with\b|on\b|private\b|protected\b|@\w|$))"      # interface PublicRsaJwk {
    r"|\bstruct\s+([A-Za-z_]\w*)(?=\s*(?:[<{:]|$))"
    # Scala and Kotlin: object Md5Util {. Not `case object` nor `data object`, the values of an enumeration
    r"|(?<!case )(?<!data )\bobject\s+([A-Za-z_]\w*)(?=\s*(?:[{:]|extends\b|with\b|$))"
    r"|\bextension\s+([A-Za-z_]\w*)(?=\s*(?:<[^{}]*>)?\s+on\b)"                # Dart: extension RsaPem on RSAPublicKey {
    r"|^\s*lazy\s+val\s+`?([A-Za-z_][\w-]*)`?(?=\s*=\s*\(?\s*(?:project|crossProject|Project)\b)"         # sbt: lazy val `rsa-utils` = project
    r"|^\s*(?:(?:export|public|private|internal|pub(?:\([^)]*\))?)\s+)*(?:type|typealias|typedef)\s+([A-Za-z_]\w*)(?=\s*(?:<[^=]*>|\[[^=]*\])?\s*(?:=|struct\b|interface\b))")      # type RsaJwk = {, type rsaKey struct {


GO_RECEIVER = re.compile(r"^(\s*func\s+)\([^)]*\)")      # func (key rsaSigningKey) Sign(…): the type whose method this is


# …and where it is announced: - (NSString *)sha1:(NSString *)text (Objective-C), int hex2bin_sha1(const char *hex, …); in a header. The
# parameters have a type: return md5(x); is a call.
C_LIKE = {".c", ".cpp", ".h", ".java", ".cs"}
PROTOTYPE = re.compile(
    r"^\s*[-+]\s*\([^()]*(?:\([^()]*\))?[^()]*\)\s*([A-Za-z_]\w*)"
    r"|^\s*(?!(?:return|else|throw|new|delete|case|goto|co_\w+|typedef|using|sizeof|await|yield|do)\b)(?:[A-Za-z_][\w:]*(?:<[^<>;()]*>)?(?:\s+|\s*[*&]+\s*)){1,5}([A-Za-z_]\w*)\s*\("
    r"(?=\s*(?:void\s*)?\)|\s*(?:(?:const|struct|unsigned|enum)\s+)*[A-Za-z_][\w:]*(?:<[^<>;()]*>)?(?:\s+(?:const\s+)?[*&]*\s*|\s*[*&]+\s*(?:const\s+)?)[A-Za-z_]\w*\s*[,)\[=])[^;{}]*\)[^;{}()]*;\s*$")
# C++, the type on the line above: RC4::process(unsigned char const* data, size_t len), k5_md4_hash(…; a destructor; RC4_init(…) override
MEMBER = re.compile(r"^((?:[A-Za-z_]\w*::)+~?[A-Za-z_]\w*)\s*\((?!.*;\s*$)|^\s*(?:virtual\s+)?((?:[A-Za-z_]\w*::)*~[A-Za-z_]\w*)\s*\("
                    r"|^\s+([A-Za-z_]\w*)\s*\([^;{}]*\)\s*(?:const\s*)?(?:noexcept\s*)?(?:override|final)\b"
                    r"|^([A-Za-z_]\w*)\s*\((?=\s*(?:(?:const|struct|unsigned|signed|enum|volatile)\s+)*[A-Za-z_][\w:]*(?:<[^<>;()]*>)?(?:\s*(?:const\b)?\s*[*&]+\s*(?:const\s+)?|\s+(?:const\s+)?)[A-Za-z_]\w*\s*(?:[,)\[=]|$))(?!.*;\s*$)")
# …or anything that looks like a call and has a brace on the next line: RC4Cipher()
HEADER = re.compile(r"^\s*(?!(?:if|for|while|switch|catch|foreach|using|lock|synchronized|else|do|return|fixed)\b)([A-Za-z_]\w*)\s*\([^;{}()]*\)\s*(?:(?:const|noexcept|override|final|throws\s+[\w., ]+)\s*)*$")
# Dart, Groovy, Java and C#, where a method needs no modifier: String md5(String s) {, Future<String> computeMd5(File f) async {. The type before the name tells it
# from a call; `md5(x)` after println, return or await has none. C++ also writes variables that way: MD5 md5(data);
TYPED_EXT = {".dart", ".groovy", ".java", ".cs"}
_TYPE = r"(?:void|int|long|short|byte|char|boolean|bool|float|double|num|dynamic|string|(?:[a-z]\w*\.)?[A-Z_$][\w$]*(?:\.[A-Z]\w*)*)(?:<[^;=]*>)?(?:\[\])*\??"
TYPED = re.compile(r"^\s*(?:@\w+(?:\([^()]*\))?\s+)*(?:(?:static|external|abstract|covariant|late|final|synchronized|default|native|async|override|new)\s+)*" + _TYPE + r"\s+([A-Za-z_$][\w$]*)\s*(?:<[^()]*>)?\(")
# …and their constructors: MD5Error(this.message); factory RSAKey.decode(Uint8List data) {, const Sha1();. What they are given has a type, or no value
_PARAM = r"\s*(?:[\[{]\s*)?(?:(?:this|super)\.|@\w|(?:required|final|covariant)\s|" + _TYPE + r"\s+[a-z_$][\w$]*\s*(?:[,)=}\]]|$))"
CONSTRUCTOR = re.compile(r"^\s*(?:(?:const|external)\s+)*(?:factory\s+([A-Z_$][\w$]*(?:\.\w+)?)\s*(?:[(<=]|$)|([A-Z_$][\w$]*(?:\.\w+)?)\s*\((?=" + _PARAM + r"|\s*\)\s*(?:[:{]|=>|throws\b)|\{\s*$))")
FIRST_PARAM = re.compile(_PARAM)                # …on the next line
OPENS = re.compile(r"^\s*(?:const\s+)?([A-Z_$][\w$]*(?:\.\w+)?)\s*\(\s*$")
EMPTY = re.compile(r"^\s*(?:const\s+)?([A-Z_$][\w$]*(?:\.\w+)?)\s*\(\s*\)\s*;\s*$")
GOES_ON = re.compile(r"(?:[=(,\[?:&|+]|=>|\breturn|\bawait|\bthrow)\s*$")           # …after a line that ends like this, it is a value
GROOVY_VAR = re.compile(r"^\s*(?:(?:final|static|private|public|protected)\s+)*def\s+\w+\s*(?:[=;,)]|in\b|$)")              # def md5 = file.md5()
# PowerShell: function global:New-RsaKey {, whatever the capitals
PS_DECL = re.compile(r"^\s*(?:function|filter|class|enum)\s+(?:(?:global|script|local|private):)?([A-Za-z_][\w-]*)", re.IGNORECASE)
# …and what a script writes on the screen: Write-Host "MD5: $($h.Hash)"
SCREEN = re.compile(r"\bwrite-(?:host|verbose|debug|warning|information|error|progress|log\w*)\b[^|;]*$|\bShould(?:Process|Continue)\([^)]*$", re.IGNORECASE)
# …and what a script writes on a page or in the console: alert("invalid RSA key"), title.textContent = "SHA-1: " + hash. The tags stay: <option value="RS256">
ON_PAGE = re.compile(r"(?:(?:\b(?:alert|confirm|prompt|document\.write(?:ln)?|console\.(?:log|info|debug|warn|error))|\.(?:text|html))\(|\.(?:textContent|innerText|innerHTML|outerHTML|title|placeholder|alt)\s*\+?=)\s*"
                     r"(?:(?:\"[^\"]*\"|'[^']*'|`[^`]*`|[\w.$\[\]()]+)\s*[+,]\s*)*$")
TAG = re.compile(r"</?[A-Za-z][^<>]*>")
# …the place of an element on it: $("#md5token"); and an address given to a request: .load("crypto/hashing/md5")
SELECTOR = re.compile(r"[\"'`][#.][A-Za-z][\w-]*[\"'`]")
REQUEST = re.compile(r"(?:\bfetch|\$\.(?:get|post|getJSON)|\baxios(?:\.\w+)?|\.load)\(\s*$")
# Terraform: the name given to a resource (resource "azurerm_disk_encryption_set" "des")
TF_NAME = re.compile(r"^(\s*(?:resource|data)\s+\"[^\"]*\"\s+)\"[^\"]*\"")


def _blank(code: str, m, groups: int) -> str:
    g = next(i for i in range(1, groups + 1) if m.group(i))
    return code[:m.start(g)] + "_" * (m.end(g) - m.start(g)) + code[m.end(g):]


def mask_decl(code: str, ext: str = "", after: str = "", before: str = "") -> str:
    """The name of a function or of a type where it is defined. `after`, `before`: the next and the previous line of the file."""
    code = GO_RECEIVER.sub(r"\1", code)
    m = PS_DECL.match(code) if ext == ".ps1" else None if ext == ".groovy" and GROOVY_VAR.match(code) else DECL_NAME.search(code)
    if not m and ext in TYPED_EXT:
        m = TYPED.match(code) or (CONSTRUCTOR.match(code) if ext != ".cs" else None)                # C#: ComputeMd5(this.path); is a call
        if not m and ext == ".dart":
            m = (OPENS.match(code) if FIRST_PARAM.match(after) else None) or (EMPTY.match(code) if not GOES_ON.search(before) else None)
    if m:
        return _blank(code, m, m.re.groups)
    if ext in C_LIKE:
        m = PROTOTYPE.match(code) or MEMBER.match(code) or (HEADER.match(code) if after.lstrip().startswith("{") else None)
        return _blank(code, m, m.re.groups) if m else code
    return TF_NAME.sub(r'\1"_"', code) if ext in (".tf", ".hcl") else code


# A variable named after the initials of its type (DisplayServerAndroid *dsa, des: DiskEncryptionSet) has nothing to do with the algorithm
# In a minified file (lines of thousands of characters) a two-letter name is chance: DH=1,FH=2; or a register of SHA-512: this._ch,this._dh,this._eh
MINIFIED = 1000
SHORT = re.compile(r"(?<![A-Za-z0-9_])DH(?![A-Za-z0-9_])|(?<=\._)dh(?![A-Za-z0-9_])")
INITIALS_OF = ("rsa", "dsa", "dss", "des", "ecc")
INITIALS = re.compile(r"\b([A-Z][a-z0-9]+(?:[A-Z][a-z0-9]*){1,3})(?:<[^<>\n]*>)?\s*[*&]?\s*\b(rsa|dsa|dss|des|ecc)\b|\b(rsa|dsa|dss|des|ecc)\s*(?::=?|=)\s*[*&]?(?:new\s+)?(?:\w+\.)?([A-Z][a-z0-9]+(?:[A-Z][a-z0-9]*){1,3})\b")


def initials(text: str) -> list:
    """The names of a file that are only the initials of a type."""
    out = []
    for m in INITIALS.finditer(text):
        kind, name = (m.group(1), m.group(2)) if m.group(2) else (m.group(4), m.group(3))
        if name not in out and re.sub(r"[^A-Z]", "", kind).lower() == name:
            out.append(name)
    return out


# rotateRsa: "/admin/keys/rsa/rotate": the name of a page, like its address
ROUTE_ENTRY = re.compile(r"^\s*(?:\w+\s+){0,4}[\"']?[\w$-]+[\"']?\s*[:=]\s*([\"'`])(.*)\1\s*[,;]?\s*$")
# YAML and .properties values are not quoted: "description: The MD5 hash of the input."
PLAIN_EXT = {".yaml", ".yml", ".properties"}
PLAIN_VALUE = re.compile(r"^\s*(?:-\s+)*(?:[\w.\\ -]+?\s*[:=]\s*)?(.*?)\s*$")
SENTENCE = re.compile(r"(?:[A-ZÀ-ÖØ-Þ].*|.*[.!?:])")
COMMAND = re.compile(r"[={}$|`]|\s--?\w")


# A line of text in the middle of code (the help message of a heredoc): five plain words, and nothing that code is made of
NOT_TEXT = re.compile(r"[(){}\[\]=<>$\"'`|&\\]|;\s*$|\s--?\w")


def text_line(code: str) -> bool:
    return len(PROSE_WORD.findall(code)) >= 5 and not NOT_TEXT.search(code)


def plain_prose(code: str) -> bool:
    """An unquoted value written as a sentence: starts with a capital or ends with a full stop, 3+ plain words, no command."""
    value = PLAIN_VALUE.match(code).group(1)
    return bool(SENTENCE.fullmatch(value)) and is_prose(value) and not COMMAND.search(value)


# A text shown to people, however short: displayName: 'MD5 Hash', Usage: "Checksum (default/md5)", "description": "* `hmac-md5` - MD5 HMAC". Not
# 'description': 'md5:9e107d9d…', a checksum of the text
LABEL = re.compile(r"^(\s*(?:-\s+)?[\"']?(?:(?:displayName|label|description|placeholder|hint|tooltip|help|(?:help|helper|label|hint|error|counter)Text|summary|title|caption|Usage|Help|Short|Long|Description|[a-z]\w*(?:Label|Placeholder|Tooltip|Hint|Title|Caption))[\"']?\s*(?::|=>)|(?:description|\.(?:desc|description|help))\s*=(?!=))\s*)"
                   r"(?![\"'`]?\w+:[0-9a-f]{16})(?=\S)")
# …and in the middle of a line: { label: 'ECC', value: item.ecc }
INNER_LABEL = re.compile(r"(?<=[{,(])(\s*[\"']?(?:label|placeholder|tooltip|title|caption|(?:help|helper|label|hint|error|counter)Text|[a-z]\w*(?:Label|Placeholder|Tooltip|Hint|Title|Caption))[\"']?\s*:\s*)(" + STRING_LIT.pattern + ")")
# …and in a tag: <Field label="MD5" value={file.md5}>
PROP_LABEL = re.compile(r"(?<=\s)((?:label|title|placeholder|tooltip|caption|heading|hint|alt|aria-[a-z]+|[a-z]\w*(?:Label|Title|Placeholder|Tooltip|Caption|Hint|Text))=)(" + STRING_LIT.pattern + ")")
# { name: 'RSA 2048', value: 'rsa_2048' } over two lines: the name is the label of a choice
CHOICE = re.compile(r"^(\s*name\s*:\s*)(?=[\"'`])")
VALUE = re.compile(r"\s*value\s*:")
# the name of a text of the interface: I18N_FORM_SMTP_AUTHENTICATION_CRAM_MD5
# …R.string.md5_checksum (Android), LocaleKeys.md5, L10n.md5, context.l10n.md5, AppLocalizations.of(context)!.md5 (Flutter, iOS)
TEXT_NAME = re.compile(r"(?<![A-Za-z0-9_])(?:I18N_\w+|(?:R|Res|MR)\.strings?\.\w+|LocaleKeys\.\w+|\w*Messages\.[a-z]\w*|L10n(?:\.(?!of\b)\w+)+|l10n[!?]?\.\w+|(?:S|L10n|\w*Localizations)\.(?:of\([^()]*\)|current)[!?]?\.\w+)")
# …and what a widget of Flutter, Jetpack Compose or SwiftUI writes on the screen, or a program in its console: Text('SHA-1 hash'), println("MD5: " + md5)
TEXT_EXT = {".dart", ".kt", ".swift", ".scala", ".groovy", ".java", ".cs"}
SHOWN_TEXT = re.compile(r"(?<![A-Za-z0-9_])(?:(?:Selectable|AutoSize)?Text(?:Span)?\(\s*(?:text\s*[:=]\s*)?|(?:debugPrint|print(?:ln|Trace|Status|Warning|Error|Box)?|WriteLine)(?:\(|\s)\s*)$")
# …and the help of a command: "Usage: hash <md5|sha1> <file>", "  --alg <name>   Algorithm: RS256, RS384", what a function says of another one: "MD5_Init() failed", and a sentence, however short: "MD5 algorithm."
HELP = re.compile(r"[\"'`](?:\\n|\s)*(?:[Uu]sage\s*:|--?[A-Za-z][\w-]*(?:[ =]?[<\[][^<>\[\]]*[>\]])?(?:\s{2,}|\\t)[\s\\t]*[A-Z(]|\w+\(\)\s*(?:->|[:=]\s*%|failed|error|returned)|[A-Z][^\"'`{}]*\s[a-z/-]+\.(?:\\n)*[\"'`]$)")
TRANSLATES = re.compile(r"\.(?:tr|i18n|plural)\b")            # the function that translates comes after the string: 'keys.rsa'.tr()
# the text between two tags, in a string that builds a page or in JSX: "<h3>RSA key</h3>". Not <option>RS256</option>, where it is the value
_TAG = r"(?:h[1-6]|p|div|span|td|th|li|dt|dd|b|strong|i|em|u|small|a|button|label|legend|caption|title|summary|figcaption|code|pre|font|center)"
MARKUP_TEXT = re.compile(r"(?<![\w$)\]])(<" + _TAG + r"(?:\s[^<>]*)?(?<!=)>)[^<>{}\"'`$]+|(?<=[>}\"'`])[^<>{}\"'`$]+(?=</" + _TAG + r"\s*>)")
# the usage of a command: printf("  [--tls-engine-kpass-sha1]\n")
USAGE = re.compile(r"\[--?\w[\w-]*(?:[ =|][^\[\]]*)?\]")


def mask_label(code: str, ext: str = "", after: str = "") -> str:
    """The text of a label or of a description. `after`: the next line of the file."""
    m = LABEL.match(code) or (CHOICE.match(code) if ext in (".js", ".ts") and VALUE.match(after) else None)
    if not m:
        code = INNER_LABEL.sub(r'\1""', code)
        return PROP_LABEL.sub(r'\1""', code) if ext in (".js", ".ts") else code
    text = TEMPLATE_LIT.match(code, m.end())
    if not text and ext not in PLAIN_EXT:            # a variable, a call: code
        return code
    return m.group(1) + '"' + " ".join(INTERP.findall(code[m.end():text.end() if text else None])) + '"' + (code[text.end():] if text else "")


def mask_prose(code: str, ext: str = "") -> str:
    """Strings meant for humans (3+ plain words), URLs or route paths, and names of source files are not uses."""
    m = ROUTE_ENTRY.match(code)
    if m and route_like(m.group(2)):
        return ""
    code = SRC_FILE.sub('""', code)
    def sub(m):
        text = m.group(0)
        before = m.string[max(0, m.start() - BEFORE):m.start()]
        script = ext in (".js", ".ts")
        page = ON_PAGE.search(before) if script else ext in TEXT_EXT and SHOWN_TEXT.search(before)
        if script and (SELECTOR.fullmatch(text) or ("/" in text and REQUEST.search(before))):
            return '"' + " ".join(INTERP.findall(text)) + '"'
        if page or HELP.match(text) or is_prose(text, before) or route_like(text[1:-1]) or TRANSLATED.search(before) or (ext == ".ps1" and SCREEN.search(before)) or (ext == ".dart" and TRANSLATES.match(m.string, m.end())):
            return '"' + " ".join(INTERP.findall(text) + (TAG.findall(text) if page else [])) + '"'     # interpolated code stays: "…/#{Digest::MD5.hexdigest(e)}"
        return USAGE.sub("", text) if "[-" in text else text
    return (TEMPLATE_LIT if ext in TEMPLATE_EXT else STRING_LIT).sub(sub, code)


# A variable called sha1 on a line about commits holds a commit id (git cherry-pick $sha1, rel.Sha1 = commit.ID): not a use.
# A call (sha1(…), Sha1::new) or an option (--object-format=sha1) still counts.
GIT_LINE = re.compile(r"\bcommit(?:s|_?(?:id|sha|hash|oid))?\b|\brev-parse\b|\bcherry-pick\b|\bcommit_sha1\b|(?-i:(?<=[a-z])Commits?(?![a-z])|\bcommit(?=[A-Z])|\boid\.(?:getName|name)\b|\bgit_oid_\w+\()", re.IGNORECASE)
GIT_ID = re.compile(r"(?<![A-Za-z0-9_=-])sha1(?![A-Za-z0-9_(]|::|\.\w+\()", re.IGNORECASE)


# …and so does $sha1 in a command of git, next to a branch or in a message about a commit: git push origin "$sha1:refs/heads/x", branches: [[name: '${sha1}']]
GIT_COMMAND = re.compile(r"\bgit\s+(?:-\S+\s+\S+\s+)?[a-z]+\b|\bGitSCM\b|\bghprb|\brefs/|\bbranch(?:es)?\b", re.IGNORECASE)
GIT_VAR = re.compile(r"\$(?:sha1(?![A-Za-z0-9_])|\{sha1\})", re.IGNORECASE)


def mask_commit(code: str) -> str:
    """Before mask_prose(), which would leave ${sha1} alone out of "git push origin ${sha1}"."""
    return GIT_VAR.sub("_", code) if "sha1" in code.lower() and (GIT_COMMAND.search(code) or GIT_LINE.search(code)) else code


def mask_git(code: str) -> str:
    return GIT_ID.sub("_", code) if "sha1" in code.lower() and GIT_LINE.search(code) else code


# …and in the whole file, once a line has said it (val sha1 = oid.getName) and when nothing there computes a hash or checks a file
HASHED = re.compile(r"sha-1|sha1\s*\(|sha1(?:sum|::|\.(?!(?:startsWith|substr(?:ing)?|slice|take|trim|isEmpty|nonEmpty|length|equals|toString)\()\w+\()|[\"'`]sha1[\"'`]|\"\s+!?==?\s+sha1(?=\s*(?:\n|$))|sha-?256|md5|digest|hashlib|hmac|checksum|fingerprint", re.IGNORECASE)


# …or when its type says it: git_oid sha1; or a second one next to it: hashcmp(const unsigned char *sha1, const unsigned char *sha2)
OBJECT_ID = re.compile(r"\b(?:git_oid|(?:struct\s+)?object_id)\s*\*?\s*(?:\w+\s*,\s*)*sha1\b|\*\s*sha1\s*,[^;{}()]{0,40}\*\s*sha2\b")
SHA1_NAME = r"(?<![\"'`])sha1(?!\()"


def commit_names(text: str) -> list:
    """How the file writes the variable that holds a commit id: sha1, Sha1."""
    if "sha1" in text and OBJECT_ID.search(text):
        return [SHA1_NAME]
    if "sha1" not in text.lower() or not GIT_LINE.search(text) or HASHED.search(text):
        return []
    return sorted({m.group(0) for line in text.split("\n") if "sha1" in line.lower() and GIT_LINE.search(line) for m in GIT_ID.finditer(line)})


# An address is not a use, quoted or not: `DOCS_URL=https://…/md5-removal` in a .env, a link in a YAML value.
URL = re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s\"'`<>]+", re.IGNORECASE)
# …except the addresses that identify an algorithm in XML signatures: http://www.w3.org/2001/04/xmldsig-more#rsa-sha256
XML_ALG = re.compile(r"\bhttps?://www\.w3\.org/\d{4}/(?:\d\d/)?xml(?:dsig|enc)[\w-]*#", re.IGNORECASE)
# nginx / Apache: the path of a `location` block names a page (`location = /legacy/md5-check`).
LOCATION = re.compile(r"^(\s*<?location(?:match)?\s+(?:[=~^*]+\s*)?)(\S+)", re.IGNORECASE)


# Interpolations inside a URL or a message are code: "https://…/#{Digest::MD5.hexdigest(e)}", `https://…/${md5(e)}`, "… $md5sum"; even open at the end of the line.
INTERP = re.compile(r"[#$]\{[^}]*(?:\}|$)|\$[A-Za-z_]\w*")


def _blank_url(url: str) -> str:
    out, last = [], 0
    for m in INTERP.finditer(url):
        out += ["_" * (m.start() - last), m.group(0)]
        last = m.end()
    return "".join(out) + "_" * (len(url) - last)


def mask_url(code: str) -> str:
    code = URL.sub(lambda m: _blank_url(m.group(0)), XML_ALG.sub("", code))
    m = LOCATION.match(code)
    return code[:m.start(2)] + "_" * len(m.group(2)) + code[m.end(2):] if m else code


SUPPRESS = re.compile(r"pqc:\s*ignore", re.IGNORECASE)
DOCKER_FROM = re.compile(r"^\s*FROM\s", re.IGNORECASE)
DOCKER_STAGE = re.compile(r"--from=\S+", re.IGNORECASE)


def mask_docker(code: str) -> str:
    """Dockerfile: an image or build-stage name (FROM rsa-signer:1.2, COPY --from=ecdsa-build) is not a use of the algorithm."""
    return "" if DOCKER_FROM.match(code) else DOCKER_STAGE.sub("--from=_", code)


# ---------------------------------------------------------------- Reading
def is_test(rel: str) -> bool:
    """Test code, from its path in the project ("/" between folders)."""
    *dirs, name = rel.split("/")
    return any(TEST_DIR.fullmatch(d) for d in dirs) or bool(TEST_FILE.search(name) or TEST_SOURCES.search(rel)) or ("spec" in dirs and name.endswith(".rb"))


def _holds_code(folder) -> bool:
    for _, dirnames, filenames in os.walk(folder):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        if any(file_kind(n) in EXTENSIONS for n in filenames):
            return True
    return False


def _walk(root, all_folders=False, aside=None):
    """Paths in the project, "/" between folders, outside SKIP_DIRS and, unless all_folders, outside the folders that hold no code of its own
    (folders.py). aside: receives the names of those where there was something to read, {"folders": set, "packages": set}."""
    folders = Folders()
    for dirpath, dirnames, filenames in os.walk(root):
        base = os.path.relpath(dirpath, root).replace(os.sep, "/")
        base = "" if base == "." else base + "/"
        if ".gitignore" in filenames:
            try:
                folders.learn(base[:-1], read_text(os.path.join(dirpath, ".gitignore")))
            except OSError:
                pass
        for d in [d for d in dirnames if d in SKIP_DIRS and not folders.brought_back(base + d)]:
            dirnames.remove(d)
            # by its name alone, when no .gitignore says that it holds dependencies: the report names it, in case it holds the project's own code
            if aside is not None and not d.startswith(".") and folders.state(base + d) == "in" and _holds_code(os.path.join(dirpath, d)):
                aside["packages"].add(base + d)
        if all_folders:
            yield from (base + n for n in filenames)
            continue
        for n in filenames:
            if folders.reads(base + n):
                yield base + n
            elif aside is not None and file_kind(n) in EXTENSIONS:
                aside["folders"].add(folders.name(base[:-1]))
        for d in [d for d in dirnames if folders.state(base + d) == "aside"]:
            dirnames.remove(d)
            if aside is not None and folders.name(base + d) not in aside["folders"] and _holds_code(os.path.join(dirpath, d)):
                aside["folders"].add(folders.name(base + d))


def why_left_out(rel, include_tests=False, include_vendored=False):
    """"vendored", "tests", "translations", or None for a file to read."""
    if not include_vendored and any(VENDOR_DIR.fullmatch(d) for d in rel.split("/")[:-1]):
        return "vendored"
    if not include_tests and is_test(rel):
        return "tests"
    return "translations" if TRANSLATION.search(rel) else None


def iter_files(root, include_tests=False, include_vendored=False, all_folders=False):
    for rel in _walk(root, all_folders):
        kind = file_kind(rel)
        if (kind in EXTENSIONS or kind in NAMELESS) and not why_left_out(rel, include_tests, include_vendored):
            path = os.path.join(root, rel)
            if (kind in EXTENSIONS or kind_of(path) in EXTENSIONS) and _size(path) <= MAX_READ:
                yield path


def left_out(root, include_tests=False, include_vendored=False, all_folders=False):
    """Files of a type the scanner reads that it left out on purpose: {"tests": number, "vendored": number, "translations": number, "folders": [names], "packages": [names], "large": [names]}."""
    aside, n = {"folders": set(), "packages": set(), "large": set()}, Counter()
    for rel in _walk(root, all_folders, aside):
        if file_kind(rel) in EXTENSIONS:
            why = why_left_out(rel, include_tests, include_vendored)
            n[why] += 1
            if not why and _size(os.path.join(root, rel)) > MAX_READ:
                aside["large"].add(rel)
    return {**{k: n[k] for k in ("tests", "vendored", "translations") if n[k]}, **{k: sorted(v - {None}) for k, v in aside.items() if v - {None}}}


def unread_code(root, include_tests=False, include_vendored=False, all_folders=False):
    """Source files in a language the rules do not cover, as {language: number of files}, most numerous first."""
    return unread_files(root, include_tests, include_vendored, all_folders)[0]


def unread_files(root, include_tests=False, include_vendored=False, all_folders=False):
    """(unread_code(), what these files count for in the share of the code that was read)."""
    n, weight = Counter(), 0
    for rel in _walk(root, all_folders):
        ext = os.path.splitext(rel.lower())[1]
        if (ext in UNREAD or ext in NAMELESS) and not why_left_out(rel, include_tests, include_vendored):
            path = os.path.join(root, rel)
            language = UNREAD.get(ext if ext in UNREAD else kind_of(path))
            if language:
                n[language] += 1
                weight += unread_weight(_size(path), language)
    if n["Pascal"] and n["Puppet"]:                 # .pp is Pascal's too
        n["Pascal"] += n.pop("Puppet")
    return dict(sorted(((k, v) for k, v in n.items() if v), key=lambda kv: (-kv[1], kv[0]))), weight


def _size(path) -> int:
    try:
        return os.path.getsize(path)
    except OSError:                                 # a link to nowhere
        return 0


def file_kind(path: str) -> str:
    """Extension used to pick the comment syntax; a few configuration files are known by name."""
    name = os.path.basename(path).lower()
    if re.fullmatch(r"\.env(?:\.[\w.-]+)?", name):        # .env, .env.production, .env.example
        return ".env"
    if (name in ("dockerfile", "containerfile") or re.fullmatch(r"(?:docker|container)file\.[\w.-]+|[\w.-]+\.(?:dockerfile|containerfile)", name)) \
            and not re.search(r"\.(?:md|txt|rst|adoc|html|orig|bak|dockerignore)$", name):
        return ".dockerfile"                                # Dockerfile, Dockerfile.prod, api.Dockerfile, Containerfile
    if re.fullmatch(r"jenkinsfile[._-][\w.-]+|[\w.-]+[._-]jenkinsfile", name) and not re.search(r"\.(?:md|txt|rst|adoc|html|orig|bak|ya?ml|json)$", name):
        return ".groovy"                                    # Jenkinsfile.release, ci.Jenkinsfile
    if re.search(r"\.d\.[cm]?ts$", name):                 # TypeScript's declarations describe code that is elsewhere, often Node's or the browser's: not read
        return ".d.ts"
    ext = os.path.splitext(name)[1]
    return KNOWN_NAMES.get(name) or ALIASES.get(ext, ext)


def kind_of(path: str) -> str:
    """file_kind(), or for a file whose name says nothing what its first line says: ".sh" for #!/usr/bin/env bash."""
    kind = file_kind(path)
    if kind not in NAMELESS or not os.path.isfile(path):
        return kind
    try:
        with open(path, "rb") as f:
            return script_kind(f.read(HEAD).decode("utf-8-sig", errors="ignore").replace("\r\n", "\n")) or kind
    except OSError:
        return kind


def strip_powershell(line: str, in_block: bool):
    """The same for PowerShell: # to the end of the line, <# … #> over several. Its escape character is ` and \\ only separates folders: strings come out
    written as in the other languages ("C:\\Keys\\" becomes "C:/Keys/", `" becomes \\")."""
    out, i, quote = [], 0, None
    while i < len(line):
        c, nxt = line[i], line[i + 1: i + 2]
        if in_block:
            in_block = not (c == "#" and nxt == ">")
            i += 1 if in_block else 2
        elif c == "`" and quote != "'":              # an escaped character, or a line that goes on
            out.append("\\" + nxt if nxt in ('"', "'") else " ")
            i += 2
        elif quote:
            quote = None if c == quote else quote
            out.append("/" if c == "\\" else c)
            i += 1
        elif c == "<" and nxt == "#":
            in_block, i = True, i + 2
        elif c == "#" and (not i or line[i - 1] in " \t;(){}|,"):         # not in the middle of a word
            break
        else:
            quote = c if c in "\"'" else None
            out.append("/" if c == "\\" else c)
            i += 1
    return "".join(out), in_block


# JavaScript: a regular expression can hold // and /*, as in replace(/^https?:\/\//, ""); what comes before it
REGEX_LIT = re.compile(r"/(?![/*>])(?:[^\\/\[]|\\.|\[(?:[^\]\\]|\\.)*\])+/")
REGEX_EXT = {".js", ".ts", ".groovy"}
REGEX_AFTER = re.compile(r"(?:^|[(,=:\[!&|?;+~]|\b(?:return|typeof|case))\s*$")


def strip_comment(line: str, ext: str, in_block: bool):
    """Strip comments from a line (respecting strings). Returns (code, in_block)."""
    if ext == ".ps1":
        return strip_powershell(line, in_block)
    if not in_block and "/" not in line and "#" not in line:        # no comment can start here
        return line, False
    out, i, quote = [], 0, None
    while i < len(line):
        c, nxt = line[i], line[i + 1: i + 2]
        if in_block:
            if c == "*" and nxt == "/":
                in_block, i = False, i + 2
                continue
            i += 1
            continue
        if quote:
            out.append(c)
            if c == "\\":
                out.append(nxt); i += 2; continue
            if c == quote:
                quote = None
        elif c in "\"'`":
            quote = c; out.append(c)
        elif c == "/" and ext in REGEX_EXT and nxt not in "/*" and REGEX_AFTER.search("".join(out[-12:])) and (m := REGEX_LIT.match(line, i)):
            out.append(m.group(0))
            i = m.end()
            continue
        elif ext in SLASH_COMMENT and c == "/" and nxt == "/":
            break
        elif ext in SLASH_COMMENT and c == "/" and nxt == "*":
            in_block, i = True, i + 2
            continue
        elif c == "#" and (ext in HASH_COMMENT or ext == ".php" and nxt != "[" and (not "".join(out).strip() or out[-1].isspace() and nxt in " #")):        # PHP has both; #[Route('/')] is an attribute
            break
        else:
            out.append(c)
        i += 1
    return "".join(out), in_block


def _finding(rule_id, rel, lineno, raw_line):
    r = RULES_BY_ID[rule_id]
    return {"rule": r.id, "algorithm": r.algorithm, "risk": r.risk, "threat": r.threat,
            "recommendation": r.recommendation, "file": rel, "line": lineno,
            "snippet": raw_line.strip()[:160]}


HALT = "__HALT_COMPILER"
QT_TS = re.compile(r"\ufeff?\s*<(?:\?xml|!DOCTYPE TS)")
# An inventory of cryptography is not a use of it: the JSON reports of an earlier `pqc scan`, `pqc tls` or `pqc diff` left in
# the folder, a CycloneDX bill of materials
INVENTORY = re.compile(r"\ufeff?\s*(?:\[?\s*\{\s*\"target\"\s*:\s*\"(?:[^\"\\]|\\.)*\"\s*,\s*\"(?:files_scanned|score)\"|\{\s*\"score\"\s*:\s*\[[^\]]*\]\s*,\s*\"grade\""
                       r"|\{[^{}]{0,400}\"bomFormat\"\s*:\s*\"CycloneDX\")")


def scan_file(path, root):
    """The findings of a file."""
    return read_file(path, root)[0]


def read_text(path) -> str:
    """The text of a file: UTF-8, or UTF-16 when it starts with the mark of that encoding, as many older Windows scripts do."""
    with open(path, "rb") as f:
        data = f.read()
    text = data.decode("utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig", errors="ignore")
    return text.replace("\r\n", "\n").replace("\r", "\n")


def read_file(path, root, ignore=Ignore()):
    """(findings, what the project's list or a `pqc: ignore` comment takes out) for a file."""
    return _read(path, root, ignore)[:2]


def _read(path, root, ignore):
    """read_file(), and what the file counts for in the share of the code that was read."""
    try:
        text = read_text(path)
    except OSError:
        return [], [], 0
    rel = os.path.relpath(path, root)
    lines = text.splitlines()
    ext = kind_of(path)
    entries = ignore.at(rel)
    weight = read_weight(_size(path), ext, text)

    if ext == ".php" and "\0" in text and HALT in text:          # what follows is data, the archive that a .phar carries
        text = text[:text.index(HALT)]
        lines = text.splitlines()
    if (ext == ".ts" and QT_TS.match(text)) or (ext == ".json" and INVENTORY.match(text)):          # a Qt translation file, in XML: not TypeScript
        return [], [], 0
    hits = python_hits(text, entries) if ext == ".py" else None
    if hits is None:                      # regex (other languages or invalid Python)
        hits = regex_hits(lines, ext, entries)
    kept, out = settle(hits, lines, ignore.marks)
    raw = lambda n: lines[n - 1] if 0 < n <= len(lines) else ""
    return ([_finding(rule_id, rel, n, raw(n)) for rule_id, n in kept],
            [dict(_finding(rule_id, rel, n, raw(n)), ignored_by=by) for rule_id, n, by in out], weight)


def code_lines(lines, ext):
    """(line number, code) of the lines where a rule may match, after comments, imports, prose, routes and declared
    names are masked. docs/scan-engine.js is a line-by-line port of this function and of settle() (tests/test_scan_js.py)."""
    text = "\n".join(lines)
    needles = needles_in(text)
    if not needles:
        return
    about = subjects(text)                     # of a page too: what its text speaks of tells what its code is about
    if ext in markup.KINDS:                    # a Vue or Svelte component, an HTML page: its code, read like TypeScript
        text = markup.code_of(text, ext)
        lines, ext = text.split("\n"), ".ts"
    if (listed := without_lists(text)) != text:
        lines = listed.split("\n")
    names = initials(text) if any(n in INITIALS_OF for n in needles) else []
    if "rc4" in needles or "md4" in needles or "md5" in needles:
        names += numbered(text)
    names += commit_names(text) if "sha" in needles else []
    names = [r"(?<![A-Za-z0-9_])(?:" + "|".join(names) + r")(?![A-Za-z0-9_])"] if names else []
    fish = any(n in NEEDLES["BLOWFISH"] for n in needles)
    if fish and OTHER_FISH.search(text):
        names.append(NOT_CIPHER.pattern)
        fish = False
    if SYMMETRIC_BOX.search(text):
        names.append(SEALED_BOX.pattern)
    fish = fish and bool(FISH_NAME.search(text) and CIPHERS.search(text))
    names = re.compile("|".join(names)) if names else None
    in_block, importing, braces = False, "", 0                                    # importing: what closes the imports of a Go or Dart file
    start = DART_IMPORT if ext == ".dart" else IMPORT_START if ext in BRACE_IMPORT_EXT or ext == ".go" else None
    opens, closes = ("<#", "#>") if ext == ".ps1" else ("/*", "*/")
    last = text.count("\n", 0, text.rfind(closes) + 1) + 1                       # the line where the last comment closes
    for lineno, raw in enumerate(lines, 1):
        # nothing to find here, and nothing that changes how the next lines are read: no comment to open, no import over several lines
        named = about and len(raw) <= MINIFIED and any(s.name.search(raw) for s in about)
        if not in_block and not braces and not importing and opens not in raw and not named and not may_match(raw, needles) and not (start and start.match(raw)):
            continue
        code, in_block = strip_comment(raw, ext, in_block)
        in_block = in_block and lineno < last      # never closed, it was not a comment but a path (static/*) in a text over several lines
        if ext in BRACE_IMPORT_EXT:            # import { a, md5 } from "x" and use crate::{ … }; over several lines
            if braces > 0:
                braces += code.count("{") - code.count("}")
                continue
            if IMPORT_OPEN.match(code):
                braces = code.count("{") - code.count("}")
                continue
        if importing or (ext == ".go" and GO_IMPORT.match(code)) or (ext == ".dart" and DART_IMPORT.match(code)):         # import ( "crypto/rsa" ... ) blocks
            closing = importing or (")" if ext == ".go" else ";")
            importing = "" if closing in code else closing
            continue
        if ext == ".dockerfile":
            code = mask_docker(code)
        if not (named or may_match(code, needles)) or IMPORT_LINE.match(code) or LINT.match(code) or (ext == ".json" and DEP_ENTRY.match(code)) or (ext in (".yaml", ".yml") and DEP_YAML.match(code)) \
                or (ext in PLAIN_EXT and plain_prose(code)) or text_line(code):
            continue
        after = lines[lineno] if lineno < len(lines) else ""
        code = mask_label(allowed(MARKUP_TEXT.sub(r"\1", TEXT_NAME.sub("_", BLOB.sub("_", code)))), ext, after)
        if ext in BUILD_EXT:
            code = LIBRARY.sub('""', code)
        code = mask_git(mask_decl(mask_prose(mask_url(mask_commit(code)), ext), ext, after, lines[lineno - 2] if lineno > 1 else ""))
        if len(raw) > MINIFIED:
            code = SHORT.sub("_", code)
        if names:
            code = names.sub("_", code)
        if fish:
            code = FISH_NAME.sub(r"\g<0>" + CIPHERS_HERE, code)
        yield lineno, in_context(code, about) if named else code


def regex_hits(lines, ext, entries=()):
    """(rule id, line number, entry of the project's list that takes it out or None) for every rule matching a line."""
    return [(rule_id, lineno, by) for lineno, code in code_lines(lines, ext) for rule_id, by in judge(code, matching, entries)]


def settle(hits, lines, marks=True):
    """One finding per line and threat family (the first rule in RULES order wins): ([(rule, line)] to report,
    [(rule, line, by)] taken out by the project's list or by a `pqc: ignore` comment)."""
    order = {r.id: i for i, r in enumerate(RULES)}
    kept, out = {}, {}
    for rule_id, lineno, by in sorted(hits, key=lambda h: (h[1], order[h[0]])):
        if marks and 0 < lineno <= len(lines) and SUPPRESS.search(lines[lineno - 1]):
            by = MARK
        key = (lineno, family(rule_id))
        if by:
            out.setdefault(key, (rule_id, lineno, by))
        else:
            kept.setdefault(key, (rule_id, lineno))
    return list(kept.values()), [v for k, v in out.items() if k not in kept]


def scan(root, include_tests=False, include_vendored=False):
    """(number of files read, findings)."""
    return scan_project(root, include_tests, include_vendored)[:2]


def scan_project(root, include_tests=False, include_vendored=False, ignore=Ignore(), all_folders=False):
    """(number of files read, findings, findings taken out by the project's list or by a `pqc: ignore` comment, what the files count for: coverage.py)."""
    findings, out, n_files, weight = [], [], 0, 0
    for path in iter_files(root, include_tests, include_vendored, all_folders):
        n_files += 1
        kept, ignored, w = _read(path, root, ignore)
        findings += kept
        out += ignored
        weight += w
    for xs in (findings, out):
        xs.sort(key=lambda f: (RISK_ORDER[f["risk"]], f["file"], f["line"]))
    return n_files, findings, out, weight


# ---------------------------------------------------------------- Score
WEIGHT = {CRITICAL: 20, HIGH: 8, MEDIUM: 4, INFO: 0}


def readiness_score(findings):
    """Score 0-100, independent of the project's size.

    What matters is WHICH vulnerable algorithms are used, not how many lines call them.
    Each distinct algorithm costs its risk weight, increased by at most x2 with the breadth
    of its use (log2 of the number of occurrences, capped).
      e.g. RSA used once -> -20; RSA used 64 times -> -40 (not -1280).
    """
    per_algo = Counter((f["rule"], f["risk"]) for f in findings)
    penalty = sum(WEIGHT[risk] * (1 + min(1.0, math.log2(n) / 6)) for (_, risk), n in per_algo.items())
    return max(0, round(100 - penalty))


def grade(score):
    return "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "E" if score >= 20 else "F"


# ---------------------------------------------------------------- Report
SHOWN_FOLDERS, SHOWN_LANGUAGES = 4, 8


def unread_text(unread):
    """"Dart (120), Scala (3)"."""
    return ", ".join([f"{k} ({v})" for k, v in (unread or {}).items()][:SHOWN_LANGUAGES]) + ("…" if len(unread or {}) > SHOWN_LANGUAGES else "")


def read_note(unread, part=None, partial=False, scored=True, say=t, language=None):
    """What the report says of the code that was not read: the share that was, when it is known, and the languages of the rest. "" when all of it was read."""
    if not unread and not (partial and scored):
        return ""
    out = []
    if scored:                                      # without a score, that no file was read is already said
        if part is not None:
            x = share_text(part, language or lang())
            out.append(say("md_partial", x=x) if partial else say("md_share", x=x))
        elif partial:
            out.append(say("md_nocode"))
    if unread:
        out.append(say("md_unread", x=unread_text(unread)))
        if scored:
            out.append(say("md_silent_most" if partial else "md_silent"))
    return "> " + ("" if scored and part is not None and part >= NEARLY_ALL else "⚠️ ") + " ".join(out) + "\n"


def plain(line):
    """A line of the Markdown report as the terminal shows it."""
    return line.strip("> \n").replace("⚠️ ", "").replace("`", "").replace("**", "")


def left_text(left):
    """"24 test files (`--include-tests` reads them), 3 translation files, 2 folders set aside by `.gitignore` or by their name (`dist`, `web/out`; …)"."""
    names = lambda v: ", ".join(md_code(x) for x in v[:SHOWN_FOLDERS]) + ("…" if len(v) > SHOWN_FOLDERS else "")
    return ", ".join(t("md_left_" + k, n=len(v), x=names(v)) if isinstance(v, list) else t("md_left_" + k, n=v) for k, v in (left or {}).items())


def md_text(s):
    """A sentence written by the project, safe in a Markdown table: no markup, no link, no mention."""
    return re.sub(r"([\\`*_\[\]<>|@#!])", r"\\\1", " ".join(s.split()))


def md_code(s):
    """A name or a path in a code span of a Markdown table."""
    return "`" + s.replace("`", "'").replace("|", "\\|") + "`"


def ignored_md(ignored):
    """What the project asks not to count: a table, or nothing."""
    rows = ignored_rows(ignored or {})
    if not rows and not (ignored or {}).get("wrong"):
        return []
    out = [t("md_ignored"), "|---|---|---|"] if rows else []
    for label, n, reason in rows:
        out.append(f"| {t('md_ignored_lines') if label == MARK else md_code(label)} | {n} | {t('md_ignored_online') if label == MARK else md_text(reason) or t('md_ignored_noreason')} |")
    for k, (n, text) in enumerate(ignored.get("wrong", [])):
        out.append(("" if k else "\n") + t("md_ignored_wrong", n=n, x=text.replace("`", "'")[:120]))
    return out


def to_markdown(root, n_files, findings, score, unread=None, left=None, ignored=None, part=None, partial=False):
    counts = Counter(f["risk"] for f in findings)
    note = read_note(unread, part, partial, score is not None)
    out = [
        t("md_title", name=os.path.basename(os.path.abspath(root))),
        t("md_generated", date=date.today().isoformat(), n=n_files),
        t("md_score", score=score, grade=grade(score), most=t("md_most") if partial else "") if score is not None else t("md_noscore"),
    ] + ([note] if note else []) + ([t("md_left", x=left_text(left))] if left else []) + [
        t("md_table"), "|---|---|",
    ]
    for risk in (CRITICAL, HIGH, MEDIUM, INFO):
        out.append(f"| {t('risk_' + risk)} | {counts.get(risk, 0)} |")
    out += ignored_md(ignored)
    out.append(t("md_plan"))
    by_algo = {}
    for f in findings:
        by_algo.setdefault((f["risk"], f["algorithm"]), []).append(f)
    for (risk, algo), items in sorted(by_algo.items(), key=lambda kv: RISK_ORDER[kv[0][0]]):
        out.append(f"### [{t('risk_' + risk)}] {algo} — {len(items)} occurrence(s)")
        out.append(t("md_threat", x=items[0]['threat']))
        out.append(t("md_migration", x=items[0]['recommendation']))
        for it in items[:10]:
            out.append(f"  - `{it['file']}:{it['line']}` → `{it['snippet']}`")
        if len(items) > 10:
            out.append(t("md_more", n=len(items) - 10))
        out.append("")
    return "\n".join(out)


def run(path, out, include_tests=False, cbom=False, sarif=False, deps=True, certs=True, include_vendored=False, ignore=True, all_folders=False):
    listed = load_ignore(path) if ignore else EVERYTHING
    n_files, findings, taken_out, code = scan_project(path, include_tests, include_vendored, listed, all_folders)
    (unread, more), left = (f(path, include_tests, include_vendored, all_folders) for f in (unread_files, left_out))
    part, partial = share(code, more, left)                     # of the code, that was read; too small for the score to speak for the project
    ignored = ignored_summary(listed, taken_out, path)
    score = readiness_score(findings) if n_files else None       # no file read: no score, rather than a misleading 100/100
    mark = grade(score) if n_files else None
    dependencies = []
    if deps:
        from .deps import scan_dependencies, to_markdown as deps_markdown
        dependencies = scan_dependencies(path)
    certificates = []
    if certs:
        from .certs import scan_certificates, to_markdown as certs_markdown
        certificates = scan_certificates(path)
    with open(out + ".json", "w", encoding="utf-8") as f:
        json.dump({"target": path, "files_scanned": n_files, "score": score, "grade": mark, "read_share": part, "partial": partial, "unread": unread, "left_out": left, "ignored": ignored,
                   "findings": findings, "dependencies": dependencies, "certificates": certificates}, f, ensure_ascii=False, indent=2)
    with open(out + ".md", "w", encoding="utf-8") as f:
        f.write(to_markdown(path, n_files, findings, score, unread, left, ignored, part, partial) + (deps_markdown(dependencies) if dependencies else "")
                + (certs_markdown(certificates) if certificates else ""))
    if cbom:
        from .cbom import write as write_cbom
        write_cbom(out + ".cdx.json", path, findings, score, mark, dependencies, certificates, ignored, part, partial)
    if sarif:
        from .sarif import write as write_sarif
        write_sarif(out + ".sarif", path, findings)
    print(" | ".join([t("scan_files", n=n_files), t("scan_found", n=len(findings)), t("scan_score", score=score, grade=mark, most=t("md_most") if partial else "")])
          if n_files else t("scan_noscore", path=path))
    note = read_note(unread, part, partial, bool(n_files))
    if note:
        print(plain(note))
    if left:
        print(plain(t("md_left", x=left_text(left))))
    if ignored_rows(ignored):
        print(t("scan_ignored", x=", ".join(f"{t('md_ignored_lines').replace('`', '') if label == MARK else label} ({n})" for label, n, _ in ignored_rows(ignored))))
    for n, text in ignored.get("wrong", []):
        print(plain(t("md_ignored_wrong", n=n, x=text[:120])))
    print(f"-> {out}.json / {out}.md" + (f" / {out}.cdx.json (CycloneDX 1.6 CBOM)" if cbom else "")
          + (f" / {out}.sarif (GitHub code scanning)" if sarif else ""))
    return score


def add_args(p):
    p.add_argument("path", help=t("scan_path"))
    p.add_argument("--out", default="pqc_report", help=t("scan_out"))
    p.add_argument("--include-tests", action="store_true", help=t("scan_tests"))
    p.add_argument("--include-vendored", action="store_true", help=t("scan_vendored"))
    p.add_argument("--all-folders", action="store_true", help=t("scan_all_folders"))
    p.add_argument("--no-ignore", action="store_true", help=t("scan_noignore"))
    p.add_argument("--cbom", action="store_true", help=t("scan_cbom"))
    p.add_argument("--sarif", action="store_true", help=t("scan_sarif"))
    p.add_argument("--no-deps", action="store_true", help=t("scan_nodeps"))
    p.add_argument("--no-certs", action="store_true", help=t("scan_nocerts"))
    p.add_argument("--min-score", type=int, default=None, help=t("scan_min"))
    add_lang_arg(p)


def main(argv=None):
    p = argparse.ArgumentParser(description=t("scan_desc"))
    add_args(p)
    a = p.parse_args(argv)
    set_lang(a.lang)
    score = run(a.path, a.out, a.include_tests, a.cbom, a.sarif, not a.no_deps, not a.no_certs, a.include_vendored, not a.no_ignore, a.all_folders)
    if a.min_score is not None and (score is None or score < a.min_score):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
