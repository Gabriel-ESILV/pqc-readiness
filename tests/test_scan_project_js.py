"""A project scanned in the page (docs/scan-project.js) must pick the same files as `pqc scan`, give the same findings
and score on every non-Python file (Python files: the tool reads their syntax tree, the page a line pass), write a
report that `pqc dashboard` reads, and produce the same Markdown report sentence for sentence."""
import json
import os
import shutil
import subprocess

import pytest

from pqc import dashboard as D
from pqc import scanner as S
from pqc.i18n import set_lang

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NODE = shutil.which("node")
DOCS = os.path.join(ROOT, "docs")
pytestmark = pytest.mark.skipif(NODE is None, reason="node not installed")

LOAD = (f"global.self = global; require({json.dumps(os.path.join(DOCS, 'scan-rules.js'))});"
        f"global.PQCIgnore = require({json.dumps(os.path.join(DOCS, 'scan-ignore.js'))});"
        f"global.PQCScan = require({json.dumps(os.path.join(DOCS, 'scan-engine.js'))});"
        f"global.PQCDeps = require({json.dumps(os.path.join(DOCS, 'scan-deps.js'))});"
        f"global.PQCCerts = require({json.dumps(os.path.join(DOCS, 'scan-certs.js'))});"
        f"const P = require({json.dumps(os.path.join(DOCS, 'scan-project.js'))});"
        "const d = JSON.parse(require('fs').readFileSync(0, 'utf8'));")


def node(body, data):
    out = subprocess.run([NODE, "-e", LOAD + body], input=json.dumps(data), capture_output=True, text=True, check=True).stdout
    return json.loads(out)


def tree(root):
    """Every file under root, relative, with '/' separators (what the browser gives)."""
    out = []
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d != ".git"]
        out += [os.path.relpath(os.path.join(dp, f), root).replace(os.sep, "/") for f in fns]
    return sorted(out)


@pytest.fixture
def project(tmp_path):
    """A project with folders the tool leaves out (tests, node_modules, a venv) and files it does not read."""
    shutil.copytree(os.path.join(ROOT, "samples", "legacy_bank_app"), tmp_path / "bank")
    for rel, text in {"tests/test_x.py": "import hashlib\nhashlib.md5(b'x')\n", "node_modules/a/i.js": "crypto.createHash('md5')\n",
                      ".venv/lib/r.py": "from Crypto.PublicKey import RSA\n", "docs/notes.md": "RSA-2048 everywhere\n",
                      "app/lib/main.ex": "digest = :crypto.hash(:md5, b)\n", "app/lib/b.ex": "defmodule B do\nend\n", "jobs/core.clj": "(ns core)\n",
                      "mobile/lib/main.dart": "import 'src/md5.dart';\nfinal d = md5.convert(b);\n", "mobile/lib/l10n/app_localizations_fr.dart": "String get a => 'MD5';\n", "mobile/integration_test/a.dart": "md5.convert(b);\n",
                      "jobs/Main.scala": "import java.security.{\n  KeyFactory,\n  MessageDigest\n}\nval d = MessageDigest.getInstance(\"MD5\")\n", "jobs/build.sbt": "exclude(\"META-INF/x.RSA\")\n",
                      "Jenkinsfile": "sh 'openssl genrsa 2048'\n", "android/build.gradle": "def md5 = file.md5()\nexclude 'META-INF/*.RSA'\n", "android/src/integTest/groovy/A.groovy": "x.md5()\n",
                      "web/Login.vue": "<template>\n  <p>RSA</p>\n  <option value=\"rsa\">RSA</option>\n</template>\n<script>\nconst h = md5(x)\n</script>\n",
                      "web/sign.html": "<h1>RSA</h1>\n<select><option value=\"ES256\">RSA</option></select>\n<script>\n// RSA\nconst h = md5(x)\n</script>\n", "web/sign_test.html": "<script>md5(x)</script>\n",
                      "ops/Rotate-Key.ps1": "<#\n .SYNOPSIS makes an RSA key\n#>\n$k = [RSA]::Create(2048)\n", "ops/Rotate-Key.Tests.ps1": "$k = [RSA]::Create(2048)\n",
                      "tests/skipped.exs": "", "web/legacy.mjs": 'const h = createHash("md5");\n', "web/Form.tsx": 'const s = createHash("sha1");\n',
                      "deploy/Dockerfile.prod": "RUN openssl genrsa 2048\n", "src/test/Keys.java": 'KeyPairGenerator.getInstance("RSA");\n',
                      "pay/sign_test.go": "key, _ := rsa.GenerateKey(rand.Reader, 2048)\n", "web/Login.spec.ts": 'createHash("md5");\n', "Bank.Tests/Keys.cs": "MD5.Create();\n",
                      "spec/bank_spec.rb": "Digest::MD5.hexdigest(x)\n", "config/locales/fr.yml": "err: La clé RSA est absente.\n",
                      "vendor/md5/md5.go": "h := md5.New()\n", "third_party/openssl/a_test.c": "RSA_new();\n", "package-lock.json": '{"node-rsa": "1.0.0"}\n',
                      "lib/latest/contest.rb": "Digest::MD5.hexdigest(x)\n"}.items():
        p = tmp_path / "bank" / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return str(tmp_path / "bank")


@pytest.mark.parametrize("include_tests", [False, True])
def test_same_files_as_pqc_scan(include_tests, project):
    for root in (project, ROOT):
        want = sorted(os.path.relpath(p, root).replace(os.sep, "/") for p in S.iter_files(root, include_tests))
        got = node("console.log(JSON.stringify(d.f.filter((f) => P.keep(f, d.t))))", {"f": tree(root), "t": include_tests})
        assert got == want, set(got) ^ set(want)


def test_what_counts_as_test_code_or_translation():
    """Same answer in the tool and in the page, on names met in real projects."""
    yes = ["tests/a.py", "Tests/Http/A.php", "src/test/A.java", "web/__tests__/a.ts", "x/testdata/a.json", "pkg/fixtures/a.yml", "My.Bank.UnitTests/A.cs", "app/src/androidTest/A.kt",
           "a_test.go", "x/a.test.js", "a.spec.tsx", "a.test.mjs", "x/user_spec.rb", "user_test.rb", "spec/support/keys.rb", "test_keys.py", "x/keys_test.py", "conftest.py", "KeysTest.java", "KeysTests.cs",
           "KeysTest.kt", "KeysTest.php", "KeysTests.swift", "BankKitTests/Helper.swift", "src/testFixtures/java/A.java",
           "Get-Hash.Tests.ps1", "keys.tests.psm1", "web/__tests__/Key.vue", "web/hash_test.html", "tests.html", "web/key.test.htm",
           "lib/keys_test.dart", "integration_test/app.dart", "test_driver/app.dart", "KeysTest.scala", "KeysTests.groovy", "src/it/scala/a/Keys.scala", "a/src/integTest/groovy/K.groovy", "src/commonTest/kotlin/K.kt",
           "src/sbt-test/sign/build.sbt", "akka-cluster/src/multi-jvm/scala/K.scala"]
    no = ["src/a.py", "latest/a.go", "contest/a.rb", "e2e/Encrypt.kt", "theme/specs/dark.ts", "engine/mock/Mock.kt", "examples/a.py", "attest.go", "testing.go", "Protest.java", "TestKeys.java", "spec/openapi.yaml",
          "a_testing.py", "greatest.php", "contests/a.py", "Contests/a.py", "Update-Latest.ps1", "TestKey.vue", "latest.html", "speed-test.html", "testing.html", "it/keys.scala", "docs/src/it/index.html", "src/speedTest/index.ts",
          "lib/attest.dart", "KeySpec.scala", "src/main/scala/ParseKeySpec.scala"]
    assert [S.is_test(x) for x in yes + no] == [True] * len(yes) + [False] * len(no)
    text = ["config/locales/server.fr.yml", "locale/fr.json", "src/translations/it.json", "Localization/Core/fr.json", "lang/pt-BR.yaml", "Messages_de.properties", "x/messages.properties", "LocalStrings_ja.properties",
            "i18n/deep/er/fr.json", "nls/a.json", "l10n/pt_BR.js", "src/lang/it.ts", "Resources/data/languages/kgp.php",
            "lib/l10n/app_localizations_fr.dart", "lib/l10n/app_localizations.dart", "lib/gen/strings_pt_BR.g.dart", "lib/i18n/strings.g.dart", "lib/generated/intl/messages_de.dart", "lib/generated/intl/messages_all.dart",
            "lib/generated/l10n.dart", "lib/generated/locale_keys.g.dart", "lib/l10n/en.dart", "lib/core/en_us_translations.dart", "lib/i18n/messages_cs.i18n.dart"]
    code = ["lang/Object.java", "src/lang/parser.ts", "locales/index.js", "kafka_eu.properties", "application.yml", "language.go", "strings.go", "messages.py", "slang/a.json", "lib/messages_async.dart", "lib/strings.dart", "lib/l10n/language_switcher.dart", "lib/localization_util.dart", "lib/message_translator.dart"]
    assert [bool(S.TRANSLATION.search(x)) for x in text + code] == [True] * len(text) + [False] * len(code)
    vendored = ["vendor/a/b.go", "js/Vendor/x.js", "src/third_party/ssl/a.c", "ThirdParty/a.h", "Pods/AFNetworking/a.m", "vendor/tests/a_test.go"]
    ours = ["vendors/a.php", "app/vendor.rb", "deps/a.c", "external/a.c"]
    every = yes + no + text + code + vendored + ours
    want = [S.why_left_out(x) for x in every]
    assert want == ["tests"] * len(yes) + [None] * len(no) + ["translations"] * len(text) + [None] * len(code) + ["vendored"] * len(vendored) + [None] * len(ours)
    assert [S.why_left_out(x, include_tests=True, include_vendored=True) for x in yes + vendored] == [None] * (len(yes) + len(vendored))
    assert node("console.log(JSON.stringify(d.map((x) => PQCScan.whyLeftOut(x, false))))", every) == want


def test_folder_pruning_agrees_with_keep():
    from pqc import deps as DP
    from pqc import certs as CE
    for name in ("node_modules", ".git", "venv"):
        assert name in S.SKIP_DIRS and name in DP.SKIP_DIRS and name in CE.SKIP_DIRS
    assert "build" in DP.SKIP_DIRS and "build" in CE.SKIP_DIRS and S.Folders().state("build") == "aside"
    got = node("const f = P.folders([{rel: '.gitignore', text: 'target/\\nout/\\n'}]); console.log(JSON.stringify(d.map((n) => [P.enter(n), P.enter(n, n, f)])))",
               ["src", "node_modules", "tests", "test", ".git", "venv", "build", "dist", "target", "out"])
    # tests/ is entered even without --include-tests, and a folder .gitignore sets aside too: the dependency and certificate checks read files there
    assert got == [[True, True], [False, False], [True, True], [True, True], [False, False], [False, False], [False, True], [False, False], [True, False], [True, True]]


def test_split_paths():
    got = node("console.log(JSON.stringify(d.map(P.split)))", ["bank/app.py", "bank/src/a/B.java", "alone.go"])
    assert got == [{"top": "bank", "rel": "app.py"}, {"top": "bank", "rel": "src/a/B.java"}, {"top": "", "rel": "alone.go"}]


@pytest.mark.parametrize("lang", ["en", "fr"])
def test_report_matches_pqc_scan_and_feeds_the_dashboard(lang, project):
    set_lang(lang)
    try:
        S.run(project, os.path.join(project, "..", "r"))
        tool = json.load(open(os.path.join(project, "..", "r.json"), encoding="utf-8"))
        n, want = S.scan(project)
        size = lambda r: os.path.getsize(os.path.join(project, r))
        rels = [os.path.relpath(p, project).replace(os.sep, "/") for p in S.iter_files(project)]
        files = [{"rel": r, "size": size(r), "text": open(os.path.join(project, r), encoding="utf-8", errors="ignore").read()} for r in rels]
        from pqc.deps import scan_dependencies
        mani = [{"rel": r, "text": open(os.path.join(project, r), encoding="utf-8", errors="replace").read()} for r in tree(project)]
        import base64
        from pqc.certs import scan_certificates
        certs = [{"rel": r, "b64": base64.b64encode(open(os.path.join(project, r), "rb").read()).decode()} for r in tree(project)]
        rep = node("const cf = d.certs.map((f) => ({rel: f.rel, bytes: new Uint8Array(Buffer.from(f.b64, 'base64'))}))"
                   ".filter((f) => P.certificate(f.rel));"
                   "console.log(JSON.stringify(P.report('bank', d.files, d.lang, d.mani.filter((f) => P.manifest(f.rel)), cf, P.unreadFiles(d.sizes, false), P.leftOut(d.all, false))))",
                   {"files": files, "lang": lang, "mani": mani, "certs": certs, "all": tree(project), "sizes": [{"rel": r, "size": size(r)} for r in tree(project)]})
        assert rep["dependencies"] == scan_dependencies(project) and rep["dependencies"]
        assert rep["certificates"] == scan_certificates(project) and rep["certificates"]
        assert rep["files_scanned"] == n and rep["target"] == "bank"
        assert list(rep) == list(tool) == ["target", "files_scanned", "score", "grade", "read_share", "partial", "unread", "left_out", "ignored", "findings", "dependencies", "certificates"]
        assert rep["read_share"] == tool["read_share"] and 0.9 < rep["read_share"] < 1 and rep["partial"] is tool["partial"] is False
        assert rep["left_out"] == S.left_out(project) == {"tests": 10, "vendored": 2, "translations": 2, "packages": ["node_modules"]}
        assert S.left_out(project, include_tests=True) == node("console.log(JSON.stringify(P.leftOut(d, true)))", tree(project)) == {"vendored": 2, "translations": 2, "packages": ["node_modules"]}
        assert rep["unread"] == S.unread_code(project) == {"Elixir": 2, "Clojure": 1}
        strip = lambda fs: [{**f, "file": f["file"].replace(os.sep, "/")} for f in fs if not f["file"].endswith(".py")]
        assert strip(rep["findings"]) == strip(want) and strip(want)
        assert all(isinstance(f["threat"], str) and isinstance(f["recommendation"], str) for f in rep["findings"])
        assert rep["score"] == S.readiness_score(rep["findings"]) and rep["grade"] == S.grade(rep["score"])
        html = D.build(rep, None)            # the page draws itself from this payload (checked in a browser by hand)
        assert f'"score": {rep["score"]}, "grade": "{rep["grade"]}"' in html
    finally:
        set_lang("en")


@pytest.mark.parametrize("lang", ["en", "fr"])
def test_markdown_matches_pqc_scan(lang, project):
    set_lang(lang)
    try:
        n, found = S.scan(project)
        score = S.readiness_score(found)
        unread = S.unread_code(project)
        rep = {"target": "bank", "files_scanned": n, "score": score, "grade": S.grade(score), "unread": unread, "left_out": S.left_out(project), "findings": found}
        got = subprocess.run([NODE, "-e", LOAD + "process.stdout.write(P.markdown(d.r, d.l, d.date))"],
                             input=json.dumps({"r": rep, "l": lang, "date": S.date.today().isoformat()}),
                             capture_output=True, text=True, check=True).stdout
        assert got == S.to_markdown(project, n, found, score, unread, S.left_out(project)) and "Elixir (2), Clojure (1)" in got
        assert ("10 test files (`--include-tests` reads them), 2 files of copied third-party code (`--include-vendored` reads them), 2 translation files" if lang == "en"
                else "10 fichiers de test (`--include-tests` les lit), 2 fichiers de code tiers recopié (`--include-vendored` les lit), 2 fichiers de traduction") in got
    finally:
        set_lang("en")


@pytest.mark.parametrize("lang", ["en", "fr"])
def test_no_score_when_no_file_is_read(lang, tmp_path):
    """A project whose language is not covered gets no score and no grade, in the page as in the tool."""
    (tmp_path / "bank").mkdir(); (tmp_path / "bank" / "main.ex").write_text("digest = :crypto.hash(b)\n")
    root = str(tmp_path / "bank")
    rep = node("console.log(JSON.stringify([P.report('bank', [], d.lang, [], [], P.unreadFiles(d.all, false)), P.unreadFiles(['tests/a.ex', '.sql', 'x/y.SQL'].map((rel) => ({ rel })), true).unread]))",
               {"lang": lang, "all": [{"rel": r, "size": 27} for r in tree(root)]})
    assert rep[0]["score"] is None and rep[0]["grade"] is None and rep[0]["unread"] == S.unread_code(root) == {"Elixir": 1}
    assert rep[1] == {"Elixir": 1, "SQL": 1}
    set_lang(lang)
    try:
        md = subprocess.run([NODE, "-e", LOAD + "process.stdout.write(P.markdown(d.r, d.l, d.date))"],
                            input=json.dumps({"r": rep[0], "l": lang, "date": S.date.today().isoformat()}), capture_output=True, text=True, check=True).stdout
        assert md == S.to_markdown(root, 0, [], None, {"Elixir": 1}) and "/100" not in md
    finally:
        set_lang("en")
