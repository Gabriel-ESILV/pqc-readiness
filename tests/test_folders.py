"""Which folders are read (pqc/folders.py): what .gitignore sets aside is not, dist/ and build/ are judged by name. Compared with git, and with the page's port."""
import json
import os
import random
import shutil
import subprocess

import pytest

from pqc import scanner as S
from pqc.folders import Folders, pattern
from pqc.i18n import set_lang

DOCS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "docs")
NODE, GIT = shutil.which("node"), shutil.which("git")
LOAD = "global.self = global; const D = process.argv[1] + '/'; require(D + 'scan-rules.js'); global.PQCIgnore = require(D + 'scan-ignore.js'); global.PQCScan = require(D + 'scan-engine.js');" \
       "const P = require(D + 'scan-project.js'), d = JSON.parse(require('fs').readFileSync(0, 'utf8'));"

GITIGNORES = {
    "": "# outputs\r\ntarget/\n/out\n*.log\n[Bb]in/\nlogs/*\n!logs/keep.py\n**/cache/**\ndocs/_site\n!/docs/_site/\nweb/**/gen\n\\#odd\nweird[\n[z-a]\n.env\ntrailing   \n!vendor/ours\ncoverage\n!*/\n",
    "web": "node_modules\nstatic/gen*\n!static/genuine\n*.tmp\n/dist\n",
    "tools": "*\n!.gitignore\n!run.sh\n",
    "lib/deep": "!target\nx?z\n",
}


def files_of(gitignores, seed):
    """Paths made of the words of these .gitignore files, at several depths."""
    rng = random.Random(seed)
    words = ["target", "out", "a.log", "bin", "Bin", "logs", "keep.py", "cache", "docs", "_site", "web", "gen", "#odd", "weird[", ".env", "trailing", "vendor", "ours", "coverage", "static", "genuine", "x.tmp",
             "dist", "tools", "run.sh", "lib", "deep", "xyz", "src", "main.py", "a", "b.c"]
    return sorted({"/".join(rng.choice(words) for _ in range(rng.randint(1, 5))) for _ in range(900)} | {(k + "/" if k else "") + x for k in gitignores for x in words})


@pytest.mark.skipif(GIT is None, reason="git not installed")
@pytest.mark.parametrize("seed", [1, 2, 3])
def test_same_answer_as_git(tmp_path, seed):
    root, made = str(tmp_path), {}
    subprocess.run([GIT, "init", "-q", root], check=True)
    for k, text in GITIGNORES.items():
        os.makedirs(os.path.join(root, k), exist_ok=True)
        open(os.path.join(root, k, ".gitignore"), "w", newline="").write(text)
    for p in sorted(files_of(GITIGNORES, seed), key=lambda p: -p.count("/")):          # really created: git then knows a file from a folder
        full = os.path.join(root, p)
        try:
            os.makedirs(os.path.dirname(full), exist_ok=True)
            if not os.path.isdir(full):
                open(full, "a").close()
            made[p] = os.path.isdir(full)
        except OSError:                           # one of its folders is already a file
            pass
    said = subprocess.run([GIT, "-C", root, "-c", "core.excludesFile=/dev/null", "check-ignore", "--no-index", "--stdin", "-z"], input="\0".join(made), capture_output=True, text=True).stdout
    said, folders = set(filter(None, said.split("\0"))), Folders()
    for k, text in GITIGNORES.items():
        folders.learn(k, text)
    parents = lambda p: ["/".join(p.split("/")[:i]) for i in range(1, p.count("/") + 1)]
    mine = {p for p, is_dir in made.items() if any(folders.ignored(x, True) for x in parents(p)) or folders.ignored(p, is_dir)}
    assert len(made) > 300 and len(said) > 100
    assert mine == said, sorted(mine ^ said)[:10]


@pytest.mark.skipif(NODE is None, reason="node not installed")
def test_the_page_reads_gitignore_the_same_way():
    paths = files_of(GITIGNORES, 7)
    folders = Folders()
    for k, text in GITIGNORES.items():
        folders.learn(k, text)
    want = [[folders.ignored(p, True), folders.ignored(p, False), folders.state(p), folders.reads(p), folders.name(p)] for p in paths]
    got = json.loads(subprocess.run([NODE, "-e", LOAD + "const f = P.folders(d.g); console.log(JSON.stringify(d.p.map((p) => [f.ignored(p, true), f.ignored(p, false), f.state(p), f.reads(p), f.name(p)])));", DOCS],
                                    input=json.dumps({"p": paths, "g": [{"rel": (k + "/" if k else "") + ".gitignore", "text": t} for k, t in GITIGNORES.items()]}), capture_output=True, text=True, check=True).stdout)
    assert got == want and {x[2] for x in want} == {"in", "aside", "content"}


def test_lines_that_say_nothing():
    assert [pattern(x) for x in ("", "   ", "# target/", "!", "/", "\r")] == [None] * 6
    f = Folders()
    f.learn("", "[z-a]\n[\na[bc\n/\n")
    assert not f.ignored("a", True) and f.state("a") == "in" and f.rules[""] is None


@pytest.fixture
def working_folder(tmp_path):
    """A project as it is on a developer's disk, after a build."""
    use = {".py": "import hashlib\nhashlib.md5(b'x')\n", ".js": "crypto.createHash('md5');\n", ".sh": "openssl genrsa 2048\n", ".rs": "let k = RsaPrivateKey::new(&mut rng, 2048);\n", ".c": "MD5_Init(&ctx);\n"}
    files = ["src/app.py", "build/release.sh", "build/out/copy.py", "target/debug/bindings.rs", "web/dist/bundle.js", "web/src/build/plugin.js", ".venv2/lib/x.py", "logs/dump.py", "logs/keep.py", ".idea/run.js",
             "docs/_build/a.js", "empty/notes.txt", "reports/summary.pdf", "lib/dist/deep/b.c", "node_modules/a/i.js"]
    for rel in files:
        p = tmp_path / "app" / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(use.get(p.suffix, ""))
    (tmp_path / "app" / ".gitignore").write_text("target/\n/build/out/\nlogs/*\n!logs/keep.py\n.idea\ndocs/_build\nempty/\nreports/\n.env\n")
    (tmp_path / "app" / ".env").write_text("JWT_ALG=RS256\n")                       # set aside on its own because it is private: read
    (tmp_path / "app" / ".venv2" / ".gitignore").write_text("*\n")                   # what `python -m venv` writes
    return str(tmp_path / "app")


def _read(root, **more):
    return sorted(os.path.relpath(p, root).replace(os.sep, "/") for p in S.iter_files(root, **more))


def test_the_output_of_a_build_is_not_read(working_folder):
    assert _read(working_folder) == [".env", "build/release.sh", "logs/keep.py", "src/app.py", "web/src/build/plugin.js"]
    # .venv2 and .idea are the settings of tools, empty/ and reports/ held nothing to read: not mentioned
    packages = {"packages": ["node_modules"]}                                        # no .gitignore says that it holds dependencies
    assert S.left_out(working_folder) == {"folders": ["build/out", "docs/_build", "lib/dist", "logs", "target", "web/dist"], **packages}
    everything = _read(working_folder, all_folders=True)
    assert len(everything) == 13 and "target/debug/bindings.rs" in everything and not any("node_modules" in x for x in everything)
    assert S.left_out(working_folder, all_folders=True) == packages
    os.remove(os.path.join(working_folder, ".gitignore"))                            # nothing tells build/ from an output any more
    assert "build/release.sh" not in _read(working_folder) and "target/debug/bindings.rs" in _read(working_folder)
    assert S.left_out(working_folder) == {"folders": ["build", "lib/dist", "web/dist", "web/src/build"], **packages}
    for line in ("node_modules\n", "node_modules/*\n", "/node_modules/\n"):           # said, there is nothing to add
        open(os.path.join(working_folder, ".gitignore"), "w").write(line)
        assert "packages" not in S.left_out(working_folder), line


@pytest.mark.skipif(NODE is None, reason="node not installed")
@pytest.mark.parametrize("with_gitignore", [True, False])
def test_the_page_reads_the_same_files(working_folder, with_gitignore):
    if not with_gitignore:
        os.remove(os.path.join(working_folder, ".gitignore"))
    paths = [os.path.relpath(os.path.join(d, f), working_folder).replace(os.sep, "/") for d, _, fs in os.walk(working_folder) for f in fs]
    gitignores = [{"rel": p, "text": open(os.path.join(working_folder, p)).read()} for p in paths if os.path.basename(p) == ".gitignore"]
    got = json.loads(subprocess.run([NODE, "-e", LOAD + "const f = P.folders(d.g); console.log(JSON.stringify([d.p.filter((p) => P.keep(p, false, f)).sort(), P.leftOut(d.p, false, f), P.leftOut(d.p, false, f, {folders: ['build/out', 'x'], packages: ['y/venv']})]));", DOCS],
                                    input=json.dumps({"p": paths, "g": gitignores}), capture_output=True, text=True, check=True).stdout)
    left = S.left_out(working_folder)
    assert got == [_read(working_folder), left, {"folders": sorted({*left["folders"], "build/out", "x"}), "packages": ["node_modules", "y/venv"]}]


@pytest.mark.parametrize("lang, sentence", [
    ("en", "6 folders set aside by `.gitignore` or by their name (`build/out`, `docs/_build`, `lib/dist`, `logs`…; `--all-folders` reads them)"),
    ("fr", "6 dossiers écartés par `.gitignore` ou par leur nom (`build/out`, `docs/_build`, `lib/dist`, `logs`… ; `--all-folders` les lit)")])
def test_the_report_names_them(working_folder, tmp_path, capsys, lang, sentence):
    try:
        S.main([working_folder, "--out", str(tmp_path / "r"), "--lang", lang])
        assert sentence in open(tmp_path / "r.md", encoding="utf-8").read() and sentence.replace("`", "") in capsys.readouterr().out
        report = json.load(open(tmp_path / "r.json", encoding="utf-8"))
        assert report["left_out"]["folders"][-1] == "web/dist" and report["files_scanned"] == 5
        if NODE:
            md = subprocess.run([NODE, "-e", LOAD + "process.stdout.write(P.markdown(d, process.argv[2], '2026-12-24'))", DOCS, lang], input=json.dumps(report), capture_output=True, text=True, check=True).stdout
            assert sentence in md
        S.main([working_folder, "--out", str(tmp_path / "all"), "--lang", lang, "--all-folders"])
        assert json.load(open(tmp_path / "all.json", encoding="utf-8"))["files_scanned"] == 13 and "dist" not in open(tmp_path / "all.md", encoding="utf-8").read().split("|")[0]
    finally:
        set_lang("en")
