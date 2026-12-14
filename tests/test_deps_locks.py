"""Lock files: the version actually installed decides, and crypto libraries pulled in by other packages are listed."""
import json

import pytest

from pqc.deps import scan_dependencies

FILES = {
    # npm: the range allows 24.x, the lock says 4.0.0 for a classical-only library; node-rsa pulled in by "legacy-sdk"
    "web/package.json": json.dumps({"dependencies": {"@noble/post-quantum": "^0.5.0", "legacy-sdk": "^2.0.0"}}),
    "web/package-lock.json": json.dumps({"lockfileVersion": 3, "packages": {
        "": {"name": "web"},
        "node_modules/@noble/post-quantum": {"version": "0.5.2"},
        "node_modules/legacy-sdk": {"version": "2.1.0"},
        "node_modules/legacy-sdk/node_modules/node-rsa": {"version": "1.1.1"}}}),
    # Python with Poetry: ">=41" alone is "check"; the lock says 46.0.1, so "upgrade"
    "api/pyproject.toml": '[project]\nname = "api"\ndependencies = ["cryptography>=41", "requests"]\n',
    "api/poetry.lock": '[[package]]\nname = "cryptography"\nversion = "46.0.1"\n\n[[package]]\nname = "requests"\nversion = "2.32.3"\n\n[[package]]\nname = "rsa"\nversion = "4.9"\n',
    # uv: ">=41" and the lock says 48.0.0, so "ready"
    "svc/pyproject.toml": '[project]\nname = "svc"\ndependencies = ["cryptography>=41"]\n',
    "svc/uv.lock": 'version = 1\n\n[[package]]\nname = "cryptography"\nversion = "48.0.0"\n',
    # Pipfile.lock without a manifest the scanner reads: transitive only
    "batch/Pipfile.lock": json.dumps({"default": {"cryptography": {"version": "==45.0.2"}}, "develop": {}}),
    # Rust: "0.23" is "check"; Cargo.lock has two rustls versions, the lowest decides
    "edge/Cargo.toml": '[package]\nname = "edge"\n\n[dependencies]\nrustls = "0.23"\n',
    "edge/Cargo.lock": 'version = 3\n\n[[package]]\nname = "rustls"\nversion = "0.23.31"\n\n[[package]]\nname = "rustls"\nversion = "0.23.12"\n',
    # yarn v1 and pnpm
    "y/package.json": json.dumps({"dependencies": {"elliptic": "^6.5.0"}}),
    "y/yarn.lock": '# yarn lockfile v1\n\n\nelliptic@^6.5.0:\n  version "6.6.1"\n  resolved "https://registry.yarnpkg.com/elliptic/-/elliptic-6.6.1.tgz"\n',
    "p/package.json": json.dumps({"dependencies": {"@noble/post-quantum": "^0.5.0"}}),
    "p/pnpm-lock.yaml": "lockfileVersion: '9.0'\n\npackages:\n\n  '@noble/post-quantum@0.5.2':\n    resolution: {integrity: sha512-x}\n\n  node-rsa@1.1.1:\n    resolution: {integrity: sha512-y}\n",
}


@pytest.fixture
def repo(tmp_path):
    for rel, text in FILES.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return tmp_path


def by(deps, file, name):
    return next(d for d in deps if d["file"] == file and d["name"] == name)


def test_locked_version_decides(repo):
    deps = scan_dependencies(str(repo))
    c = by(deps, "api/pyproject.toml", "cryptography")
    assert (c["declared"], c["locked"], c["lockfile"], c["status"]) == (">=41", "46.0.1", "api/poetry.lock", "upgrade")
    assert by(deps, "svc/pyproject.toml", "cryptography")["status"] == "ready"
    r = by(deps, "edge/Cargo.toml", "rustls")
    assert (r["locked"], r["status"], r["locked_all"]) == ("0.23.12", "upgrade", ["0.23.12", "0.23.31"])
    assert by(deps, "web/package.json", "@noble/post-quantum")["locked"] == "0.5.2"
    assert by(deps, "y/package.json", "elliptic")["locked"] == "6.6.1"


def test_libraries_pulled_in_by_others(repo):
    deps = scan_dependencies(str(repo))
    t = {(d["file"], d["name"]): d for d in deps if d.get("transitive")}
    assert set(t) == {("web/package-lock.json", "node-rsa"), ("api/poetry.lock", "rsa"),
                      ("batch/Pipfile.lock", "cryptography"), ("p/pnpm-lock.yaml", "node-rsa")}
    assert t[("batch/Pipfile.lock", "cryptography")]["status"] == "upgrade"
    assert t[("web/package-lock.json", "node-rsa")]["status"] == "classical" and t[("web/package-lock.json", "node-rsa")]["declared"] == ""


def test_markdown_and_cbom_show_the_locked_version(repo, tmp_path):
    from pqc.scanner import run
    out = str(tmp_path / "r")
    run(str(repo), out, cbom=True)
    md = open(out + ".md").read()
    assert "`>=41` → `46.0.1`" in md and "*(pulled in)*" in md and "(lowest of 0.23.12, 0.23.31)" in md
    bom = json.load(open(out + ".cdx.json"))
    purls = {c.get("purl") for c in bom["components"]}
    assert "pkg:pypi/cryptography@46.0.1" in purls and "pkg:cargo/rustls@0.23.12" in purls


def test_a_broken_lock_file_is_ignored(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"elliptic": "^6.5.0"}}))
    (tmp_path / "package-lock.json").write_text("{ not json")
    (d,) = scan_dependencies(str(tmp_path))
    assert d["name"] == "elliptic" and "locked" not in d
