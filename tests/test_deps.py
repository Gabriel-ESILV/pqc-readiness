"""Dependency manifests: which declared versions already support post-quantum cryptography."""
import json

import pytest

from pqc.deps import bounds, scan_dependencies, status

MANIFESTS = {
    "api/requirements.txt": "cryptography==46.0.1  # pinned last year\nrequests>=2.31\nrsa>=4.9\n",
    "api/pyproject.toml": '[project]\nname = "x"\ndependencies = ["cryptography>=48", "ecdsa"]\n',
    "web/package.json": json.dumps({"dependencies": {"node-rsa": "^1.1.1", "@noble/post-quantum": "^0.5.0", "express": "^4.19.0"},
                                    "engines": {"node": ">=20"}}, indent=2),
    "svc/go.mod": "module example.com/svc\n\ngo 1.22\n\nrequire (\n\tgolang.org/x/crypto v0.31.0\n\tgithub.com/cloudflare/circl v1.6.1\n)\n",
    "legacy/pom.xml": """<project xmlns="http://maven.apache.org/POM/4.0.0">
  <properties><maven.compiler.release>17</maven.compiler.release><bc.version>1.78.1</bc.version></properties>
  <dependencies>
    <dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk18on</artifactId><version>${bc.version}</version></dependency>
    <dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk15on</artifactId><version>1.70</version></dependency>
  </dependencies>
</project>""",
    "edge/Cargo.toml": '[package]\nname = "edge"\n\n[dependencies]\nrustls = "0.23"\nml-kem = "0.2"\nrsa = { version = "0.9" }\n',
    "win/App.csproj": "<Project><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>",
    "node_modules/x/package.json": json.dumps({"dependencies": {"node-rsa": "1.0.0"}}),     # vendored: skipped
}


@pytest.fixture
def project(tmp_path):
    for rel, text in MANIFESTS.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return tmp_path


def test_every_manifest_type_is_read(project):
    got = {(d["file"], d["name"]): d["status"] for d in scan_dependencies(str(project))}
    assert got == {
        ("api/requirements.txt", "cryptography"): "upgrade",
        ("api/requirements.txt", "rsa"): "classical",
        ("api/pyproject.toml", "cryptography"): "ready",
        ("api/pyproject.toml", "ecdsa"): "classical",
        ("web/package.json", "node-rsa"): "classical",
        ("web/package.json", "@noble/post-quantum"): "pqc",
        ("web/package.json", "node"): "check",
        ("svc/go.mod", "go"): "upgrade",
        ("svc/go.mod", "golang.org/x/crypto"): "upgrade",
        ("svc/go.mod", "github.com/cloudflare/circl"): "pqc",
        ("legacy/pom.xml", "java"): "upgrade",
        ("legacy/pom.xml", "org.bouncycastle:bcprov-jdk18on"): "upgrade",      # ${bc.version} resolved to 1.78.1
        ("legacy/pom.xml", "org.bouncycastle:bcprov-jdk15on"): "upgrade",      # artifact renamed
        ("edge/Cargo.toml", "rustls"): "check",                                 # "0.23" allows 0.23.0 … 0.23.x
        ("edge/Cargo.toml", "ml-kem"): "pqc",
        ("edge/Cargo.toml", "rsa"): "classical",
        ("win/App.csproj", "dotnet"): "upgrade",
    }


def test_lines_messages_and_sources(project):
    deps = {(d["file"], d["name"]): d for d in scan_dependencies(str(project))}
    c = deps[("api/requirements.txt", "cryptography")]
    assert c["line"] == 1 and c["minimum"] == "48" and "upgrade to 48" in c["message"] and c["source"].startswith("https://")
    assert deps[("svc/go.mod", "golang.org/x/crypto")]["line"] == 6
    assert "JDK 27" in deps[("legacy/pom.xml", "java")]["message"]
    assert "bcprov-jdk18on" in deps[("legacy/pom.xml", "org.bouncycastle:bcprov-jdk15on")]["message"]
    assert all(d["source"].startswith("https://") for d in deps.values() if d["status"] in ("upgrade", "check", "ready"))


@pytest.mark.parametrize("spec,eco,expected", [
    ("==46.0.1", "pypi", "upgrade"), (">=41", "pypi", "check"), (">=42,<47", "pypi", "upgrade"), ("==49.0.0", "pypi", "ready"),
    ("~=47.0", "pypi", "upgrade"), ("", "pypi", "check"), ("<=48", "pypi", "check")])
def test_python_specifiers(spec, eco, expected):
    assert status(spec, "48", eco) == expected


@pytest.mark.parametrize("spec,eco,minimum,expected", [
    ("0.23", "cargo", "0.23.27", "check"), ("0.23.30", "cargo", "0.23.27", "ready"), ("0.22", "cargo", "0.23.27", "upgrade"),
    ("1.22", "go", "1.24", "upgrade"), ("1.24.2", "go", "1.24", "ready"), ("v0.31.0", "go", "0.38.0", "upgrade"),
    ("^22.0.0", "npm", "24.5.0", "upgrade"), (">=24.5", "npm", "24.5.0", "ready"), ("24.x", "npm", "24.5.0", "check"),
    ("1.78.1", "maven", "1.79", "upgrade"), ("10.0", "nuget", "10.0", "ready")])
def test_other_ecosystems(spec, eco, minimum, expected):
    assert status(spec, minimum, eco) == expected


def test_bounds_of_a_caret_on_zero_major():
    assert bounds("^0.5.0", "npm") == ("0.5.0", "0.6", False)


def test_report_and_cbom_include_dependencies(project, tmp_path):
    from pqc.scanner import run
    out = str(tmp_path / "r")
    run(str(project), out, cbom=True)
    rep = json.load(open(out + ".json"))
    assert len(rep["dependencies"]) == 17
    md = open(out + ".md").read()
    assert "## Dependencies and post-quantum support" in md and "⬆️ upgrade" in md
    bom = json.load(open(out + ".cdx.json"))
    libs = [c for c in bom["components"] if c["type"] in ("library", "platform")]
    assert len(libs) == 17 and any(c.get("purl") == "pkg:pypi/cryptography@46.0.1" for c in libs)
    run(str(project), out + "2", deps=False)
    assert json.load(open(out + "2.json"))["dependencies"] == []


def test_cbom_with_dependencies_is_valid_cyclonedx_1_6(project, tmp_path):
    pytest.importorskip("cyclonedx")
    from cyclonedx.schema import SchemaVersion
    from cyclonedx.validation.json import JsonStrictValidator
    from pqc.scanner import run
    run(str(project), str(tmp_path / "r"), cbom=True)
    assert JsonStrictValidator(SchemaVersion.V1_6).validate_str(open(tmp_path / "r.cdx.json").read()) is None
