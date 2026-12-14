"""pre-commit hook: only what the commit adds is judged; moved files and reviewed lines pass; private keys never."""
import os
import shutil
import subprocess

import pytest

from pqc.hook import main

pytestmark = pytest.mark.skipif(not shutil.which("git"), reason="git not installed")
RSA = "from cryptography.hazmat.primitives.asymmetric import rsa\n\ndef key():\n    return rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"


def git(*args):
    subprocess.run(["git", *args], check=True, capture_output=True)


@pytest.fixture
def repo(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    git("init", "-q"); git("config", "user.email", "t@t"); git("config", "user.name", "t")
    (tmp_path / "legacy.py").write_text(RSA)
    git("add", "."); git("commit", "-qm", "base")
    return tmp_path


def staged(path, text, mode="w"):
    with open(path, mode) as f:
        f.write(text)
    git("add", path)


def test_existing_code_does_not_block(repo):
    staged("legacy.py", "\n# a comment\n", "a")
    assert main(["legacy.py"]) == 0


def test_added_vulnerable_line_blocks(repo, capsys):
    staged("legacy.py", "\nimport hashlib\nh = hashlib.md5(b'x').hexdigest()\n", "a")
    assert main(["legacy.py"]) == 1
    out = capsys.readouterr().out
    assert "legacy.py:7  MD5 [HIGH]" in out and "RSA" not in out


def test_reviewed_line_passes(repo):
    staged("legacy.py", "\nimport hashlib\nh = hashlib.md5(b'x').hexdigest()  # pqc: ignore\n", "a")
    assert main(["legacy.py"]) == 0


def test_moved_file_passes(repo):
    os.mkdir("old"); git("mv", "legacy.py", "old/legacy.py")
    assert main(["old/legacy.py"]) == 0
    assert main(["--all", "old/legacy.py"]) == 1          # whole-file mode still sees the RSA


def test_new_file_and_fail_on(repo):
    staged("web.js", 'const k = crypto.subtle.generateKey({ name: "AES-GCM", length: 128 }, true, ["encrypt"]);\n')
    assert main(["web.js"]) == 0                           # MEDIUM only warns by default
    assert main(["--fail-on", "medium", "web.js"]) == 1


def test_private_key_always_blocks(repo, capsys):
    from cryptography.hazmat.primitives import serialization as s
    from cryptography.hazmat.primitives.asymmetric import ec
    pem = ec.generate_private_key(ec.SECP256R1()).private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption())
    with open("deploy.pem", "wb") as f:
        f.write(pem)
    git("add", "deploy.pem")
    assert main(["deploy.pem"]) == 1
    out = capsys.readouterr().out
    assert "private key" in out and pem.decode().splitlines()[1] not in out


def test_outside_git_judges_whole_files(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "a.py").write_text(RSA)
    monkeypatch.setenv("GIT_DIR", str(tmp_path / "nowhere"))
    assert main(["a.py"]) == 1
