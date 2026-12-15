"""`pqc diff`: findings, dependencies and certificates compared between two scan reports."""
import json
import shutil

import pytest
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec

from pqc import diff as D
from pqc.i18n import set_lang
from pqc.scanner import run


@pytest.fixture()
def reports(tmp_path):
    """The demo app, then a change: MD5 replaced, one new RSA key generation, a file moved, dependencies upgraded
    (cryptography 41 -> 48, BouncyCastle renamed artifact, `rsa` package dropped) and a private key committed."""
    b, a = tmp_path / "before", tmp_path / "after"
    shutil.copytree("samples/legacy_bank_app", b)
    shutil.copytree("samples/legacy_bank_app", a)
    (a / "auth.py").write_text((a / "auth.py").read_text().replace("hashlib.md5(pwd.encode()).hexdigest()  # legacy !", "hashlib.sha256(pwd.encode()).hexdigest()"))
    (a / "lib").mkdir()
    shutil.move(a / "server.js", a / "lib" / "server.js")
    (a / "keys.py").write_text("from cryptography.hazmat.primitives.asymmetric import rsa\n\ndef k():\n    return rsa.generate_private_key(public_exponent=65537, key_size=2048)\n")
    (a / "requirements.txt").write_text((a / "requirements.txt").read_text().replace("cryptography==41.0.7", "cryptography==48.0.0").replace("rsa==4.9\n", ""))
    (a / "pom.xml").write_text((a / "pom.xml").read_text().replace("bcprov-jdk15on", "bcprov-jdk18on").replace("<version>1.70</version>", "<version>1.79</version>"))
    (a / "deploy.key").write_bytes(ec.generate_private_key(ec.SECP384R1()).private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
    for d in (b, a):
        run(str(d), str(tmp_path / d.name))
    return json.load(open(tmp_path / "before.json")), json.load(open(tmp_path / "after.json"))


def test_findings(reports):
    d = D.compare(*reports)
    f = d["findings"]
    assert [x["algorithm"] for x in f["added"]] == ["RSA"] and f["added"][0]["file"] == "keys.py"
    assert [x["rule"] for x in f["removed"]] == ["MD5"]
    assert f["moved"] >= 1                                    # server.js moved to lib/: not removed + added
    assert d["score"][1] != d["score"][0]


def test_dependencies_and_rename(reports):
    dd = D.compare(*reports)["dependencies"]
    assert [x["name"] for x in dd["removed"]] == ["rsa"] and dd["added"] == []
    changed = {(x["name"], y["name"]): (x["status"], y["status"]) for x, y in dd["changed"]}
    assert changed[("cryptography", "cryptography")] == ("upgrade", "ready")
    assert changed[("org.bouncycastle:bcprov-jdk15on", "org.bouncycastle:bcprov-jdk18on")] == ("upgrade", "ready")


def test_certificates(reports):
    cd = D.compare(*reports)["certificates"]
    assert [c["file"] for c in cd["added"]] == ["deploy.key"] and cd["added"][0]["kind"] == "private-key"
    assert cd["removed"] == [] and cd["expired"] == []


def test_identical_reports(reports):
    d = D.compare(reports[0], reports[0])
    assert not d["findings"]["added"] and not d["findings"]["removed"]
    set_lang("en")
    md = D.to_markdown(d)
    assert "No cryptography added or removed." in md and md.count("No change.") == 2 and "(unchanged)" in md


def test_old_report_is_not_compared_on_missing_parts(reports):
    old = {k: v for k, v in reports[0].items() if k not in ("dependencies", "certificates")}
    d = D.compare(old, reports[1])
    assert d["dependencies"] is None and d["certificates"] is None
    set_lang("fr")
    md = D.to_markdown(d)
    assert "Non comparées" in md and "Non comparés" in md and "ajouté" in md
    set_lang("en")


def test_cli_fail_on_and_json(reports, tmp_path, capsys):
    b, a = tmp_path / "b.json", tmp_path / "a.json"
    b.write_text(json.dumps(reports[0])); a.write_text(json.dumps(reports[1]))
    D.main([str(b), str(b), "--fail-on", "any"])               # nothing added: exit 0
    with pytest.raises(SystemExit) as e:
        D.main([str(b), str(a), "--fail-on", "critical", "--json", str(tmp_path / "d.json"), "--lang", "en"])
    assert e.value.code == 1
    err = capsys.readouterr().err
    assert "1 finding at" in err and "1 private key" in err
    j = json.load(open(tmp_path / "d.json"))
    assert j["score"] == [reports[0]["score"], reports[1]["score"]] and len(j["dependencies"]["changed"]) == 2


def test_private_key_alone_fails(reports):
    d = D.compare(*reports)
    d["findings"]["added"] = []
    set_lang("en")
    assert D.failures(d, "critical") == ["1 private key"]
    assert D.failures(d, None) == []
