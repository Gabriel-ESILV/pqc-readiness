"""“Check my site” issues: hostile input handling, quotas, verdicts and comments (network replaced by fakes)."""
import datetime as dt

import pytest

from pqc.sitecheck import Refused, field, normalize, public_addresses, quota, run

NOW = dt.datetime(2026, 12, 11, 12, 0, tzinfo=dt.timezone.utc)


def body(domain, lang="English"):
    return f"### Domain / Domaine\n\n{domain}\n\n### Language / Langue\n\n{lang}\n"


@pytest.mark.parametrize("raw,host", [("https://Www.Example.fr:443/a?b=1", "www.example.fr"), ("example.fr.", "example.fr"),
                                      ("élysée.fr", "xn--lyse-9oad.fr"), ("  impots.gouv.fr  ", "impots.gouv.fr")])
def test_normalize_keeps_only_the_host(raw, host):
    assert normalize(raw) == host


@pytest.mark.parametrize("raw,code", [("127.0.0.1", "ip"), ("[::1]", "ip"), ("10.0.0.1", "ip"), ("foo.local", "private"),
                                      ("metadata.google.internal", "private"), ("user@evil.com", "syntax"), ("x", "syntax"),
                                      ("-bad.fr", "syntax"), ("a" * 64 + ".fr", "syntax"), ("$(id).fr", "syntax"), ("a;b.fr", "syntax")])
def test_normalize_refuses_what_is_not_a_public_name(raw, code):
    with pytest.raises(Refused) as e:
        normalize(raw)
    assert e.value.code == code


def test_names_resolving_to_private_addresses_are_refused(monkeypatch):
    import socket
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("192.168.1.1", 443)), (2, 1, 6, "", ("93.184.215.14", 443))])
    with pytest.raises(Refused) as e:
        public_addresses("192.168.1.1.nip.io")
    assert e.value.code == "private"
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("169.254.169.254", 443))])   # cloud metadata
    with pytest.raises(Refused):
        public_addresses("x.example.com")


def test_quota_per_user_and_global():
    mk = lambda n, user, h: {"number": n, "user": user, "created_at": (NOW - dt.timedelta(hours=h)).isoformat(), "title": "[site check] x.fr"}
    quota([mk(1, "a", 1), mk(2, "a", 30)], "a", 9, NOW)               # one in 24 h: fine
    with pytest.raises(Refused) as e:
        quota([mk(i, "a", 1) for i in range(3)], "a", 9, NOW)
    assert e.value.code == "quota_user"
    with pytest.raises(Refused) as e:
        quota([mk(i, f"u{i}", 2) for i in range(25)], "b", 99, NOW)
    assert e.value.code == "quota_all"
    quota([dict(mk(i, "a", 1), title="Bug report") for i in range(10)], "a", 9, NOW)   # other issues do not count
    quota([mk(i, "a", 1) for i in range(30)], "a", 99, NOW, "OWNER")                    # the maintainer tests freely


def fake_probe(states):
    def probe(h, full=True, timeout=8):
        st = states[h]
        return {"host": h, "state": st, "tls_version": "TLSv1.3" if st != "tls12" else "TLSv1.2",
                "group": "X25519MLKEM768" if st == "protected" else "x25519", "cert_key": "ECDSA"}
    return probe


public = lambda h: ["93.184.215.14"]


def test_verdicts_and_advice():
    md, lang, ok = run(body("example.fr", "Français"), "a", 1, [], NOW, fake_probe({"example.fr": "protected", "www.example.fr": "tls13"}), public)
    assert ok and lang == "fr" and "À moitié protégé" in md and "X25519MLKEM768" in md and "ssl_ecdh_curve" in md
    md, _, _ = run(body("example.fr"), "a", 1, [], NOW, fake_probe({"example.fr": "protected", "www.example.fr": "protected"}), public)
    assert "**Protected.**" in md and "What to do" not in md
    md, _, _ = run(body("example.fr"), "a", 1, [], NOW, fake_probe({"example.fr": "tls12", "www.example.fr": "unreachable"}), public)
    assert "**Not protected.**" in md and "enable TLS 1.3 first" in md


def test_refusals_are_answered_not_probed():
    def boom(*a, **k):
        raise AssertionError("must not probe")
    for b, word in [(body(""), "empty"), (body("127.0.0.1"), "IP address"), (body("a;b.fr"), "not a domain name"), ("free text", "empty")]:
        md, _, ok = run(b, "a", 1, [], NOW, boom, public)
        assert not ok and word in md
    md, _, ok = run(body("nope.example.fr"), "a", 1, [], NOW, boom, lambda h: [])
    assert not ok and "does not exist" in md


def test_private_twin_is_skipped():
    def resolve(h):
        if h.startswith("www."):
            raise Refused("private")
        return ["93.184.215.14"]
    md, _, ok = run(body("example.fr"), "a", 1, [], NOW, fake_probe({"example.fr": "protected"}), resolve)
    assert ok and "www.example.fr" not in md and "**Protected.**" in md


def test_form_parsing():
    assert field(body("example.fr", "Français"), "Langue") == "Français"
    assert field("### Domain / Domaine\n\n_No response_\n", "Domain") == ""


def test_cli_reads_the_workflow_files(tmp_path, monkeypatch, capsys):
    """The exact format the workflow writes (one JSON object per line, from gh --jq '... | @json')."""
    import json
    from pqc import sitecheck
    rec = tmp_path / "recent.jsonl"
    rec.write_text("\n".join(json.dumps({"number": i, "user": "a", "created_at": NOW.isoformat(), "title": "[site check] x.fr"}) for i in range(3)) + "\n")
    monkeypatch.setenv("BODY", body("example.fr"))
    monkeypatch.setattr(sitecheck.dt, "datetime", type("D", (dt.datetime,), {"now": staticmethod(lambda tz=None: NOW)}))
    sitecheck.main(["--recent", str(rec), "--author", "a", "--number", "9"])
    assert "come back tomorrow" in capsys.readouterr().out
