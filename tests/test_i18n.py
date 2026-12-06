"""English by default, French on demand, and reports from older versions (French risk codes) still readable."""
import json

import pytest

from pqc import i18n, pr_comment, tls
from pqc.dashboard import build
from pqc.observatory import classify, probe_status
from pqc.rules import RULES_BY_ID
from pqc.scanner import to_markdown


@pytest.fixture(autouse=True)
def english():
    i18n.set_lang("en")
    yield
    i18n.set_lang("en")


CFG = {"tls_version": "TLSv1.3", "cert_key": "RSA", "cert_key_bits": 2048, "cert_sig_hash": "sha256", "cipher_bits": 256,
       "cert_valid": True, "cert_days_left": 90}


def test_english_by_default_french_on_demand():
    _, f = tls.assess({"supported": False, "detail": "x"}, CFG)
    assert f[0] == ["CRITICAL", "No post-quantum key exchange (x). Traffic recorded today could be decrypted tomorrow."]
    assert RULES_BY_ID["RSA"].recommendation.startswith("Key exchange")
    i18n.set_lang("fr")
    _, f = tls.assess({"supported": False, "detail": "x"}, CFG)
    assert f[0][0] == "CRITICAL" and f[0][1].startswith("Pas d'échange")       # codes stay English, text is French
    assert RULES_BY_ID["RSA"].recommendation.startswith("Échange de clés")
    md = to_markdown(".", 3, [], 100)
    assert "Score de maturité PQC" in md and "| CRITIQUE | 0 |" in md


def test_every_message_has_both_languages():
    for k, v in i18n.MSG.items():
        assert v.get("en") and v.get("fr"), k


def test_probe_status_new_and_legacy():
    assert probe_status({"status": "hrr", "detail": "HelloRetryRequest: the server demands X25519"}) == "hrr"
    assert probe_status({"detail": "HelloRetryRequest : le serveur exige X25519"}) == "hrr"
    assert probe_status({"detail": "erreur : timed out"}) == "error"
    assert probe_status({"detail": "alerte TLS handshake_failure (groupe probablement non supporté)"}) == "alert"
    assert classify({"supported": False, "status": "error", "detail": "error: timed out"}, {"error": "x"}) == "unreachable"
    assert classify({"supported": False, "status": "hrr", "version": "TLS 1.3"}, {"tls_version": "TLSv1.3"}) == "tls13"


def test_legacy_reports_still_render():
    old = {"score": 40, "grade": "D", "files_scanned": 2,
           "findings": [{"rule": "RSA", "algorithm": "RSA", "risk": "CRITIQUE", "recommendation": "r", "threat": "t", "file": "a.py", "line": 1, "snippet": "x"}]}
    md = pr_comment.render(old)
    assert "1 critical" in md and "🔴 Critical" in md
    html = build(old, [], generated="2026-12-06 10:00")
    assert '<html lang="en">' in html and "Post-quantum readiness dashboard" in html
    i18n.set_lang("fr")
    assert '<html lang="fr">' in build(old, [], generated="x")
