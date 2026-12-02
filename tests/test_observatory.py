"""Observatory: classification of probe results and monthly aggregation."""
import json

from pqc import observatory as obs


def test_classify_states():
    assert obs.classify({"supported": True}, {"tls_version": "TLSv1.3"}) == "protected"
    assert obs.classify({"supported": False, "version": "TLS 1.3", "detail": "HelloRetryRequest : le serveur exige X25519"}, {"tls_version": "TLSv1.3"}) == "tls13"
    assert obs.classify({"supported": False, "detail": "le serveur ne parle que TLS 1.2"}, {"tls_version": "TLSv1.2"}) == "tls12"
    assert obs.classify({"supported": False, "detail": "erreur : timed out"}, {"error": "connexion TLS impossible"}) == "unreachable"


def _month(tmp, month, states):
    res = [{"domain": d, "sector": "banks", "state": s, "group": None, "issuer": "Let's Encrypt"} for d, s in states.items()]
    json.dump({"month": month, "measured_at": month + "-01T00:00:00Z", "vantage": "test", "results": res},
              open(tmp / f"{month}.json", "w"))


def test_build_series_and_movers(tmp_path):
    _month(tmp_path, "2026-12", {"a.fr": "tls13", "b.fr": "protected", "c.fr": "unreachable"})
    _month(tmp_path, "2027-01", {"a.fr": "protected", "b.fr": "protected", "c.fr": "tls12"})
    data = obs.build(str(tmp_path), str(tmp_path / "out.json"))
    assert [s["month"] for s in data["series"]] == ["2026-12", "2027-01"]
    assert data["series"][1]["total"]["protected"] == 2
    assert data["movers"] == [{"domain": "a.fr", "sector": "banks", "from": "tls13", "to": "protected"}]


def test_domain_list_is_clean():
    doms = obs.load_domains()
    assert len(doms) > 400 and len({d for d, _ in doms}) == len(doms)
    assert {s for _, s in doms} <= set(obs.SECTORS)


def test_alt_host():
    assert obs.alt_host("www.qonto.com") == "qonto.com" and obs.alt_host("qonto.com") == "www.qonto.com"


def test_world_series_tiers(tmp_path):
    _month(tmp_path, "2026-12", {"a.fr": "protected"})
    rows = [[1, "google.com", "protected"], [50, "x.com", "tls13"], [500, "lemonde.fr", "protected"], [5000, "y.org", "unreachable"]]
    json.dump({"month": "2026-12", "list": "Tranco top 4", "rows": rows}, open(tmp_path / "world-2026-12.json", "w"))
    d = obs.build(str(tmp_path), str(tmp_path / "out.json"))
    assert len(d["series"]) == 1                       # world files are not French months
    t = d["world"][0]["tiers"]
    assert t["top100"]["protected"] == 1 and t["top100"]["tls13"] == 1 and t["fr"]["protected"] == 1 and t["all"]["unreachable"] == 1


def test_cost_stats():
    res = [{"state": "protected", "cost": {"pq_ms": 30 + i, "classic_ms": 28 + i, "pq_ch": 1800, "classic_ch": 600, "pq_sh": 1210, "classic_sh": 122}} for i in range(5)]
    res += [{"state": "tls13", "hrr": True}, {"state": "tls13", "hrr": False}, {"state": "unreachable"}]
    c = obs._cost_stats(res)
    assert c["servers"] == 5 and c["delta_ms_median"] == 2 and c["pq_sh"] == 1210 and c["hrr"] == 1 and c["reachable"] == 7
