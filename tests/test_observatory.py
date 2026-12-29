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


def test_split_report_tracks_half_protected_sites():
    from pqc.observatory import split_report

    def r(dom, www, apex, sector="banks"):
        return {"domain": dom, "sector": sector, "state": "protected" if "protected" in (www, apex) else www,
                "hosts": {dom: www, dom.removeprefix("www."): apex}}
    nov = {"month": "2026-11", "results": [r("www.a.fr", "protected", "tls13"), r("www.b.fr", "protected", "tls12"),
                                           r("www.c.fr", "tls12", "tls13"), r("www.d.fr", "protected", "protected")]}
    dec = {"month": "2026-12", "results": [r("www.a.fr", "protected", "protected"),        # fixed
                                           r("www.b.fr", "protected", "tls12"),            # still split
                                           r("www.c.fr", "tls13", "tls13"),                # aligned, not protected
                                           r("www.d.fr", "tls13", "protected"),            # new split
                                           r("www.e.fr", "protected", "unreachable")]}     # one name down: not a split
    rep = split_report([nov, dec])
    assert rep["count"] == 2 and rep["side"] == {"www": 1, "apex": 1, "neither": 0}
    assert [f["domain"] for f in rep["fixed"]] == ["www.a.fr"]
    assert [f["domain"] for f in rep["regressed"]] == ["www.c.fr"] and rep["regressed"][0]["state"] == "tls13"
    assert [n["domain"] for n in rep["new"]] == ["www.d.fr"]
    assert rep["streak"] == {"www.b.fr": 2, "www.d.fr": 1}
    assert [h["count"] for h in rep["history"]] == [3, 2]
    # a month measured before both names were probed: no comparison
    old = {"month": "2026-10", "results": [{"domain": "www.a.fr", "sector": "banks", "state": "protected"}]}
    assert split_report([old, dec])["fixed"] == []


def test_europe_same_rule_for_every_country(tmp_path, monkeypatch):
    from pqc import observatory as ob
    lst = tmp_path / "tranco.csv"
    doms = ["google.com", "a.fr", "b.de", "c.fr", "d.co.uk", "e.de", "f.es", "g.fr", "h.it", "i.de", "j.nl", "k.be", "l.es"]
    lst.write_text("".join(f"{i},{d}\n" for i, d in enumerate(doms, 1)))
    lists = ob.country_lists(str(lst), ("fr", "de"), n=2)
    assert lists == {"fr": [(2, "a.fr"), (4, "c.fr")], "de": [(3, "b.de"), (6, "e.de")]}     # best ranks first, n per TLD
    states = {"a.fr": "protected", "c.fr": "tls13", "b.de": "protected", "e.de": "unreachable", "www.e.de": "protected"}
    monkeypatch.setattr(ob, "probe_host", lambda d, full=False, timeout=5: {"state": states.get(d, "unreachable")})
    data = ob.scan_europe(str(lst), ("fr", "de"), n=2, month="2026-12", workers=2, out_dir=str(tmp_path))
    assert data["countries"]["fr"] == [[2, "a.fr", "protected"], [4, "c.fr", "tls13"]]
    assert data["countries"]["de"][1] == [6, "e.de", "protected"]                               # www. fallback, as the world scan
    series = ob._europe_series(str(tmp_path))
    assert series[0]["countries"]["de"]["protected"] == 2 and series[0]["countries"]["fr"]["tls13"] == 1


def test_a_code_push_does_not_measure_a_month_again():
    """It replaced the measurement of 9 December by one of 29 December: January would have been compared with a point three days old."""
    import os
    import re
    text = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".github", "workflows", "observatory.yml"), encoding="utf-8").read()
    steps = re.split(r"\n      - ", text)
    scans = [s for s in steps if "pqc.observatory scan" in s]
    assert len(scans) == 3 and all("if: steps.month.outputs.measured != 'yes'" in s for s in scans)
    assert steps.index(next(s for s in steps if "id: month" in s)) < steps.index(scans[0])
