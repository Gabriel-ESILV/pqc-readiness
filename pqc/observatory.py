"""The French post-quantum observatory: a monthly, automated measurement of post-quantum
key exchange adoption on ~475 French domains, grouped by sector.

Every domain gets exactly the same test as `pqc tls` (one handcrafted TLS 1.3 ClientHello
offering X25519MLKEM768 first, plus one standard handshake for the certificate), and lands
in one of four states:
  protected      the server selects X25519MLKEM768: traffic is protected against
                 "harvest now, decrypt later";
  tls13          TLS 1.3, but classical key exchange only (X25519 / P-256);
  tls12          the server does not speak TLS 1.3, so no post-quantum exchange is possible;
  unreachable    no answer (DNS, timeout, refused); excluded from every rate.

Monthly results go to data/observatory/YYYY-MM.json; `build` aggregates every month into
docs/data/observatory.json for the website (time series per sector, latest status per
domain, and the domains whose status changed since the previous month).

Usage:
  pqc observatory scan  [--domains data/domains_fr.csv] [--month 2026-12] [--workers 32]
  pqc observatory scan-world --list top-1m.csv [--n 10000]   # world reference (Tranco list)
  pqc observatory scan-europe --list top-1m.csv [--n 500]    # FR, DE, ES, IT, NL, BE: top 500 of each country-code TLD
  pqc observatory build
The scan runs once a month in GitHub Actions (.github/workflows/observatory.yml).
"""
import argparse
import csv
import glob
import json
import os
import platform
import re
import time
from concurrent.futures import ThreadPoolExecutor

from .tls import probe_group, tls_config

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DOMAINS = os.path.join(ROOT, "data", "domains_fr.csv")
MONTHS_DIR = os.path.join(ROOT, "data", "observatory")
SITE_JSON = os.path.join(ROOT, "docs", "data", "observatory.json")
STATES = ("protected", "tls13", "tls12", "unreachable")
SECTORS = {
    "banks": ("Banks", "Banques"), "insurance": ("Insurance", "Assurances"), "state": ("State & public services", "État et services publics"),
    "local": ("Local authorities", "Collectivités"), "health": ("Health", "Santé"), "education": ("Universities & research", "Universités et recherche"),
    "telecom": ("Telecom & cloud", "Télécoms et cloud"), "retail": ("Retail & e-commerce", "Commerce et e-commerce"), "media": ("Media", "Médias"),
    "transport_energy": ("Transport & energy", "Transport et énergie"), "corporate": ("Large companies", "Grandes entreprises"), "tech": ("French tech", "French tech"),
}


def load_domains(path=DOMAINS):
    with open(path, encoding="utf-8") as f:
        return [(r["domain"].strip(), r["sector"].strip()) for r in csv.DictReader(f) if r["domain"].strip() and not r["domain"].startswith("#")]


def _issuer_org(issuer):
    m = re.search(r"O=([^,]+)", issuer or "")
    return m.group(1).strip() if m else None


def probe_status(pq):
    """Machine-readable probe status; files written before 0.8 only have the French `detail`."""
    if pq.get("status"):
        return pq["status"]
    d = pq.get("detail", "")
    if d.startswith("erreur"):
        return "error"
    if d.startswith("alerte protocol_version"):
        return "alert_version"
    if d.startswith("alerte"):
        return "alert"
    if "TLS 1.2" in d:
        return "tls12"
    if d.startswith("HelloRetryRequest"):
        return "hrr"
    return "accepted" if pq.get("supported") else ("chose" if d else "")


def classify(pq, cfg):
    if pq.get("supported"):
        return "protected"
    st = probe_status(pq)
    reached = st != "error" or not cfg.get("error")
    if not reached:
        return "unreachable"
    v = pq.get("version") or ""
    tv = cfg.get("tls_version") or ""
    if tv == "TLSv1.2" or (v and v != "TLS 1.3") or st == "tls12":
        return "tls12"
    if tv == "TLSv1.3" or v == "TLS 1.3":
        return "tls13"
    return "unreachable"


RANK = {"protected": 3, "tls13": 2, "tls12": 1, "unreachable": 0}


def alt_host(host):
    """The other usual name of a site: www.example.fr <-> example.fr."""
    return host[4:] if host.startswith("www.") else "www." + host


def probe_host(host, port=443, full=True, timeout=10):
    """One host: post-quantum probe, then a standard handshake for version and certificate.
    Light mode (full=False, world reference): the standard handshake only when the probe got a TLS alert,
    the one case where it is needed to tell TLS 1.2 from TLS 1.3; a network error means unreachable."""
    t0 = time.perf_counter()
    pq = probe_group(host, port, timeout=timeout)
    ms = round((time.perf_counter() - t0) * 1000)
    if full:
        cfg = tls_config(host, port, timeout=timeout)
    elif probe_status(pq).startswith("alert"):
        cfg = tls_config(host, port, timeout=timeout)
    elif probe_status(pq) == "error":
        cfg = {"error": "unreachable"}
    else:
        cfg = {}
    state = classify(pq, cfg)
    return {"host": host, "state": state, "group": pq.get("selected"), "hrr": probe_status(pq) == "hrr",
            "probe_ms": ms if state != "unreachable" else None, "tls_version": cfg.get("tls_version"),
            "issuer": _issuer_org(cfg.get("cert_issuer")), "cert_key": cfg.get("cert_key"), "detail": pq.get("detail", "")[:160]}


def handshake_cost(host, port=443, tries=3):
    """Cost of post-quantum on the same server: ClientHello/ServerHello sizes and the time from ClientHello
    to the server's answer, with X25519MLKEM768 offered first vs X25519 alone (median of `tries`, alternated)."""
    from .tls import probe_group as pg
    pq, cl = [], []
    for _ in range(tries):
        a, b = pg(host, port, group=0x11EC, timeout=10), pg(host, port, group=0x001D, timeout=10)
        if a.get("supported") and "rtt_ms" in a and "rtt_ms" in b and b.get("selected") == "X25519":
            pq.append(a); cl.append(b)
    if not pq:
        return None
    med = lambda xs: sorted(xs)[len(xs) // 2]
    return {"pq_ms": med([r["rtt_ms"] for r in pq]), "classic_ms": med([r["rtt_ms"] for r in cl]),
            "pq_ch": pq[0]["client_hello_bytes"], "classic_ch": cl[0]["client_hello_bytes"],
            "pq_sh": med([r["server_hello_bytes"] for r in pq]), "classic_sh": med([r["server_hello_bytes"] for r in cl])}


def scan_one(domain, sector):
    """Both usual names of the site (www and apex) are tested; the site gets the best state of the two
    (a visitor may type either), and both results are kept."""
    host, _, port = domain.partition(":")
    port = int(port or 443)
    a = probe_host(host, port)
    b = probe_host(alt_host(host), port)
    best = max((a, b), key=lambda r: RANK[r["state"]])
    out = {"domain": host, "sector": sector, **{k: v for k, v in best.items() if k != "host"}, "best_host": best["host"],
           "hosts": {a["host"]: a["state"], b["host"]: b["state"]}}
    if best["state"] == "protected":
        out["cost"] = handshake_cost(best["host"], port)
    elif best["hrr"]:
        out["hrr_extra"] = True          # offered post-quantum, server asked for a classical retry: one extra round trip
    return out


def _light_one(item):
    rank, dom = item
    r = probe_host(dom, full=False, timeout=5)
    if r["state"] == "unreachable":
        r = probe_host(alt_host(dom), full=False, timeout=5)
    return [rank, dom, r["state"]]


def _light_scan(items, workers=128):
    """[(rank, domain)] -> [[rank, domain, state]], light test (as the world reference)."""
    with ThreadPoolExecutor(workers) as ex:
        return list(ex.map(_light_one, items))


EUROPE = ("fr", "de", "es", "it", "nl", "be")


def country_lists(list_path, tlds=EUROPE, n=500):
    """The n best-ranked domains of each country-code TLD in the Tranco list. Same rule for every country
    (France included), so the comparison does not depend on how a list was chosen."""
    out = {t: [] for t in tlds}
    with open(list_path, encoding="utf-8") as f:
        for line in f:
            rank, _, dom = line.strip().partition(",")
            tld = dom.rsplit(".", 1)[-1].lower() if dom else ""
            if tld in out and len(out[tld]) < n:
                out[tld].append((int(rank), dom))
            if all(len(v) >= n for v in out.values()):
                break
    return out


def scan_europe(list_path, tlds=EUROPE, n=500, month=None, workers=128, out_dir=MONTHS_DIR):
    """France and its neighbours measured the same way: top n Tranco domains of each country-code TLD."""
    month = month or time.strftime("%Y-%m", time.gmtime())
    lists = country_lists(list_path, tlds, n)
    t0 = time.time()
    flat = [(t, item) for t, items in lists.items() for item in items]
    rows = _light_scan([item for _, item in flat], workers)
    countries = {t: [] for t in tlds}
    for (t, _), r in zip(flat, rows):
        countries[t].append(r)
    data = {"month": month, "measured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "list": f"Tranco, top {n} domains of each country-code TLD", "n": n,
            "duration_s": round(time.time() - t0), "countries": countries}
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, f"europe-{month}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, separators=(",", ":"))
    for t, rs in countries.items():
        reach = [r for r in rs if r[2] != "unreachable"]
        prot = sum(r[2] == "protected" for r in reach)
        print(f"  .{t}: {len(rs)} domains, {len(reach)} reachable, protected {100 * prot / max(1, len(reach)):.0f}%")
    print(f"-> {path} in {data['duration_s']}s")
    return data


def scan_world(list_path, n=10000, month=None, workers=128, out_dir=MONTHS_DIR):
    """World reference: the Tranco top-n list (rank,domain CSV). Lighter test: probe first, standard handshake only when needed."""
    month = month or time.strftime("%Y-%m", time.gmtime())
    doms = []
    with open(list_path, encoding="utf-8") as f:
        for line in f:
            rank, _, dom = line.strip().partition(",")
            if dom:
                doms.append((int(rank), dom))
            if len(doms) >= n:
                break

    t0 = time.time()
    rows = _light_scan(doms, workers)
    data = {"month": month, "measured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "list": "Tranco top " + str(n),
            "duration_s": round(time.time() - t0), "rows": rows}
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, f"world-{month}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, separators=(",", ":"))
    c = {s: sum(r[2] == s for r in rows) for s in STATES}
    print(f"-> {path}  {len(rows)} domains in {data['duration_s']}s · " + " · ".join(f"{k} {v}" for k, v in c.items()))
    return data


def scan(domains_path=DOMAINS, month=None, workers=32, out_dir=MONTHS_DIR):
    month = month or time.strftime("%Y-%m", time.gmtime())
    doms = load_domains(domains_path)
    t0 = time.time()
    with ThreadPoolExecutor(workers) as ex:
        results = list(ex.map(lambda d: scan_one(*d), doms))
    vantage = "GitHub Actions runner" if os.environ.get("GITHUB_ACTIONS") else f"local ({platform.node()})"
    data = {"month": month, "measured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "vantage": vantage,
            "runner_region_note": "GitHub-hosted runners run in Microsoft Azure data centres, usually in the United States; CDN edges may differ from a French vantage point.",
            "duration_s": round(time.time() - t0), "results": results}
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, f"{month}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=1, ensure_ascii=False)
    counts = {s: sum(r["state"] == s for r in results) for s in STATES}
    reach = len(results) - counts["unreachable"]
    print(f"-> {path}  {len(results)} domains in {data['duration_s']}s · " + " · ".join(f"{k} {v}" for k, v in counts.items())
          + (f" · protected {100 * counts['protected'] / reach:.0f}% of reachable" if reach else ""))
    return data


def _summary(results):
    by = {}
    for r in results:
        s = by.setdefault(r["sector"], {k: 0 for k in STATES})
        s[r["state"]] += 1
    tot = {k: sum(v[k] for v in by.values()) for k in STATES}
    return by, tot


def _world_series(months_dir):
    """Per month: share of protected domains among reachable ones, by popularity tier, plus the .fr domains of the list."""
    out = []
    for f in sorted(glob.glob(os.path.join(months_dir, "world-*.json"))):
        w = json.load(open(f, encoding="utf-8"))
        tiers = {}
        for name, cond in (("top100", lambda r: r[0] <= 100), ("top1000", lambda r: r[0] <= 1000),
                           ("all", lambda r: True), ("fr", lambda r: r[1].endswith(".fr"))):
            rows = [r for r in w["rows"] if cond(r)]
            tiers[name] = {s: sum(r[2] == s for r in rows) for s in STATES}
        out.append({"month": w["month"], "list": w["list"], "tiers": tiers})
    return out


def _europe_series(months_dir):
    """Per month and country-code TLD: counts by state."""
    out = []
    for f in sorted(glob.glob(os.path.join(months_dir, "europe-*.json"))):
        e = json.load(open(f, encoding="utf-8"))
        out.append({"month": e["month"], "list": e["list"], "n": e["n"],
                    "countries": {t: {s: sum(r[2] == s for r in rows) for s in STATES} for t, rows in e["countries"].items()}})
    return out


def _cost_stats(results):
    """Median sizes and latency of X25519MLKEM768 vs X25519 on the same protected servers, and HelloRetryRequest rate."""
    c = [r["cost"] for r in results if r.get("cost")]
    if not c:
        return None
    med = lambda xs: sorted(xs)[len(xs) // 2]
    deltas = [x["pq_ms"] - x["classic_ms"] for x in c]
    reach = [r for r in results if r["state"] in ("protected", "tls13", "tls12")]
    tls13 = [r for r in results if r["state"] == "tls13"]
    return {"servers": len(c), "pq_ch": med([x["pq_ch"] for x in c]), "classic_ch": med([x["classic_ch"] for x in c]),
            "pq_sh": med([x["pq_sh"] for x in c]), "classic_sh": med([x["classic_sh"] for x in c]),
            "pq_ms": med([x["pq_ms"] for x in c]), "classic_ms": med([x["classic_ms"] for x in c]),
            "delta_ms_median": round(med(deltas), 1), "delta_ms_p90": round(sorted(deltas)[int(0.9 * (len(deltas) - 1))], 1),
            "hrr": sum(1 for r in tls13 if r.get("hrr_extra") or r.get("hrr")), "tls13_classic": len(tls13), "reachable": len(reach)}


def _split(results):
    """Sites whose two names (with and without www) both answer but give different results.
    Months measured before both names were probed have no `hosts` and yield nothing."""
    out = {}
    for r in results:
        h = {k: v for k, v in (r.get("hosts") or {}).items() if v != "unreachable"}
        www = [k for k in h if k.startswith("www.")]
        apex = [k for k in h if not k.startswith("www.")]
        if len(h) == 2 and www and apex and h[www[0]] != h[apex[0]]:
            out[r["domain"]] = {"domain": r["domain"], "sector": r["sector"], "www": h[www[0]], "apex": h[apex[0]]}
    return out


def split_report(months):
    """Half-protected sites in the latest month, and how the list changed since the previous one."""
    per_month = [_split(m["results"]) for m in months]
    cur = per_month[-1]
    side = {"www": 0, "apex": 0, "neither": 0}
    for v in cur.values():
        side["www" if v["www"] == "protected" else "apex" if v["apex"] == "protected" else "neither"] += 1
    streak = {}
    for dom in cur:                       # consecutive months split, counting back from the latest
        k = 0
        for m in reversed(per_month):
            if dom not in m:
                break
            k += 1
        streak[dom] = k
    rep = {"count": len(cur), "side": side, "sites": sorted(cur.values(), key=lambda v: (v["sector"], v["domain"])),
           "streak": streak, "history": [{"month": m["month"], "count": len(s)} for m, s in zip(months, per_month)],
           "fixed": [], "regressed": [], "new": []}
    if len(months) > 1 and any(r.get("hosts") for r in months[-2]["results"]):
        prev, latest = per_month[-2], {r["domain"]: r for r in months[-1]["results"]}
        for dom in prev:
            if dom not in cur and dom in latest:
                st = latest[dom]["state"]
                (rep["fixed"] if st == "protected" else rep["regressed"]).append({"domain": dom, "sector": prev[dom]["sector"], "state": st})
        rep["new"] = [{"domain": d, "sector": v["sector"]} for d, v in cur.items() if d not in prev]
    return rep


def build(months_dir=MONTHS_DIR, out=SITE_JSON):
    files = sorted(f for f in glob.glob(os.path.join(months_dir, "*.json")) if not os.path.basename(f).startswith(("world-", "europe-")))
    if not files:
        raise SystemExit("no monthly data yet: run `pqc observatory scan` first")
    months = [json.load(open(f, encoding="utf-8")) for f in files]
    series = []
    for m in months:
        by, tot = _summary(m["results"])
        series.append({"month": m["month"], "measured_at": m["measured_at"], "vantage": m["vantage"], "sectors": by, "total": tot})
    latest = months[-1]
    prev = {r["domain"]: r["state"] for r in months[-2]["results"]} if len(months) > 1 else {}
    movers = [{"domain": r["domain"], "sector": r["sector"], "from": prev[r["domain"]], "to": r["state"]}
              for r in latest["results"] if r["domain"] in prev and prev[r["domain"]] != r["state"]
              and "unreachable" not in (prev[r["domain"]], r["state"])]
    issuers = {}
    for r in latest["results"]:
        if r["state"] in ("protected", "tls13", "tls12") and r["issuer"]:
            d = issuers.setdefault(r["issuer"], {k: 0 for k in STATES}); d[r["state"]] += 1
    top_issuers = sorted(issuers.items(), key=lambda kv: -sum(kv[1].values()))[:8]
    data = {"generated_at": time.strftime("%Y-%m-%d", time.gmtime()), "sectors": {k: {"en": v[0], "fr": v[1]} for k, v in SECTORS.items()},
            "series": series, "latest_month": latest["month"], "runner_region_note": latest.get("runner_region_note"),
            "domains": [[r["domain"], r["sector"], r["state"], r["group"], r["hosts"] if len({v for v in (r.get("hosts") or {}).values() if v != "unreachable"}) > 1 else None] for r in latest["results"]],
            "movers": movers, "issuers": top_issuers, "world": _world_series(months_dir), "europe": _europe_series(months_dir), "cost": _cost_stats(latest["results"]),
            "split": split_report(months)}
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, separators=(",", ":"))
    # Atom feeds (docs/feed.xml, docs/fr/feed.xml), next to the site that `out` belongs to
    from .feed import write_feeds
    splits = {}
    for i in range(len(months)):
        if any(r.get("hosts") for r in months[i]["results"]):
            rep = split_report(months[: i + 1]); splits[months[i]["month"]] = (rep["count"], len(rep["fixed"]))
    write_feeds(months, data["world"], data["europe"], splits, docs=os.path.dirname(os.path.dirname(out)))
    tot = series[-1]["total"]; reach = sum(tot[k] for k in STATES if k != "unreachable")
    print(f"-> {out}  {len(series)} month(s) · latest {latest['month']} · protected {tot['protected']}/{reach} reachable · {len(movers)} mover(s)")
    return data


def main(argv=None):
    ap = argparse.ArgumentParser(prog="pqc observatory", description="Monthly post-quantum adoption measurement of French domains")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan"); s.add_argument("--domains", default=DOMAINS); s.add_argument("--month"); s.add_argument("--workers", type=int, default=32)
    e = sub.add_parser("scan-europe"); e.add_argument("--list", required=True, help="Tranco CSV (rank,domain)"); e.add_argument("--n", type=int, default=500)
    e.add_argument("--tlds", default=",".join(EUROPE)); e.add_argument("--month"); e.add_argument("--workers", type=int, default=128)
    w = sub.add_parser("scan-world"); w.add_argument("--list", required=True, help="Tranco CSV (rank,domain)"); w.add_argument("--n", type=int, default=10000); w.add_argument("--month"); w.add_argument("--workers", type=int, default=128)
    sub.add_parser("build")
    a = ap.parse_args(argv)
    if a.cmd == "scan":
        scan(a.domains, a.month, a.workers)
    elif a.cmd == "scan-world":
        scan_world(a.list, a.n, a.month, a.workers)
    elif a.cmd == "scan-europe":
        scan_europe(a.list, tuple(a.tlds.split(",")), a.n, a.month, a.workers)
    else:
        build()
    return 0


if __name__ == "__main__":
    main()
