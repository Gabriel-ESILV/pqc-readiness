"""“Check my site”: answers a GitHub issue opened with the site-check form.

The domain comes from a stranger, so it is treated as hostile input: it is parsed out of the form,
reduced to a bare host name, checked against a strict syntax, and only probed if every address it
resolves to is a public one (no private, loopback or cloud metadata addresses). The probe is the one
the observatory uses: a TLS ClientHello offering X25519MLKEM768, then a standard handshake, on port
443 of the name and of its www / non-www twin. Nothing else is sent to the site.

Usage (in the workflow): python -m pqc.sitecheck --recent recent.jsonl --author LOGIN --number N
with the issue body in the BODY environment variable; writes the comment to stdout.
"""
import argparse
import datetime as dt
import ipaddress
import json
import os
import re
import socket
import sys

TITLE = "[site check]"
PER_USER_PER_DAY = 3
PER_DAY = 25
LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
BLOCKED_SUFFIXES = (".local", ".localhost", ".internal", ".lan", ".home", ".corp", ".intranet", ".home.arpa", ".invalid", ".test", ".example", ".onion")


class Refused(Exception):
    def __init__(self, code, **kw):
        super().__init__(code)
        self.code, self.kw = code, kw


def field(body, *names):
    """Value of a field of a GitHub issue form ("### Label" then the answer)."""
    parts = re.split(r"^###\s+(.+?)\s*$", body or "", flags=re.M)
    for i in range(1, len(parts) - 1, 2):
        if any(n.lower() in parts[i].lower() for n in names):
            v = parts[i + 1].strip()
            return "" if v == "_No response_" else v
    return ""


def normalize(raw):
    """'https://Www.Example.fr:443/path?q' -> 'www.example.fr'. Raises Refused when it is not a public host name."""
    s = (raw or "").strip().split()[0] if (raw or "").strip() else ""
    s = re.sub(r"^[a-z][a-z0-9+.-]*://", "", s, flags=re.I)
    s = re.split(r"[/?#\\]", s, maxsplit=1)[0]
    if "@" in s:
        raise Refused("syntax", d=raw[:80])
    s = s.rsplit(":", 1)[0] if re.search(r":\d+$", s) else s
    s = s.strip(".").lower()
    try:
        ipaddress.ip_address(s.strip("[]"))
        raise Refused("ip")
    except ValueError:
        pass
    try:
        s = s.encode("idna").decode("ascii")     # accented names (é.fr) -> xn--
    except UnicodeError:
        raise Refused("syntax", d=raw[:80])
    labels = s.split(".")
    if len(s) > 253 or len(labels) < 2 or not all(LABEL.match(x) for x in labels) or labels[-1].isdigit():
        raise Refused("syntax", d=raw[:80])
    if s == "localhost" or s.endswith(BLOCKED_SUFFIXES):
        raise Refused("private")
    return s


def public_addresses(host):
    """All addresses of the host; Refused if none, or if any is not globally routable."""
    try:
        infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        return []
    addrs = sorted({i[4][0] for i in infos})
    for a in addrs:
        ip = ipaddress.ip_address(a.split("%")[0])
        if not ip.is_global or ip.is_multicast:
            raise Refused("private")
    return addrs


MAINTAINERS = ("OWNER", "MEMBER", "COLLABORATOR")


def quota(recent, author, number, now, association=""):
    """recent: issues of the last 24 h (dicts with number, user, created_at, title). Raises Refused over the limits.
    The repository's maintainers are not limited (they test the robot)."""
    if association in MAINTAINERS:
        return
    since = now - dt.timedelta(days=1)
    checks = [r for r in recent if r["title"].lower().startswith(TITLE) and r["number"] != number
              and dt.datetime.fromisoformat(r["created_at"].replace("Z", "+00:00")) >= since]
    if sum(1 for r in checks if r["user"] == author) >= PER_USER_PER_DAY:
        raise Refused("quota_user", n=PER_USER_PER_DAY)
    if len(checks) >= PER_DAY:
        raise Refused("quota_all", n=PER_DAY)


def check(host, probe=None, resolve=public_addresses):
    """Probe the host and its www twin. Each name is resolved and must only have public addresses before
    it is probed (the twin is a different DNS name, it could point elsewhere). Returns a dict for the comment."""
    from .observatory import alt_host, probe_host
    probe = probe or probe_host
    res = []
    for h in (host, alt_host(host)):
        try:
            ok = bool(resolve(h))
        except Refused:
            if h == host:
                raise
            continue                      # twin on a private address: not probed, not shown
        res.append(probe(h, full=True, timeout=8) if ok else {"host": h, "state": "unreachable"})
    reached = [r for r in res if r["state"] != "unreachable"]
    prot = [r for r in reached if r["state"] == "protected"]
    verdict = ("unreachable" if not reached else "protected" if len(prot) == len(reached)
               else "half" if prot else "no")
    return {"host": host, "verdict": verdict, "hosts": res}


def context():
    """Observatory figures to compare with (latest month), or None."""
    p = os.path.join(os.path.dirname(__file__), "..", "docs", "data", "observatory.json")
    try:
        d = json.load(open(p, encoding="utf-8"))
    except OSError:
        return None
    tot = d["series"][-1]["total"]
    measured = sum(v for k, v in tot.items() if k != "unreachable")      # same base as the site: "311 of 460"
    fr = round(100 * tot["protected"] / max(1, measured))
    w = d["world"][-1]["tiers"]["all"]
    world = round(100 * w["protected"] / max(1, sum(v for k, v in w.items() if k != "unreachable")))
    known = {x[0]: x[2] for x in d.get("domains", [])}
    return {"month": d["series"][-1]["month"], "fr": fr, "world": world, "n": measured, "known": known}


TXT = {
    "en": {
        "title": "### 🔐 Post-quantum check: `{host}`",
        "protected": "✅ **Protected.** Every name of this site accepts the hybrid post-quantum key exchange X25519MLKEM768: traffic recorded today cannot be decrypted later by a quantum computer (*harvest now, decrypt later*).",
        "half": "🟠 **Half protected.** One name of the site accepts post-quantum key exchange, the other does not. Visitors who type the unprotected name are not protected: both names should be served by the same configuration.",
        "no": "❌ **Not protected.** The site negotiates a classical key exchange only: traffic recorded today could be decrypted by a future quantum computer.",
        "unreachable": "⚪ **Not reachable** on port 443 from the robot (GitHub, United States). Check the spelling, or the site may block cloud addresses.",
        "row": "| `{h}` | {state} | {v} | {g} | {k} |",
        "head": "| Name | Result | TLS | Key exchange | Certificate |\n|---|---|---|---|---|",
        "states": {"protected": "✅ post-quantum", "tls13": "❌ TLS 1.3, classical exchange", "tls12": "❌ TLS 1.2 only (post-quantum needs TLS 1.3)", "unreachable": "⚪ no answer"},
        "fix": {"tls12": "**What to do:** enable TLS 1.3 first; post-quantum key exchange only exists in TLS 1.3.",
                "tls13": "**What to do:** enable the X25519MLKEM768 group. It is on by default in OpenSSL 3.5+, BoringSSL, Go 1.24+, Caddy, and at Cloudflare; on nginx/Apache with OpenSSL 3.5, add it to the server's groups (`ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;`)."},
        "context": "For comparison ({m}): {fr}% of the {n} French sites followed by the [observatory](https://gabriel-esilv.github.io/pqc-readiness/#observatoire) are protected, and {w}% of the world's most visited sites.",
        "known": "This site is part of the observatory: it is measured every month.",
        "cert": "The certificate ({k}) still uses classical cryptography, as everywhere today: post-quantum certificates are not deployed by browsers yet. That part is not urgent; the key exchange is, because recorded traffic can be decrypted later.",
        "foot": "<sub>One TLS handshake per name, on port 443, like a browser; nothing else was sent. Measured from a GitHub server in the United States, results can differ from Europe. This issue is closed automatically; open a new one to check again. [How it works](https://github.com/Gabriel-ESILV/pqc-readiness#readme)</sub>",
        "foot_refused": "<sub>Nothing was sent to any site. This issue is closed automatically; open a new one to try again.</sub>",
        "refused": {"syntax": "❓ `{d}` is not a domain name. Write it like `example.fr` (no space, no path).",
                    "ip": "❓ Give a domain name (like `example.fr`), not an IP address.",
                    "private": "⛔ This name points to a private or local network. The robot only checks public websites.",
                    "missing": "❓ The domain field is empty. Open a new issue with the **Check my site** form.",
                    "nxdomain": "❓ `{d}` does not exist (no DNS record). Check the spelling.",
                    "quota_user": "⏳ You already asked for {n} checks in the last 24 hours. Please come back tomorrow.",
                    "quota_all": "⏳ The robot already ran {n} checks in the last 24 hours, its daily limit. Please come back tomorrow."},
    },
    "fr": {
        "title": "### 🔐 Test post-quantique : `{host}`",
        "protected": "✅ **Protégé.** Tous les noms de ce site acceptent l'échange de clés hybride post-quantique X25519MLKEM768 : le trafic enregistré aujourd'hui ne pourra pas être déchiffré plus tard par un ordinateur quantique (*harvest now, decrypt later*).",
        "half": "🟠 **À moitié protégé.** Un nom du site accepte l'échange de clés post-quantique, l'autre non. Les visiteurs qui tapent le nom non protégé ne le sont pas : les deux noms devraient avoir la même configuration.",
        "no": "❌ **Non protégé.** Le site ne négocie qu'un échange de clés classique : le trafic enregistré aujourd'hui pourrait être déchiffré par un futur ordinateur quantique.",
        "unreachable": "⚪ **Injoignable** sur le port 443 depuis le robot (GitHub, États-Unis). Vérifiez l'orthographe, ou le site bloque peut-être les adresses cloud.",
        "row": "| `{h}` | {state} | {v} | {g} | {k} |",
        "head": "| Nom | Résultat | TLS | Échange de clés | Certificat |\n|---|---|---|---|---|",
        "states": {"protected": "✅ post-quantique", "tls13": "❌ TLS 1.3, échange classique", "tls12": "❌ TLS 1.2 seulement (le post-quantique exige TLS 1.3)", "unreachable": "⚪ pas de réponse"},
        "fix": {"tls12": "**Que faire :** activer d'abord TLS 1.3 ; l'échange de clés post-quantique n'existe qu'en TLS 1.3.",
                "tls13": "**Que faire :** activer le groupe X25519MLKEM768. Il est actif par défaut avec OpenSSL 3.5+, BoringSSL, Go 1.24+, Caddy et chez Cloudflare ; sur nginx/Apache avec OpenSSL 3.5, l'ajouter aux groupes du serveur (`ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;`)."},
        "context": "Pour comparer ({m}) : {fr} % des {n} sites français suivis par l'[observatoire](https://gabriel-esilv.github.io/pqc-readiness/fr/#observatoire) sont protégés, et {w} % des sites les plus visités au monde.",
        "known": "Ce site fait partie de l'observatoire : il est mesuré chaque mois.",
        "cert": "Le certificat ({k}) reste en cryptographie classique, comme partout aujourd'hui : les certificats post-quantiques ne sont pas encore déployés par les navigateurs. Ce point n'est pas urgent ; l'échange de clés l'est, car le trafic enregistré peut être déchiffré plus tard.",
        "foot": "<sub>Une poignée de main TLS par nom, sur le port 443, comme un navigateur ; rien d'autre n'a été envoyé. Mesuré depuis un serveur GitHub aux États-Unis, le résultat peut différer depuis l'Europe. Cette issue est fermée automatiquement ; ouvrez-en une nouvelle pour retester. [Fonctionnement](https://github.com/Gabriel-ESILV/pqc-readiness/blob/main/README.fr.md)</sub>",
        "foot_refused": "<sub>Rien n'a été envoyé à aucun site. Cette issue est fermée automatiquement ; ouvrez-en une nouvelle pour réessayer.</sub>",
        "refused": {"syntax": "❓ `{d}` n'est pas un nom de domaine. Écrivez-le comme `exemple.fr` (sans espace ni chemin).",
                    "ip": "❓ Donnez un nom de domaine (comme `exemple.fr`), pas une adresse IP.",
                    "private": "⛔ Ce nom pointe vers un réseau privé ou local. Le robot ne teste que des sites publics.",
                    "missing": "❓ Le champ domaine est vide. Ouvrez une nouvelle issue avec le formulaire **Tester mon site**.",
                    "nxdomain": "❓ `{d}` n'existe pas (aucun enregistrement DNS). Vérifiez l'orthographe.",
                    "quota_user": "⏳ Vous avez déjà demandé {n} tests ces dernières 24 heures. Revenez demain.",
                    "quota_all": "⏳ Le robot a déjà fait {n} tests ces dernières 24 heures, sa limite quotidienne. Revenez demain."},
    },
}


def render(result, lang="en", ctx=None):
    T = TXT[lang]
    out = [T["title"].format(host=result["host"]), "", T[result["verdict"]], "", T["head"]]
    for r in result["hosts"]:
        out.append(T["row"].format(h=r["host"], state=T["states"].get(r["state"], r["state"]), v=(r.get("tls_version") or "—").replace("v", " "),
                                   g=r.get("group") or "—", k=r.get("cert_key") or "—"))
    states = {r["state"] for r in result["hosts"]}
    fixes = [T["fix"][s] for s in ("tls12", "tls13") if s in states]
    if fixes:
        out += [""] + fixes
    key = next((r.get("cert_key") for r in result["hosts"] if r.get("cert_key")), None)
    if key and result["verdict"] != "unreachable":
        out += ["", T["cert"].format(k=key)]
    if ctx:
        out += ["", T["context"].format(m=ctx["month"], fr=ctx["fr"], w=ctx["world"], n=ctx["n"])]
        if any(r["host"] in ctx["known"] for r in result["hosts"]):
            out.append(T["known"])
    out += ["", T["foot"]]
    return "\n".join(out) + "\n"


def refusal(e, lang="en"):
    return TXT[lang]["refused"][e.code].format(**e.kw) + "\n\n" + TXT[lang]["foot_refused"] + "\n"


def run(body, author, number, recent, now=None, probe=None, resolve=public_addresses, association=""):
    """Comment for one issue. Returns (markdown, lang, ok)."""
    lang = "fr" if field(body, "Language", "Langue").lower().startswith("fr") else "en"
    raw = field(body, "Domain", "Domaine")
    try:
        quota(recent, author, number, now or dt.datetime.now(dt.timezone.utc), association)
        if not raw:
            raise Refused("missing")
        host = normalize(raw)
        from .observatory import alt_host
        if not resolve(host) and not resolve(alt_host(host)):
            raise Refused("nxdomain", d=host)
        res = check(host, probe, resolve)
        return render(res, lang, context()), lang, True
    except Refused as e:
        return refusal(e, lang), lang, False


def main(argv=None):
    ap = argparse.ArgumentParser(description="Answer a site-check issue")
    ap.add_argument("--recent", help="JSON lines: the repository's issues of the last 24 hours")
    ap.add_argument("--author", required=True)
    ap.add_argument("--number", type=int, required=True)
    ap.add_argument("--association", default="", help="author_association of the issue (OWNER, MEMBER, ...)")
    a = ap.parse_args(argv)
    recent = []
    if a.recent and os.path.exists(a.recent):
        recent = [json.loads(l) for l in open(a.recent, encoding="utf-8") if l.strip()]
    md, _, ok = run(os.environ.get("BODY", ""), a.author, a.number, recent, association=a.association)
    sys.stdout.write(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
