"""Scanner TLS post-quantique (v0.2).

Pour chaque domaine, l'outil :
  1. sonde le support de l'échange de clés hybride X25519MLKEM768 (codepoint 0x11EC)
     avec un ClientHello TLS 1.3 forgé à la main (sans dépendre de la version d'OpenSSL locale) ;
  2. récupère la configuration réelle (version TLS, suite, certificat) via le module ssl ;
  3. calcule un score de maturité PQC et produit un rapport JSON + Markdown.

Usage :
    python -m pqc.tls google.com cloudflare.com github.com --out tls_report
    python -m pqc.tls --file domaines.txt
"""
import argparse
import datetime as dt
import json
import os
import socket
import ssl
import struct
import time

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519, ed448
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives import serialization
from kyber_py.ml_kem import ML_KEM_768

from .scanner import grade

GROUPS = {
    0x001D: "X25519", 0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1",
    0x001E: "X448", 0x0100: "ffdhe2048",
    0x11EC: "X25519MLKEM768", 0x11EB: "SecP256r1MLKEM768", 0x6399: "X25519Kyber768Draft00",
}
PQ_GROUP = 0x11EC
HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")
ALERTS = {40: "handshake_failure", 47: "illegal_parameter", 50: "decode_error",
          70: "protocol_version", 71: "insufficient_security", 80: "internal_error",
          112: "unrecognized_name"}


# ---------------------------------------------------------------- ClientHello
def _ext(ext_type: int, body: bytes) -> bytes:
    return struct.pack("!HH", ext_type, len(body)) + body


def _vec(data: bytes, len_bytes: int) -> bytes:
    return len(data).to_bytes(len_bytes, "big") + data


def _key_share_for(group: int) -> bytes:
    x = X25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    if group == PQ_GROUP:
        ek, _ = ML_KEM_768.keygen()
        return ek + x          # X25519MLKEM768 = ML-KEM-768 ek || X25519 (draft IETF)
    if group == 0x001D:
        return x
    raise ValueError(f"key share non géré pour le groupe {group:#06x}")


def build_client_hello(host: str, group: int = PQ_GROUP) -> bytes:
    offered = [group] + [g for g in (0x001D, 0x0017, 0x0018) if g != group]
    exts = b"".join([
        _ext(0x0000, _vec(b"\x00" + _vec(host.encode(), 2), 2)),             # server_name
        _ext(0x000A, _vec(b"".join(struct.pack("!H", g) for g in offered), 2)),  # supported_groups
        _ext(0x000D, _vec(bytes.fromhex("0403080404010503080505010806060108070201"), 2)),  # sig algs
        _ext(0x002B, _vec(b"\x03\x04", 1)),                                      # supported_versions: TLS1.3
        _ext(0x002D, _vec(b"\x01", 1)),                                          # psk_key_exchange_modes
        _ext(0x0033, _vec(struct.pack("!H", group) + _vec(_key_share_for(group), 2), 2)),  # key_share
    ])
    body = (b"\x03\x03" + os.urandom(32) + _vec(os.urandom(32), 1)
            + _vec(b"\x13\x01\x13\x02\x13\x03", 2) + b"\x01\x00" + _vec(exts, 2))
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


# ---------------------------------------------------------------- ServerHello
def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connexion fermée par le serveur")
        buf += chunk
    return buf


def _read_first_handshake(sock):
    """Renvoie ('alert', (level, desc)) ou ('handshake', bytes du 1er message)."""
    data = b""
    while True:
        ctype, _, length = struct.unpack("!BHH", _recv_exact(sock, 5))
        payload = _recv_exact(sock, length)
        if ctype == 0x15:
            return "alert", (payload[0], payload[1])
        if ctype != 0x16:
            raise ValueError(f"type d'enregistrement inattendu {ctype}")
        data += payload
        if len(data) >= 4 and len(data) >= 4 + int.from_bytes(data[1:4], "big"):
            return "handshake", data[: 4 + int.from_bytes(data[1:4], "big")]


def parse_server_hello(msg: bytes) -> dict:
    if msg[0] != 0x02:
        raise ValueError("le premier message n'est pas un ServerHello")
    p = 4
    p += 2                                   # legacy_version
    random = msg[p:p + 32]; p += 32
    sid_len = msg[p]; p += 1 + sid_len
    cipher = struct.unpack("!H", msg[p:p + 2])[0]; p += 2
    p += 1                                   # compression
    info = {"hrr": random == HRR_RANDOM, "cipher": cipher, "version": "TLS 1.2 ou moins", "group": None}
    if p >= len(msg):
        return info
    ext_end = p + 2 + struct.unpack("!H", msg[p:p + 2])[0]; p += 2
    while p < ext_end:
        et, el = struct.unpack("!HH", msg[p:p + 4]); p += 4
        ed = msg[p:p + el]; p += el
        if et == 0x002B and ed == b"\x03\x04":
            info["version"] = "TLS 1.3"
        elif et == 0x0033:
            info["group"] = struct.unpack("!H", ed[:2])[0]
    return info


def probe_group(host: str, port: int = 443, group: int = PQ_GROUP, timeout: float = 8.0) -> dict:
    """Propose `group` en premier et regarde ce que le serveur choisit."""
    res = {"offered": GROUPS.get(group, hex(group)), "supported": False, "detail": ""}
    try:
        ch = build_client_hello(host, group)
        with socket.create_connection((host, port), timeout=timeout) as s:
            t0 = time.perf_counter()
            s.sendall(ch)
            kind, val = _read_first_handshake(s)
            res["rtt_ms"] = round((time.perf_counter() - t0) * 1000, 1)   # ClientHello sent -> first server message
        res["client_hello_bytes"] = len(ch)
    except Exception as e:  # réseau, timeout, fermeture...
        res["detail"] = f"erreur : {e}"
        return res
    if kind == "alert":
        if val[1] == 70:
            res["detail"] = "alerte protocol_version : le serveur ne parle pas TLS 1.3, donc pas de post-quantique"
        else:
            res["detail"] = f"alerte TLS {ALERTS.get(val[1], val[1])} (groupe probablement non supporté)"
        return res
    res["server_hello_bytes"] = len(val)
    sh = parse_server_hello(val)
    chosen = GROUPS.get(sh["group"], hex(sh["group"])) if sh["group"] is not None else None
    res.update(version=sh["version"], selected=chosen)
    if sh["version"] != "TLS 1.3":
        res["detail"] = "serveur limité à TLS 1.2 : pas d'échange post-quantique possible"
    elif sh["hrr"]:
        res["detail"] = f"HelloRetryRequest : le serveur exige {chosen}"
    elif sh["group"] == group:
        res["supported"] = True
        res["detail"] = f"le serveur a accepté {chosen}"
    else:
        res["detail"] = f"le serveur a choisi {chosen}"
    return res


# ---------------------------------------------------------------- Config classique
def _key_desc(pub):
    if isinstance(pub, rsa.RSAPublicKey):
        return "RSA", pub.key_size
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return f"ECDSA {pub.curve.name}", pub.curve.key_size
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return "Ed25519", 256
    if isinstance(pub, ed448.Ed448PublicKey):
        return "Ed448", 448
    return type(pub).__name__, None


def tls_config(host: str, port: int = 443, timeout: float = 8.0) -> dict:
    out = {}
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw, \
                ctx.wrap_socket(raw, server_hostname=host):
            out["cert_valid"] = True
    except ssl.SSLCertVerificationError as e:
        out["cert_valid"] = False
        out["cert_error"] = e.verify_message
    except Exception as e:
        out["cert_valid"] = None
        out["cert_error"] = str(e)

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw, \
                ctx.wrap_socket(raw, server_hostname=host) as s:
            out["tls_version"] = s.version()
            out["cipher"], _, out["cipher_bits"] = s.cipher()
            der = s.getpeercert(binary_form=True)
    except Exception as e:
        out["error"] = f"connexion TLS impossible : {e}"
        return out

    cert = x509.load_der_x509_certificate(der)
    algo, size = _key_desc(cert.public_key())
    not_after = cert.not_valid_after_utc
    out.update(
        cert_subject=cert.subject.rfc4514_string(),
        cert_issuer=cert.issuer.rfc4514_string(),
        cert_key=algo, cert_key_bits=size,
        cert_sig_hash=cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else "n/a",
        cert_not_after=not_after.date().isoformat(),
        cert_days_left=(not_after - dt.datetime.now(dt.timezone.utc)).days,
    )
    return out


# ---------------------------------------------------------------- Scoring
def assess(pq: dict, cfg: dict):
    """Renvoie (score/100, liste de constats [risque, message])."""
    findings, score = [], 100
    if "error" in cfg:
        return 0, [["CRITIQUE", cfg["error"]]]
    if pq.get("supported"):
        findings.append(["OK", "Échange de clés hybride X25519MLKEM768 supporté : protégé contre « Harvest Now, Decrypt Later »"])
    else:
        score -= 40
        findings.append(["CRITIQUE", f"Pas d'échange de clés post-quantique ({pq.get('detail')}). "
                                      "Le trafic enregistré aujourd'hui pourra être déchiffré demain."])
    if cfg.get("tls_version") != "TLSv1.3":
        score -= 20
        findings.append(["ÉLEVÉ", f"{cfg.get('tls_version')} négocié : TLS 1.3 requis pour le post-quantique"])
    key = cfg.get("cert_key", "")
    if key == "RSA" and (cfg.get("cert_key_bits") or 0) < 2048:
        score -= 20
        findings.append(["ÉLEVÉ", f"Clé RSA-{cfg['cert_key_bits']} trop courte"])
    findings.append(["INFO", f"Certificat {key} {cfg.get('cert_key_bits')} bits — vulnérable à Shor, mais les "
                             "certificats ML-DSA ne sont pas encore déployés dans la PKI web : à surveiller (non pénalisé)."])
    if cfg.get("cert_sig_hash") in ("sha1", "md5"):
        score -= 20
        findings.append(["ÉLEVÉ", f"Certificat signé avec {cfg['cert_sig_hash'].upper()}"])
    if (cfg.get("cipher_bits") or 256) < 256:
        score -= 5
        findings.append(["MOYEN", f"Suite {cfg.get('cipher')} ({cfg.get('cipher_bits')} bits) : AES-256 conseillé face à Grover"])
    if cfg.get("cert_valid") is False:
        err = cfg.get("cert_error") or ""
        if ("expired" in err or "hostname" in err.lower() or "mismatch" in err.lower()
                or err.strip() == "self-signed certificate"):
            score -= 10
            findings.append(["ÉLEVÉ", f"Certificat non valide : {err}"])
        else:
            # Chaîne incomplète ou racine absente du magasin local : les navigateurs complètent souvent
            # la chaîne eux-mêmes (AIA), pas les clients standards (Python, curl, applications).
            score -= 5
            findings.append(["MOYEN", f"Chaîne de certificats non vérifiable par un client standard ({err}). "
                                      "Les navigateurs la complètent souvent : à vérifier côté serveur."])
    elif (cfg.get("cert_days_left") or 99) < 15:
        score -= 5
        findings.append(["MOYEN", f"Certificat expire dans {cfg['cert_days_left']} jours"])
    return max(0, score), findings


def scan_domain(target: str) -> dict:
    host, _, port = target.partition(":")
    port = int(port or 443)
    pq = probe_group(host, port)
    cfg = tls_config(host, port)
    # Une alerte en réponse à un ClientHello TLS 1.3 alors que le serveur négocie TLS 1.2 :
    # la vraie cause est l'absence de TLS 1.3, pas un groupe refusé.
    if not pq.get("supported") and pq.get("detail", "").startswith("alerte") and cfg.get("tls_version") == "TLSv1.2":
        pq["detail"] = "le serveur ne parle que TLS 1.2 : pas d'échange post-quantique possible"
    score, findings = assess(pq, cfg)
    return {"target": f"{host}:{port}", "score": score, "grade": grade(score), "pq_probe": pq, "config": cfg, "findings": findings}


def to_markdown(results) -> str:
    out = [f"# Rapport TLS post-quantique — {dt.date.today().isoformat()}\n",
           "| Domaine | Score | X25519MLKEM768 | TLS | Certificat |", "|---|---|---|---|---|"]
    for r in sorted(results, key=lambda r: -r["score"]):
        c = r["config"]
        out.append(f"| {r['target']} | **{r['score']}/100** | {'✅' if r['pq_probe']['supported'] else '❌'} "
                   f"| {c.get('tls_version', '?')} | {c.get('cert_key', '?')} {c.get('cert_key_bits', '')} |")
    for r in results:
        out.append(f"\n## {r['target']} — {r['score']}/100")
        for risk, msg in r["findings"]:
            out.append(f"- **[{risk}]** {msg}")
    return "\n".join(out) + "\n"


def add_args(p):
    p.add_argument("domains", nargs="*", help="ex : google.com github.com:443")
    p.add_argument("--file", help="fichier texte, un domaine par ligne")
    p.add_argument("--out", default="tls_report")


def main(argv=None):
    p = argparse.ArgumentParser(description="Scanner TLS post-quantique")
    add_args(p)
    a = p.parse_args(argv)
    targets = list(a.domains)
    if a.file:
        with open(a.file, encoding="utf-8") as f:
            targets += [l.strip() for l in f if l.strip() and not l.startswith("#")]
    if not targets:
        p.error("donne au moins un domaine")
    results = []
    for t in targets:
        r = scan_domain(t)
        results.append(r)
        print(f"{r['target']:<35} {r['score']:>3}/100 ({r['grade']})  PQ={'oui' if r['pq_probe']['supported'] else 'non'}  "
              f"{r['pq_probe']['detail']}")
    with open(a.out + ".json", "w", encoding="utf-8") as f:
        json.dump(results, f, ensure_ascii=False, indent=2)
    with open(a.out + ".md", "w", encoding="utf-8") as f:
        f.write(to_markdown(results))
    print(f"-> {a.out}.json / {a.out}.md")


if __name__ == "__main__":
    main()
