"""Tests hors ligne du scanner TLS : on lance un serveur TLS local avec un certificat auto-signé."""
import datetime as dt
import socket
import os
import ssl
import threading

import pytest
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from pqc.tls import probe_group, tls_config, assess, build_client_hello, PQ_GROUP


def _self_signed(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(1)
            .not_valid_before(now).not_valid_after(now + dt.timedelta(days=30))
            .sign(key, hashes.SHA256()))
    cp, kp = tmp_path / "c.pem", tmp_path / "k.pem"
    cp.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    kp.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption()))
    return str(cp), str(kp)


def _server(tmp_path, max_version=ssl.TLSVersion.TLSv1_3):
    cp, kp = _self_signed(tmp_path)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cp, kp)
    ctx.maximum_version = max_version
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)

    def loop():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            try:
                with ctx.wrap_socket(conn, server_side=True) as s:
                    s.recv(1)
            except Exception:
                pass

    threading.Thread(target=loop, daemon=True).start()
    return srv, srv.getsockname()[1]


def _openssl_has_pq():
    v = ssl.OPENSSL_VERSION_INFO
    return (v[0], v[1]) >= (3, 5)


def test_client_hello_is_well_formed():
    ch = build_client_hello("example.com")
    assert ch[0] == 0x16 and ch[5] == 0x01
    assert int.from_bytes(ch[3:5], "big") == len(ch) - 5
    assert b"\x11\xec" in ch            # groupe hybride proposé


# Skipped where Python's OpenSSL is older than 3.5 (GitHub's Ubuntu runners), except in the CI job that is there to
# run it (PQC_REQUIRE_PQ_SERVER=1, a Debian 13 container): there a missing ML-KEM is a failure, not a skip.
@pytest.mark.skipif(not _openssl_has_pq() and not os.environ.get("PQC_REQUIRE_PQ_SERVER"),
                    reason="OpenSSL < 3.5 : pas de ML-KEM côté serveur local")
def test_pq_supported_on_modern_server(tmp_path):
    assert _openssl_has_pq(), f"PQC_REQUIRE_PQ_SERVER is set but Python uses {ssl.OPENSSL_VERSION}"
    srv, port = _server(tmp_path)
    try:
        res = probe_group("127.0.0.1", port, PQ_GROUP)
        assert res["supported"], res
        assert res["selected"] == "X25519MLKEM768"
    finally:
        srv.close()


def test_tls12_only_server_is_flagged(tmp_path):
    srv, port = _server(tmp_path, ssl.TLSVersion.TLSv1_2)
    try:
        res = probe_group("127.0.0.1", port, PQ_GROUP)
        assert not res["supported"]
        cfg = tls_config("127.0.0.1", port)
        assert cfg["tls_version"] == "TLSv1.2"
        assert cfg["cert_valid"] is False          # auto-signé
        score, findings = assess(res, cfg)
        assert score <= 30

        assert any(r == "CRITICAL" for r, _ in findings)
    finally:
        srv.close()

def test_perfect_config_scores_100():
    pq = {"supported": True, "detail": "ok"}
    cfg = {"tls_version": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384", "cipher_bits": 256,
           "cert_key": "ECDSA secp256r1", "cert_key_bits": 256, "cert_sig_hash": "sha256",
           "cert_valid": True, "cert_days_left": 60}
    assert assess(pq, cfg)[0] == 100


def test_incomplete_chain_is_not_treated_as_invalid():
    pq = {"supported": True, "detail": "ok"}
    base = {"tls_version": "TLSv1.3", "cipher_bits": 256, "cert_key": "RSA", "cert_key_bits": 2048,
            "cert_sig_hash": "sha256", "cert_days_left": 60, "cert_valid": False}
    chain = assess(pq, {**base, "cert_error": "unable to get local issuer certificate"})
    selfsigned = assess(pq, {**base, "cert_error": "self-signed certificate"})
    assert chain[0] == 95 and selfsigned[0] == 90
