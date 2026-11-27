"""Benchmark classique vs post-quantique : temps et tailles.

Usage : python -m pqc.bench [--n 20] [--out bench_results.csv]
Note : kyber-py / dilithium-py sont des implémentations Python pures (pédagogiques).
Les temps PQC sont donc bien plus lents qu'avec liboqs (C). Les TAILLES, elles,
sont exactes et c'est le vrai coût de migration (bande passante, certificats).
"""
import argparse
import csv
import statistics
import time

from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding, x25519
from cryptography.hazmat.primitives import hashes, serialization
from kyber_py.ml_kem import ML_KEM_768
from dilithium_py.ml_dsa import ML_DSA_65

MSG = b"Virement de 1000 EUR vers FR76..."
DER = dict(encoding=serialization.Encoding.DER, format=serialization.PublicFormat.SubjectPublicKeyInfo)
RAW = dict(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)


def timed(fn, n):
    ts = []
    out = None
    for _ in range(n):
        t = time.perf_counter()
        out = fn()
        ts.append((time.perf_counter() - t) * 1000)
    return statistics.median(ts), out


def bench_kem(n):
    rows = []
    # RSA-3072 (chiffrement de clé, ~128 bits classiques)
    t_kg, sk = timed(lambda: rsa.generate_private_key(public_exponent=65537, key_size=3072), max(3, n // 5))
    pk = sk.public_key()
    oaep = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    t_enc, ct = timed(lambda: pk.encrypt(b"k" * 32, oaep), n)
    t_dec, _ = timed(lambda: sk.decrypt(ct, oaep), n)
    rows.append(["KEM", "RSA-3072 OAEP", "non", t_kg, t_enc, t_dec, len(pk.public_bytes(**DER)), len(ct)])
    # X25519
    t_kg, sk = timed(x25519.X25519PrivateKey.generate, n)
    peer = x25519.X25519PrivateKey.generate().public_key()
    t_ex, _ = timed(lambda: sk.exchange(peer), n)
    rows.append(["KEM", "X25519", "non", t_kg, t_ex, t_ex, 32, 32])
    # ML-KEM-768
    t_kg, (ek, dk) = timed(ML_KEM_768.keygen, n)
    t_enc, (_, c) = timed(lambda: ML_KEM_768.encaps(ek), n)
    t_dec, _ = timed(lambda: ML_KEM_768.decaps(dk, c), n)
    rows.append(["KEM", "ML-KEM-768 (FIPS 203)", "oui", t_kg, t_enc, t_dec, len(ek), len(c)])
    return rows


def bench_sig(n):
    rows = []
    t_kg, sk = timed(lambda: rsa.generate_private_key(public_exponent=65537, key_size=3072), max(3, n // 5))
    pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)
    t_s, sig = timed(lambda: sk.sign(MSG, pss, hashes.SHA256()), n)
    t_v, _ = timed(lambda: sk.public_key().verify(sig, MSG, pss, hashes.SHA256()), n)
    rows.append(["SIG", "RSA-3072 PSS", "non", t_kg, t_s, t_v, len(sk.public_key().public_bytes(**DER)), len(sig)])

    t_kg, sk = timed(lambda: ec.generate_private_key(ec.SECP256R1()), n)
    t_s, sig = timed(lambda: sk.sign(MSG, ec.ECDSA(hashes.SHA256())), n)
    t_v, _ = timed(lambda: sk.public_key().verify(sig, MSG, ec.ECDSA(hashes.SHA256())), n)
    rows.append(["SIG", "ECDSA P-256", "non", t_kg, t_s, t_v, 65, len(sig)])

    t_kg, (pk, sk) = timed(ML_DSA_65.keygen, n)
    t_s, sig = timed(lambda: ML_DSA_65.sign(sk, MSG), n)
    t_v, _ = timed(lambda: ML_DSA_65.verify(pk, MSG, sig), n)
    rows.append(["SIG", "ML-DSA-65 (FIPS 204)", "oui", t_kg, t_s, t_v, len(pk), len(sig)])
    return rows


HEADER = ["type", "algorithme", "résistant_quantique", "keygen_ms", "op1_ms (enc/sign)",
          "op2_ms (dec/verify)", "clé_publique_octets", "chiffré_ou_signature_octets"]


def main(argv=None):
    p = argparse.ArgumentParser()
    p.add_argument("--n", type=int, default=20)
    p.add_argument("--out", default="bench_results.csv")
    args = p.parse_args(argv)
    rows = bench_kem(args.n) + bench_sig(args.n)
    with open(args.out, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(HEADER)
        w.writerows([r[:3] + [round(x, 3) for x in r[3:6]] + r[6:] for r in rows])
    print(f"{'algorithme':<24}{'PQ':<5}{'keygen':>9}{'op1':>9}{'op2':>9}{'pk(o)':>8}{'ct/sig(o)':>11}")
    for r in rows:
        print(f"{r[1]:<24}{r[2]:<5}{r[3]:>9.2f}{r[4]:>9.2f}{r[5]:>9.2f}{r[6]:>8}{r[7]:>11}")
    print(f"-> {args.out}")


if __name__ == "__main__":
    main()
