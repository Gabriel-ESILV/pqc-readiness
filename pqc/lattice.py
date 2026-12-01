"""Try to break ML-KEM yourself: the primal lattice attack on miniature ML-KEM instances.

ML-KEM's public key is an LWE instance: b = A·s + e (mod q), with q = 3329 and small secret
and error drawn from a centered binomial distribution (η = 2). Recovering s breaks the key.

The best known attack ("primal uSVP") builds a lattice in which the vector (e, −s, 1) is
unusually short, then runs lattice reduction (LLL, then BKZ with block size β) to find it.
The larger the dimension, the larger the block size needed, and BKZ costs ≈ 2^(0.292·β).

This module:
  - generates miniature ML-KEM-like instances (secret dimension n, m = n samples);
  - runs the attack with fpylll (LLL, then BKZ-β) and checks whether the secret comes out;
  - implements the "2016 estimate" (Alkim–Ducas–Pöppelmann–Schwabe, refined by
    Albrecht et al. 2017) that NIST submissions use to size their parameters;
  - measures, for several β, the largest dimension the attack still breaks, and compares
    with the estimate; then extrapolates to ML-KEM-512/768/1024.

Usage:
  python -m pqc.lattice demo --n 30 --beta 20
  python -m pqc.lattice study [--trials 4] [--out results]
  python -m pqc.lattice estimate
Requires fpylll for the attack (pip install fpylll cysignals); the estimator is pure Python.
"""
import argparse
import csv
import math
import os
import time

import numpy as np

Q = 3329


# ---------------------------------------------------------------- instances
def cbd(rng, eta, size):
    """Centered binomial distribution, as in ML-KEM: sum of η coin pairs differences."""
    return rng.binomial(eta, 0.5, size) - rng.binomial(eta, 0.5, size)


def instance(n, m=None, q=Q, eta=2, seed=0):
    """Miniature ML-KEM public key: (A, b = A·s + e mod q) and the secret (s, e)."""
    m = n if m is None else m
    rng = np.random.default_rng(seed)
    A = rng.integers(0, q, (m, n))
    s, e = cbd(rng, eta, n), cbd(rng, eta, m)
    b = (A @ s + e) % q
    return A, b, s, e


def embedding_basis(A, b, q=Q):
    """Row basis of the lattice {(y, x, t) : y ≡ b·t − A·x (mod q)}; (e, s, 1) lies in it, as does (e, −s, 1) up to sign convention.

    Rows: q·I_m (first m coords) · (A^T column j, e_j) for each secret coordinate · (b, 0, 1).
    Subtracting Σ s_j·row_j from the last row gives (b − A·s, −s, 1) ≡ (e, −s, 1).
    """
    m, n = A.shape
    d = m + n + 1
    B = np.zeros((d, d), dtype=np.int64)
    B[:m, :m] = q * np.eye(m, dtype=np.int64)
    B[m:m + n, :m] = A.T
    B[m:m + n, m:m + n] = np.eye(n, dtype=np.int64)
    B[-1, :m] = b
    B[-1, -1] = 1
    return B


def target(s, e):
    return np.concatenate([e, -s, [1]])


def found(rows, s, e):
    t = target(s, e)
    return any(np.array_equal(r, t) or np.array_equal(r, -t) for r in rows)


# ---------------------------------------------------------------- attack (fpylll)
def attack(n, beta, seed=0, m=None, tours=8):
    """LLL, then (if beta > 2) BKZ-β. Returns (success, seconds)."""
    from fpylll import BKZ, LLL, IntegerMatrix
    A, b, s, e = instance(n, m, seed=seed)
    M = IntegerMatrix.from_matrix(embedding_basis(A, b).tolist())
    t0 = time.perf_counter()
    LLL.reduction(M)
    rows = lambda: [np.array(list(M[i])) for i in range(min(5, M.nrows))]
    ok = found(rows(), s, e)
    if not ok and beta > 2:
        for b_ in range(10, beta + 1, 2) if beta >= 10 else [beta]:   # progressive BKZ
            BKZ.reduction(M, BKZ.Param(b_, max_loops=tours, flags=BKZ.MAX_LOOPS | BKZ.AUTO_ABORT), float_type="long double")
            if found(rows(), s, e):
                ok = True
                break
    return ok, time.perf_counter() - t0


# ---------------------------------------------------------------- 2016 estimate
def delta(beta):
    """Root-Hermite factor of BKZ-β (asymptotic formula, used by the lattice estimator for β ≥ 50;
    below that, experimental values are used, as in the estimator)."""
    small = {2: 1.0219, 5: 1.0194, 10: 1.0170, 15: 1.0155, 20: 1.0144, 25: 1.0135, 30: 1.0127,
             35: 1.0121, 40: 1.0116, 45: 1.0112}
    if beta < 50:
        ks = sorted(small)
        lo = max(k for k in ks if k <= beta) if beta >= 2 else 2
        hi = min((k for k in ks if k >= beta), default=45)
        if lo == hi:
            return small[lo]
        return small[lo] + (small[hi] - small[lo]) * (beta - lo) / (hi - lo)
    return ((math.pi * beta) ** (1 / beta) * beta / (2 * math.pi * math.e)) ** (1 / (2 * (beta - 1)))


def succeeds(beta, n, m, q=Q, sigma=1.0):
    """2016 estimate: the attack works if √β·σ ≤ δ_β^(2β − d) · Vol(L)^(1/d), d = m + n + 1, Vol = q^m."""
    d = m + n + 1
    return math.sqrt(beta) * sigma <= delta(beta) ** (2 * beta - d) * q ** (m / d)


def predicted_beta(n, m=None, q=Q, sigma=1.0, best_m=True):
    """Smallest block size predicted to succeed; the attacker may use fewer samples (best m ≤ available)."""
    m_max = n if m is None else m
    ms = range(max(1, n // 4), m_max + 1) if best_m else [m_max]
    best = None
    for mm in ms:
        for beta in range(2, 2000):
            if beta > mm + n + 1:
                break
            if succeeds(beta, n, mm, q, sigma):
                best = beta if best is None else min(best, beta)
                break
    return best


ML_KEM = {"ML-KEM-512": (512, 3), "ML-KEM-768": (768, 2), "ML-KEM-1024": (1024, 2)}   # (k·n, η1)
SPEC = {"ML-KEM-512": 118, "ML-KEM-768": 183, "ML-KEM-1024": 256}   # classical core-SVP bits in the Kyber round-3 specification (primal attack)


def estimate_ml_kem():
    """Predicted β and core-SVP cost 2^(0.292·β) for the real parameter sets (key recovery, m = k·n samples)."""
    out = {}
    for name, (dim, eta) in ML_KEM.items():
        sigma = math.sqrt(eta / 2)
        beta = predicted_beta(dim, dim, sigma=sigma)
        out[name] = {"beta": beta, "bits": round(0.292 * beta), "spec_bits": SPEC[name]}
    return out


# ---------------------------------------------------------------- study
def attack_progressive(n, seed=0, beta_max=60, tours=4, step=2, float_type="long double"):
    """LLL, then progressive BKZ-10, 12, … : returns (smallest β that reveals the secret or None, seconds).
    β = 2 means LLL was enough. This is the protocol of Albrecht et al. (2017)."""
    from fpylll import BKZ, LLL, IntegerMatrix
    A, b, s, e = instance(n, seed=seed)
    M = IntegerMatrix.from_matrix(embedding_basis(A, b).tolist())
    t0 = time.perf_counter()
    LLL.reduction(M)
    rows = lambda: [np.array(list(M[i])) for i in range(min(5, M.nrows))]
    if found(rows(), s, e):
        return 2, time.perf_counter() - t0
    for beta in range(10, beta_max + 1, step):
        BKZ.reduction(M, BKZ.Param(beta, max_loops=tours, flags=BKZ.MAX_LOOPS | BKZ.AUTO_ABORT), float_type=float_type, **({"precision": 120} if float_type == "mpfr" else {}))
        if found(rows(), s, e):
            return beta, time.perf_counter() - t0
    return None, time.perf_counter() - t0


def _trial_subprocess(n, seed, beta_max):
    """One attack in a separate process: fplll can abort ("infinite loop in babai") in long double.
    Such a numerical abort is unrelated to the hardness of the key, so a fresh random key is drawn."""
    import json
    import subprocess
    import sys
    for attempt in range(3):           # a numerical abort says nothing about the key: draw a fresh one
        r = subprocess.run([sys.executable, "-m", "pqc.lattice", "trial", "--n", str(n), "--seed", str(seed + 100 * attempt),
                            "--beta-max", str(beta_max), "--float", "long double"], capture_output=True, text=True)
        line = [l for l in r.stdout.splitlines() if l.startswith("{")]
        if r.returncode == 0 and line:
            out = json.loads(line[-1]); out["float"] = f"long double, key {attempt + 1}"
            return out
    return {"beta": None, "time": None, "float": "failed"}


def study(trials=4, out_dir="results", n_values=None, beta_max=60, workers=2):
    """Measured vs predicted block size, for growing dimension (m = n samples)."""
    from concurrent.futures import ThreadPoolExecutor
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, "lattice_thresholds.csv")
    n_values = n_values or [70, 80, 90, 100, 110, 120]
    jobs = [(n, t) for n in n_values for t in range(trials)]
    rows = []
    with open(path, "w", newline="", encoding="utf-8") as f, ThreadPoolExecutor(workers) as ex:
        w = csv.DictWriter(f, fieldnames=["n", "dimension", "trial", "beta_found", "time_s", "float_type", "predicted_beta"])
        w.writeheader()
        futs = {ex.submit(_trial_subprocess, n, 1000 * n + t, beta_max): (n, t) for n, t in jobs}
        for fut in futs:
            n, t = futs[fut]
            r = fut.result()
            row = {"n": n, "dimension": 2 * n + 1, "trial": t, "beta_found": r["beta"] or "", "time_s": r["time"],
                   "float_type": r["float"], "predicted_beta": predicted_beta(n, n, best_m=False)}
            rows.append(row); w.writerow(row); f.flush()
            print(f"n={n:<4} trial {t}: β found = {r['beta']}  ({r['time']}s, {r['float']})  predicted {row['predicted_beta']}", flush=True)
    print(f"-> {path}")
    return rows


def plot(path="results/lattice_thresholds.csv", out="docs/img", lang="en"):
    """Figure: measured vs estimated block size, extrapolated to ML-KEM."""
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    en = lang == "en"
    rows = [r for r in csv.DictReader(open(path, encoding="utf-8")) if r["beta_found"] and int(r["beta_found"]) >= 10]
    ns = np.unique([int(r["n"]) for r in rows])
    fig, ax = plt.subplots(figsize=(7.6, 4.0), dpi=150)
    grid = np.unique(np.geomspace(64, 1100, 120).astype(int))
    ax.plot(grid, [predicted_beta(int(n), int(n), best_m=False) for n in grid], color="#13233A", lw=2, label="2016 estimate" if en else "estimation de 2016")
    ax.scatter([int(r["n"]) for r in rows], [int(r["beta_found"]) for r in rows], color="#C9780F", s=18, alpha=.6, zorder=3,
               label="measured (fpylll, 4 keys per size)" if en else "mesuré (fpylll, 4 clés par taille)")
    for name, v in estimate_ml_kem().items():
        n = ML_KEM[name][0]
        ax.scatter([n], [v["beta"]], color="#B8323A", s=60, zorder=4, edgecolors="white")
        ax.annotate(f"{name}\nβ = {v['beta']} · 2^{v['bits']}", (n, v["beta"]), xytext=(-8, 6), textcoords="offset points", ha="right", fontsize=8)
    ax.set_xscale("log"); ax.set_xticks([64, 128, 256, 512, 768, 1024]); ax.set_xticklabels(["64", "128", "256", "512", "768", "1024"])
    ax.set_xlabel("Secret dimension n" if en else "Dimension du secret n"); ax.set_ylabel("Block size β needed" if en else "Taille de bloc β nécessaire")
    ax.set_title("Breaking ML-KEM: measured, then extrapolated" if en else "Casser ML-KEM : mesuré, puis extrapolé", fontweight="bold", fontsize=11)
    ax.grid(alpha=.3); ax.legend(fontsize=8, loc="upper left"); ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout(); os.makedirs(out, exist_ok=True)
    f = os.path.join(out, "lattice_wall.png" if en else "lattice_wall_fr.png"); fig.savefig(f); plt.close(fig); print("->", f)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="pqc lattice", description="Primal lattice attack on miniature ML-KEM instances")
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("demo"); d.add_argument("--n", type=int, default=30); d.add_argument("--beta", type=int, default=20); d.add_argument("--seed", type=int, default=0)
    s = sub.add_parser("study"); s.add_argument("--trials", type=int, default=4); s.add_argument("--out", default="results"); s.add_argument("--beta-max", type=int, default=60)
    sub.add_parser("estimate")
    sub.add_parser("plot")
    tr = sub.add_parser("trial"); tr.add_argument("--n", type=int); tr.add_argument("--seed", type=int); tr.add_argument("--beta-max", type=int, default=60); tr.add_argument("--float", default="long double")
    a = ap.parse_args(argv)
    if a.cmd == "demo":
        ok, t = attack(a.n, a.beta, a.seed)
        print(f"n = {a.n} (lattice dimension {2 * a.n + 1}), BKZ-{a.beta}: {'secret recovered' if ok else 'failed'} in {t:.2f}s"
              f" · 2016 estimate needs β = {predicted_beta(a.n, a.n, best_m=False)}")
    elif a.cmd == "study":
        study(a.trials, a.out, beta_max=a.beta_max)
    elif a.cmd == "plot":
        plot(); plot(lang="fr")
    elif a.cmd == "trial":
        import json
        bf, sec = attack_progressive(a.n, a.seed, a.beta_max, float_type=a.float)
        print(json.dumps({"beta": bf, "time": round(sec, 2), "float": a.float}))
    else:
        for k, v in estimate_ml_kem().items():
            print(f"{k}: β = {v['beta']}, core-SVP ≈ 2^{v['bits']} (Kyber specification: 2^{v['spec_bits']})")
    return 0


if __name__ == "__main__":
    main()
