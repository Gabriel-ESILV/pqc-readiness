/* lattice.js — the primal lattice attack on miniature ML-KEM instances, in plain JavaScript.
 *
 * Instance: b = A·s + e (mod q), q = 3329, s and e from the centered binomial distribution (η = 2),
 * m = n samples — a miniature ML-KEM public key. Embedding lattice (rows):
 *   q·I_m | 0 | 0      (m rows)
 *   Aᵀ    | I_n | 0    (n rows)
 *   b     | 0 | 1      (1 row)
 * contains the unusually short vector (e, −s, 1). Lattice reduction (LLL, then BKZ-β with
 * Schnorr–Euchner enumeration) looks for it.
 *
 * The engine is a generator: it yields regularly so that a page (or a Web Worker) can show the
 * Gram–Schmidt profile while it runs. Integer entries are stored as doubles (exact below 2^53);
 * the Gram–Schmidt data is recomputed row by row (Schnorr–Euchner floating-point LLL).
 * Mirrors pqc/lattice.py; no dependencies; runs in Node, a page, or a worker.
 */
(function (root) {
  "use strict";
  const Q = 3329;

  function rng(seed) {
    let s = seed >>> 0 || 1;
    return () => { s ^= s << 13; s >>>= 0; s ^= s >>> 17; s ^= s << 5; s >>>= 0; return s / 4294967296; };
  }
  function cbd(r, eta) { let v = 0; for (let i = 0; i < eta; i++) v += (r() < 0.5) - (r() < 0.5); return v; }

  function instance(n, seed = 1, q = Q, eta = 2) {
    const r = rng(seed * 2654435761 + n), m = n;
    const A = Array.from({ length: m }, () => Array.from({ length: n }, () => Math.floor(r() * q)));
    const s = Array.from({ length: n }, () => cbd(r, eta)), e = Array.from({ length: m }, () => cbd(r, eta));
    const b = A.map((row, i) => (((row.reduce((acc, a, j) => acc + a * s[j], 0) + e[i]) % q) + q) % q);
    return { n, m, q, A, b, s, e };
  }

  function basis(I) {
    const { m, n, q, A, b } = I, d = m + n + 1, B = [];
    for (let i = 0; i < m; i++) { const r = new Float64Array(d); r[i] = q; B.push(r); }
    for (let j = 0; j < n; j++) { const r = new Float64Array(d); for (let i = 0; i < m; i++) r[i] = A[i][j]; r[m + j] = 1; B.push(r); }
    const last = new Float64Array(d); for (let i = 0; i < m; i++) last[i] = b[i]; last[d - 1] = 1; B.push(last);
    return B;
  }
  const target = (I) => [...I.e, ...I.s.map((v) => -v), 1];
  function isTarget(row, t) {
    let same = true, opp = true;
    for (let i = 0; i < t.length && (same || opp); i++) { if (row[i] !== t[i]) same = false; if (row[i] !== -t[i]) opp = false; }
    return same || opp;
  }

  const dot = (a, b) => { let s = 0; for (let i = 0; i < a.length; i++) s += a[i] * b[i]; return s; };

  /* Reduction state: basis rows B, Gram–Schmidt coefficients mu and squared norms bb. */
  class Reducer {
    constructor(B) { this.B = B; this.d = B.length; this.mu = B.map(() => new Float64Array(B.length)); this.bb = new Float64Array(B.length); this.ops = 0; }
    gso(k) {                      // recompute row k of mu and bb[k] from rows < k
      const { B, mu, bb } = this, bk = B[k];
      for (let j = 0; j < k; j++) {
        let s = dot(bk, B[j]); const mj = mu[j], mk = mu[k];
        for (let i = 0; i < j; i++) s -= mj[i] * mk[i] * bb[i];
        mk[j] = s / bb[j];
      }
      let s = dot(bk, bk); for (let j = 0; j < k; j++) s -= mu[k][j] * mu[k][j] * bb[j];
      bb[k] = s; this.ops += k * B[0].length;
    }
    profile() { return Array.from(this.bb.subarray(0, this.B.length), (v) => 0.5 * Math.log2(Math.max(v, 1e-300))); }
    /* LLL (δ = 0.99) on rows [0, end), dropping rows that become zero. Generator: yields now and then. */
    *lll(end = this.B.length, delta = 0.99) {
      const { B } = this; let k = 1, tick = 0;
      if (end > 0) this.gso(0);
      while (k < end) {
        this.gso(k);
        for (let pass = 0; pass < 3; pass++) {           // size reduction (repeated for float safety)
          let changed = false;
          for (let j = k - 1; j >= 0; j--) {
            const r = Math.round(this.mu[k][j]);
            if (r) {
              const bk = B[k], bj = B[j];
              for (let i = 0; i < bk.length; i++) bk[i] -= r * bj[i];
              const mk = this.mu[k], mj = this.mu[j];
              for (let i = 0; i < j; i++) mk[i] -= r * mj[i];
              mk[j] -= r; changed = true;
            }
          }
          if (!changed) break;
          this.gso(k);
        }
        if (B[k].every((v) => v === 0)) {                // linear dependency (after a BKZ insertion)
          B.splice(k, 1); this.mu.splice(k, 1); end--; continue;
        }
        if (this.bb[k] >= (delta - this.mu[k][k - 1] ** 2) * this.bb[k - 1]) k++;
        else {
          [B[k], B[k - 1]] = [B[k - 1], B[k]];
          k = Math.max(1, k - 1);
          if (k === 1) this.gso(0);
        }
        if (++tick % 400 === 0) yield "lll";
      }
      for (let i = 0; i < B.length; i++) this.gso(i);
      this.d = B.length; this.mu.length = B.length;
    }
    /* Shortest vector of the projected block [k, k+beta): depth-first Schnorr–Euchner enumeration
     * (zigzag around each center, pruned by the best norm so far). Returns coefficients or null. */
    enumerate(k, beta, maxNodes = 3e6) {
      const n = Math.min(beta, this.B.length - k), mu = this.mu, bb = this.bb;
      const x = new Float64Array(n);
      let best = bb[k] * 0.999, bestX = null, nodes = 0;
      const rec = (i, partial, allZeroAbove) => {
        let ci = 0;
        for (let j = i + 1; j < n; j++) if (x[j]) ci -= x[j] * mu[k + j][k + i];
        const r0 = Math.round(ci), up = ci >= r0;
        for (let t = 0; ; t++) {
          const off = t === 0 ? 0 : (t % 2 === 1) === up ? (t + 1) >> 1 : -((t + 1) >> 1);
          const xi = r0 + off, diff = xi - ci, val = partial + diff * diff * bb[k + i];
          if (val >= best || ++nodes > maxNodes) return;   // candidates come by increasing distance to ci
          if (allZeroAbove && xi < 0) continue;         // ±v symmetry
          x[i] = xi;
          if (i === 0) { if (!(allZeroAbove && xi === 0)) { best = val; bestX = Array.from(x); } }
          else rec(i - 1, val, allZeroAbove && xi === 0);
          x[i] = 0;
        }
      };
      rec(n - 1, 0, true);
      this.ops += nodes * n;
      return bestX;
    }
    /* BKZ-β tours; yields between blocks. onBlock() returning true stops early. */
    *bkz(beta, maxTours = 4, onBlock) {
      for (let tour = 0; tour < maxTours; tour++) {
        let changed = false;
        for (let k = 0; k < this.B.length - 1; k++) {
          const x = this.enumerate(k, beta);
          if (x) {
            const v = new Float64Array(this.B[0].length);
            x.forEach((c, j) => { if (c) { const r = this.B[k + j]; for (let t = 0; t < v.length; t++) v[t] += c * r[t]; } });
            this.B.splice(k, 0, v);
            this.mu = this.B.map(() => new Float64Array(this.B.length)); this.bb = new Float64Array(this.B.length);
            yield* this.lll();
            changed = true;
          }
          if (onBlock && onBlock(k)) return true;
          if (k % 3 === 0) yield "bkz";
        }
        if (!changed) break;
      }
      return false;
    }
  }

  /* Full attack: LLL, then progressive BKZ (10, 12, … ≤ betaMax). Yields progress objects. */
  function* attack(I, betaMax = 20) {
    const t = target(I), R = new Reducer(basis(I)), t0 = Date.now();
    const hit = () => R.B.slice(0, 3).some((row) => isTarget(row, t));
    yield { phase: "LLL", beta: 2, profile: R.profile(), ops: R.ops };
    for (const _ of R.lll()) yield { phase: "LLL", beta: 2, profile: R.profile(), ops: R.ops };
    if (hit()) return { ok: true, beta: 2, ms: Date.now() - t0, profile: R.profile(), ops: R.ops, row: Array.from(R.B.find((r) => isTarget(r, t))) };
    for (let beta = 10; beta <= betaMax; beta += 2) {
      const it = R.bkz(beta, 4, () => hit());
      for (const _ of it) yield { phase: `BKZ-${beta}`, beta, profile: R.profile(), ops: R.ops };
      if (hit()) return { ok: true, beta, ms: Date.now() - t0, profile: R.profile(), ops: R.ops, row: Array.from(R.B.find((r) => isTarget(r, t))) };
    }
    return { ok: false, beta: null, ms: Date.now() - t0, profile: R.profile(), ops: R.ops };
  }
  function run(I, betaMax) { const g = attack(I, betaMax); let r; do { r = g.next(); } while (!r.done); return r.value; }

  /* 2016 estimate (same as pqc/lattice.py). */
  const SMALL = { 2: 1.0219, 5: 1.0194, 10: 1.0170, 15: 1.0155, 20: 1.0144, 25: 1.0135, 30: 1.0127, 35: 1.0121, 40: 1.0116, 45: 1.0112 };
  function delta(beta) {
    if (beta < 50) {
      const ks = Object.keys(SMALL).map(Number);
      const lo = Math.max(...ks.filter((k) => k <= beta)), hi = Math.min(...ks.filter((k) => k >= beta).concat([45]));
      return lo === hi ? SMALL[lo] : SMALL[lo] + ((SMALL[hi] - SMALL[lo]) * (beta - lo)) / (hi - lo);
    }
    return ((Math.PI * beta) ** (1 / beta) * beta / (2 * Math.PI * Math.E)) ** (1 / (2 * (beta - 1)));
  }
  function predictedBeta(n, m = n, q = Q, sigma = 1) {
    const d = m + n + 1;
    for (let beta = 2; beta <= d; beta++) if (Math.sqrt(beta) * sigma <= delta(beta) ** (2 * beta - d) * q ** (m / d)) return beta;
    return null;
  }

  const api = { Q, instance, basis, target, isTarget, Reducer, attack, run, predictedBeta, delta };
  if (typeof module !== "undefined" && module.exports) module.exports = api; else root.Lattice = api;
})(typeof self !== "undefined" ? self : globalThis);
