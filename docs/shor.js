/* shor.js — l'algorithme de Shor contre une clé RSA miniature.
 *
 * Partie quantique : recherche de la période r de f(x) = a^x mod N avec un registre de t qubits (Q = 2^t, N² ≤ Q < 2N²).
 * Après la transformée de Fourier quantique, la probabilité de mesurer y vaut exactement
 *     P(y) = (1/Q²) · Σ_{x0 < r} | Σ_{j < m(x0)} e^{2iπ·(x0 + j·r)·y / Q} |²
 * = (1/Q²) · Σ_{x0} [ sin(π·m·r·y/Q) / sin(π·r·y/Q) ]²  (somme géométrique).
 * On calcule cette distribution EXACTE, puis on tire des mesures au hasard, comme le ferait un vrai processeur.
 * Partie classique : fractions continues sur y/Q → r, puis pgcd(a^{r/2} ± 1, N) → facteurs → clé privée RSA.
 */
(function (root) {
  "use strict";

  const EN = typeof document !== "undefined" && document.documentElement.lang === "en";
  const gcd = (a, b) => { while (b) [a, b] = [b, a % b]; return a; };
  const powmod = (b, e, m) => { let r = 1n, B = BigInt(b) % BigInt(m), E = BigInt(e), M = BigInt(m); while (E > 0n) { if (E & 1n) r = (r * B) % M; B = (B * B) % M; E >>= 1n; } return Number(r); };
  const order = (a, N) => { let x = a % N, r = 1; while (x !== 1) { x = (x * a) % N; r++; } return r; };
  const modinv = (a, m) => { let [g, x] = [m, 0], [g1, x1] = [a % m, 1]; while (g1) { const qq = Math.floor(g / g1); [g, g1] = [g1, g - qq * g1]; [x, x1] = [x1, x - qq * x1]; } return ((x % m) + m) % m; };

  /* Distribution exacte des mesures du registre de sortie de la QFT. */
  function distribution(N, a) {
    const r = order(a, N);
    let t = 1; while ((1 << t) < N * N) t++;
    const Q = 1 << t, P = new Float64Array(Q);
    const m0 = Math.floor(Q / r), extra = Q % r;               // m(x0) = m0 + 1 pour x0 < extra
    for (let y = 0; y < Q; y++) {
      const ph = (Math.PI * r * y) / Q, s = Math.sin(ph);
      let sum = 0;
      for (const [m, cnt] of [[m0 + 1, extra], [m0, r - extra]]) {
        if (!cnt) continue;
        const v = Math.abs(s) < 1e-12 ? m : Math.sin(m * ph) / s;
        sum += cnt * v * v;
      }
      P[y] = sum / (Q * Q);
    }
    return { r, t, Q, P };
  }

  /* Tirage d'une mesure selon P (fonction de répartition + recherche dichotomique). */
  function sampler(P, rng = Math.random) {
    const cdf = new Float64Array(P.length); let s = 0;
    for (let i = 0; i < P.length; i++) cdf[i] = (s += P[i]);
    return () => { const u = rng() * s; let lo = 0, hi = cdf.length - 1; while (lo < hi) { const mid = (lo + hi) >> 1; if (cdf[mid] < u) lo = mid + 1; else hi = mid; } return lo; };
  }

  /* Fractions continues de y/Q : renvoie les dénominateurs des réduites, < N. */
  function convergents(y, Q, N) {
    const out = []; let [h0, h1, k0, k1] = [0, 1, 1, 0], a = y, b = Q;
    while (b) {
      const qq = Math.floor(a / b); [a, b] = [b, a - qq * b];
      [h0, h1] = [h1, qq * h1 + h0]; [k0, k1] = [k1, qq * k1 + k0];
      if (k1 >= N) break;
      out.push([h1, k1]);
    }
    return out;
  }

  /* Interprétation classique d'une mesure y : candidats de période, vérifiés par a^r ≡ 1 (mod N). */
  function tryMeasurement(y, Q, N, a) {
    if (y === 0) return { y, note: EN ? "y = 0: no information, trying again." : "y = 0\u00a0: aucune information, on recommence." };
    /* On ne teste que les vraies réduites (dénominateur > 1) et au plus 4 petits multiples :
     * essayer tous les multiples reviendrait à chercher la période par force brute. */
    for (const [num, den] of convergents(y, Q, N)) {
      if (den < 2) continue;
      for (let mult = 1; mult <= 4 && den * mult < N; mult++) {
        const r = den * mult;
        if (powmod(a, r, N) === 1) return { y, frac: [num, den], mult, r };
      }
    }
    return { y, note: EN ? "Unusable fraction: new measurement." : "Fraction non exploitable\u00a0: nouvelle mesure." };
  }

  function factorFromPeriod(a, r, N) {
    if (r % 2) return { ok: false, why: EN ? `The period ${r} is odd: another a must be chosen.` : `La période ${r} est impaire\u00a0: il faut choisir un autre a.` };
    const h = powmod(a, r / 2, N);
    if (h === N - 1) return { ok: false, why: EN ? "a^(r/2) ≡ −1 (mod N): another a must be chosen." : `a^(r/2) ≡ −1 (mod N)\u00a0: il faut choisir un autre a.` };
    const p = gcd(h - 1, N), q = gcd(h + 1, N);
    if (p === 1 || q === 1 || p * q !== N) return { ok: false, why: EN ? "Trivial factors: new attempt." : "Facteurs triviaux\u00a0: nouvel essai." };
    return { ok: true, h, p: Math.min(p, q), q: Math.max(p, q) };
  }

  /* Clé RSA miniature : N = p·q, plus petit exposant public valable. */
  function rsaKey(p, q) {
    const N = p * q, phi = (p - 1) * (q - 1);
    let e = 3; while (gcd(e, phi) !== 1) e += 2;
    return { N, e, d: modinv(e, phi), phi };
  }
  const encrypt = (m, e, N) => powmod(m, e, N);
  const decrypt = (c, d, N) => powmod(c, d, N);

  /* Choix d'une base a « utile » (coprime, période paire, a^{r/2} ≠ −1) — comme on recommencerait en pratique. */
  function pickBase(N, rng = Math.random) {
    for (let tries = 0; tries < 500; tries++) {
      const a = 2 + Math.floor(rng() * (N - 3));
      if (gcd(a, N) !== 1) continue;
      const r = order(a, N);
      if (r % 2 === 0 && powmod(a, r / 2, N) !== N - 1 && r > 2) return a;
    }
    return 2;
  }

  const api = { gcd, powmod, order, modinv, distribution, sampler, convergents, tryMeasurement, factorFromPeriod, rsaKey, encrypt, decrypt, pickBase };
  if (typeof module !== "undefined" && module.exports) module.exports = api; else root.Shor = api;
})(typeof window !== "undefined" ? window : globalThis);
