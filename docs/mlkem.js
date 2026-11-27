/* mlkem.js — ML-KEM-768 (NIST FIPS 203) en JavaScript pur, sans dépendance.
 * Implémentation pédagogique et lisible : chaque fonction porte le numéro de l'algorithme de la norme.
 * Validée octet par octet contre kyber-py (tests/test_web_crypto.py). Non durcie contre les attaques
 * par canaux auxiliaires (temps constant) : à ne pas utiliser en production.
 */
(function (root) {
  "use strict";

  /* ============================================================ Keccak-f[1600], SHA3, SHAKE (FIPS 202) */
  const RC = [
    [0x00000001, 0x00000000], [0x00008082, 0x00000000], [0x0000808a, 0x80000000], [0x80008000, 0x80000000],
    [0x0000808b, 0x00000000], [0x80000001, 0x00000000], [0x80008081, 0x80000000], [0x00008009, 0x80000000],
    [0x0000008a, 0x00000000], [0x00000088, 0x00000000], [0x80008009, 0x00000000], [0x8000000a, 0x00000000],
    [0x8000808b, 0x00000000], [0x0000008b, 0x80000000], [0x00008089, 0x80000000], [0x00008003, 0x80000000],
    [0x00008002, 0x80000000], [0x00000080, 0x80000000], [0x0000800a, 0x00000000], [0x8000000a, 0x80000000],
    [0x80008081, 0x80000000], [0x00008080, 0x80000000], [0x80000001, 0x00000000], [0x80008008, 0x80000000],
  ];
  const ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]];

  function rotl(lo, hi, n) {                    // rotation à gauche d'un mot de 64 bits (lo, hi)
    if (n === 0) return [lo, hi];
    if (n >= 32) { const t = lo; lo = hi; hi = t; n -= 32; if (n === 0) return [lo, hi]; }
    return [((lo << n) | (hi >>> (32 - n))) >>> 0, ((hi << n) | (lo >>> (32 - n))) >>> 0];
  }

  function keccakF(s) {                          // s : Uint32Array(50), voie (x, y) = s[2(x+5y)], s[2(x+5y)+1]
    const C = new Uint32Array(10), B = new Uint32Array(50);
    for (let round = 0; round < 24; round++) {
      for (let x = 0; x < 5; x++) {
        let lo = 0, hi = 0;
        for (let y = 0; y < 5; y++) { lo ^= s[2 * (x + 5 * y)]; hi ^= s[2 * (x + 5 * y) + 1]; }
        C[2 * x] = lo; C[2 * x + 1] = hi;
      }
      for (let x = 0; x < 5; x++) {
        const r = rotl(C[2 * ((x + 1) % 5)], C[2 * ((x + 1) % 5) + 1], 1);
        const dlo = C[2 * ((x + 4) % 5)] ^ r[0], dhi = C[2 * ((x + 4) % 5) + 1] ^ r[1];
        for (let y = 0; y < 5; y++) { s[2 * (x + 5 * y)] ^= dlo; s[2 * (x + 5 * y) + 1] ^= dhi; }
      }
      for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++) {      // ρ et π : B[y, 2x+3y] = rot(A[x,y])
        const r = rotl(s[2 * (x + 5 * y)], s[2 * (x + 5 * y) + 1], ROT[x][y]);
        const X = y, Y = (2 * x + 3 * y) % 5;
        B[2 * (X + 5 * Y)] = r[0]; B[2 * (X + 5 * Y) + 1] = r[1];
      }
      for (let y = 0; y < 5; y++) for (let x = 0; x < 5; x++) {      // χ
        const a = 2 * (x + 5 * y), b = 2 * (((x + 1) % 5) + 5 * y), c = 2 * (((x + 2) % 5) + 5 * y);
        s[a] = B[a] ^ (~B[b] & B[c]); s[a + 1] = B[a + 1] ^ (~B[b + 1] & B[c + 1]);
      }
      s[0] ^= RC[round][0]; s[1] ^= RC[round][1];                   // ι
    }
  }

  function sponge(rate, dsByte, input, outLen) {
    const s = new Uint32Array(50);
    const xorByte = (i, v) => { const lane = i >> 3, b = i & 7; s[2 * lane + (b >> 2)] ^= v << (8 * (b & 3)); };
    const getByte = (i) => { const lane = i >> 3, b = i & 7; return (s[2 * lane + (b >> 2)] >>> (8 * (b & 3))) & 0xff; };
    let off = 0;
    while (input.length - off >= rate) { for (let i = 0; i < rate; i++) xorByte(i, input[off + i]); keccakF(s); off += rate; }
    const rem = input.length - off;
    for (let i = 0; i < rem; i++) xorByte(i, input[off + i]);
    xorByte(rem, dsByte); xorByte(rate - 1, 0x80); keccakF(s);
    const out = new Uint8Array(outLen);
    for (let o = 0; o < outLen;) {
      for (let i = 0; i < rate && o < outLen; i++) out[o++] = getByte(i);
      if (o < outLen) keccakF(s);
    }
    return out;
  }
  const sha3_256 = (m) => sponge(136, 0x06, m, 32);
  const sha3_512 = (m) => sponge(72, 0x06, m, 64);
  const shake128 = (m, n) => sponge(168, 0x1f, m, n);
  const shake256 = (m, n) => sponge(136, 0x1f, m, n);

  /* ============================================================ Paramètres et outils */
  const q = 3329, n = 256, k = 3, ETA1 = 2, ETA2 = 2, DU = 10, DV = 4;
  const mod = (a) => ((a % q) + q) % q;
  const concat = (...arrs) => { const out = new Uint8Array(arrs.reduce((s, a) => s + a.length, 0)); let o = 0; arrs.forEach((a) => { out.set(a, o); o += a.length; }); return out; };
  const bitrev7 = (i) => { let r = 0; for (let b = 0; b < 7; b++) r |= ((i >> b) & 1) << (6 - b); return r; };
  const powmod = (b, e) => { let r = 1; b %= q; while (e > 0) { if (e & 1) r = (r * b) % q; b = (b * b) % q; e >>= 1; } return r; };
  const ZETAS = Array.from({ length: 128 }, (_, i) => powmod(17, bitrev7(i)));
  const GAMMAS = Array.from({ length: 128 }, (_, i) => powmod(17, 2 * bitrev7(i) + 1));

  /* Alg. 9 NTT et Alg. 10 NTT⁻¹ */
  function ntt(f) {
    f = f.slice(); let i = 1;
    for (let len = 128; len >= 2; len >>= 1)
      for (let start = 0; start < 256; start += 2 * len) {
        const z = ZETAS[i++];
        for (let j = start; j < start + len; j++) { const t = (z * f[j + len]) % q; f[j + len] = mod(f[j] - t); f[j] = (f[j] + t) % q; }
      }
    return f;
  }
  function intt(f) {
    f = f.slice(); let i = 127;
    for (let len = 2; len <= 128; len <<= 1)
      for (let start = 0; start < 256; start += 2 * len) {
        const z = ZETAS[i--];
        for (let j = start; j < start + len; j++) { const t = f[j]; f[j] = (t + f[j + len]) % q; f[j + len] = mod(z * (f[j + len] - t)); }
      }
    return f.map((x) => (x * 3303) % q);
  }
  /* Alg. 11 et 12 : produit dans le domaine NTT */
  function mulNTT(f, g) {
    const h = new Array(256);
    for (let i = 0; i < 128; i++) {
      const a0 = f[2 * i], a1 = f[2 * i + 1], b0 = g[2 * i], b1 = g[2 * i + 1];
      h[2 * i] = mod(a0 * b0 + ((a1 * b1) % q) * GAMMAS[i]);
      h[2 * i + 1] = mod(a0 * b1 + a1 * b0);
    }
    return h;
  }
  const add = (a, b) => a.map((x, i) => (x + b[i]) % q);
  const sub = (a, b) => a.map((x, i) => mod(x - b[i]));

  /* Alg. 5 et 6 : ByteEncode / ByteDecode */
  function byteEncode(F, d) {
    const out = new Uint8Array(32 * d); let bit = 0;
    for (let i = 0; i < 256; i++) { let a = F[i]; for (let j = 0; j < d; j++, bit++) { out[bit >> 3] |= (a & 1) << (bit & 7); a >>= 1; } }
    return out;
  }
  function byteDecode(B, d) {
    const F = new Array(256); let bit = 0;
    for (let i = 0; i < 256; i++) { let a = 0; for (let j = 0; j < d; j++, bit++) a |= ((B[bit >> 3] >> (bit & 7)) & 1) << j; F[i] = d === 12 ? a % q : a; }
    return F;
  }
  const compress = (x, d) => Math.floor((x * (1 << d) * 2 + q) / (2 * q)) & ((1 << d) - 1);
  const decompress = (y, d) => Math.floor((2 * q * y + (1 << d)) / (2 << d));

  /* Alg. 7 SampleNTT et Alg. 8 SamplePolyCBD */
  function sampleNTT(B) {
    let len = 840, a;
    for (;;) {                                  // sortie XOF assez longue (rejet ≈ 19 %) ; on rallonge si besoin
      const C = shake128(B, len); a = []; let o = 0;
      while (a.length < 256 && o + 3 <= len) {
        const d1 = C[o] + 256 * (C[o + 1] & 15), d2 = (C[o + 1] >> 4) + 16 * C[o + 2]; o += 3;
        if (d1 < q) a.push(d1);
        if (d2 < q && a.length < 256) a.push(d2);
      }
      if (a.length === 256) return a;
      len *= 2;
    }
  }
  function cbd(B, eta) {
    const f = new Array(256), bit = (i) => (B[i >> 3] >> (i & 7)) & 1;
    for (let i = 0; i < 256; i++) {
      let x = 0, y = 0;
      for (let j = 0; j < eta; j++) { x += bit(2 * i * eta + j); y += bit(2 * i * eta + eta + j); }
      f[i] = mod(x - y);
    }
    return f;
  }
  const prf = (eta, s, b) => shake256(concat(s, Uint8Array.of(b)), 64 * eta);
  const G = (c) => { const h = sha3_512(c); return [h.slice(0, 32), h.slice(32)]; };
  const H = sha3_256, J = (s) => shake256(s, 32);
  const matrixA = (rho) => Array.from({ length: k }, (_, i) => Array.from({ length: k }, (_, j) => sampleNTT(concat(rho, Uint8Array.of(j, i)))));

  /* Alg. 13 K-PKE.KeyGen */
  function pkeKeyGen(d) {
    const [rho, sigma] = G(concat(d, Uint8Array.of(k)));
    const A = matrixA(rho); let N = 0;
    const s = Array.from({ length: k }, () => ntt(cbd(prf(ETA1, sigma, N++), ETA1)));
    const e = Array.from({ length: k }, () => ntt(cbd(prf(ETA1, sigma, N++), ETA1)));
    const t = A.map((row, i) => row.reduce((acc, a, j) => add(acc, mulNTT(a, s[j])), e[i]));
    return { ek: concat(...t.map((p) => byteEncode(p, 12)), rho), dk: concat(...s.map((p) => byteEncode(p, 12))) };
  }
  /* Alg. 14 K-PKE.Encrypt */
  function pkeEncrypt(ek, m, r) {
    const t = Array.from({ length: k }, (_, i) => byteDecode(ek.slice(384 * i, 384 * (i + 1)), 12));
    const A = matrixA(ek.slice(384 * k)); let N = 0;
    const y = Array.from({ length: k }, () => ntt(cbd(prf(ETA1, r, N++), ETA1)));
    const e1 = Array.from({ length: k }, () => cbd(prf(ETA2, r, N++), ETA2));
    const e2 = cbd(prf(ETA2, r, N), ETA2);
    const u = Array.from({ length: k }, (_, i) => add(intt(A.reduce((acc, row, j) => add(acc, mulNTT(A[j][i], y[j])), new Array(256).fill(0))), e1[i]));
    const mu = byteDecode(m, 1).map((b) => decompress(b, 1));
    const v = add(add(intt(t.reduce((acc, ti, i) => add(acc, mulNTT(ti, y[i])), new Array(256).fill(0))), e2), mu);
    return concat(...u.map((p) => byteEncode(p.map((x) => compress(x, DU)), DU)), byteEncode(v.map((x) => compress(x, DV)), DV));
  }
  /* Alg. 15 K-PKE.Decrypt */
  function pkeDecrypt(dk, c) {
    const u = Array.from({ length: k }, (_, i) => byteDecode(c.slice(32 * DU * i, 32 * DU * (i + 1)), DU).map((x) => decompress(x, DU)));
    const v = byteDecode(c.slice(32 * DU * k), DV).map((x) => decompress(x, DV));
    const s = Array.from({ length: k }, (_, i) => byteDecode(dk.slice(384 * i, 384 * (i + 1)), 12));
    const w = sub(v, intt(s.reduce((acc, si, i) => add(acc, mulNTT(si, ntt(u[i]))), new Array(256).fill(0))));
    return byteEncode(w.map((x) => compress(x, 1)), 1);
  }

  /* Alg. 16 à 18 : ML-KEM */
  function keygenInternal(d, z) { const { ek, dk } = pkeKeyGen(d); return { ek, dk: concat(dk, ek, H(ek), z) }; }
  function encapsInternal(ek, m) { const [K, r] = G(concat(m, H(ek))); return { K, c: pkeEncrypt(ek, m, r) }; }
  function decapsInternal(dk, c) {
    const dkPke = dk.slice(0, 384 * k), ek = dk.slice(384 * k, 768 * k + 32), h = dk.slice(768 * k + 32, 768 * k + 64), z = dk.slice(768 * k + 64);
    const m2 = pkeDecrypt(dkPke, c);
    const [K2, r2] = G(concat(m2, h));
    const c2 = pkeEncrypt(ek, m2, r2);
    let same = c.length === c2.length; for (let i = 0; i < c.length; i++) same = same && c[i] === c2[i];
    return same ? K2 : J(concat(z, c));
  }
  const rand = (len) => { const b = new Uint8Array(len); (root.crypto || globalThis.crypto).getRandomValues(b); return b; };
  const keygen = () => keygenInternal(rand(32), rand(32));
  const encaps = (ek) => encapsInternal(ek, rand(32));
  const decaps = decapsInternal;

  const api = { sha3_256, sha3_512, shake128, shake256, keygenInternal, encapsInternal, decapsInternal, keygen, encaps, decaps };
  if (typeof module !== "undefined" && module.exports) module.exports = api; else root.MLKEM = api;
})(typeof window !== "undefined" ? window : globalThis);
