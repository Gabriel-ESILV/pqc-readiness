/* aes.js — AES-128 block encryption (FIPS 197), plain JavaScript, no dependencies.
 * Used by the Grover demo; validated against Python's `cryptography` in tests/test_web_crypto.py. */
(function (root) {
  "use strict";
  const SBOX = new Uint8Array(256);
  (() => {                                    // build the S-box from GF(2^8) inverses + affine map
    let p = 1, q = 1;
    do {
      p = p ^ ((p << 1) & 0xff) ^ (p & 0x80 ? 0x1b : 0);
      q ^= q << 1; q ^= q << 2; q ^= q << 4; q &= 0xff; if (q & 0x80) q ^= 0x09;
      const x = q ^ ((q << 1 | q >> 7) & 0xff) ^ ((q << 2 | q >> 6) & 0xff) ^ ((q << 3 | q >> 5) & 0xff) ^ ((q << 4 | q >> 4) & 0xff);
      SBOX[p] = (x ^ 0x63) & 0xff;
    } while (p !== 1);
    SBOX[0] = 0x63;
  })();
  const xt = (a) => ((a << 1) ^ (a & 0x80 ? 0x1b : 0)) & 0xff;

  function expand(key) {                       // 16-byte key → 176-byte round keys
    const w = new Uint8Array(176); w.set(key);
    let rcon = 1;
    for (let i = 16; i < 176; i += 4) {
      let t0 = w[i - 4], t1 = w[i - 3], t2 = w[i - 2], t3 = w[i - 1];
      if (i % 16 === 0) {
        const u = t0; t0 = SBOX[t1] ^ rcon; t1 = SBOX[t2]; t2 = SBOX[t3]; t3 = SBOX[u];
        rcon = xt(rcon);
      }
      w[i] = w[i - 16] ^ t0; w[i + 1] = w[i - 15] ^ t1; w[i + 2] = w[i - 14] ^ t2; w[i + 3] = w[i - 13] ^ t3;
    }
    return w;
  }

  function encrypt(key, block) {
    const w = expand(key), s = new Uint8Array(16);
    for (let i = 0; i < 16; i++) s[i] = block[i] ^ w[i];
    const t = new Uint8Array(16);
    for (let r = 1; r <= 10; r++) {
      for (let i = 0; i < 16; i++) t[i] = SBOX[s[(i + 4 * (i % 4)) % 16]];   // SubBytes + ShiftRows (column-major state)
      if (r < 10) {
        for (let c = 0; c < 4; c++) {                                         // MixColumns
          const a0 = t[4 * c], a1 = t[4 * c + 1], a2 = t[4 * c + 2], a3 = t[4 * c + 3], all = a0 ^ a1 ^ a2 ^ a3;
          s[4 * c] = a0 ^ all ^ xt(a0 ^ a1); s[4 * c + 1] = a1 ^ all ^ xt(a1 ^ a2);
          s[4 * c + 2] = a2 ^ all ^ xt(a2 ^ a3); s[4 * c + 3] = a3 ^ all ^ xt(a3 ^ a0);
        }
      } else s.set(t);
      for (let i = 0; i < 16; i++) s[i] ^= w[16 * r + i];
    }
    return s;
  }
  const hex = (u) => Array.from(u, (b) => b.toString(16).padStart(2, "0")).join("");
  const fromHex = (h) => Uint8Array.from(h.match(/../g).map((x) => parseInt(x, 16)));

  const api = { encrypt, expand, SBOX, hex, fromHex };
  if (typeof module !== "undefined" && module.exports) module.exports = api; else root.AES = api;
})(typeof self !== "undefined" ? self : globalThis);
