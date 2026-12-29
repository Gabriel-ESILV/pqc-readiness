/* lab.js — le duel d'ouverture : Shor casse une clé RSA miniature, ML-KEM-768 tient. Tout est calculé en direct. */
(() => {
  "use strict";
  const S = window.Shor, M = window.MLKEM, $ = (id) => document.getElementById(id);
  const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const sleep = (ms) => new Promise((r) => setTimeout(r, reduce ? 0 : ms));
  const EN = document.documentElement.lang === "en";
  const fmt = (n) => n.toLocaleString(EN ? "en-US" : "fr-FR");
  const T = EN ? {
    peaks: (v) => `peaks every Q / r ≈ ${v}`,
    qubits: (t) => `${t} qubits in the measurement register`,
    sup: (Q, a, N) => `Superposition of all ${Q} values of x, computing <code>${a}<sup>x</sup> mod ${N}</code> in a single pass.`,
    qft: "Quantum Fourier transform, then measurement of the register.",
    meas: (i, y, Q, a, b) => `Measurement #${i}: y = ${y} → ${y} / ${Q} ≈ <b>${a} / ${b}</b> (continued fractions)`,
    period: (pre, r, a, N) => `Period ${pre}<b>${r}</b>, verified: ${a}<sup>${r}</sup> ≡ 1 (mod ${N}).`,
    measBad: (i, y, note) => `Measurement #${i}: y = ${y}. ${note}`,
    none: "No usable measurement this time: retrying with another base.",
    gcd: (a, h, N, p, q) => `gcd(${a}<sup>${h}</sup> − 1, ${N}) = <b>${p}</b> and gcd(${a}<sup>${h}</sup> + 1, ${N}) = <b>${q}</b>: N = ${p} × ${q}.`,
    priv: (d) => `Private key rebuilt: d = <b>${d}</b>.`,
    done: "Message decrypted. The RSA key is broken.",
    same: "Both secrets are identical. There is no period to find: Shor has nothing to grab.",
    diff: "Error: the secrets differ.",
  } : {
    peaks: (v) => `pics tous les Q / r ≈ ${v}`,
    qubits: (t) => `${t} qubits pour le registre de mesure`,
    sup: (Q, a, N) => `Superposition des ${Q} valeurs de x, calcul de <code>${a}<sup>x</sup> mod ${N}</code> en une seule passe.`,
    qft: "Transformée de Fourier quantique, puis mesure du registre.",
    meas: (i, y, Q, a, b) => `Mesure n°${i}\u00a0: y = ${y} → ${y} / ${Q} ≈ <b>${a} / ${b}</b> (fractions continues)`,
    period: (pre, r, a, N) => `Période ${pre}<b>${r}</b>, vérifiée\u00a0: ${a}<sup>${r}</sup> ≡ 1 (mod ${N}).`,
    measBad: (i, y, note) => `Mesure n°${i}\u00a0: y = ${y}. ${note}`,
    none: "Aucune mesure exploitable cette fois\u00a0: on relance avec une autre base.",
    gcd: (a, h, N, p, q) => `pgcd(${a}<sup>${h}</sup> − 1, ${N}) = <b>${p}</b> et pgcd(${a}<sup>${h}</sup> + 1, ${N}) = <b>${q}</b>\u00a0: N = ${p} × ${q}.`,
    priv: (d) => `Clé privée reconstruite\u00a0: d = <b>${d}</b>.`,
    done: "Message déchiffré. La clé RSA est cassée.",
    same: "Les deux secrets sont identiques. Aucune période à chercher\u00a0: Shor n'a aucune prise.",
    diff: "Erreur\u00a0: secrets différents.",
  };
  const hex = (b, n) => Array.from(b.slice(0, n), (x) => x.toString(16).padStart(2, "0")).join(" ");
  const KEYS = { 91: [7, 13], 143: [11, 13], 187: [11, 17], 221: [13, 17], 247: [13, 19] };
  const MSG = "PQC", msg = Array.from(MSG, (c) => c.charCodeAt(0));
  let N = 221, busy = false, token = 0;

  /* ---------------------------------------------------------------- Attaque */
  const cv = $("shorHist"), ctx = cv.getContext("2d");
  function sizeCv() { const r = cv.getBoundingClientRect(), d = Math.min(2, devicePixelRatio || 1); cv.width = Math.round(r.width * d); cv.height = Math.round(r.height * d); }
  const BINS = 160;
  let last = null;
  function drawHist(D, counts, peaks) {
    last = [D, counts, peaks];
    const W = cv.width, Hh = cv.height, pad = Hh * 0.08, base = Hh - pad * 1.6;
    ctx.clearRect(0, 0, W, Hh);
    const th = new Float64Array(BINS);
    for (let y = 0; y < D.Q; y++) th[Math.floor((y * BINS) / D.Q)] += D.P[y];
    const maxTh = Math.max(...th), maxC = Math.max(1, ...counts), bw = W / BINS;
    for (let i = 0; i < BINS; i++) {                     // distribution théorique (fantôme)
      const h = (th[i] / maxTh) * (base - pad);
      ctx.fillStyle = "rgba(232,237,244,0.17)"; ctx.fillRect(i * bw + bw * 0.1, base - h, bw * 0.8, h);
    }
    for (let i = 0; i < BINS; i++) if (counts[i]) {      // mesures obtenues
      const h = (counts[i] / maxC) * (base - pad);
      ctx.fillStyle = "#F2B254"; ctx.fillRect(i * bw + bw * 0.05, base - h, bw * 0.9, h);
    }
    ctx.fillStyle = "rgba(232,237,244,0.25)"; ctx.fillRect(0, base, W, Math.max(1, Hh / 200));
    if (peaks) {
      ctx.fillStyle = "#6FD3BE"; ctx.font = `${Math.round(Hh / 15)}px "IBM Plex Sans", sans-serif`; ctx.textAlign = "center";
      const step = D.Q / D.r, every = Math.max(1, Math.ceil(D.r / 12));
      for (let k = 0; k < D.r; k += every) { const x = ((k * step) / D.Q) * W; ctx.fillRect(x - 0.5, base + 2, Math.max(1, W / 600), pad * 0.5); }
      ctx.textAlign = "right"; ctx.fillText(T.peaks(fmt(Math.round(step))), W - 8, pad * 0.9);
    }
  }
  const log = $("shorLog");
  const line = (html, cls = "") => { const li = document.createElement("li"); li.className = cls; li.innerHTML = html; log.appendChild(li); return li; };

  async function attack() {
    const my = ++token; busy = true; $("shorRun").disabled = true; log.innerHTML = ""; $("shorPlain").textContent = "???"; $("shorPlain").className = "plain";
    const [p, q] = KEYS[N], key = S.rsaKey(p, q), ct = msg.map((m) => S.encrypt(m, key.e, N));
    $("shorPub").innerHTML = `N = <b>${N}</b> · e = <b>${key.e}</b>`;
    $("shorCt").textContent = ct.join(" · ");
    const a = S.pickBase(N), D = S.distribution(N, a), draw = S.sampler(D.P);
    $("shorQubits").textContent = T.qubits(D.t);
    const counts = new Array(BINS).fill(0); drawHist(D, counts, false);
    line(T.sup(fmt(D.Q), a, N));
    await sleep(500); if (my !== token) return;
    line(T.qft);
    let found = null; const shots = reduce ? 60 : 60;
    for (let s = 0; s < shots; s++) {
      const y = draw(); counts[Math.floor((y * BINS) / D.Q)]++;
      if (!found) {
        const res = S.tryMeasurement(y, D.Q, N, a);
        if (res.r) {
          found = res;
          line(T.meas(s + 1, fmt(y), fmt(D.Q), res.frac[0], res.frac[1]));
          line(T.period(res.mult > 1 ? `r = ${res.mult} × ${res.frac[1]} = ` : "r = ", res.r, a, N), "ok");
        } else if (s < 4) line(T.measBad(s + 1, fmt(y), res.note), "dim");
      }
      drawHist(D, counts, false);
      await sleep(45); if (my !== token) return;
    }
    if (!found) { line(T.none, "dim"); busy = false; $("shorRun").disabled = false; return; }
    drawHist(D, counts, true);
    const f = S.factorFromPeriod(a, found.r, N);
    await sleep(300);
    if (!f.ok) { line(f.why, "dim"); busy = false; $("shorRun").disabled = false; return; }
    line(T.gcd(a, found.r / 2, N, f.p, f.q), "ok");
    await sleep(500); if (my !== token) return;
    const d = S.modinv(key.e, (f.p - 1) * (f.q - 1));
    line(T.priv(d), "ok");
    await sleep(500); if (my !== token) return;
    const dec = ct.map((c) => S.decrypt(c, d, N));
    $("shorPlain").textContent = String.fromCharCode(...dec); $("shorPlain").className = "plain broken";
    line(T.done, "bad");
    busy = false; $("shorRun").disabled = false;
  }

  /* ---------------------------------------------------------------- Défense */
  async function typeHex(el, bytes, total, ms) {
    const full = hex(bytes, 72);
    if (reduce) { el.textContent = full + " …"; return; }
    const steps = 24;
    for (let i = 1; i <= steps; i++) { el.textContent = full.slice(0, Math.round((full.length * i) / steps)); await sleep(ms / steps); }
    el.textContent = full + " …";
  }
  async function defend() {
    $("kemRun").disabled = true;
    ["kemEk", "kemC", "kemKa", "kemKb"].forEach((id) => ($(id).textContent = ""));
    ["kemT1", "kemT2", "kemT3"].forEach((id) => ($(id).textContent = ""));
    $("kemVerdict").textContent = ""; $("kemVerdict").className = "verdict-line";
    let t = performance.now(); const kp = M.keygen(); $("kemT1").textContent = `${(performance.now() - t).toFixed(1)} ms`;
    await typeHex($("kemEk"), kp.ek, 1184, 700);
    t = performance.now(); const en = M.encaps(kp.ek); $("kemT2").textContent = `${(performance.now() - t).toFixed(1)} ms`;
    await typeHex($("kemC"), en.c, 1088, 700);
    $("kemKb").textContent = hex(en.K, 32);
    t = performance.now(); const K2 = M.decaps(kp.dk, en.c); $("kemT3").textContent = `${(performance.now() - t).toFixed(1)} ms`;
    await sleep(350);
    $("kemKa").textContent = hex(K2, 32);
    const same = K2.every((b, i) => b === en.K[i]);
    $("kemVerdict").innerHTML = same ? T.same : T.diff;
    $("kemVerdict").className = "verdict-line " + (same ? "good" : "bad");
    $("kemRun").disabled = false;
  }

  /* ---------------------------------------------------------------- Contrôles */
  $("shorN").querySelectorAll("button").forEach((b) => b.addEventListener("click", () => {
    N = +b.dataset.n; $("shorN").querySelectorAll("button").forEach((x) => x.setAttribute("aria-pressed", x === b)); attack();
  }));
  $("shorRun").addEventListener("click", attack);
  $("kemRun").addEventListener("click", defend);
  addEventListener("resize", () => { const r = cv.getBoundingClientRect(); if (Math.abs(r.width * Math.min(2, devicePixelRatio || 1) - cv.width) < 2) return; sizeCv(); if (last) drawHist(...last); });
  sizeCv();
  let started = false;
  new IntersectionObserver((es) => es.forEach(async (e) => {
    if (e.isIntersecting && !started) { started = true; await attack(); await defend(); }
  }), { threshold: 0.25 }).observe($("duel"));
})();
