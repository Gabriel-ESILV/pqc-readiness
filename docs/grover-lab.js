/* grover-lab.js — Grover's algorithm against real AES-128 with 16 unknown key bits.
 * The attacker knows one plaintext/ciphertext pair and 112 of the 128 key bits.
 * Exact simulation of the 16-qubit register (65,536 amplitudes). Each tick is one oracle call
 * on both sides: one Grover iteration, or one classical trial key.
 * Note: a simulator has to evaluate AES on every candidate to build the oracle; a quantum
 * computer would evaluate it once, in superposition. The counts shown are oracle calls. */
(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  if (!$("grLab") || !window.AES) return;
  const EN = document.documentElement.lang === "en", LOC = EN ? "en-US" : "fr-FR";
  const T = EN ? {
    run: "Start the race", again: "New key, race again", found: (k) => `Measured key: …${k}. It decrypts the message: the key is found.`,
    miss: "The measurement missed (it happens about 0.004% of the time). Run again.",
    calls: (n) => n.toLocaleString(LOC), pct: (p) => `${(p * 100).toLocaleString(LOC, { maximumFractionDigits: 1 })}%`,
    prob: "Probability of measuring the right key", iter: "Grover iterations",
  } : {
    run: "Lancer la course", again: "Nouvelle clé, nouvelle course", found: (k) => `Clé mesurée\u00a0: …${k}. Elle déchiffre le message\u00a0: la clé est trouvée.`,
    miss: "La mesure a raté (cela arrive environ 0,004\u00a0% du temps). Relancez.",
    calls: (n) => n.toLocaleString(LOC), pct: (p) => `${(p * 100).toLocaleString(LOC, { maximumFractionDigits: 1 })}\u00a0%`,
    prob: "Probabilité de mesurer la bonne clé", iter: "Itérations de Grover",
  };
  const N = 65536, OPT = Math.floor((Math.PI / 4) * Math.sqrt(N));      // 201
  const PLAIN = new TextEncoder().encode("WIRE EUR 48,250!");
  const field = $("grField"), fctx = field.getContext("2d"), curve = $("grCurve"), cctx = curve.getContext("2d");
  const off = document.createElement("canvas"); off.width = off.height = 256;
  const octx = off.getContext("2d"), img = octx.createImageData(256, 256);
  let key, C, secret, amp, it, tries, classicFound, raf = 0, running = false, hist = [], marked = -1;

  function newKey() {
    key = crypto.getRandomValues(new Uint8Array(16)); C = AES.encrypt(key, PLAIN);
    secret = (key[14] << 8) | key[15];
    $("grKnown").textContent = AES.hex(key.subarray(0, 14)).match(/..../g).join(" ") + " ????";
    $("grCipher").textContent = AES.hex(C);
    marked = -1; amp = new Float64Array(N).fill(1 / Math.sqrt(N)); it = 0; tries = 0; classicFound = false; hist = [1 / N];
    $("grQ").textContent = "0"; $("grC").textContent = "0"; $("grQbar").style.width = "0%"; $("grCbar").style.width = "0%";
    $("grP").textContent = T.pct(1 / N); $("grVerdict").textContent = ""; $("grVerdict").className = "verdict-line";
    draw();
  }
  /* The oracle: which candidate completes the key so that AES(key, P) = C. Built once (see note above). */
  // marked = index of the right candidate (set by buildOracle)
  function buildOracle() {
    const k = key.slice();
    for (let x = 0; x < N; x++) {
      k[14] = x >> 8; k[15] = x & 255;
      const c = AES.encrypt(k, PLAIN);
      let eq = true; for (let i = 0; i < 16 && eq; i++) eq = c[i] === C[i];
      if (eq) { marked = x; return; }
    }
  }
  function groverStep() {
    amp[marked] = -amp[marked];                                   // oracle: phase flip
    let mean = 0; for (let i = 0; i < N; i++) mean += amp[i]; mean /= N;
    for (let i = 0; i < N; i++) amp[i] = 2 * mean - amp[i];       // diffusion: inversion about the mean
    it++; hist.push(amp[marked] ** 2);
  }

  function sizeCv(c) { const r = c.getBoundingClientRect(), d = Math.min(2, devicePixelRatio || 1); if (c.width !== Math.round(r.width * d)) { c.width = Math.round(r.width * d); c.height = Math.round(r.height * d); } return d; }
  function draw() {
    // amplitude field: 256 × 256 candidates; the background dims as the right key brightens
    const base = Math.abs(amp[marked === 0 ? 1 : 0]) * Math.sqrt(N);
    for (let i = 0; i < N; i++) {
      const u = i === marked ? 0 : Math.min(1, Math.abs(amp[i]) * Math.sqrt(N)), k = i * 4;
      img.data[k] = 40 + 50 * u; img.data[k + 1] = 70 + 70 * u; img.data[k + 2] = 110 + 90 * u; img.data[k + 3] = 255;
    }
    octx.putImageData(img, 0, 0);
    const d = sizeCv(field), W = field.width;
    fctx.imageSmoothingEnabled = false; fctx.drawImage(off, 0, 0, W, W);
    if (marked >= 0) {
      const p = amp[marked] ** 2, x = ((marked % 256) + 0.5) * (W / 256), y = (((marked / 256) | 0) + 0.5) * (W / 256), r = (6 + 60 * p) * d;
      const g = fctx.createRadialGradient(x, y, 0, x, y, r); g.addColorStop(0, `rgba(255,214,140,${0.25 + 0.75 * Math.min(1, p * 4)})`); g.addColorStop(1, "rgba(242,178,84,0)");
      fctx.fillStyle = g; fctx.beginPath(); fctx.arc(x, y, r, 0, 7); fctx.fill();
    }
    void base;
    // probability curve with the theoretical sin² law in the background
    const dc = sizeCv(curve), cw = curve.width, ch = curve.height, padL = 36 * dc, padB = 22 * dc;
    cctx.clearRect(0, 0, cw, ch);
    const X = (t) => padL + (t / 260) * (cw - padL - 8 * dc), Y = (p) => ch - padB - p * (ch - padB - 10 * dc);
    cctx.font = `${11 * dc}px "IBM Plex Mono", monospace`; cctx.fillStyle = "#8A9AB3"; cctx.textAlign = "right";
    [0, 0.5, 1].forEach((p) => { cctx.fillText(p === 0 ? "0" : p === 1 ? "1" : EN ? "0.5" : "0,5", padL - 6 * dc, Y(p) + 4 * dc); cctx.fillStyle = "rgba(255,255,255,0.06)"; cctx.fillRect(padL, Y(p), cw, 1); cctx.fillStyle = "#8A9AB3"; });
    cctx.textAlign = "center"; [0, 100, 201, 260].forEach((t) => { cctx.textAlign = t === 260 ? "right" : "center"; cctx.fillText(String(t), t === 260 ? cw - 2 * dc : X(t), ch - 6 * dc); });
    const th = Math.asin(1 / Math.sqrt(N));
    cctx.strokeStyle = "rgba(255,255,255,0.18)"; cctx.setLineDash([4 * dc, 4 * dc]); cctx.lineWidth = 1.2 * dc; cctx.beginPath();
    for (let t = 0; t <= 260; t++) { const p = Math.sin((2 * t + 1) * th) ** 2; t ? cctx.lineTo(X(t), Y(p)) : cctx.moveTo(X(t), Y(p)); }
    cctx.stroke(); cctx.setLineDash([]);
    cctx.strokeStyle = "#F2B254"; cctx.lineWidth = 2.4 * dc; cctx.beginPath();
    hist.forEach((p, t) => (t ? cctx.lineTo(X(t), Y(p)) : cctx.moveTo(X(t), Y(p)))); cctx.stroke();
  }

  function tick() {
    raf = 0;
    const perFrame = 1;                                            // one oracle call per frame on each side
    for (let s = 0; s < perFrame && it < OPT; s++) {
      groverStep();
      if (!classicFound) { if ((tries ^ 0x5a5a) % N === marked) classicFound = true; tries++; }   // classical: trial keys in a fixed scrambled order
    }
    $("grQ").textContent = T.calls(it); $("grC").textContent = T.calls(tries);
    $("grQbar").style.width = `${(it / OPT) * 100}%`; $("grCbar").style.width = `${(tries / N) * 100}%`;
    $("grP").textContent = T.pct(amp[marked] ** 2);
    draw();
    if (it < OPT) raf = requestAnimationFrame(tick); else finish();
  }
  function finish() {
    running = false; $("grRun").textContent = T.again;
    // measurement: sample the register
    let u = Math.random(), x = 0; for (; x < N - 1; x++) { u -= amp[x] ** 2; if (u <= 0) break; }
    const k = key.slice(); k[14] = x >> 8; k[15] = x & 255;
    const ok = AES.hex(AES.encrypt(k, PLAIN)) === AES.hex(C);
    $("grVerdict").textContent = ok ? T.found(AES.hex(k.subarray(14))) : T.miss;
    $("grVerdict").className = `verdict-line ${ok ? "bad" : ""}`;
    if (ok) $("grPlain").textContent = new TextDecoder().decode(PLAIN), $("grPlain").classList.add("broken");
  }
  $("grRun").addEventListener("click", () => {
    if (running) return;
    if ($("grRun").textContent === T.again) newKey();
    $("grPlain").textContent = "????????????????"; $("grPlain").classList.remove("broken");
    running = true; buildOracle(); raf = requestAnimationFrame(tick);
  });
  new ResizeObserver(draw).observe(field);
  newKey();
})();
