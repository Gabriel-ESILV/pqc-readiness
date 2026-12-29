/* lattice-lab.js — "Try to break ML-KEM": runs the primal lattice attack of lattice.js live,
 * in time slices on the main thread, and draws the Gram–Schmidt profile as it evolves. */
(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  if (!$("latLab") || !window.Lattice) return;
  const EN = document.documentElement.lang === "en", LOC = EN ? "en-US" : "fr-FR";
  const T = EN ? {
    dim: (d) => `${d}`, idle: "Ready", run: "Attack", stop: "Stop", again: "Attack again",
    ok: (b, ms) => `Secret recovered with ${b === 2 ? "LLL alone" : `BKZ-${b}`} in ${(ms / 1000).toLocaleString(LOC, { maximumFractionDigits: 1 })} s. This key is broken.`,
    fail: "No luck up to BKZ-24 in the browser. The lattice is winning.",
    slow: "Above n ≈ 70, LLL alone no longer works: BKZ takes over and the attack can take a minute.",
    ops: (n) => `${n.toLocaleString(LOC)} operations`, real: "Real ML-KEM-768: n = 768, lattice dimension ≈ 1,537 — see the wall below.",
    target: "length of the secret vector",
  } : {
    dim: (d) => `${d}`, idle: "Prêt", run: "Attaquer", stop: "Arrêter", again: "Attaquer encore",
    ok: (b, ms) => `Secret retrouvé avec ${b === 2 ? "LLL seul" : `BKZ-${b}`} en ${(ms / 1000).toLocaleString(LOC, { maximumFractionDigits: 1 })} s. Cette clé est cassée.`,
    fail: "Échec jusqu'à BKZ-24 dans le navigateur. Le réseau gagne.",
    slow: "Au-delà de n ≈ 70, LLL seul ne suffit plus\u00a0: BKZ prend le relais et l'attaque peut durer une minute.",
    ops: (n) => `${n.toLocaleString(LOC)} opérations`, real: "Le vrai ML-KEM-768\u00a0: n = 768, réseau de dimension ≈ 1\u00a0537 — voir le mur plus bas.",
    target: "longueur du vecteur secret",
  };
  const nIn = $("latN"), btn = $("latRun"), prof = $("latProfile"), pctx = prof.getContext("2d"), keyCv = $("latKey"), kctx = keyCv.getContext("2d");
  let I = null, gen = null, raf = 0, last = null, t0 = 0, seed = 1;

  function sizeCv(c) { const r = c.getBoundingClientRect(), d = Math.min(2, devicePixelRatio || 1); c.width = Math.round(r.width * d); c.height = Math.round(r.height * d); return d; }

  /* public key A | b as a noise texture; the secret as hidden chips */
  function drawKey() {
    const d = sizeCv(keyCv), W = keyCv.width, H = keyCv.height, m = I.m, n = I.n;
    kctx.clearRect(0, 0, W, H);
    const cw = W / (n + 2), ch = H / m;
    for (let i = 0; i < m; i++) {
      for (let j = 0; j < n; j++) { const v = I.A[i][j] / I.q; const g = 40 + v * 150; kctx.fillStyle = `rgb(${g * 0.55 | 0},${g * 0.75 | 0},${g | 0})`; kctx.fillRect(j * cw, i * ch, Math.ceil(cw), Math.ceil(ch)); }
      const v = I.b[i] / I.q, g = 60 + v * 170; kctx.fillStyle = `rgb(${g | 0},${g * 0.62 | 0},${g * 0.15 | 0})`; kctx.fillRect((n + 1) * cw, i * ch, Math.ceil(cw), Math.ceil(ch));
    }
    $("latChips").innerHTML = I.s.map(() => `<i>?</i>`).join("");
  }
  function reveal(row) {
    const n = I.n, m = I.m, sign = row[row.length - 1];
    const s = row.slice(m, m + n).map((v) => -v * sign);
    $("latChips").innerHTML = s.map((v, j) => `<i class="ok${v === I.s[j] ? "" : " bad"}" style="animation-delay:${j * 12}ms">${v > 0 ? "+" + v : v}</i>`).join("");
  }

  /* Gram–Schmidt profile: log2 ‖b*_i‖ for every basis vector */
  function drawProfile(p, done) {
    const d = sizeCv(prof), W = prof.width, H = prof.height, pad = 34 * d;
    pctx.clearRect(0, 0, W, H);
    const ymax = Math.log2(I.q) + 1.5, x = (i) => pad + (i / Math.max(1, p.length - 1)) * (W - pad - 10 * d), y = (v) => H - 22 * d - (Math.max(-1, v) / ymax) * (H - 40 * d);
    pctx.font = `${11 * d}px "IBM Plex Mono", monospace`; pctx.fillStyle = "#8A9AB3"; pctx.textAlign = "right";
    for (let v = 0; v <= ymax; v += 4) { pctx.fillText(`2^${v}`, pad - 6 * d, y(v) + 4 * d); pctx.fillStyle = "rgba(255,255,255,0.06)"; pctx.fillRect(pad, y(v), W - pad, 1); pctx.fillStyle = "#8A9AB3"; }
    // target length
    const tl = 0.5 * Math.log2(Lattice.target(I).reduce((a, v) => a + v * v, 0));
    pctx.strokeStyle = "#6FD3BE"; pctx.setLineDash([5 * d, 5 * d]); pctx.lineWidth = 1.2 * d;
    pctx.beginPath(); pctx.moveTo(pad, y(tl)); pctx.lineTo(W, y(tl)); pctx.stroke(); pctx.setLineDash([]);
    pctx.fillStyle = "#6FD3BE"; pctx.textAlign = "left"; pctx.fillText(T.target, pad + 14 * d, y(tl) + 16 * d);
    // profile
    pctx.strokeStyle = done === true ? "#6FD3BE" : "#F2B254"; pctx.lineWidth = 2 * d; pctx.beginPath();
    p.forEach((v, i) => (i ? pctx.lineTo(x(i), y(v)) : pctx.moveTo(x(i), y(v)))); pctx.stroke();
    pctx.fillStyle = done === true ? "#6FD3BE" : "#F2B254"; pctx.beginPath(); pctx.arc(x(0), y(p[0]), 4.5 * d, 0, 7); pctx.fill();
  }

  function stats(phase, ops) {
    $("latPhase").textContent = phase; $("latTime").textContent = `${((performance.now() - t0) / 1000).toLocaleString(LOC, { minimumFractionDigits: 1, maximumFractionDigits: 1 })} s`;
    $("latOps").textContent = T.ops(Math.round(ops));
  }

  function setup() {
    const n = +nIn.value;
    $("latNV").textContent = n; $("latDim").textContent = 2 * n + 1;
    $("latNote").textContent = n > 70 ? T.slow : T.real;
    I = Lattice.instance(n, seed);
    drawKey();
    last = Lattice.basis(I).map((r) => 0.5 * Math.log2(r.reduce((a, v) => a + v * v, 0)));
    drawProfile(last, false);
    $("latPhase").textContent = T.idle; $("latTime").textContent = EN ? "0.0 s" : "0,0 s"; $("latOps").textContent = ""; $("latVerdict").textContent = ""; $("latVerdict").className = "verdict-line";
  }

  function step() {
    raf = 0;
    const until = performance.now() + 14;
    let r;
    while (performance.now() < until) { r = gen.next(); if (r.done) break; last = r.value.profile; stats(r.value.phase, r.value.ops); }
    drawProfile(last, false);
    if (r && r.done) return finish(r.value);
    raf = requestAnimationFrame(step);
  }
  function finish(res) {
    gen = null; btn.textContent = T.again; nIn.disabled = false;
    drawProfile(res.profile, res.ok);
    stats(res.ok ? (res.beta === 2 ? "LLL" : `BKZ-${res.beta}`) : "—", res.ops);
    $("latTime").textContent = `${(res.ms / 1000).toLocaleString(LOC, { minimumFractionDigits: 1, maximumFractionDigits: 1 })} s`;
    $("latVerdict").textContent = res.ok ? T.ok(res.beta, res.ms) : T.fail;
    $("latVerdict").className = `verdict-line ${res.ok ? "bad" : "good"}`;
    if (res.ok) reveal(res.row);
  }
  btn.addEventListener("click", () => {
    if (gen) { cancelAnimationFrame(raf); gen = null; btn.textContent = T.run; nIn.disabled = false; $("latPhase").textContent = T.idle; return; }
    if (btn.textContent === T.again) { seed++; setup(); }
    gen = Lattice.attack(I, 24); t0 = performance.now(); btn.textContent = T.stop; nIn.disabled = true;
    raf = requestAnimationFrame(step);
  });
  nIn.addEventListener("input", () => { btn.textContent = T.run; setup(); });
  new ResizeObserver(() => { if (I) { drawKey(); drawProfile(last, false); } }).observe(prof);
  setup();
})();

/* ---------- The wall: block size needed vs secret dimension, measured then extrapolated */
(() => {
  "use strict";
  const svg = document.getElementById("wallFig");
  if (!svg || !window.Lattice || !window.WALL) return;
  const EN = document.documentElement.lang === "en", LOC = EN ? "en-US" : "fr-FR";
  const T = EN ? { xl: "Secret dimension n (log scale)", yl: "Block size β needed", meas: "measured (fpylll, 4 keys per size)", est: "2016 estimate", here: "this page: β ≤ 24", ops: (b) => `2${sup(b)} operations` }
               : { xl: "Dimension du secret n (échelle log)", yl: "Taille de bloc β nécessaire", meas: "mesuré (fpylll, 4 clés par taille)", est: "estimation de 2016", here: "cette page\u00a0: β ≤ 24", ops: (b) => `2${sup(b)} opérations` };
  function sup(v) { return String(v).replace(/\d/g, (d) => "⁰¹²³⁴⁵⁶⁷⁸⁹"[d]); }
  const NS = "http://www.w3.org/2000/svg";
  const el = (t, a, txt) => { const e = document.createElementNS(NS, t); for (const k in a) e.setAttribute(k, a[k]); if (txt != null) e.textContent = txt; svg.appendChild(e); return e; };
  const phone = matchMedia("(max-width: 600px)");
  function draw() {
    const small = phone.matches, [W, H, L, R, Tp, B] = small ? [342, 338, 46, 336, 56, 290] : [760, 380, 70, 740, 18, 330], x0 = Math.log(60), x1 = Math.log(1150), y1 = 950;
    svg.replaceChildren(); svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
    const X = (n) => L + ((Math.log(n) - x0) / (x1 - x0)) * (R - L), Y = (b) => B - (b / y1) * (B - Tp);
    [0, 200, 400, 600, 800].forEach((b) => { el("line", { x1: L, x2: R, y1: Y(b), y2: Y(b), stroke: "#E3E8EE" }); el("text", { x: L - 8, y: Y(b) + 4, "text-anchor": "end", "font-size": 12, fill: "#4E5D74" }, b); });
    [64, 128, 256, 512, ...(small ? [] : [768]), 1024].forEach((n) => el("text", { x: X(n), y: B + 18, "text-anchor": "middle", "font-size": 12, fill: "#4E5D74" }, n));
    el("line", { x1: L, x2: R, y1: B, y2: B, stroke: "#9AA6B6" });
    el("text", { x: (L + R) / 2, y: B + 40, "text-anchor": "middle", "font-size": 13, fill: "#4E5D74" }, T.xl);
    const xl = small ? 13 : 16; el("text", { x: xl, y: (Tp + B) / 2, "text-anchor": "middle", "font-size": 13, fill: "#4E5D74", transform: `rotate(-90 ${xl} ${(Tp + B) / 2})` }, T.yl);
    // feasible zone of this page
    el("rect", { x: L, y: Y(24), width: R - L, height: B - Y(24), fill: "#DDF1EC", opacity: 0.7 });
    el("text", { x: R - 6, y: Y(24) - 6, "text-anchor": "end", "font-size": 12, fill: "#0F7C6C" }, T.here);
    // estimate curve (η = 2, m = n)
    const pts = []; for (let n = 64; n <= 1100; n = Math.round(n * 1.04) + 1) pts.push([n, Lattice.predictedBeta(n)]);
    el("polyline", { points: pts.map(([n, b]) => `${X(n)},${Y(b)}`).join(" "), fill: "none", stroke: "#13233A", "stroke-width": 2 });
    // measured points (each trial) and means
    const byN = {};
    WALL.measured.forEach(([n, b]) => { (byN[n] = byN[n] || []).push(b); el("circle", { cx: X(n) + (Math.random() - 0.5) * 6, cy: Y(b), r: 3.5, fill: "#C9780F", opacity: 0.55 }); });
    Object.entries(byN).forEach(([n, bs]) => { const m = bs.reduce((a, c) => a + c, 0) / bs.length; el("rect", { x: X(+n) - 7, y: Y(m) - 1.5, width: 14, height: 3, fill: "#C9780F" }); });
    // real parameter sets
    WALL.mlkem.forEach(([name, n, b, bits]) => {
      el("circle", { cx: X(n), cy: Y(b), r: 6, fill: "#B8323A", stroke: "#fff", "stroke-width": 2 });
      el("text", { x: X(n) - 10, y: Y(b) - 12, "text-anchor": "end", "font-size": 13, "font-weight": 600, fill: "#13233A" }, name);
      el("text", { x: X(n) - 10, y: Y(b) + 4, "text-anchor": "end", "font-size": 12, fill: "#B8323A" }, `β = ${b} · ${T.ops(bits)}`);
    });
    // legend
    const lg = [[`#13233A`, T.est, "line"], ["#C9780F", T.meas, "dot"]];
    lg.forEach(([c, t, k], i) => {
      const yy = small ? 12 + i * 20 : Tp + 10 + i * 20, L = small ? -14 : 70;                  // above the curve on a phone
      if (k === "line") el("line", { x1: L + 14, x2: L + 34, y1: yy, y2: yy, stroke: c, "stroke-width": 2 }); else el("circle", { cx: L + 24, cy: yy, r: 4, fill: c });
      el("text", { x: L + 42, y: yy + 4, "font-size": 12.5, fill: "#13233A" }, t);
    });
  }
  draw(); phone.addEventListener("change", draw);
})();
