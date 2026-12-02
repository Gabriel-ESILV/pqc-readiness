/* observatory.js — renders the monthly French post-quantum observatory (data/observatory.json, written by the CI bot). */
(() => {
  "use strict";
  const root = document.getElementById("obsRoot");
  if (!root) return;
  const EN = document.documentElement.lang === "en", LOC = EN ? "en-US" : "fr-FR";
  const T = EN ? {
    head: (p) => `${p}%`, sub: (n, r, m) => `of reachable French domains protect their traffic with X25519MLKEM768 · ${n} of ${r} · ${m}`,
    st: { protected: "Post-quantum", tls13: "TLS 1.3, classical only", tls12: "TLS 1.2 only", unreachable: "Unreachable" },
    first: "First data point. A new point is added on the 1st of every month: the curve grows from here.",
    nomove: "No domain changed state since last month.", firstMove: "Movers appear from the second month on.",
    moved: (f, t) => `${f} → ${t}`, search: "Search a domain…", more: (n) => `+ ${n} more`,
    wait: "The first measurement is running in GitHub Actions. Come back in a few minutes.", issuer: (n) => `${n} domains`,
    world: { fr: "French list (this observatory)", top100: "World top 100", top1000: "World top 1,000", all: "World top 10,000", frw: ".fr domains in the world top 10,000" },
    differ: "the two names of this site differ", noWorld: "The world reference is added with the next measurement.",
    cost: { ch: "ClientHello (sent by the browser)", sh: "ServerHello (server's answer)", lat: "Extra waiting time", hrr: "If you offer post-quantum only", bytes: "bytes", ms: "ms",
            vs: (a, b) => `${a} vs ${b} with X25519 alone`, latd: (m, p) => `median +${m} ms · 90th percentile +${p} ms`, hrrd: (h, t) => `${h} of ${t} classical TLS 1.3 servers answer with a HelloRetryRequest (one extra round trip). Browsers avoid it by sending both key shares, post-quantum and X25519.`, none: "Cost figures appear with the next measurement.", on: (n) => `Measured on the same ${n} protected servers, three times each, X25519MLKEM768 then X25519 alone, from a GitHub runner close to the CDNs: the extra waiting time is what the server spends, not network distance.` },
  } : {
    head: (p) => `${p} %`, sub: (n, r, m) => `des domaines français joignables protègent leur trafic avec X25519MLKEM768 · ${n} sur ${r} · ${m}`,
    st: { protected: "Post-quantique", tls13: "TLS 1.3, classique seulement", tls12: "TLS 1.2 seulement", unreachable: "Injoignable" },
    first: "Premier point de mesure. Un nouveau point s'ajoute le 1er de chaque mois : la courbe part d'ici.",
    nomove: "Aucun domaine n'a changé d'état depuis le mois dernier.", firstMove: "Les changements apparaîtront à partir du deuxième mois.",
    moved: (f, t) => `${f} → ${t}`, search: "Chercher un domaine…", more: (n) => `+ ${n} de plus`,
    wait: "La première mesure tourne dans GitHub Actions. Revenez dans quelques minutes.", issuer: (n) => `${n} domaines`,
    world: { fr: "Liste française (cet observatoire)", top100: "Top 100 mondial", top1000: "Top 1 000 mondial", all: "Top 10 000 mondial", frw: "Domaines .fr du top 10 000 mondial" },
    differ: "les deux noms de ce site diffèrent", noWorld: "La référence mondiale s'ajoute avec la prochaine mesure.",
    cost: { ch: "ClientHello (envoyé par le navigateur)", sh: "ServerHello (réponse du serveur)", lat: "Attente supplémentaire", hrr: "Si l'on ne propose que le post-quantique", bytes: "octets", ms: "ms",
            vs: (a, b) => `${a} contre ${b} avec X25519 seul`, latd: (m, p) => `médiane +${m} ms · 90e centile +${p} ms`, hrrd: (h, t) => `${h} des ${t} serveurs TLS 1.3 classiques répondent par un HelloRetryRequest (un aller-retour de plus). Les navigateurs l'évitent en envoyant les deux clés, post-quantique et X25519.`, none: "Les chiffres de coût apparaissent avec la prochaine mesure.", on: (n) => `Mesuré sur les mêmes ${n} serveurs protégés, trois fois chacun, X25519MLKEM768 puis X25519 seul, depuis une machine GitHub proche des CDN : l'attente supplémentaire est le temps de calcul du serveur, pas la distance réseau.` },
  };
  const COL = { protected: "#0F7C6C", tls13: "#C9780F", tls12: "#B8323A", unreachable: "#B8C5D6" };
  const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
  const monthName = (m) => new Date(`${m}-01T00:00:00Z`).toLocaleDateString(LOC, { month: "long", year: "numeric", timeZone: "UTC" });
  const pct = (a, b) => (b ? Math.round((100 * a) / b) : 0);
  const reach = (v) => v.protected + v.tls13 + v.tls12;

  fetch(root.dataset.src).then((r) => (r.ok ? r.json() : Promise.reject())).then((d) => {
    const last = d.series[d.series.length - 1], tot = last.total, R = reach(tot);
    document.getElementById("obsBig").textContent = T.head(pct(tot.protected, R));
    document.getElementById("obsSub").textContent = T.sub(tot.protected, R, monthName(last.month));

    // sectors: stacked bars, sorted by protected share
    const secs = Object.entries(last.sectors).map(([k, v]) => [k, v, pct(v.protected, reach(v))]).sort((a, b) => b[2] - a[2]);
    document.getElementById("obsSectors").innerHTML = secs.map(([k, v, p]) => {
      const r = reach(v), seg = (s) => (v[s] ? `<i style="flex:${v[s]};background:${COL[s]}" title="${T.st[s]}: ${v[s]}"></i>` : "");
      return `<div class="obs-row"><span>${esc(d.sectors[k] ? d.sectors[k][EN ? "en" : "fr"] : k)}</span><div class="obs-bar">${seg("protected")}${seg("tls13")}${seg("tls12")}</div><b>${p}${EN ? "%" : " %"}</b><em>${v.protected}/${r}</em></div>`;
    }).join("");
    document.getElementById("obsLegend").innerHTML = ["protected", "tls13", "tls12"].map((s) => `<span><i style="background:${COL[s]}"></i>${T.st[s]}</span>`).join("");

    // trend: protected share over months
    const svg = document.getElementById("obsTrend"), W = 640, H = 200, L = 44, Rr = 620, Tp = 14, B = 170;
    const n = d.series.length, X = (i) => (n === 1 ? (L + Rr) / 2 : L + (i / (n - 1)) * (Rr - L)), Y = (p) => B - (p / 100) * (B - Tp);
    let g = "";
    [0, 25, 50, 75, 100].forEach((p) => { g += `<line x1="${L}" x2="${Rr}" y1="${Y(p)}" y2="${Y(p)}" stroke="#E3E8EE"/><text x="${L - 8}" y="${Y(p) + 4}" text-anchor="end" font-size="11" fill="#4E5D74">${p}${EN ? "%" : " %"}</text>`; });
    const pts = d.series.map((s, i) => [X(i), Y(pct(s.total.protected, reach(s.total)))]);
    if (n > 1) g += `<polyline points="${pts.map((p) => p.join(",")).join(" ")}" fill="none" stroke="${COL.protected}" stroke-width="2.5"/>`;
    d.series.forEach((s, i) => { g += `<circle cx="${pts[i][0]}" cy="${pts[i][1]}" r="6" fill="${COL.protected}" stroke="#fff" stroke-width="2"/><text x="${pts[i][0]}" y="${B + 22}" text-anchor="middle" font-size="11" fill="#4E5D74">${esc(s.month)}</text>`; });
    svg.innerHTML = g;
    document.getElementById("obsTrendNote").textContent = n === 1 ? T.first : "";

    // France vs world
    const wbox = document.getElementById("obsWorld"), w = (d.world || []).slice(-1)[0];
    if (wbox) {
      if (!w) wbox.innerHTML = `<p class="small muted">${T.noWorld}</p>`;
      else {
        const rows = [["fr", tot], ["top100", w.tiers.top100], ["top1000", w.tiers.top1000], ["all", w.tiers.all], ["frw", w.tiers.fr]];
        wbox.innerHTML = rows.map(([k, v]) => { const r = reach(v); return `<div class="obs-row${k === "fr" ? " me" : ""}"><span>${T.world[k]}</span><div class="obs-bar"><i style="flex:${v.protected};background:${COL.protected}"></i><i style="flex:${v.tls13};background:${COL.tls13}"></i><i style="flex:${v.tls12};background:${COL.tls12}"></i></div><b>${pct(v.protected, r)}${EN ? "%" : " %"}</b><em>${r}</em></div>`; }).join("");
      }
    }

    // the price of post-quantum
    const cbox = document.getElementById("obsCost");
    if (cbox) {
      const c = d.cost, n = (v) => v.toLocaleString(LOC);
      if (!c) cbox.innerHTML = `<p class="small muted">${T.cost.none}</p>`;
      else {
        const card = (title, big, sub) => `<div class="cost-card"><span>${title}</span><b>${big}</b><em>${sub}</em></div>`;
        cbox.innerHTML = `<div class="cost-grid">${card(T.cost.ch, `${n(c.pq_ch)} ${T.cost.bytes}`, T.cost.vs(n(c.pq_ch), n(c.classic_ch)))}${card(T.cost.sh, `${n(c.pq_sh)} ${T.cost.bytes}`, T.cost.vs(n(c.pq_sh), n(c.classic_sh)))}${card(T.cost.lat, `+${n(c.delta_ms_median)} ${T.cost.ms}`, T.cost.latd(n(c.delta_ms_median), n(c.delta_ms_p90)))}${card(T.cost.hrr, `${c.hrr}`, T.cost.hrrd(c.hrr, c.tls13_classic))}</div><p class="small muted">${T.cost.on(c.servers)}</p>`;
      }
    }

    // movers
    const mv = document.getElementById("obsMovers");
    mv.innerHTML = n === 1 ? `<p class="small muted">${T.firstMove}</p>` : d.movers.length
      ? `<ul class="obs-movers">${[...d.movers].sort((a, b) => (b.to === "protected") - (a.to === "protected")).slice(0, 12).map((m) => `<li><b>${esc(m.domain)}</b> <span class="tag ${m.to === "protected" ? "safe" : "vuln"}">${T.moved(T.st[m.from], T.st[m.to])}</span></li>`).join("")}${d.movers.length > 12 ? `<li class="muted">${T.more(d.movers.length - 12)}</li>` : ""}</ul>`
      : `<p class="small muted">${T.nomove}</p>`;

    // certificate issuers: the hosting effect
    document.getElementById("obsIssuers").innerHTML = d.issuers.map(([name, v]) => {
      const r = reach(v); return `<div class="obs-row"><span>${esc(name)}</span><div class="obs-bar"><i style="flex:${v.protected};background:${COL.protected}"></i><i style="flex:${v.tls13};background:${COL.tls13}"></i><i style="flex:${v.tls12};background:${COL.tls12}"></i></div><b>${pct(v.protected, r)}${EN ? "%" : " %"}</b><em>${T.issuer(r)}</em></div>`;
    }).join("");

    // searchable list
    const inp = document.getElementById("obsSearch"), list = document.getElementById("obsList");
    inp.placeholder = T.search;
    const render = () => {
      const q = inp.value.trim().toLowerCase();
      const rows = d.domains.filter(([dom, sec]) => !q || dom.includes(q) || (d.sectors[sec] && d.sectors[sec][EN ? "en" : "fr"].toLowerCase().includes(q)));
      list.innerHTML = rows.slice(0, 40).map(([dom, sec, st, grp, hosts]) => `<li${hosts ? ` title="${esc(Object.entries(hosts).map(([h, x]) => `${h}: ${T.st[x]}`).join(" · "))}"` : ""}><span class="dot" style="background:${COL[st]}"></span><b>${esc(dom)}${hosts ? ` <span class="differ" aria-label="${T.differ}">≠</span>` : ""}</b><span class="muted">${esc(d.sectors[sec] ? d.sectors[sec][EN ? "en" : "fr"] : sec)}</span><span>${T.st[st]}${grp && st !== "protected" && st !== "unreachable" ? ` · ${esc(grp)}` : ""}</span></li>`).join("")
        + (rows.length > 40 ? `<li class="muted">${T.more(rows.length - 40)}</li>` : "");
    };
    inp.addEventListener("input", render); render();
    root.classList.add("ready");
  }).catch(() => { document.getElementById("obsSub").textContent = T.wait; });
})();
