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
    since: (d, m) => (d ? `${d > 0 ? "+" : "−"}${Math.abs(d)} ${Math.abs(d) > 1 ? "points" : "point"} since ${m}.` : `Same share as in ${m}.`), sites: (n) => `${n}\u00a0${n > 1 ? "sites" : "site"}`,
    nomove: "No domain changed state since last month.", firstMove: "Movers appear from the second month on.",
    moved: (f, t) => `${f} → ${t}`, search: "Search a domain…", more: (n) => `+ ${n} more`,
    wait: "The first measurement is running in GitHub Actions. Come back in a few minutes.", issuer: (n) => `${n} domains`,
    world: { fr: "French list (this observatory)", top100: "World top 100", top1000: "World top 1,000", all: "World top 10,000", frw: ".fr domains in the world top 10,000" },
    split: {
      head: (n, w, a, x) => `${n} sites answer differently under their two names: ${w} are post-quantum only with www, ${a} only without www${x ? `, and ${x} differ without being protected under either name` : ""}.`,
      www: "Protected with www only", apex: "Protected without www only", neither: "Neither name protected",
      first: "Tracking starts with this month. From the next measurement on, this shows which sites fixed their second name.",
      since: (m) => `Since ${m}:`, fixed: (n) => `${n} fixed (both names now protected)`, regressed: (n) => `${n} aligned without protection`,
      fresh: (n) => `${n} new`, still: (n, k) => `${n} still split${k ? `, ${k} of them for 3 months or more` : ""}`, none: "no change",
      see: (n) => `See the ${n} sites`, site: "Site", w: "with www", a: "without www", sec: "Sector", fixedList: "Fixed this month:" },
    eu: { fr: "France (.fr)", de: "Germany (.de)", es: "Spain (.es)", it: "Italy (.it)", nl: "Netherlands (.nl)", be: "Belgium (.be)",
          none: "The European comparison is added with the next measurement.",
          head: (top, bottom) => `Most protected: ${top}. Least protected: ${bottom}. With about 470 reachable sites per extension, a gap smaller than about 6 points can be chance.` },
    differ: "the two names of this site differ", noWorld: "The world reference is added with the next measurement.",
    cost: { ch: "ClientHello (sent by the browser)", sh: "ServerHello (server's answer)", lat: "Extra waiting time", hrr: "If you offer post-quantum only", bytes: "bytes", ms: "ms",
            vs: (a, b) => `${a} vs ${b} with X25519 alone`, latd: (p) => `in the median; for one server in ten, more than ${p}\u00a0ms`, hrrd: (h, t) => `${h} of ${t} classical TLS 1.3 servers answer with a HelloRetryRequest (one extra round trip). Browsers avoid it by sending both key shares, post-quantum and X25519.`, none: "Cost figures appear with the next measurement.", on: (n) => `Measured on the same ${n} protected servers, three times each, X25519MLKEM768 then X25519 alone, from a GitHub runner close to the CDNs: the extra waiting time is what the server spends, not network distance.` },
  } : {
    head: (p) => `${p}\u00a0%`, sub: (n, r, m) => `des domaines français joignables protègent leur trafic avec X25519MLKEM768 · ${n} sur ${r} · ${m}`,
    st: { protected: "Post-quantique", tls13: "TLS 1.3, classique seulement", tls12: "TLS 1.2 seulement", unreachable: "Injoignable" },
    first: "Premier point de mesure. Un nouveau point s'ajoute le 1er de chaque mois\u00a0: la courbe part d'ici.",
    since: (d, m) => (d ? `${d > 0 ? "+" : "−"}${Math.abs(d)}\u00a0${Math.abs(d) > 1 ? "points" : "point"} depuis ${m}.` : `Même part qu'en ${m}.`), sites: (n) => `${n}\u00a0${n > 1 ? "sites" : "site"}`,
    nomove: "Aucun domaine n'a changé d'état depuis le mois dernier.", firstMove: "Les changements apparaîtront à partir du deuxième mois.",
    moved: (f, t) => `${f} → ${t}`, search: "Chercher un domaine…", more: (n) => `+ ${n} de plus`,
    wait: "La première mesure tourne dans GitHub Actions. Revenez dans quelques minutes.", issuer: (n) => `${n} domaines`,
    world: { fr: "Liste française (cet observatoire)", top100: "Top 100 mondial", top1000: "Top 1\u00a0000 mondial", all: "Top 10\u00a0000 mondial", frw: "Domaines .fr du top 10\u00a0000 mondial" },
    split: {
      head: (n, w, a, x) => `${n} sites répondent différemment sous leurs deux noms\u00a0: ${w} ne sont post-quantiques qu'avec www, ${a} seulement sans www${x ? `, et ${x} diffèrent sans être protégés sous aucun des deux noms` : ""}.`,
      www: "Protégé avec www seulement", apex: "Protégé sans www seulement", neither: "Aucun des deux noms protégé",
      first: "Le suivi commence ce mois-ci. À partir de la prochaine mesure, on verra ici quels sites ont corrigé leur second nom.",
      since: (m) => `Depuis ${m}\u00a0:`, fixed: (n) => `${n} ${n > 1 ? "corrigés" : "corrigé"} (les deux noms sont protégés)`, regressed: (n) => `${n} ${n > 1 ? "alignés" : "aligné"} sans protection`,
      fresh: (n) => `${n} ${n > 1 ? "nouveaux" : "nouveau"}`, still: (n, k) => `${n} toujours ${n > 1 ? "divisés" : "divisé"}${k ? `, dont ${k} depuis 3 mois ou plus` : ""}`, none: "aucun changement",
      see: (n) => `Voir les ${n} sites`, site: "Site", w: "avec www", a: "sans www", sec: "Secteur", fixedList: "Corrigés ce mois-ci\u00a0:" },
    eu: { fr: "France (.fr)", de: "Allemagne (.de)", es: "Espagne (.es)", it: "Italie (.it)", nl: "Pays-Bas (.nl)", be: "Belgique (.be)",
          none: "La comparaison européenne s'ajoute avec la prochaine mesure.",
          head: (top, bottom) => `Le plus protégé\u00a0: ${top}. Le moins protégé\u00a0: ${bottom}. Avec environ 470 sites joignables par extension, un écart de moins de 6 points environ peut être dû au hasard.` },
    differ: "les deux noms de ce site diffèrent", noWorld: "La référence mondiale s'ajoute avec la prochaine mesure.",
    cost: { ch: "ClientHello (envoyé par le navigateur)", sh: "ServerHello (réponse du serveur)", lat: "Attente supplémentaire", hrr: "Si l'on ne propose que le post-quantique", bytes: "octets", ms: "ms",
            vs: (a, b) => `${a} contre ${b} avec X25519 seul`, latd: (p) => `en médiane\u00a0; pour un serveur sur dix, plus de ${p}\u00a0ms`, hrrd: (h, t) => `${h} des ${t} serveurs TLS 1.3 classiques répondent par un HelloRetryRequest (un aller-retour de plus). Les navigateurs l'évitent en envoyant les deux clés, post-quantique et X25519.`, none: "Les chiffres de coût apparaissent avec la prochaine mesure.", on: (n) => `Mesuré sur les mêmes ${n} serveurs protégés, trois fois chacun, X25519MLKEM768 puis X25519 seul, depuis une machine GitHub proche des CDN\u00a0: l'attente supplémentaire est le temps de calcul du serveur, pas la distance réseau.` },
  };
  const COL = { protected: "#0F7C6C", tls13: "#C9780F", tls12: "#B8323A", unreachable: "#B8C5D6" };
  const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
  const monthName = (m) => new Date(`${m}-01T00:00:00Z`).toLocaleDateString(LOC, { month: "long", year: "numeric", timeZone: "UTC" });
  const shortMonth = (m) => new Date(`${m}-01T00:00:00Z`).toLocaleDateString(LOC, { month: "short", year: "numeric", timeZone: "UTC" });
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
    const svg = document.getElementById("obsTrend"), n = d.series.length;
    const trend = () => {
      const W = Math.max(300, Math.round(svg.parentElement.clientWidth)), H = 200, L = 44, Rr = W - 34, Tp = 14, B = 170; svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
      const X = (i) => (n === 1 ? (L + Rr) / 2 : L + (i / (n - 1)) * (Rr - L)), Y = (p) => B - (p / 100) * (B - Tp);
      let g = "";
      [0, 25, 50, 75, 100].forEach((p) => { g += `<line x1="${L}" x2="${Rr}" y1="${Y(p)}" y2="${Y(p)}" stroke="#E3E8EE"/><text x="${L - 8}" y="${Y(p) + 4}" text-anchor="end" font-size="11" fill="#4E5D74">${p}${EN ? "%" : " %"}</text>`; });
      const pts = d.series.map((s, i) => [X(i), Y(pct(s.total.protected, reach(s.total)))]);
      if (n > 1) g += `<polyline points="${pts.map((p) => p.join(",")).join(" ")}" fill="none" stroke="${COL.protected}" stroke-width="2.5"/>`;
      const every = Math.ceil((n * 66) / (Rr - L));                      // as many names of months as the width allows, the last one always
      d.series.forEach((s, i) => { g += `<circle cx="${pts[i][0]}" cy="${pts[i][1]}" r="6" fill="${COL.protected}" stroke="#fff" stroke-width="2"/>` + ((n - 1 - i) % every ? "" : `<text x="${pts[i][0]}" y="${B + 22}" text-anchor="middle" font-size="11" fill="#4E5D74">${shortMonth(s.month)}</text>`); });
      svg.innerHTML = g;
    };
    trend(); new ResizeObserver(trend).observe(svg.parentElement);          // drawn at its real size, so that its text can be read
    const before = n > 1 && d.series[n - 2], share = (t) => pct(t.protected, reach(t));
    document.getElementById("obsTrendNote").textContent = before ? T.since(share(tot) - share(before.total), monthName(before.month)) : T.first;

    // France vs world
    const wbox = document.getElementById("obsWorld"), w = (d.world || []).slice(-1)[0];
    if (wbox) {
      if (!w) wbox.innerHTML = `<p class="small muted">${T.noWorld}</p>`;
      else {
        const rows = [["fr", tot], ["top100", w.tiers.top100], ["top1000", w.tiers.top1000], ["all", w.tiers.all], ["frw", w.tiers.fr]];
        wbox.innerHTML = rows.map(([k, v]) => { const r = reach(v); return `<div class="obs-row${k === "fr" ? " me" : ""}"><span>${T.world[k]}</span><div class="obs-bar"><i style="flex:${v.protected};background:${COL.protected}"></i><i style="flex:${v.tls13};background:${COL.tls13}"></i><i style="flex:${v.tls12};background:${COL.tls12}"></i></div><b>${pct(v.protected, r)}${EN ? "%" : " %"}</b><em>${r.toLocaleString(LOC)}</em></div>`; }).join("");
      }
    }

    // France and its neighbours (same rule for every country)
    const ebox = document.getElementById("obsEurope"), e = (d.europe || []).slice(-1)[0];
    if (ebox) {
      if (!e) ebox.innerHTML = `<p class="small muted">${T.eu.none}</p>`;
      else {
        const share = (v) => v.protected / Math.max(1, reach(v));
        const rows = Object.entries(e.countries).sort((a, b) => share(b[1]) - share(a[1]));
        ebox.innerHTML = rows.map(([k, v]) => { const r = reach(v); return `<div class="obs-row${k === "fr" ? " me" : ""}"><span>${esc(T.eu[k] || "." + k)}</span><div class="obs-bar"><i style="flex:${v.protected};background:${COL.protected}"></i><i style="flex:${v.tls13};background:${COL.tls13}"></i><i style="flex:${v.tls12};background:${COL.tls12}"></i></div><b>${pct(v.protected, r)}${EN ? "%" : " %"}</b><em>${r.toLocaleString(LOC)}</em></div>`; }).join("") +
          `<p class="small muted" style="margin-top:8px">${T.eu.head(esc(T.eu[rows[0][0]] || rows[0][0]), esc(T.eu[rows[rows.length - 1][0]] || rows[rows.length - 1][0]))}</p>`;
      }
    }

    // the price of post-quantum
    const cbox = document.getElementById("obsCost");
    if (cbox) {
      const c = d.cost, n = (v) => v.toLocaleString(LOC);
      if (!c) cbox.innerHTML = `<p class="small muted">${T.cost.none}</p>`;
      else {
        const card = (title, big, sub) => `<div class="cost-card"><span>${title}</span><b>${big}</b><em>${sub}</em></div>`;
        cbox.innerHTML = `<div class="cost-grid">${card(T.cost.ch, `${n(c.pq_ch)} ${T.cost.bytes}`, T.cost.vs(n(c.pq_ch), n(c.classic_ch)))}${card(T.cost.sh, `${n(c.pq_sh)} ${T.cost.bytes}`, T.cost.vs(n(c.pq_sh), n(c.classic_sh)))}${card(T.cost.lat, `${c.delta_ms_median < 0.1 ? `&lt; ${n(0.1)}` : `+${n(c.delta_ms_median)}`}\u00a0${T.cost.ms}`, T.cost.latd(n(c.delta_ms_p90)))}${card(T.cost.hrr, `${c.hrr}`, T.cost.hrrd(c.hrr, c.tls13_classic))}</div><p class="small muted">${T.cost.on(c.servers)}</p>`;
      }
    }

    // half-protected sites (two names, two answers)
    const sp = d.split, sbox = document.getElementById("obsSplit");
    if (sbox && sp && sp.count) {
      const S = T.split, SC = { www: "#0F7C6C", apex: "#6FB7AA", neither: "#C9780F" };
      const tagOf = (st) => `<span class="tag ${st === "protected" ? "safe" : st === "tls13" ? "vuln" : "crit"}">${T.st[st]}</span>`;
      const secName = (k) => esc(d.sectors[k] ? d.sectors[k][EN ? "en" : "fr"] : k);
      const n = sp.history.length;
      let change = `<p class="split-change muted">${S.first}</p>`;
      if (n > 1) {
        const parts = [], prevM = monthName(sp.history[n - 2].month);
        if (sp.fixed.length) parts.push(S.fixed(sp.fixed.length));
        if (sp.regressed.length) parts.push(S.regressed(sp.regressed.length));
        if (sp.new.length) parts.push(S.fresh(sp.new.length));
        const old = Object.values(sp.streak).filter((k) => k >= 3).length;
        parts.push(S.still(sp.count - sp.new.length, old));
        change = `<p class="split-change"><b>${S.since(prevM)}</b> ${parts.join(" · ") || S.none}</p>` +
          (sp.fixed.length ? `<p class="small">${S.fixedList} ${sp.fixed.map((f) => `<b>${esc(f.domain)}</b>`).join(", ")}</p>` : "");
      }
      sbox.innerHTML = `<p class="split-change">${S.head(sp.count, sp.side.www, sp.side.apex, sp.side.neither)}</p>` +
        `<div class="split-bar" role="img" aria-label="${esc(S.head(sp.count, sp.side.www, sp.side.apex, sp.side.neither))}">${["www", "apex", "neither"].filter((k) => sp.side[k]).map((k) => `<span style="flex:${sp.side[k]};background:${SC[k]}"></span>`).join("")}</div>` +
        `<div class="split-leg">${["www", "apex", "neither"].filter((k) => sp.side[k]).map((k) => `<span><i style="background:${SC[k]}"></i>${S[k]} · ${sp.side[k]}</span>`).join("")}</div>` +
        change +
        `<details><summary>${S.see(sp.count)}</summary><table class="split-table"><thead><tr><th>${S.site}</th><th>${S.w}</th><th>${S.a}</th><th class="sec">${S.sec}</th></tr></thead><tbody>` +
        sp.sites.map((v) => `<tr><td>${esc(v.domain.replace(/^www\./, ""))}</td><td>${tagOf(v.www)}</td><td>${tagOf(v.apex)}</td><td class="sec">${secName(v.sector)}</td></tr>`).join("") +
        `</tbody></table></details>`;
    }

    // movers
    const mv = document.getElementById("obsMovers"), moves = {};
    d.movers.forEach((m) => { const k = `${m.from} ${m.to}`; (moves[k] = moves[k] || []).push(m.domain); });          // one line per kind of change, the arrivals first, then the losses
    const rank = (k) => (k.endsWith(" protected") ? 0 : k.startsWith("protected ") ? 1 : 2);
    mv.innerHTML = n === 1 ? `<p class="small muted">${T.firstMove}</p>` : d.movers.length
      ? `<ul class="obs-movers">${Object.keys(moves).sort((a, b) => rank(a) - rank(b)).map((k) => { const [from, to] = k.split(" "), names = moves[k].sort();
          return `<li><span class="tag ${to === "protected" ? "safe" : "vuln"}">${T.moved(T.st[from], T.st[to])}</span><p><b>${T.sites(names.length)}${EN ? ":" : "\u00a0:"}</b> ${names.slice(0, 60).map((x, i, all) => `<span>${esc(x)}${i < all.length - 1 ? "," : ""}</span>`).join(" ")}${names.length > 60 ? ` ${T.more(names.length - 60)}` : ""}</p></li>`; }).join("")}</ul>`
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
      const most = !q && matchMedia("(max-width: 600px)").matches ? 8 : 40;          // on a phone the list does not scroll by itself: a finger would get stuck in it
      list.innerHTML = rows.slice(0, most).map(([dom, sec, st, grp, hosts]) => `<li${hosts ? ` title="${esc(Object.entries(hosts).map(([h, x]) => `${h}: ${T.st[x]}`).join(" · "))}"` : ""}><span class="dot" style="background:${COL[st]}"></span><b>${esc(dom)}${hosts ? ` <span class="differ" aria-label="${T.differ}">≠</span>` : ""}</b><span class="muted">${esc(d.sectors[sec] ? d.sectors[sec][EN ? "en" : "fr"] : sec)}</span><span>${T.st[st]}${grp && st !== "protected" && st !== "unreachable" ? ` · ${esc(grp)}` : ""}</span></li>`).join("")
        + (rows.length > most ? `<li class="muted">${T.more(rows.length - most)}</li>` : "");
    };
    inp.addEventListener("input", render); render();
    root.classList.add("ready");
  }).catch((e) => { document.getElementById("obsSub").textContent = T.wait; console.error(e); });
})();
