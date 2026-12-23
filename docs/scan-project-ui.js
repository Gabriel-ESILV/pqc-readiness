/* scan-project-ui.js — the "Scan a whole project" block: folder or file picker, drag and drop, progress, the
 * findings file by file, the JSON report (read by `pqc dashboard --code`) and the Markdown report of `pqc scan`.
 * The work is done by scan-project.js; files are read with the File API and never leave the page. */
(() => {
  "use strict";
  const box = document.getElementById("projet");
  if (!box) return;
  const FR = document.documentElement.lang === "fr", LG = FR ? "fr" : "en";
  const L = FR ? {
    old: "Ce navigateur est trop ancien pour le scanner de la page : il faut Chrome 90, Firefox 88 ou Safari 16.4 au minimum. L'outil en ligne de commande fonctionne partout avec Python 3.10 ou plus.",
    reading: (i, n) => `Lecture de ${i} fichier${n > 1 ? "s" : ""} sur ${n}…`, selection: "sélection",
    none: "Aucun fichier lu par pqc scan dans cette sélection. Il lit le code (Python, Java, JavaScript, Go, C, C#, Rust…) et les fichiers de configuration (Dockerfile, YAML, nginx, sshd_config…), en laissant de côté node_modules, les environnements virtuels, les dossiers de build et les tests, ainsi que les manifestes de dépendances (requirements.txt, package.json, pom.xml, go.mod, Cargo.toml…).",
    summary: (n, f, c) => `${n} fichier${n > 1 ? "s" : ""} analysé${n > 1 ? "s" : ""}, ${f} résultat${f > 1 ? "s" : ""}, dont ${c} critique${c > 1 ? "s" : ""}`,
    depsAct: (n) => ` · ${n} dépendance${n > 1 ? "s" : ""} à traiter`,
    depsH: "Dépendances et post-quantique", depsSub: "Versions déclarées, ou installées d'après le fichier de verrouillage, face à la première version qui prend en charge le post-quantique. Non comptées dans le score.",
    depsCols: ["Statut", "Dépendance", "Version", "Que faire", "Où"], pulled: "indirecte", source: "source",
    certsH: "Certificats et clés dans le projet", certsSub: "Certificats X.509 et clés privées trouvés dans les fichiers ; une clé privée est seulement décrite, jamais copiée. Non comptés dans le score.",
    certsCols: ["Risque", "Sujet", "Clé", "Valide jusqu'au", "À savoir", "Fichier"], privKey: "Clé privée",
    st: { upgrade: "À mettre à jour", classical: "Classique uniquement", check: "À vérifier", ready: "Prêt", pqc: "Post-quantique" },
    left: { tests: (n) => ` · ${n} fichier${n > 1 ? "s" : ""} de test laissé${n > 1 ? "s" : ""} de côté`, vendored: (n) => ` · ${n} fichier${n > 1 ? "s" : ""} de code tiers recopié laissé${n > 1 ? "s" : ""} de côté`, translations: (n) => ` · ${n} fichier${n > 1 ? "s" : ""} de traduction laissé${n > 1 ? "s" : ""} de côté` },
    unread: (x) => `Non lus, les règles ne couvrent pas ces langages (fichiers) : ${x}. Le score ne dit rien d'eux.`,
    skipped: (n) => ` · ${n} fichier${n > 1 ? "s" : ""} de plus de 1 Mo ignoré${n > 1 ? "s" : ""}`,
    clean: "Aucune cryptographie vulnérable trouvée dans ces fichiers.",
    more: (n) => `… et ${n} autre${n > 1 ? "s" : ""} fichier${n > 1 ? "s" : ""}, tous dans le rapport JSON.`,
    line: "ligne", migrate: "Migrer vers : ", copied: "Rapport Markdown copié.", copyFail: "Copie bloquée ici : le rapport est téléchargé à la place (pqc_report.md).",
    dashSaved: "Ce navigateur bloque les nouveaux onglets : le tableau de bord est téléchargé à la place (pqc_dashboard.html).", dashFail: "Le modèle du tableau de bord n'a pas pu être chargé : vérifiez la connexion et réessayez.",
    risk: { CRITICAL: "Critique", HIGH: "Élevé", MEDIUM: "Moyen", INFO: "Post-quantique" }, dropHere: "Déposez pour lancer le scan",
  } : {
    old: "This browser is too old for the in-page scanner: it needs Chrome 90, Firefox 88 or Safari 16.4 or later. The command-line tool works on any system with Python 3.10 or later.",
    reading: (i, n) => `Reading file ${i} of ${n}…`, selection: "selection",
    none: "No file that pqc scan reads was found in this selection. It reads code (Python, Java, JavaScript, Go, C, C#, Rust…) and configuration files (Dockerfile, YAML, nginx, sshd_config…), leaving out node_modules, virtual environments, build folders and tests, and dependency manifests (requirements.txt, package.json, pom.xml, go.mod, Cargo.toml…).",
    summary: (n, f, c) => `${n} file${n > 1 ? "s" : ""} analysed, ${f} finding${f !== 1 ? "s" : ""}, ${c} critical`,
    depsAct: (n) => ` · ${n} dependenc${n > 1 ? "ies" : "y"} to act on`,
    depsH: "Dependencies and post-quantum support", depsSub: "Declared versions, or installed ones when a lock file exists, against the first version with post-quantum support. Not counted in the score.",
    depsCols: ["Status", "Dependency", "Version", "What to do", "Where"], pulled: "pulled in", source: "source",
    certsH: "Certificates and keys in the project", certsSub: "X.509 certificates and private keys found in the files; a private key is described, never copied. Not counted in the score.",
    certsCols: ["Risk", "Subject", "Key", "Valid until", "To know", "File"], privKey: "Private key",
    st: { upgrade: "Upgrade", classical: "Classical only", check: "Check", ready: "Ready", pqc: "Post-quantum" },
    left: { tests: (n) => ` · ${n} test file${n > 1 ? "s" : ""} left out`, vendored: (n) => ` · ${n} file${n > 1 ? "s" : ""} of copied third-party code left out`, translations: (n) => ` · ${n} translation file${n > 1 ? "s" : ""} left out` },
    unread: (x) => `Not read, the rules do not cover these languages (files): ${x}. The score says nothing about them.`,
    skipped: (n) => ` · ${n} file${n > 1 ? "s" : ""} over 1 MB skipped`,
    clean: "No vulnerable cryptography found in these files.",
    more: (n) => `… and ${n} more file${n > 1 ? "s" : ""}, all in the JSON report.`,
    line: "line", migrate: "Migrate to: ", copied: "Markdown report copied.", copyFail: "Copying is blocked here: the report is downloaded instead (pqc_report.md).",
    dashSaved: "This browser blocks new tabs: the dashboard is downloaded instead (pqc_dashboard.html).", dashFail: "The dashboard's template could not be loaded: check the connection and try again.",
    risk: { CRITICAL: "Critical", HIGH: "High", MEDIUM: "Medium", INFO: "Post-quantum" }, dropHere: "Drop to start the scan",
  };
  const TAG = { CRITICAL: "crit", HIGH: "vuln", MEDIUM: "vuln", INFO: "safe" }, ORDER = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, INFO: 3 };
  const SHOW_FILES = 150;
  const $ = (id) => document.getElementById(id);
  const out = $("projOut"), drop = $("drop"), status = $("pStatus");
  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  let last = null, busy = false;

  if (!window.PQCProject || !PQCProject.supported) {
    box.querySelectorAll("input, button").forEach((el) => { el.disabled = true; });
    status.textContent = L.old;
    return;
  }
  if (!("webkitdirectory" in document.createElement("input"))) $("pickDirLabel").hidden = true;

  // ---- collecting files: [{rel, file, top}]
  const fromInput = (list) => [...list].map((file) => ({ ...PQCProject.split(file.webkitRelativePath || file.name), file }));

  function readDir(dir) {              // all entries of a dropped folder; readEntries() returns them in batches
    return new Promise((resolve) => {
      const r = dir.createReader(), all = [];
      const next = () => r.readEntries((batch) => { if (!batch.length) resolve(all); else { all.push(...batch); next(); } }, () => resolve(all));
      next();
    });
  }
  async function walk(entry, path, acc, tests) {
    if (entry.isFile) {
      const file = await new Promise((res) => entry.file(res, () => res(null)));
      if (file) acc.push({ path: path + entry.name, file });
    } else if (entry.isDirectory && PQCProject.enter(entry.name, tests)) {
      for (const child of await readDir(entry)) await walk(child, path + entry.name + "/", acc, tests);
    }
  }
  async function fromDrop(dt, tests) {
    const entries = [...(dt.items || [])].map((it) => it.webkitGetAsEntry && it.webkitGetAsEntry()).filter(Boolean);
    if (!entries.length) return fromInput(dt.files);
    if (entries.length === 1 && entries[0].isDirectory) {      // one folder: paths are relative to it, like `pqc scan folder`
      const acc = [];
      for (const child of await readDir(entries[0])) await walk(child, "", acc, tests);
      return acc.map((x) => ({ top: entries[0].name, rel: x.path, file: x.file }));
    }
    const acc = [];
    for (const e of entries) await walk(e, "", acc, tests);
    return acc.map((x) => ({ top: "", rel: x.path, file: x.file }));
  }

  // ---- scanning
  async function scan(items) {
    if (busy) return;
    busy = true;
    const tests = $("withTests").checked;
    const top = items.length && items.every((x) => x.top && x.top === items[0].top) ? items[0].top : L.selection;
    const picked = items.filter((x) => PQCProject.keep(x.rel, tests));
    const big = picked.filter((x) => x.file.size > PQCProject.MAX_BYTES);
    const byRel = (a, b) => (a.rel < b.rel ? -1 : 1);
    const todo = picked.filter((x) => x.file.size <= PQCProject.MAX_BYTES).sort(byRel);
    const mani = items.filter((x) => PQCProject.manifest(x.rel) && x.file.size <= PQCProject.MAX_MANIFEST_BYTES).sort(byRel);
    const certs = items.filter((x) => PQCProject.certificate(x.rel) && x.file.size <= 1e6).sort(byRel);   // larger: skipped, as in the tool
    out.hidden = true;
    const files = [], manifests = [], certFiles = [], all = todo.length + mani.length + certs.length;
    let shown = 0, k = 0;
    for (const [list, dest, binary] of [[todo, files, false], [mani, manifests, false], [certs, certFiles, true]]) {
      for (const it of list) {
        k++;
        if (performance.now() - shown > 120) { status.textContent = L.reading(k, all); shown = performance.now(); await new Promise((r) => setTimeout(r)); }
        try {
          if (binary) dest.push({ rel: it.rel, bytes: new Uint8Array(await it.file.arrayBuffer()) });
          else dest.push({ rel: it.rel, text: await it.file.text() });
        } catch (_) { /* unreadable: left out, like an OSError in the tool */ }
      }
    }
    busy = false;
    const unread = PQCProject.unreadCode(items.map((x) => x.rel), tests), others = Object.keys(unread).length ? " " + L.unread(PQCProject.unreadText(unread)) : "";
    if (!files.length && !manifests.length && !certFiles.length) { status.textContent = L.none + others + (big.length ? L.skipped(big.length) : ""); last = null; return; }
    last = PQCProject.report(top, files, LG, manifests, certFiles, unread, PQCProject.leftOut(items.map((x) => x.rel), tests));
    status.textContent = "";
    render(last, big.length);
  }

  const CTAG = { CRITICAL: "crit", HIGH: "vuln", INFO: "safe" };
  function renderCerts(items) {
    const box = $("pCerts");
    if (!items.length) { box.innerHTML = ""; return; }
    const key = (c) => esc(c.key + (c.key_size && (c.key === "RSA" || c.key === "DSA") ? ` ${c.key_size}` : ""));
    box.innerHTML = `<h4>${L.certsH}</h4><p class="small muted">${L.certsSub}</p><div class="dtable"><table><thead><tr>${L.certsCols.map((c) => `<th>${c}</th>`).join("")}</tr></thead><tbody>${
      items.map((c) => c.kind === "certificate"
        ? `<tr><td><span class="tag ${CTAG[c.risk]}">${L.risk[c.risk]}</span></td><td>${esc(c.subject || "—")}${c.ca ? " (CA)" : ""}</td><td data-l="${L.certsCols[2]}">${key(c)} · ${esc(c.signature)}</td><td data-l="${L.certsCols[3]}">${c.not_after}</td><td>${c.issues.map(esc).join("<br>")}</td><td data-l="${L.certsCols[5]}"><code>${esc(c.file)}</code></td></tr>`
        : `<tr><td><span class="tag vuln">${L.privKey}</span></td><td>—</td><td data-l="${L.certsCols[2]}">${key(c)}</td><td data-l="${L.certsCols[3]}">—</td><td><b>${c.issues.map(esc).join("<br>")}</b></td><td data-l="${L.certsCols[5]}"><code>${esc(c.file)}</code></td></tr>`).join("")}</tbody></table></div>`;
  }

  const DTAG = { upgrade: "vuln", classical: "crit", check: "vuln", ready: "safe", pqc: "safe" };
  function renderDeps(deps) {
    const box = $("pDeps");
    if (!deps.length) { box.innerHTML = ""; return; }
    const ver = (d) => (d.declared ? `<code>${esc(d.declared)}</code>` : `<i>${L.pulled}</i>`) + (d.locked ? ` → <code>${esc(d.locked)}</code>` : "");
    box.innerHTML = `<h4>${L.depsH}</h4><p class="small muted">${L.depsSub}</p><div class="dtable"><table><thead><tr>${L.depsCols.map((c) => `<th>${c}</th>`).join("")}</tr></thead><tbody>${
      deps.map((d) => `<tr><td><span class="tag ${DTAG[d.status]}">${L.st[d.status]}</span></td><td><code>${esc(d.name)}</code></td><td data-l="${L.depsCols[2]}">${ver(d)}</td><td>${esc(d.message)}${
        d.source ? ` (<a href="${esc(d.source)}" rel="noopener" target="_blank">${L.source}</a>)` : ""}</td><td data-l="${L.depsCols[4]}"><code>${esc(d.file)}:${d.line}</code></td></tr>`).join("")}</tbody></table></div>`;
  }

  function render(rep, skipped) {
    const g = $("pGrade");
    g.textContent = rep.grade || "–";
    g.style.color = rep.score === null ? "var(--ink-2)" : rep.score >= 75 ? "var(--teal)" : rep.score >= 40 ? "var(--amber)" : "var(--red)";
    $("pScore").textContent = `${rep.score === null ? "–" : rep.score}/100`;
    const crit = rep.findings.filter((f) => f.risk === "CRITICAL").length;
    const act = rep.dependencies.filter((d) => d.status === "upgrade" || d.status === "classical").length;
    $("pSummary").textContent = L.summary(rep.files_scanned, rep.findings.length, crit) + (act ? L.depsAct(act) : "") + Object.entries(rep.left_out).map(([k, n]) => L.left[k](n)).join("") + (skipped ? L.skipped(skipped) : "");
    $("pUnread").textContent = Object.keys(rep.unread).length ? "⚠️ " + L.unread(PQCProject.unreadText(rep.unread)) : "";
    renderDeps(rep.dependencies);
    renderCerts(rep.certificates);
    $("pName").textContent = rep.target;
    const by = new Map();
    rep.findings.forEach((f) => { if (!by.has(f.file)) by.set(f.file, []); by.get(f.file).push(f); });
    const worst = (fs) => Math.min(...fs.map((f) => ORDER[f.risk]));
    const groups = [...by.entries()].sort((a, b) => worst(a[1]) - worst(b[1]) || b[1].length - a[1].length || (a[0] < b[0] ? -1 : 1));
    const list = $("pFiles");
    if (!groups.length) list.innerHTML = `<p class="empty">${L.clean}</p>`;
    else {
      list.innerHTML = groups.slice(0, SHOW_FILES).map(([file, fs], i) => {
        const counts = Object.keys(ORDER).map((r) => [r, fs.filter((f) => f.risk === r).length]).filter(([, n]) => n);
        return `<details class="pfile"${i < 3 ? " open" : ""}><summary><code>${esc(file)}</code>${counts.map(([r, n]) =>
          `<span class="tag ${TAG[r]}">${n} ${esc(L.risk[r].toLowerCase())}${FR && n > 1 ? "s" : ""}</span>`).join("")}</summary><ul class="findings">${fs.map((h) =>
          `<li><div class="head"><span class="tag ${TAG[h.risk]}">${L.risk[h.risk]}</span><b>${esc(h.algorithm)}</b><span class="line">${L.line} ${h.line}</span></div><div class="fix">${esc(h.risk === "INFO" ? h.recommendation : L.migrate + h.recommendation)}</div><code class="snip" tabindex="0">${esc(h.snippet)}</code></li>`).join("")}</ul></details>`;
      }).join("") + (groups.length > SHOW_FILES ? `<p class="small muted">${L.more(groups.length - SHOW_FILES)}</p>` : "");
    }
    $("pCopied").textContent = "";
    out.hidden = false;
    template().catch(() => {});                       // ready before the click
  }

  // ---- reports
  const today = () => { const d = new Date(), p = (n) => String(n).padStart(2, "0"); return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`; };
  function save(text, name, type) {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([text], { type }));
    a.download = name;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  }
  $("pJson").addEventListener("click", () => { if (last) save(JSON.stringify(last, null, 2), "pqc_report.json", "application/json"); });
  $("pMd").addEventListener("click", async () => {
    if (!last) return;
    const md = PQCProject.markdown(last, LG, today());
    try { await navigator.clipboard.writeText(md); $("pCopied").textContent = L.copied; }
    catch (_) { $("pCopied").textContent = L.copyFail; save(md, "pqc_report.md", "text/markdown;charset=utf-8"); }
  });

  // the dashboard of `pqc dashboard`, built here from the tool's template and opened in a new tab
  const SRC = document.currentScript && document.currentScript.src;
  let tpl = null;
  const template = () => (tpl = tpl || fetch(new URL("dashboard-template.html", SRC || location.href)).then((r) => { if (!r.ok) throw new Error(r.status); return r.text(); }).catch((e) => { tpl = null; throw e; }));
  const stamp = () => { const d = new Date(), p = (n) => String(n).padStart(2, "0"), hm = `${p(d.getHours())}:${p(d.getMinutes())}`; return FR ? `${p(d.getDate())}/${p(d.getMonth() + 1)}/${d.getFullYear()} ${hm}` : `${today()} ${hm}`; };
  $("pDash").addEventListener("click", async () => {
    if (!last) return;
    const tab = window.open("", "_blank");            // opened within the click: later, the browser would block it
    try {
      const html = PQCExport.dashboard(await template(), last, LG, stamp());
      if (tab) { tab.opener = null; tab.location.replace(URL.createObjectURL(new Blob([html], { type: "text/html;charset=utf-8" }))); $("pCopied").textContent = ""; }
      else { save(html, "pqc_dashboard.html", "text/html;charset=utf-8"); $("pCopied").textContent = L.dashSaved; }
    } catch (_) { if (tab) tab.close(); $("pCopied").textContent = L.dashFail; }
  });
  $("pCbom").addEventListener("click", () => { if (last) save(JSON.stringify(PQCExport.cbom(last), null, 2), "pqc_report.cdx.json", "application/json"); });

  // ---- inputs
  ["pickDir", "pickFiles"].forEach((id) => $(id).addEventListener("change", (e) => { if (e.target.files.length) scan(fromInput(e.target.files)); e.target.value = ""; }));
  let depth = 0;
  const hint = drop.querySelector(".drop-title"), hintText = hint.textContent;
  drop.addEventListener("dragenter", (e) => { e.preventDefault(); depth++; drop.classList.add("over"); hint.textContent = L.dropHere; });
  drop.addEventListener("dragover", (e) => { e.preventDefault(); e.dataTransfer.dropEffect = "copy"; });
  drop.addEventListener("dragleave", () => { if (--depth <= 0) { depth = 0; drop.classList.remove("over"); hint.textContent = hintText; } });
  drop.addEventListener("drop", async (e) => {
    e.preventDefault(); depth = 0; drop.classList.remove("over"); hint.textContent = hintText;
    scan(await fromDrop(e.dataTransfer, $("withTests").checked));
  });
})();
