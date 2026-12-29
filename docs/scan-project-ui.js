/* scan-project-ui.js — the "Scan a whole project" block: folder or file picker, drag and drop, progress, the
 * findings file by file, the names to ignore in the project (pqc-ignore.txt: read, edited and downloaded here), the JSON
 * report (read by `pqc dashboard --code`) and the Markdown report of `pqc scan`.
 * The work is done by scan-project.js; files are read with the File API and never leave the page. */
(() => {
  "use strict";
  const box = document.getElementById("projet");
  if (!box) return;
  const FR = document.documentElement.lang === "fr", LG = FR ? "fr" : "en";
  const some = (names) => names.slice(0, 4).join(", ") + (names.length > 4 ? "…" : "");
  const L = FR ? {
    old: "Ce navigateur est trop ancien pour le scanner de la page\u00a0: il faut Chrome 90, Firefox 88 ou Safari 16.4 au minimum. L'outil en ligne de commande fonctionne partout avec Python 3.10 ou plus.",
    reading: (i, n) => `Lecture de ${i} fichier${n > 1 ? "s" : ""} sur ${n}…`, selection: "sélection",
    none: "Aucun fichier lu par pqc scan dans cette sélection. Il lit le code (Python, Java, JavaScript, Go, C, C#, Rust, Dart…) et les fichiers de configuration (Dockerfile, YAML, nginx, sshd_config…), en laissant de côté node_modules, les environnements virtuels, les dossiers de build et les tests, ainsi que les manifestes de dépendances (requirements.txt, package.json, pom.xml, go.mod, Cargo.toml…).",
    summary: (n, f, c) => `${n} fichier${n > 1 ? "s" : ""} analysé${n > 1 ? "s" : ""}, ${f} résultat${f > 1 ? "s" : ""}, dont ${c} critique${c > 1 ? "s" : ""}`,
    depsAct: (n) => ` · ${n} dépendance${n > 1 ? "s" : ""} à traiter`,
    depsH: "Dépendances et post-quantique", depsSub: "Versions déclarées, ou installées d'après le fichier de verrouillage, face à la première version qui prend en charge le post-quantique. Non comptées dans le score.",
    depsCols: ["Statut", "Dépendance", "Version", "Que faire", "Où"], pulled: "indirecte", source: "source",
    certsH: "Certificats et clés dans le projet", certsSub: "Certificats X.509 et clés privées trouvés dans les fichiers\u00a0; une clé privée est seulement décrite, jamais copiée. Non comptés dans le score.",
    certsCols: ["Risque", "Sujet", "Clé", "Valide jusqu'au", "À savoir", "Fichier"], privKey: "Clé privée",
    st: { upgrade: "À mettre à jour", classical: "Classique uniquement", check: "À vérifier", ready: "Prêt", pqc: "Post-quantique" },
    left: { tests: (n) => ` · ${n} fichier${n > 1 ? "s" : ""} de test laissé${n > 1 ? "s" : ""} de côté`, vendored: (n) => ` · ${n} fichier${n > 1 ? "s" : ""} de code tiers recopié laissé${n > 1 ? "s" : ""} de côté`, translations: (n) => ` · ${n} fichier${n > 1 ? "s" : ""} de traduction laissé${n > 1 ? "s" : ""} de côté`,
      folders: (x) => ` · ${x.length} dossier${x.length > 1 ? "s" : ""} non lu${x.length > 1 ? "s" : ""}, d'après .gitignore ou ${x.length > 1 ? "leur" : "son"} nom\u00a0: ${some(x)}`,
      packages: (x) => ` · ${x.length} dossier${x.length > 1 ? "s" : ""} de paquets installés non lu${x.length > 1 ? "s" : ""}\u00a0: ${some(x)}` },
    ignored: (n) => ` · ${n} ignoré${n > 1 ? "s" : ""} à la demande du projet`, lines: "lignes marquées pqc: ignore",
    ignNow: (n, x) => `${n} résultat${n > 1 ? "s" : ""} non compté${n > 1 ? "s" : ""}\u00a0: ${x}.`, ignWhy: "Ajoutez la raison après les deux-points\u00a0: elle figure dans les rapports.",
    ignWrong: (n) => `Ligne ${n} non comprise\u00a0: écrivez «\u00a0nom: raison\u00a0», ou «\u00a0nom in dossier/: raison\u00a0».`, ignFound: "La liste pqc-ignore.txt de ce projet est appliquée.",
    chip: (w, n) => `${w} ${n} résultat${n > 1 ? "s" : ""}, ne pas compter`, seen: (n) => (n > 1 ? `Vérifier les ${n} lignes qui ne sont plus comptées` : "Vérifier la ligne qui n'est plus comptée"), moreLines: (n) => `… et ${n} autre${n > 1 ? "s" : ""} ligne${n > 1 ? "s" : ""} dans ce fichier`,
    skipped: (n) => ` · ${n} fichier${n > 1 ? "s" : ""} de plus de 1 Mo ignoré${n > 1 ? "s" : ""}`,
    clean: "Aucune cryptographie vulnérable trouvée dans ces fichiers.",
    more: (n) => `… et ${n} autre${n > 1 ? "s" : ""} fichier${n > 1 ? "s" : ""}, tous dans le rapport JSON.`,
    line: "ligne", migrate: "Migrer vers\u00a0: ", copied: "Rapport Markdown copié.", copyFail: "Copie bloquée ici\u00a0: le rapport est téléchargé à la place (pqc_report.md).",
    dashSaved: "Ce navigateur bloque les nouveaux onglets\u00a0: le tableau de bord est téléchargé à la place (pqc_dashboard.html).", dashFail: "Le modèle du tableau de bord n'a pas pu être chargé\u00a0: vérifiez la connexion et réessayez.",
    risk: { CRITICAL: "Critique", HIGH: "Élevé", MEDIUM: "Moyen", INFO: "Post-quantique" }, dropHere: "Déposez pour lancer le scan",
  } : {
    old: "This browser is too old for the in-page scanner: it needs Chrome 90, Firefox 88 or Safari 16.4 or later. The command-line tool works on any system with Python 3.10 or later.",
    reading: (i, n) => `Reading file ${i} of ${n}…`, selection: "selection",
    none: "No file that pqc scan reads was found in this selection. It reads code (Python, Java, JavaScript, Go, C, C#, Rust, Dart…) and configuration files (Dockerfile, YAML, nginx, sshd_config…), leaving out node_modules, virtual environments, build folders and tests, and dependency manifests (requirements.txt, package.json, pom.xml, go.mod, Cargo.toml…).",
    summary: (n, f, c) => `${n} file${n > 1 ? "s" : ""} analysed, ${f} finding${f !== 1 ? "s" : ""}, ${c} critical`,
    depsAct: (n) => ` · ${n} dependenc${n > 1 ? "ies" : "y"} to act on`,
    depsH: "Dependencies and post-quantum support", depsSub: "Declared versions, or installed ones when a lock file exists, against the first version with post-quantum support. Not counted in the score.",
    depsCols: ["Status", "Dependency", "Version", "What to do", "Where"], pulled: "pulled in", source: "source",
    certsH: "Certificates and keys in the project", certsSub: "X.509 certificates and private keys found in the files; a private key is described, never copied. Not counted in the score.",
    certsCols: ["Risk", "Subject", "Key", "Valid until", "To know", "File"], privKey: "Private key",
    st: { upgrade: "Upgrade", classical: "Classical only", check: "Check", ready: "Ready", pqc: "Post-quantum" },
    left: { tests: (n) => ` · ${n} test file${n > 1 ? "s" : ""} left out`, vendored: (n) => ` · ${n} file${n > 1 ? "s" : ""} of copied third-party code left out`, translations: (n) => ` · ${n} translation file${n > 1 ? "s" : ""} left out`,
      folders: (x) => ` · ${x.length} folder${x.length > 1 ? "s" : ""} not read, going by .gitignore or ${x.length > 1 ? "their" : "its"} name: ${some(x)}`,
      packages: (x) => ` · ${x.length} folder${x.length > 1 ? "s" : ""} of installed packages not read: ${some(x)}` },
    ignored: (n) => ` · ${n} ignored at the project's request`, lines: "lines marked pqc: ignore",
    ignNow: (n, x) => `${n} finding${n > 1 ? "s" : ""} not counted: ${x}.`, ignWhy: "Add the reason after the colon: it appears in the reports.",
    ignWrong: (n) => `Line ${n} not understood: write “name: reason”, or “name in folder/: reason”.`, ignFound: "This project's pqc-ignore.txt is applied.",
    chip: (w, n) => `${w} ${n} finding${n === 1 ? "" : "s"}, do not count`, seen: (n) => (n > 1 ? `Check the ${n} lines no longer counted` : "Check the line no longer counted"), moreLines: (n) => `… and ${n} more line${n > 1 ? "s" : ""} in this file`,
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
  let last = null, busy = false, big = 0;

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
  const GITIGNORE = ".gitignore", isGitignore = (rel) => rel === GITIGNORE || rel.endsWith("/" + GITIGNORE);
  const fileOf = (entry) => new Promise((res) => entry.file(res, () => res(null)));
  async function holdsCode(dir) {      // is there something to read in this folder? Its first such file is enough
    const inside = await readDir(dir);
    if (inside.some((e) => e.isFile && PQCProject.readable(e.name))) return true;
    for (const e of inside) if (e.isDirectory && !PQCProject.never(e.name) && await holdsCode(e)) return true;
    return false;
  }
  async function walk(entries, path, acc) {      // the entries of a folder; its .gitignore says which of its folders to enter
    const own = entries.find((e) => e.isFile && e.name === GITIGNORE), text = own && await fileOf(own);
    if (text) acc.known.learn(path.slice(0, -1), PQCProject.decode(await text.arrayBuffer()));
    for (const e of entries) {
      const rel = path + e.name;
      if (e.isFile) { const file = await fileOf(e); if (file) acc.push({ rel, file }); }
      else if (e.isDirectory && PQCProject.enter(e.name, rel, acc.known)) await walk(await readDir(e), rel + "/", acc);
      else if (e.isDirectory) {
        const pack = PQCProject.never(e.name), name = pack ? PQCProject.packages(rel, acc.known) : acc.known.name(rel), names = acc.notEntered[pack ? "packages" : "folders"];
        if (name && !names.includes(name) && await holdsCode(e)) names.push(name);
      }
    }
  }
  async function fromDrop(dt) {
    const entries = [...(dt.items || [])].map((it) => it.webkitGetAsEntry && it.webkitGetAsEntry()).filter(Boolean);
    if (!entries.length) return fromInput(dt.files);
    const one = entries.length === 1 && entries[0].isDirectory;      // one folder: paths are relative to it, like `pqc scan folder`
    const acc = Object.assign([], { known: new PQCProject.Folders(), notEntered: { folders: [], packages: [] } });
    await walk(one ? await readDir(entries[0]) : entries, "", acc);
    return Object.assign(acc.map((x) => ({ top: one ? entries[0].name : "", ...x })), { notEntered: acc.notEntered });
  }

  // ---- scanning
  async function scan(items) {
    if (busy) return;
    busy = true;
    const tests = $("withTests").checked;
    const top = items.length && items.every((x) => x.top && x.top === items[0].top) ? items[0].top : L.selection;
    const gitignores = await Promise.all(items.filter((x) => isGitignore(x.rel) && x.file.size <= 1e6).map(async (x) => ({ rel: x.rel, text: PQCProject.decode(await x.file.arrayBuffer().catch(() => new ArrayBuffer(0))) })));
    const known = PQCProject.folders(gitignores);
    // a script without an extension says in its first line what it is written in
    const bare = items.filter((x) => x.file.size && PQCProject.nameless(x.rel, tests, known));
    for (let i = 0; i < bare.length; i += 500) {
      await Promise.all(bare.slice(i, i + 500).map(async (x) => {
        const kind = PQCProject.scriptKind(PQCProject.decode(await x.file.slice(0, PQCProject.HEAD).arrayBuffer().catch(() => new ArrayBuffer(0))));
        if (kind) known.kinds.set(x.rel, kind);
      }));
    }
    const picked = items.filter((x) => PQCProject.keep(x.rel, tests, known));
    big = picked.filter((x) => x.file.size > PQCProject.MAX_BYTES).length;
    const byRel = (a, b) => (a.rel < b.rel ? -1 : 1);
    const todo = picked.filter((x) => x.file.size <= PQCProject.MAX_BYTES).sort(byRel);
    const mani = items.filter((x) => PQCProject.manifest(x.rel) && x.file.size <= PQCProject.MAX_MANIFEST_BYTES).sort(byRel);
    const certs = items.filter((x) => PQCProject.certificate(x.rel) && x.file.size <= 1e6).sort(byRel);   // larger: skipped, as in the tool
    const own = items.find((x) => x.rel === PQCIgnore.NAME && x.file.size <= 1e6);       // the project's own list
    out.hidden = true;
    const files = [], manifests = [], certFiles = [], all = todo.length + mani.length + certs.length;
    let shown = 0, k = 0;
    for (const [from, dest, binary] of [[todo, files, false], [mani, manifests, false], [certs, certFiles, true]]) {
      for (const it of from) {
        k++;
        if (performance.now() - shown > 120) { status.textContent = L.reading(k, all); shown = performance.now(); await new Promise((r) => setTimeout(r)); }
        try {
          if (binary) dest.push({ rel: it.rel, bytes: new Uint8Array(await it.file.arrayBuffer()) });
          else { const f = { rel: it.rel, text: PQCProject.decode(await it.file.arrayBuffer()), size: it.file.size, kind: PQCProject.kindOf(it.rel, known) }; dest.push(dest === files ? PQCProject.read(f) : f); }
        } catch (_) { /* unreadable: left out, like an OSError in the tool */ }
      }
    }
    let text = null;
    if (own) try { text = await own.file.text(); } catch (_) { /* unreadable: no list */ }
    busy = false;
    const rels = items.map((x) => x.rel), unread = PQCProject.unreadFiles(items.map((x) => ({ rel: x.rel, size: x.file.size })), tests, known);
    if (!files.length && !manifests.length && !certFiles.length) { status.innerHTML = esc(L.none) + " " + said({ unread: unread.unread, score: null }) + esc(big ? L.skipped(big) : ""); last = null; return; }
    if (text !== null || !last || last.target !== top) list.value = text || "";          // the same folder again (tests included…): keep what was typed
    code = files; found = text !== null;
    last = PQCProject.report(top, files, LG, manifests, certFiles, unread, PQCProject.leftOut(rels, tests, known, items.notEntered), undefined, names());
    status.textContent = "";
    render();
  }

  // ---- names that are not cryptography in this project: pqc-ignore.txt, edited here
  const list = $("pList"), chips = new Map(), SHOW_WORDS = 12;
  let code = [], first = [], applied = "", found = false;
  const names = () => (list.value.trim() ? { file: PQCIgnore.NAME, ...PQCIgnore.parse(list.value) } : null);
  const whole = (e) => (e.where || e.word === "*" ? null : e.word.toLowerCase());        // the name of an entry that applies everywhere
  const key = (l) => (l ? l.entries.map((e) => e.label).join("\n") : "");

  function renderWords(l) {                      // the names that set off the findings, each one a switch
    const n = new Map(PQCProject.words(code, l)), off = new Map(((l && l.entries) || []).map((e, i) => [whole(e), last.ignored.entries[i].findings]).filter(([w]) => w));
    const next = [...n.keys()].filter((w) => !first.includes(w)).slice(0, 4);             // set off the same lines, once the first one is ignored
    const wanted = [...new Set([...first.slice(0, SHOW_WORDS), ...off.keys(), ...(off.size ? next : [])])];
    chips.forEach((b, w) => { if (!wanted.includes(w)) { b.remove(); chips.delete(w); } });
    for (const w of wanted) {
      if (!chips.has(w)) {
        const b = document.createElement("button");
        b.type = "button"; b.dataset.w = w; b.append(document.createElement("b"), " ", document.createElement("span"));
        b.firstChild.textContent = w;
        $("pWords").append(b); chips.set(w, b);
      }
      const b = chips.get(w), k = off.has(w) ? off.get(w) : n.get(w) || 0;
      b.setAttribute("aria-pressed", off.has(w)); b.lastChild.textContent = k; b.setAttribute("aria-label", L.chip(w, k));
    }
  }
  function renderNote(l) {
    const rows = PQCIgnore.rows(last.ignored), n = last.ignored.findings ? last.ignored.findings.length : 0, bad = (l && l.wrong) || [];
    $("pIgnMsg").textContent = [found ? L.ignFound : "", n ? L.ignNow(n, rows.map(([k, c]) => `${k === PQCIgnore.MARK ? L.lines : k} (${c})`).join(", ")) : "",
      ...bad.slice(0, 3).map(([k]) => L.ignWrong(k)), l && l.entries.some((e) => !e.reason) ? L.ignWhy : ""].filter(Boolean).join(" ");
    list.rows = Math.min(10, Math.max(3, list.value.split("\n").length));
    $("pSeen").hidden = !n; $("pSeenH").textContent = L.seen(n);
    if ($("pSeen").open) renderSeen();
  }
  function renderSeen() {                        // what a name takes out, to spot its real uses
    const by = new Map(), SHOW = 6;
    (last.ignored.findings || []).forEach((f) => { if (!by.has(f.file)) by.set(f.file, []); by.get(f.file).push(f); });
    const files = [...by.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1));
    $("pSeenList").innerHTML = files.slice(0, SHOW_FILES).map(([file, fs]) => `<div class="seen-file"><code>${esc(file)}</code><ul>${fs.sort((a, b) => a.line - b.line).slice(0, SHOW).map((f) =>
      `<li><span class="line">${f.line}</span><code>${esc(f.snippet)}</code></li>`).join("")}</ul>${fs.length > SHOW ? `<p class="small muted">${L.moreLines(fs.length - SHOW)}</p>` : ""}</div>`).join("")
      + (files.length > SHOW_FILES ? `<p class="small muted">${L.more(files.length - SHOW_FILES)}</p>` : "");
  }
  $("pSeen").addEventListener("toggle", () => { if ($("pSeen").open && last) renderSeen(); });
  function apply() {                             // the list changed: the findings are sorted again, nothing is read again
    if (!last) return;
    const l = names();
    last = { ...last, ...PQCProject.judge(code, LG, l) };
    if (key(l) !== applied) { applied = key(l); renderScore(); renderFiles(); renderWords(l); }
    renderNote(l);
  }
  let typing = 0;
  list.addEventListener("input", () => { clearTimeout(typing); typing = setTimeout(apply, 250); });
  $("pWords").addEventListener("click", (e) => {
    const b = e.target.closest("button"); if (!b) return;
    const w = b.dataset.w, same = (x) => { const m = PQCIgnore.parse(x).entries[0]; return m && whole(m) === w; };
    list.value = b.getAttribute("aria-pressed") === "true" ? list.value.split("\n").filter((x) => !same(x)).join("\n") : list.value.replace(/\s*$/, (_, at) => (at ? "\n" : "")) + `${w}: \n`;
    found = false; apply();
  });
  $("pIgnSave").addEventListener("click", () => save(list.value.replace(/\s*$/, "\n"), PQCIgnore.NAME, "text/plain;charset=utf-8"));

  const CTAG = { CRITICAL: "crit", HIGH: "vuln", INFO: "safe" };
  function renderCerts(items) {
    const box = $("pCerts");
    if (!items.length) { box.innerHTML = ""; return; }
    const key = (c) => esc(c.key + (c.key_size && (c.key === "RSA" || c.key === "DSA") ? ` ${c.key_size}` : ""));
    box.innerHTML = `<h4>${L.certsH}</h4><p class="small muted">${L.certsSub}</p><div class="dtable"><table><thead><tr>${L.certsCols.map((c) => `<th>${c}</th>`).join("")}</tr></thead><tbody>${
      items.map((c) => c.kind === "certificate"
        ? `<tr><td><span class="tag ${CTAG[c.risk]}">${L.risk[c.risk]}</span></td><td>${esc(c.subject || "—")}${c.ca ? " (CA)" : ""}</td><td data-l="${L.certsCols[2]}">${key(c)} · ${esc(c.signature)}</td><td data-l="${L.certsCols[3]}">${c.not_after}</td><td>${c.issues.map(esc).join("<br>")}</td><td data-l="${L.certsCols[5]}"><code>${esc(c.file)}</code></td></tr>`
        : `<tr><td><span class="tag vuln">${L.privKey}</span></td><td>—</td><td data-l="${L.certsCols[2]}">${key(c)}</td><td data-l="${L.certsCols[3]}">—</td><td><b>${c.issues.map(esc).join("<br>")}</b></td><td data-l="${L.certsCols[5]}"><code>${esc(c.file)}</code></td></tr>`).join("")}</tbody></table></div>`;
    if (window.watchScroll) window.watchScroll(box.querySelector(".dtable"));
  }

  const DTAG = { upgrade: "vuln", classical: "crit", check: "vuln", ready: "safe", pqc: "safe" };
  function renderDeps(deps) {
    const box = $("pDeps");
    if (!deps.length) { box.innerHTML = ""; return; }
    const ver = (d) => (d.declared ? `<code>${esc(d.declared)}</code>` : `<i>${L.pulled}</i>`) + (d.locked ? ` → <code>${esc(d.locked)}</code>` : "");
    box.innerHTML = `<h4>${L.depsH}</h4><p class="small muted">${L.depsSub}</p><div class="dtable"><table><thead><tr>${L.depsCols.map((c) => `<th>${c}</th>`).join("")}</tr></thead><tbody>${
      deps.map((d) => `<tr><td><span class="tag ${DTAG[d.status]}">${L.st[d.status]}</span></td><td><code>${esc(d.name)}</code></td><td data-l="${L.depsCols[2]}">${ver(d)}</td><td>${esc(d.message)}${
        d.source ? ` (<a href="${esc(d.source)}" rel="noopener" target="_blank">${L.source}</a>)` : ""}</td><td data-l="${L.depsCols[4]}"><code>${esc(d.file)}:${d.line}</code></td></tr>`).join("")}</tbody></table></div>`;
    if (window.watchScroll) window.watchScroll(box.querySelector(".dtable"));
  }

  function render() {
    const l = names();
    first = PQCProject.words(code, null).map(([w]) => w); applied = key(l);
    chips.forEach((b) => b.remove()); chips.clear(); $("pFiles").innerHTML = "";
    renderScore(); renderDeps(last.dependencies); renderCerts(last.certificates); renderFiles(); renderWords(l); renderNote(l);
    $("pIgnore").hidden = !first.length && !l; $("pIgnore").open = !!l;
    $("pCopied").textContent = "";
    out.hidden = false;
    template().catch(() => {});                       // ready before the click
  }

  /** What the report says of the code that was not read (a line of the Markdown report). */
  const said = (rep) => esc(PQCProject.note(rep, LG).replace(/^> |\n$/g, "")).replace(/\*\*(.+?)\*\*/g, "<b>$1</b>");

  function renderScore() {
    const g = $("pGrade"), rep = last, ignored = rep.ignored.findings ? rep.ignored.findings.length : 0;
    g.textContent = rep.grade || "–";
    // the grade of a small part of the project is drawn as an outline, and never in green
    g.classList.toggle("part", !!rep.partial && rep.score !== null);
    g.style.color = rep.score === null || (rep.partial && rep.score >= 75) ? "var(--ink-2)" : rep.score >= 75 ? "var(--teal)" : rep.score >= 40 ? "var(--amber)" : "var(--red)";
    $("pScore").textContent = `${rep.score === null ? "–" : PQCProject.most(rep, LG) + rep.score}/100`;
    const crit = rep.findings.filter((f) => f.risk === "CRITICAL").length;
    const act = rep.dependencies.filter((d) => d.status === "upgrade" || d.status === "classical").length;
    $("pSummary").textContent = L.summary(rep.files_scanned, rep.findings.length, crit) + (ignored ? L.ignored(ignored) : "") + (act ? L.depsAct(act) : "") + Object.entries(rep.left_out).map(([k, n]) => L.left[k](n)).join("") + (big ? L.skipped(big) : "");
    $("pUnread").innerHTML = said(rep);
    $("pName").textContent = rep.target;
  }

  function renderFiles() {
    const by = new Map(), list = $("pFiles"), open = new Set([...list.querySelectorAll("details[open]")].map((d) => d.dataset.file));
    last.findings.forEach((f) => { if (!by.has(f.file)) by.set(f.file, []); by.get(f.file).push(f); });
    const worst = (fs) => Math.min(...fs.map((f) => ORDER[f.risk]));
    const groups = [...by.entries()].sort((a, b) => worst(a[1]) - worst(b[1]) || b[1].length - a[1].length || (a[0] < b[0] ? -1 : 1));
    if (!groups.length) { list.innerHTML = `<p class="empty">${L.clean}</p>`; return; }
    const kept = groups.some(([file]) => open.has(file)), show = (file, i) => (kept ? open.has(file) : i < 3);       // what was open stays open
    list.innerHTML = groups.slice(0, SHOW_FILES).map(([file, fs], i) => {
      const counts = Object.keys(ORDER).map((r) => [r, fs.filter((f) => f.risk === r).length]).filter(([, n]) => n);
      return `<details class="pfile" data-file="${esc(file)}"${show(file, i) ? " open" : ""}><summary><code>${esc(file)}</code>${counts.map(([r, n]) =>
        `<span class="tag ${TAG[r]}">${n} ${esc(L.risk[r].toLowerCase())}${FR && n > 1 ? "s" : ""}</span>`).join("")}</summary><ul class="findings">${fs.map((h) =>
        `<li><div class="head"><span class="tag ${TAG[h.risk]}">${L.risk[h.risk]}</span><b>${esc(h.algorithm)}</b><span class="line">${L.line} ${h.line}</span></div><div class="fix">${esc(h.risk === "INFO" ? h.recommendation : L.migrate + h.recommendation)}</div><code class="snip" tabindex="0">${esc(h.snippet)}</code></li>`).join("")}</ul></details>`;
    }).join("") + (groups.length > SHOW_FILES ? `<p class="small muted">${L.more(groups.length - SHOW_FILES)}</p>` : "");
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
    scan(await fromDrop(e.dataTransfer));
  });
})();
