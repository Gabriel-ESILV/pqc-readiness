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
    none: "Aucun fichier lu par pqc scan dans cette sélection. Il lit le code (Python, Java, JavaScript, Go, C, C#, Rust…) et les fichiers de configuration (Dockerfile, YAML, nginx, sshd_config…), en laissant de côté node_modules, les environnements virtuels, les dossiers de build et les tests.",
    summary: (n, f, c) => `${n} fichier${n > 1 ? "s" : ""} analysé${n > 1 ? "s" : ""}, ${f} résultat${f > 1 ? "s" : ""}, dont ${c} critique${c > 1 ? "s" : ""}`,
    skipped: (n) => ` · ${n} fichier${n > 1 ? "s" : ""} de plus de 1 Mo ignoré${n > 1 ? "s" : ""}`,
    clean: "Aucune cryptographie vulnérable trouvée dans ces fichiers.",
    more: (n) => `… et ${n} autre${n > 1 ? "s" : ""} fichier${n > 1 ? "s" : ""}, tous dans le rapport JSON.`,
    line: "ligne", migrate: "Migrer vers : ", copied: "Rapport Markdown copié.", copyFail: "Copie bloquée ici : le rapport est téléchargé à la place (pqc_report.md).",
    risk: { CRITICAL: "Critique", HIGH: "Élevé", MEDIUM: "Moyen", INFO: "Post-quantique" }, dropHere: "Déposez pour lancer le scan",
  } : {
    old: "This browser is too old for the in-page scanner: it needs Chrome 90, Firefox 88 or Safari 16.4 or later. The command-line tool works on any system with Python 3.10 or later.",
    reading: (i, n) => `Reading file ${i} of ${n}…`, selection: "selection",
    none: "No file that pqc scan reads was found in this selection. It reads code (Python, Java, JavaScript, Go, C, C#, Rust…) and configuration files (Dockerfile, YAML, nginx, sshd_config…), leaving out node_modules, virtual environments, build folders and tests.",
    summary: (n, f, c) => `${n} file${n > 1 ? "s" : ""} analysed, ${f} finding${f !== 1 ? "s" : ""}, ${c} critical`,
    skipped: (n) => ` · ${n} file${n > 1 ? "s" : ""} over 1 MB skipped`,
    clean: "No vulnerable cryptography found in these files.",
    more: (n) => `… and ${n} more file${n > 1 ? "s" : ""}, all in the JSON report.`,
    line: "line", migrate: "Migrate to: ", copied: "Markdown report copied.", copyFail: "Copying is blocked here: the report is downloaded instead (pqc_report.md).",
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
    const todo = picked.filter((x) => x.file.size <= PQCProject.MAX_BYTES).sort((a, b) => (a.rel < b.rel ? -1 : 1));
    out.hidden = true;
    const files = [];
    let shown = 0;
    for (let i = 0; i < todo.length; i++) {
      if (performance.now() - shown > 120) { status.textContent = L.reading(i + 1, todo.length); shown = performance.now(); await new Promise((r) => setTimeout(r)); }
      try { files.push({ rel: todo[i].rel, text: await todo[i].file.text() }); } catch (_) { /* unreadable: left out, like an OSError in the tool */ }
    }
    busy = false;
    if (!files.length) { status.textContent = L.none + (big.length ? L.skipped(big.length) : ""); last = null; return; }
    last = PQCProject.report(top, files, LG);
    status.textContent = "";
    render(last, big.length);
  }

  function render(rep, skipped) {
    const g = $("pGrade");
    g.textContent = rep.grade;
    g.style.color = rep.score >= 75 ? "var(--teal)" : rep.score >= 40 ? "var(--amber)" : "var(--red)";
    $("pScore").textContent = `${rep.score}/100`;
    const crit = rep.findings.filter((f) => f.risk === "CRITICAL").length;
    $("pSummary").textContent = L.summary(rep.files_scanned, rep.findings.length, crit) + (skipped ? L.skipped(skipped) : "");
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
