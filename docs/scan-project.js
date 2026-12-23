/* scan-project.js — a whole project scanned in the browser: the same file selection as `pqc scan` (folders in
 * SKIP_DIRS left out, only the file types it reads), the same report JSON (which `pqc dashboard --code` reads) and the
 * same Markdown report. Built on scan-engine.js; tests/test_scan_project_js.py checks it against pqc/scanner.py.
 * Dependency manifests and lock files are judged by scan-deps.js (pqc/deps.py), certificates and private keys by
 * scan-certs.js (pqc/certs.py). Nothing leaves the page. */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory(root.PQC_RULES, root.PQCScan, root.PQCDeps, root.PQCCerts, root.PQCIgnore);
  else root.PQCProject = factory(root.PQC_RULES, root.PQCScan, root.PQCDeps, root.PQCCerts, root.PQCIgnore);
})(typeof self !== "undefined" ? self : this, function (R, E, DEPS, CERTS, IGN) {
  "use strict";
  const ORDER = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, INFO: 3 };
  const SKIP = new Set(R.skipDirs);
  const MAX_BYTES = 1 << 20;            // larger files are minified bundles or data, not code: counted as skipped
  const cmp = (a, b) => (a < b ? -1 : a > b ? 1 : 0);   // code-point order, like Python's sort on str

  /** "project/src/app.py" -> {top: "project", rel: "src/app.py"}; a file picked on its own keeps its name. */
  function split(path) {
    const parts = path.split(/[\\/]/).filter(Boolean);
    return parts.length > 1 ? { top: parts[0], rel: parts.slice(1).join("/") } : { top: "", rel: parts[0] || "" };
  }

  /** Would `pqc scan` read this file? `rel` is relative to the scanned folder. */
  const outside = (rel) => rel.split("/").slice(0, -1).some((d) => SKIP.has(d));
  const keep = (rel, includeTests) => !outside(rel) && E.readable(rel) && !E.whyLeftOut(rel, includeTests);

  /** left_out() of pqc/scanner.py: files of a type the scan reads, left out on purpose. */
  function leftOut(rels, includeTests) {
    const n = { tests: 0, vendored: 0, translations: 0 };
    for (const rel of rels) if (!outside(rel) && E.readable(rel)) { const why = E.whyLeftOut(rel, includeTests); if (why) n[why]++; }
    return Object.fromEntries(Object.entries(n).filter(([, v]) => v));
  }

  /** Should a folder be entered at all? Not when both the code scan and the dependency check leave it out
   *  (node_modules, virtual environments, build output): saves reading them when a folder is dropped. */
  const enter = (name) => !(SKIP.has(name) && (!DEPS || DEPS.SKIP_DIRS.has(name)) && (!CERTS || CERTS.SKIP_DIRS.has(name)));
  const MAX_MANIFEST_BYTES = 20 << 20;  // lock files are often several MB

  /** A file, read once: the lines that set off a rule. They can then be settled again with another list of words to ignore. */
  const read = ({ rel, text }) => ({ rel, found: E.readText(E.fileKind(rel) === ".py" ? E.blankDocstrings(text) : text, rel) });

  /** Findings, what the project asks to ignore, score and grade of the files. list: what PQCIgnore.parse() gives, with
   *  the name of its file, or null. */
  function judge(files, lang, list) {
    const findings = [], out = [];
    const order = (a, b) => ORDER[a.risk] - ORDER[b.risk] || cmp(a.file, b.file) || a.line - b.line;
    for (const f of files) {
      const { rel, found } = f.found ? f : read(f);
      if (!found.length) continue;
      const { kept, ignored } = E.settle(found, list ? IGN.at(list.entries, rel) : []);
      const say = (h) => ({ rule: h.rule, algorithm: h.algorithm, risk: h.risk, threat: h.threat[lang], recommendation: h.recommendation[lang], file: rel, line: h.line, snippet: h.snippet });
      kept.forEach((h) => findings.push(say(h)));
      ignored.forEach((h) => out.push({ ...say(h), ignored_by: h.ignored_by }));
    }
    findings.sort(order); out.sort(order);
    const { score, grade } = files.length ? E.score(findings) : { score: null, grade: null };      // no file read: no score
    return { score, grade, ignored: IGN.summary(list, out), findings };
  }

  /** The report JSON of `pqc scan` for already-read files: code [{rel, text}] or what read() gives, manifests or lock files
   *  [{rel, text}], certificate and key files [{rel, bytes}], unreadCode() and leftOut() of every path, the project's list. */
  function report(target, files, lang, manifests, certFiles, unread, left, now, list) {
    const { score, grade, ignored, findings } = judge(files, lang, list);
    const dependencies = DEPS && manifests ? DEPS.scan(manifests, lang) : [];
    const certificates = CERTS && certFiles ? CERTS.scan(certFiles, lang, now) : [];
    return { target, files_scanned: files.length, score, grade, unread: unread || {}, left_out: left || {}, ignored, findings, dependencies, certificates };
  }

  /** The words that set off the findings, most frequent first: [[word, number of findings]]. */
  function words(files, list) {
    const n = new Map();
    for (const { rel, found } of files) {
      if (!found.length) continue;
      const codes = new Map(found.map((x) => [x.line, x.code]));
      for (const h of E.settle(found, list ? IGN.at(list.entries, rel) : []).kept) {
        const w = E.wordFor(h.rule, codes.get(h.line));
        if (w) n.set(w, (n.get(w) || 0) + 1);
      }
    }
    return [...n].sort((a, b) => b[1] - a[1] || cmp(a[0], b[0]));
  }

  const T = (k, lang, vars) => R.md[k][lang].replace(/\{(\w+)\}/g, (_, v) => vars[v]);

  const mdText = (x) => x.split(/\s+/).filter(Boolean).join(" ").replace(/[\\`*_[\]<>|@#!]/g, "\\$&");
  /** ignored_md(): what the project asks not to count, as a table. */
  function ignoredMd(ig, lang) {
    const rows = IGN.rows(ig), wrong = ig.wrong || [], out = rows.length ? [T("md_ignored", lang, {}), "|---|---|---|"] : [];
    rows.forEach(([label, n, reason]) => out.push(`| ${label === IGN.MARK ? T("md_ignored_lines", lang, {}) : "`" + label.replace(/`/g, "'").replace(/\|/g, "\\|") + "`"} | ${n} | ${label === IGN.MARK ? T("md_ignored_online", lang, {}) : mdText(reason) || T("md_ignored_noreason", lang, {})} |`));
    wrong.forEach(([n, x], k) => out.push((k ? "" : "\n") + T("md_ignored_wrong", lang, { n, x: x.replace(/`/g, "'").slice(0, 120) })));
    return out;
  }

  /** to_markdown() of pqc/scanner.py, sentence for sentence. */
  function markdown(rep, lang, date) {
    const n = {}; rep.findings.forEach((f) => { n[f.risk] = (n[f.risk] || 0) + 1; });
    const out = [T("md_title", lang, { name: rep.target }), T("md_generated", lang, { date, files: rep.files_scanned }),
      rep.score === null ? T("md_noscore", lang, {}) : T("md_score", lang, { score: rep.score, grade: rep.grade }),
      ...(Object.keys(rep.unread || {}).length ? [T("md_unread", lang, { x: unreadText(rep.unread) })] : []),
      ...(Object.keys(rep.left_out || {}).length ? [T("md_left", lang, { x: leftText(rep.left_out, lang) })] : []), T("md_table", lang, {}), "|---|---|"];
    for (const r of ["CRITICAL", "HIGH", "MEDIUM", "INFO"]) out.push(`| ${T("risk_" + r, lang, {})} | ${n[r] || 0} |`);
    out.push(...ignoredMd(rep.ignored || {}, lang), T("md_plan", lang, {}));
    const groups = new Map();
    rep.findings.forEach((f) => { const k = f.risk + "\u0000" + f.algorithm; if (!groups.has(k)) groups.set(k, []); groups.get(k).push(f); });
    [...groups.values()].sort((a, b) => ORDER[a[0].risk] - ORDER[b[0].risk]).forEach((items) => {
      const f = items[0];
      out.push(`### [${T("risk_" + f.risk, lang, {})}] ${f.algorithm} — ${items.length} occurrence(s)`);
      out.push(T("md_threat", lang, { x: f.threat }), T("md_migration", lang, { x: f.recommendation }));
      items.slice(0, 10).forEach((it) => out.push(`  - \`${it.file}:${it.line}\` → \`${it.snippet}\``));
      if (items.length > 10) out.push(T("md_more", lang, { n: items.length - 10 }));
      out.push("");
    });
    return out.join("\n") + (DEPS && rep.dependencies && rep.dependencies.length ? DEPS.markdown(rep.dependencies, lang) : "")
      + (CERTS && rep.certificates && rep.certificates.length ? CERTS.markdown(rep.certificates, lang) : "");
  }

  /** unread_code() of pqc/scanner.py: source files in languages the rules do not cover, {language: number of files}. */
  function unreadCode(rels, includeTests) {
    const n = {};
    for (const rel of rels) {
      if (outside(rel) || E.whyLeftOut(rel, includeTests)) continue;
      const m = /[^.].*(\.[^.]+)$/.exec(rel.split("/").pop().toLowerCase()), lang = m && R.unread[m[1]];
      if (lang) n[lang] = (n[lang] || 0) + 1;
    }
    return Object.fromEntries(Object.entries(n).sort((a, b) => b[1] - a[1] || cmp(a[0], b[0])));
  }
  const leftText = (l, lang) => Object.entries(l).map(([k, v]) => T("md_left_" + k, lang, { n: v })).join(", ");
  const unreadText = (u) => Object.entries(u).map(([k, v]) => `${k} (${v})`).join(", ");

  /** read_text() of pqc/scanner.py: UTF-8, or UTF-16 when the file starts with the mark of that encoding. */
  function decode(buffer) {
    const [a, b] = new Uint8Array(buffer, 0, Math.min(2, buffer.byteLength));
    return new TextDecoder(a === 0xff && b === 0xfe ? "utf-16le" : a === 0xfe && b === 0xff ? "utf-16be" : "utf-8").decode(buffer);
  }

  const manifest = (rel) => !!DEPS && DEPS.wanted(rel);
  const certificate = (rel) => !!CERTS && CERTS.wanted(rel);

  return { supported: E.supported, split, keep, enter, manifest, certificate, unreadCode, unreadText, leftOut, decode, read, judge, words, report, markdown, MAX_BYTES, MAX_MANIFEST_BYTES };
});
