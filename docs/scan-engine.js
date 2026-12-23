/* scan-engine.js — the pqc scanner's line-by-line pass, in the browser. A port of regex_hits(), dedupe(),
 * strip_comment(), the mask_…() filters and file_kind() from pqc/scanner.py, with the rules and
 * filters generated from the Python code (scan-rules.js, tools/export_rules.py). tests/test_scan_js.py runs it on
 * every corpus file and requires the same findings as Python. Python files: the command-line tool reads their syntax
 * tree; here they go through the same line-by-line pass as other languages. Nothing leaves the page. */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory(root.PQC_RULES);
  else root.PQCScan = factory(root.PQC_RULES);
})(typeof self !== "undefined" ? self : this, function (R) {
  "use strict";
  // The rules need regex look-behind and match indices (Chrome 90, Firefox 88, Safari 16.4 or later). On an older
  // browser nothing is compiled and the page says so, instead of a SyntaxError that would leave the demo silent.
  try { new RegExp("(?<=a)(?<!b)c"); new RegExp("a", "d"); }
  catch (e) {
    return { supported: false, scanText: () => [], score: () => ({ score: 0, grade: "–" }), blankDocstrings: (t) => t,
             fileKind: () => "", readable: () => false, whyLeftOut: () => null };
  }
  const RE = {};
  for (const [k, v] of Object.entries(R.re)) RE[k] = v;
  const IMPORT_LINE = new RegExp(RE.IMPORT_LINE), PROSE_WORD = new RegExp(RE.PROSE_WORD, "g");
  const STRING_LIT = new RegExp(RE.STRING_LIT, "g"), DECL_NAME = new RegExp(RE.DECL_NAME, "d");
  const SUPPRESS = new RegExp(RE.SUPPRESS), DOCKER_FROM = new RegExp(RE.DOCKER_FROM), DOCKER_STAGE = new RegExp(RE.DOCKER_STAGE, "g");
  const ROUTE = new RegExp(`^(?:${RE.ROUTE})$`), KEY_FILE = new RegExp(RE.KEY_FILE);
  const URL = new RegExp(RE.URL, "g"), LOCATION = new RegExp(RE.LOCATION, "d");
  const INTERP = new RegExp(RE.INTERP, "g");
  const IMPORT_OPEN = new RegExp(RE.IMPORT_OPEN), DEP_ENTRY = new RegExp(RE.DEP_ENTRY), LINT = new RegExp(RE.LINT), BLOB = new RegExp(RE.BLOB, "g");
  const SRC_FILE = new RegExp(RE.SRC_FILE, "g"), ROUTE_ENTRY = new RegExp(RE.ROUTE_ENTRY), PLAIN_VALUE = new RegExp(RE.PLAIN_VALUE);
  const SENTENCE = new RegExp(`^(?:${RE.SENTENCE})$`), COMMAND = new RegExp(RE.COMMAND);
  const TEST_DIR = new RegExp(`^(?:${RE.TEST_DIR})$`), TEST_FILE = new RegExp(RE.TEST_FILE), TRANSLATION = new RegExp(RE.TRANSLATION), QT_TS = new RegExp("^" + RE.QT_TS);
  const VENDOR_DIR = new RegExp(`^(?:${RE.VENDOR_DIR})$`), NOT_TEXT = new RegExp(RE.NOT_TEXT);
  const TEMPLATE_LIT = new RegExp(RE.TEMPLATE_LIT, "g"), CODE_TEXT = new RegExp(RE.CODE_TEXT), MESSAGE = new RegExp(RE.MESSAGE);
  const GO_RECEIVER = new RegExp(RE.GO_RECEIVER), GIT_LINE = new RegExp(RE.GIT_LINE), GIT_ID = new RegExp(RE.GIT_ID, "g"), XML_ALG = new RegExp(RE.XML_ALG, "g");
  const BRACE_IMPORT = new Set(R.braceImportExt), PLAIN_EXT = new Set(R.plainExt), TEMPLATE_EXT = new Set(R.templateExt);
  const RULES = R.rules.map((r) => ({ ...r, rx: new RegExp(r.re) }));
  // matching() and may_match() of pqc/rules.py: a rule is tried only on a line that contains one of its literal parts
  const hasOne = (low, needles) => { for (const n of needles) if (low.includes(n)) return true; return false; };
  const mayMatch = (code) => { const low = code.toLowerCase(); return RULES.some((r) => hasOne(low, r.needles)); };
  const HASH = new Set(R.hashComment), SLASH = new Set(R.slashComment), EXT = new Set(R.extensions);

  function fileKind(name) {
    name = name.split(/[\\/]/).pop().toLowerCase();
    if (/^\.env(?:\.[\w.-]+)?$/.test(name)) return ".env";
    if ((name === "dockerfile" || name === "containerfile" || /^(?:(?:docker|container)file\.[\w.-]+|[\w.-]+\.(?:dockerfile|containerfile))$/.test(name))
        && !/\.(?:md|txt|rst|adoc|html|orig|bak|dockerignore)$/.test(name)) return ".dockerfile";
    if (R.knownNames[name]) return R.knownNames[name];
    const i = name.lastIndexOf("."), ext = i > 0 ? name.slice(i) : "";
    return R.aliases[ext] || ext;
  }

  function stripComment(line, ext, inBlock) {
    if (!inBlock && !line.includes("/") && !line.includes("#")) return [line, false];        // no comment can start here
    let out = "", i = 0, quote = null;
    while (i < line.length) {
      const c = line[i], nxt = line.slice(i + 1, i + 2);
      if (inBlock) { if (c === "*" && nxt === "/") { inBlock = false; i += 2; continue; } i++; continue; }
      if (quote) {
        out += c;
        if (c === "\\") { out += nxt; i += 2; continue; }
        if (c === quote) quote = null;
      } else if (c === '"' || c === "'" || c === "`") { quote = c; out += c; }
      else if (SLASH.has(ext) && c === "/" && nxt === "/") break;
      else if (SLASH.has(ext) && c === "/" && nxt === "*") { inBlock = true; i += 2; continue; }
      else if (HASH.has(ext) && c === "#") break;
      else out += c;
      i++;
    }
    return [out, inBlock];
  }

  const routeLike = (t) => ROUTE.test(t) && !KEY_FILE.test(t);
  /** is_prose(): three plain words (two in a message, given what comes before the string on the line), and no code. */
  function isProse(text, before = "") {
    const n = (text.match(PROSE_WORD) || []).length;
    return n >= 2 && (n >= 3 || MESSAGE.test(before)) && !CODE_TEXT.test(text);
  }
  function maskProse(code, ext) {
    const e = ROUTE_ENTRY.exec(code);
    if (e && routeLike(e[2])) return "";
    return code.replace(SRC_FILE, '""').replace(TEMPLATE_EXT.has(ext) ? TEMPLATE_LIT : STRING_LIT, (m, at, all) => (
      isProse(m, all.slice(0, at)) || routeLike(m.slice(1, -1)) ? '"' + (m.match(INTERP) || []).join(" ") + '"' : m));      // interpolated code stays, as in mask_prose()
  }
  const textLine = (code) => (code.match(PROSE_WORD) || []).length >= 5 && !NOT_TEXT.test(code);
  function plainProse(code) {
    const value = PLAIN_VALUE.exec(code)[1];
    return SENTENCE.test(value) && isProse(value) && !COMMAND.test(value);
  }
  const depth = (code) => code.split("{").length - code.split("}").length;
  const maskGit = (code) => (GIT_LINE.test(code) ? code.replace(GIT_ID, "_") : code);
  function maskDecl(code) {
    code = code.replace(GO_RECEIVER, "$1");
    const m = DECL_NAME.exec(code);
    if (!m) return code;
    const g = m.findIndex((x, i) => i > 0 && x);
    const [a, b] = m.indices[g];
    return code.slice(0, a) + "_".repeat(b - a) + code.slice(b);
  }
  // mask_url(): an address (quoted or not) and the path of an nginx / Apache `location` are not uses
  function maskUrl(code) {
    code = code.replace(XML_ALG, "").replace(URL, (m) => {        // interpolations inside a URL are code (_blank_url in scanner.py)
      let out = "", last = 0;
      for (const i of m.matchAll(INTERP)) { out += "_".repeat(i.index - last) + i[0]; last = i.index + i[0].length; }
      return out + "_".repeat(m.length - last);
    });
    const m = LOCATION.exec(code);
    if (!m) return code;
    const [a, b] = m.indices[2];
    return code.slice(0, a) + "_".repeat(b - a) + code.slice(b);
  }
  const maskDocker = (code) => (DOCKER_FROM.test(code) ? "" : code.replace(DOCKER_STAGE, "--from=_"));
  // Python's str.splitlines(): no empty line after a final line break
  const splitLines = (t) => { const L = t.split(/\r\n|[\n\r\v\f\x1c\x1d\x1e\x85\u2028\u2029]/); if (L.length && L[L.length - 1] === "") L.pop(); return L; };

  function regexHits(lines, ext) {
    const hits = []; let inBlock = false, goImports = false, braces = 0;
    lines.forEach((raw, k) => {
      let code; [code, inBlock] = stripComment(raw, ext, inBlock);
      if (BRACE_IMPORT.has(ext)) {
        if (braces > 0) { braces += depth(code); return; }
        if (IMPORT_OPEN.test(code)) { braces = depth(code); return; }
      }
      if (ext === ".go") {
        if (/^\s*import\s*\(/.test(code)) { goImports = true; return; }
        if (goImports) { goImports = !code.includes(")"); return; }
      }
      if (ext === ".dockerfile") code = maskDocker(code);
      if (!mayMatch(code) || IMPORT_LINE.test(code) || LINT.test(code) || (ext === ".json" && DEP_ENTRY.test(code))
          || (PLAIN_EXT.has(ext) && plainProse(code)) || textLine(code)) return;
      code = maskGit(maskDecl(maskProse(maskUrl(code.replace(BLOB, "_")), ext)));
      const low = code.toLowerCase();
      RULES.forEach((r, order) => { if (hasOne(low, r.needles) && r.rx.test(code)) hits.push([r, k + 1, order]); });
    });
    return hits;
  }

  function dedupe(hits, lines) {
    const out = [], seen = new Set();
    hits.sort((a, b) => a[1] - b[1] || a[2] - b[2]).forEach(([r, n]) => {
      const key = n + "|" + r.family;
      if (seen.has(key) || SUPPRESS.test(lines[n - 1] || "")) return;
      seen.add(key); out.push({ rule: r.id, algorithm: r.algorithm, risk: r.risk, family: r.family, line: n,
                                threat: r.threat, recommendation: r.recommendation, snippet: (lines[n - 1] || "").trim().slice(0, 160) });
    });
    return out;
  }

  /** Findings for one file's text; `name` picks the comment syntax (e.g. "app.js", "Dockerfile", "sshd_config"). */
  function scanText(text, name) {
    const ext = fileKind(name), lines = splitLines(text);
    if (ext === ".ts" && QT_TS.test(text)) return [];           // a Qt translation file, in XML: not TypeScript
    return dedupe(regexHits(lines, ext), lines);
  }

  // readiness_score() and grade() of pqc/scanner.py; Python's round() goes to the even neighbour on .5
  const pyRound = (x) => { const f = Math.floor(x), d = x - f; return d > 0.5 || (d === 0.5 && f % 2) ? f + 1 : f; };
  function score(findings) {
    const per = new Map();
    findings.forEach((f) => { const k = f.rule + "|" + f.risk; per.set(k, (per.get(k) || 0) + 1); });
    let pen = 0;
    per.forEach((n, k) => { pen += R.weight[k.split("|")[1]] * (1 + Math.min(1, Math.log2(n) / 6)); });
    const s = Math.max(0, pyRound(100 - pen));
    return { score: s, grade: s >= 90 ? "A" : s >= 75 ? "B" : s >= 60 ? "C" : s >= 40 ? "D" : s >= 20 ? "E" : "F" };
  }

  /* Python snippets: docstrings are text, not code (the command-line tool skips them through the syntax tree).
     Lines inside triple-quoted blocks that start a line are blanked; line numbers are kept. */
  function blankDocstrings(text) {
    let inDoc = false;
    return splitLines(text).map((raw) => {
      const n = (raw.match(/"""|'''/g) || []).length, opens = /^\s*("""|''')/.test(raw);
      if (inDoc || (n >= 1 && opens)) { if (n % 2 === 1) inDoc = !inDoc; return ""; }
      return raw;
    }).join("\n");
  }

  /** is_test(): test code, from its path in the project. */
  function isTest(rel) {
    const dirs = rel.split("/"), name = dirs.pop();
    return dirs.some((d) => TEST_DIR.test(d)) || TEST_FILE.test(name) || (dirs.includes("spec") && name.endsWith(".rb"));
  }

  /** why_left_out(): "vendored", "tests", "translations", or null for a file to read. */
  function whyLeftOut(rel, includeTests) {
    if (rel.split("/").slice(0, -1).some((d) => VENDOR_DIR.test(d))) return "vendored";
    if (!includeTests && isTest(rel)) return "tests";
    return TRANSLATION.test(rel) ? "translations" : null;
  }

  return { supported: true, scanText, score, blankDocstrings, fileKind, readable: (name) => EXT.has(fileKind(name)), whyLeftOut };
});
