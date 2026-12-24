/* scan-engine.js — the pqc scanner's line-by-line pass, in the browser. A port of code_lines(), settle(),
 * strip_comment(), the mask_…() filters and file_kind() from pqc/scanner.py and of code_of() from pqc/markup.py, with the rules and
 * filters generated from the Python code (scan-rules.js, tools/export_rules.py) and the project's own words to ignore
 * (scan-ignore.js, loaded first). tests/test_scan_js.py runs it on
 * every corpus file and requires the same findings as Python. Python files: the command-line tool reads their syntax
 * tree; here they go through the same line-by-line pass as other languages. Nothing leaves the page. */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory(root.PQC_RULES, root.PQCIgnore);
  else root.PQCScan = factory(root.PQC_RULES, root.PQCIgnore);
})(typeof self !== "undefined" ? self : this, function (R, IGN) {
  "use strict";
  // The rules need regex look-behind and match indices (Chrome 90, Firefox 88, Safari 16.4 or later). On an older
  // browser nothing is compiled and the page says so, instead of a SyntaxError that would leave the demo silent.
  try { new RegExp("(?<=a)(?<!b)c"); new RegExp("a", "d"); }
  catch (e) {
    return { supported: false, scanText: () => [], score: () => ({ score: 0, grade: "–" }), blankDocstrings: (t) => t,
             fileKind: () => "", readable: () => false, whyLeftOut: () => null, readText: () => [], settle: () => ({ kept: [], ignored: [] }), wordFor: () => null };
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
  const TEST_DIR = new RegExp(`^(?:${RE.TEST_DIR})$`), TEST_FILE = new RegExp(RE.TEST_FILE), TRANSLATION = new RegExp(RE.TRANSLATION), QT_TS = new RegExp("^" + RE.QT_TS), INVENTORY = new RegExp("^" + RE.INVENTORY);
  const VENDOR_DIR = new RegExp(`^(?:${RE.VENDOR_DIR})$`), NOT_TEXT = new RegExp(RE.NOT_TEXT);
  const TEMPLATE_LIT = new RegExp(RE.TEMPLATE_LIT, "g"), CODE_TEXT = new RegExp(RE.CODE_TEXT), MESSAGE = new RegExp(RE.MESSAGE);
  const GO_RECEIVER = new RegExp(RE.GO_RECEIVER), GIT_LINE = new RegExp(RE.GIT_LINE), GIT_ID = new RegExp(RE.GIT_ID, "g"), XML_ALG = new RegExp(RE.XML_ALG, "g");
  const IMPORT_START = new RegExp(RE.IMPORT_START), PROTOTYPE = new RegExp(RE.PROTOTYPE, "d"), MEMBER = new RegExp(RE.MEMBER, "d"), HEADER = new RegExp(RE.HEADER, "d"), TF_NAME = new RegExp(RE.TF_NAME), INITIALS = new RegExp(RE.INITIALS, "g");
  const LABEL = new RegExp(RE.LABEL), CHOICE = new RegExp(RE.CHOICE), VALUE = new RegExp("^" + RE.VALUE), USAGE = new RegExp(RE.USAGE, "g"), TEXT_AT = new RegExp(RE.TEMPLATE_LIT, "y"), SHORT = new RegExp(RE.SHORT, "g"), TOOL = new RegExp(RE.TOOL);
  const TRANSLATED = new RegExp(RE.TRANSLATED), SCREEN = new RegExp(RE.SCREEN), PS_DECL = new RegExp(RE.PS_DECL, "d");
  const THROWN = new RegExp(RE.THROWN), ORDINARY = new RegExp(RE.ORDINARY), INNER_LABEL = new RegExp(RE.INNER_LABEL, "g"), TEXT_NAME = new RegExp(RE.TEXT_NAME, "g"), EC_NAME = new RegExp(RE.EC_NAME), CURVES = new RegExp(RE.CURVES), COUNTRY = new RegExp(RE.COUNTRY), CURVES_HERE = "␟";
  const NUMBERED = new RegExp(RE.NUMBERED, "g"), OTHER_FISH = new RegExp(RE.OTHER_FISH), RELEASE = new RegExp(RE.RELEASE, "g"), RULED_OUT = new RegExp(RE.RULED_OUT, "g"), LISTED = new RegExp(RE.LISTED, "g");
  const FISH_NAME = new RegExp(RE.FISH_NAME), CIPHERS = new RegExp(RE.CIPHERS), CIPHERS_HERE = "␞";
  const MK = R.markup.re, VUE = new RegExp(MK.VUE, "gd"), SVELTE = new RegExp(MK.SVELTE, "gd"), ATTR = new RegExp(MK.ATTR, "gd"), EXPRESSION = new RegExp(MK.EXPRESSION, "g"), QUOTED = new RegExp(MK.QUOTED, "g"), INSERTED = new RegExp(MK.INSERTED, "g");
  const [BOUND, SHOWN, FOR_THE_PAGE, LABEL_IS_VALUE] = [`^(?:${MK.BOUND})`, `^(?:${MK.SHOWN})$`, `^(?:${MK.FOR_THE_PAGE})$`, `^(?:${MK.LABEL_IS_VALUE})$`].map((x) => new RegExp(x));
  const BRACE_IMPORT = new Set(R.braceImportExt), C_LIKE = new Set(R.cLike), PLAIN_EXT = new Set(R.plainExt), TEMPLATE_EXT = new Set(R.templateExt);
  const RULES = R.rules.map((r) => ({ ...r, rx: new RegExp(r.re) }));
  // matching(), needles_in() and may_match() of pqc/rules.py: a rule is tried only on a line that contains one of its literal
  // parts, and a line is searched only for the parts its file holds
  const least = (words) => [...new Set(words)].filter((w, _, all) => !all.some((o) => o !== w && w.includes(o)));
  const EVERY = least(RULES.flatMap((r) => r.needles)), FISH = R.rules.find((r) => r.id === "BLOWFISH").needles;
  RULES.forEach((r) => { r.least = least(r.needles); });
  const hasOne = (low, needles) => { for (const n of needles) if (low.includes(n)) return true; return false; };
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

  /** code_of() of pqc/markup.py: a Vue or Svelte component, everything but its code turned into spaces (same lines). */
  function codeOf(text, kind) {
    let out = "", at = 0;
    const blank = (t) => t.replace(/[^\n]/g, " "), blankWords = (t) => {             // the code a template holds stays: `${fingerprint('md5')} (MD5)`
      let s = "", i = 0;
      if (t[0] === "`") for (const x of t.matchAll(INSERTED)) { s += blank(t.slice(i, x.index)) + x[0]; i = x.index + x[0].length; }
      return s + blank(t.slice(i));
    }, skip = (to) => { out += blank(text.slice(at, to)); at = to; };
    const keep = (from, to, shown) => { skip(from); const part = text.slice(from, to); out += shown ? part.replace(QUOTED, blankWords) : part; at = to; };
    for (const m of text.matchAll(kind === ".vue" ? VUE : SVELTE)) {
      if (m[1] === "script") keep(...m.indices[2]);
      else if (m[5] !== undefined) keep(...m.indices[5]);                            // {{ … }}, or { … } in Svelte
      else if (m[4] !== undefined) {                                                 // a tag
        const from = m.indices[4][0];
        for (const a of m[4].matchAll(ATTR)) {
          const name = a[1], k = [2, 3, 4, 5].find((i) => a[i] !== undefined);
          if (k === undefined) continue;
          const shown = !!name && SHOWN.test(name) && !(name.endsWith("label") && LABEL_IS_VALUE.test(m[3]));
          const [x, y] = a.indices[k].map((i) => i + from), start = name && a.indices[1][0] + from;
          if (k > 3 || (kind === ".vue" && BOUND.test(name))) {
            if (name && !shown) keep(start, x - 1);
            keep(x, y, shown);
          } else if (kind === ".svelte" && a[k].includes("{")) {
            for (const e of a[k].matchAll(EXPRESSION)) keep(x + e.index + 1, x + e.index + e[0].length - 1, shown);
          } else if (!shown && !FOR_THE_PAGE.test(name)) keep(start, y + 1);
        }
      }
    }
    skip(text.length);
    return out;
  }

  function stripPowershell(line, inBlock) {
    let out = "", i = 0, quote = null;
    while (i < line.length) {
      const c = line[i], nxt = line.slice(i + 1, i + 2);
      if (inBlock) { inBlock = !(c === "#" && nxt === ">"); i += inBlock ? 1 : 2; }
      else if (c === "`" && quote !== "'") { out += nxt === '"' || nxt === "'" ? "\\" + nxt : " "; i += 2; }
      else if (quote) { if (c === quote) quote = null; out += c === "\\" ? "/" : c; i++; }
      else if (c === "<" && nxt === "#") { inBlock = true; i += 2; }
      else if (c === "#" && (!i || " \t;(){}|,".includes(line[i - 1]))) break;
      else { if (c === '"' || c === "'") quote = c; out += c === "\\" ? "/" : c; i++; }
    }
    return [out, inBlock];
  }

  function stripComment(line, ext, inBlock) {
    if (ext === ".ps1") return stripPowershell(line, inBlock);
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
  /** is_prose(): three plain words (two in a message, any text with a space in an error, given what comes before the string on the line), and no code. */
  function isProse(text, before = "") {
    const n = (text.match(PROSE_WORD) || []).length;
    if (n < 2 && !(text.includes(" ") && ORDINARY.test(text) && THROWN.test(before))) return false;
    return (n !== 2 || MESSAGE.test(before)) && !CODE_TEXT.test(text) && !(n < 5 && text.includes(" -") && TOOL.test(text));
  }
  /** mask_label(): the text of a label or of a description; `after` is the next line of the file. */
  function maskLabel(code, ext, after) {
    const m = LABEL.exec(code) || ((ext === ".js" || ext === ".ts") && VALUE.test(after) ? CHOICE.exec(code) : null);
    if (!m) return code.replace(INNER_LABEL, '$1""');
    TEXT_AT.lastIndex = m[0].length;
    const text = TEXT_AT.exec(code);
    if (!text && !PLAIN_EXT.has(ext)) return code;                        // a variable, a call: code
    const end = text ? TEXT_AT.lastIndex : code.length;
    return m[1] + '"' + (code.slice(m[0].length, end).match(INTERP) || []).join(" ") + '"' + code.slice(end);
  }
  function maskProse(code, ext) {
    const e = ROUTE_ENTRY.exec(code);
    if (e && routeLike(e[2])) return "";
    return code.replace(SRC_FILE, '""').replace(TEMPLATE_EXT.has(ext) ? TEMPLATE_LIT : STRING_LIT, (m, at, all) => {
      const before = all.slice(Math.max(0, at - R.before), at);
      if (isProse(m, before) || routeLike(m.slice(1, -1)) || TRANSLATED.test(before) || (ext === ".ps1" && SCREEN.test(before))) return '"' + (m.match(INTERP) || []).join(" ") + '"';     // interpolated code stays, as in mask_prose()
      return m.includes("[-") ? m.replace(USAGE, "") : m;
    });
  }
  const textLine = (code) => (code.match(PROSE_WORD) || []).length >= 5 && !NOT_TEXT.test(code);
  function plainProse(code) {
    const value = PLAIN_VALUE.exec(code)[1];
    return SENTENCE.test(value) && isProse(value) && !COMMAND.test(value);
  }
  const depth = (code) => code.split("{").length - code.split("}").length;
  const maskGit = (code) => (GIT_LINE.test(code) ? code.replace(GIT_ID, "_") : code);
  function maskDecl(code, ext, after) {
    code = code.replace(GO_RECEIVER, "$1");
    const m = (ext === ".ps1" ? PS_DECL : DECL_NAME).exec(code)
      || (C_LIKE.has(ext) ? PROTOTYPE.exec(code) || MEMBER.exec(code) || (after.trimStart().startsWith("{") ? HEADER.exec(code) : null) : null);
    if (!m) return ext === ".tf" || ext === ".hcl" ? code.replace(TF_NAME, '$1"_"') : code;
    const [a, b] = m.indices[m.findIndex((x, i) => i > 0 && x)];
    return code.slice(0, a) + "_".repeat(b - a) + code.slice(b);
  }
  /** initials(): the names of a file that are only the initials of a type (DisplayServerAndroid *dsa). */
  function initials(text) {
    const out = [];
    for (const m of text.matchAll(INITIALS)) {
      const [kind, name] = m[2] ? [m[1], m[2]] : [m[4], m[3]];
      if (!out.includes(name) && kind.replace(/[^A-Z]/g, "").toLowerCase() === name) out.push(name);
    }
    return out;
  }
  /** allowed() of pqc/rules.py: without the version numbers and what a list of ciphers rules out (HIGH:!aNULL:!MD5). */
  const allowed = (t) => t.replace(RELEASE, "_").replace(RULED_OUT, "_");
  /** without_lists(): the same lines, those of a list of forbidden algorithms emptied (BLACKLISTED_CIPHERS = listOf( and what follows). */
  const withoutLists = (text) => text.replace(LISTED, (m) => { const L = m.split("\n"); return L[0] + "\n".repeat(L.length - 1); });
  /** numbered(): rc4, arc4, md4, when the file has the third of the series. */
  const numbered = (text) => [...new Set([...text.matchAll(NUMBERED)].map((m) => m[1] + "4"))];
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

  /** The rules a piece of code sets off: matching() of pqc/rules.py. */
  const rulesOf = (code) => { const low = code.toLowerCase(); return RULES.filter((r) => hasOne(low, r.least) && r.rx.test(code)); };

  /** The lines of a file that set off a rule, before what the project ignores: [{ line, raw, code, rules }]. */
  function readLines(lines, ext) {
    let text = lines.join("\n");
    const found = [], shown = lines, low = text.toLowerCase(), needles = EVERY.filter((n) => low.includes(n));
    if (!needles.length) return found;
    if (R.markup.kinds.includes(ext)) { text = codeOf(text, ext); lines = text.split("\n"); ext = ".ts"; }      // a Vue or Svelte component: its code
    const listed = withoutLists(text);
    if (listed !== text) lines = listed.split("\n");
    const short = needles.some((n) => R.initialsOf.includes(n)) ? initials(text) : [];
    if (needles.includes("rc4") || needles.includes("md4")) short.push(...numbered(text));
    const cipher = needles.some((n) => FISH.includes(n)), fish = cipher && OTHER_FISH.test(text) ? RE.NOT_CIPHER : "";
    const quoted = cipher && !fish && FISH_NAME.test(text) && CIPHERS.test(text);
    const names = short.length ? new RegExp(`(?<![A-Za-z0-9_])(?:${short.join("|")})(?![A-Za-z0-9_])${fish && "|" + fish}`, "g") : fish ? new RegExp(fish, "g") : null;
    const curves = EC_NAME.test(text) && CURVES.test(text);
    const multi = BRACE_IMPORT.has(ext) || ext === ".go", opens = ext === ".ps1" ? "<#" : "/*"; let inBlock = false, goImports = false, braces = 0;
    lines.forEach((raw, k) => {
      // nothing to find here, and nothing that changes how the next lines are read
      if (!inBlock && !braces && !goImports && !raw.includes(opens) && !hasOne(raw.toLowerCase(), needles) && !(multi && IMPORT_START.test(raw))) return;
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
      if (!hasOne(code.toLowerCase(), needles) || IMPORT_LINE.test(code) || LINT.test(code) || (ext === ".json" && DEP_ENTRY.test(code))
          || (PLAIN_EXT.has(ext) && plainProse(code)) || textLine(code)) return;
      const after = lines[k + 1] ?? "";
      code = maskLabel(allowed(code.replace(BLOB, "_").replace(TEXT_NAME, "_")), ext, after);
      code = maskGit(maskDecl(maskProse(maskUrl(code), ext), ext, after));
      if (raw.length > R.minified) code = code.replace(SHORT, "_");
      if (names) code = code.replace(names, "_");
      if (quoted && FISH_NAME.test(code)) code += CIPHERS_HERE;
      if (curves && EC_NAME.test(code) && !COUNTRY.test(code)) code += CURVES_HERE;
      const rules = rulesOf(code);
      if (rules.length) found.push({ line: k + 1, raw: shown[k], code, rules });
    });
    return found;
  }

  /** settle() of pqc/scanner.py: one finding per line and family, apart from what the project's list (entries that apply
   *  to this file) or a `pqc: ignore` comment takes out: { kept, ignored }. */
  function settle(found, entries = []) {
    const kept = [], ignored = [];
    for (const { line, raw, code, rules } of found) {
      const marked = SUPPRESS.test(raw), here = new Map(), out = new Map();
      for (const [r, by] of marked || !entries.length ? rules.map((r) => [r, marked ? IGN.MARK : null]) : IGN.judge(code, rules, rulesOf, entries)) {
        const to = by ? out : here;
        if (!to.has(r.family)) to.set(r.family, { rule: r.id, algorithm: r.algorithm, risk: r.risk, family: r.family, line,
          threat: r.threat, recommendation: r.recommendation, snippet: raw.trim().slice(0, 160), ...(by ? { ignored_by: by } : {}) });
      }
      kept.push(...here.values());
      out.forEach((f, family) => { if (!here.has(family)) ignored.push(f); });
    }
    return { kept, ignored };
  }

  /** The lines of one file's text that set off a rule; `name` picks the comment syntax ("app.js", "Dockerfile", "sshd_config"). */
  function readText(text, name) {
    const ext = fileKind(name);
    if (text.startsWith("\ufeff")) text = text.slice(1);
    if ((ext === ".ts" && QT_TS.test(text)) || (ext === ".json" && INVENTORY.test(text))) return [];           // a Qt translation file; an earlier report
    return readLines(splitLines(text), ext);
  }
  /** Findings for one file's text. */
  const scanText = (text, name, entries) => settle(readText(text, name), entries).kept;

  /** The word that sets off a rule in a line of code: once ignored, the rule no longer applies there. null when no single
   *  word does it. Offered in the page, so that nobody has to guess what to write in pqc-ignore.txt. */
  let partRx = null;
  function wordFor(rule, code) {
    const r = RULES.find((x) => x.id === rule), m = r && r.rx.exec(code);
    if (!m) return null;
    partRx = partRx || [`${R.ignore.starts}[A-Za-z0-9]+?${R.ignore.ends}`, `(?:${R.ignore.longer})[A-Za-z0-9]*?${R.ignore.ends}`].map((x) => new RegExp(x, "g"));
    const from = m.index, to = from + m[0].length, over = (x) => x.index < to && x.index + x[0].length > from;
    const known = (w) => /[a-z]/.test(w) && r.needles.some((n) => w.includes(n) && !R.vague.includes(n));
    const parts = (rx) => [...code.matchAll(rx)].filter(over).map((x) => x[0].toLowerCase());
    const whole = m[0].trim().toLowerCase(), bare = whole.replace(/^[^a-z0-9]+|[^a-z0-9]+$/g, "");            // "p-256" without its quotes, k256 without its ::
    const tries = [...parts(partRx[0]).filter(known), whole, bare, ...parts(partRx[1])];       // dsa, then md5sum, then dsa_sign
    return tries.find((w) => /^[a-z0-9_][a-z0-9_.+-]*$/.test(w) && /[a-z]/.test(w) && !rulesOf(IGN.mask(IGN.entry(w), code)).includes(r)) || null;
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

  return { supported: true, scanText, readText, settle, wordFor, score, blankDocstrings, fileKind, readable: (name) => EXT.has(fileKind(name)), whyLeftOut, codeOf };
});
