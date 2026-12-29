/* scan-engine.js — the pqc scanner's line-by-line pass, in the browser. A port of code_lines(), settle(),
 * strip_comment(), the mask_…() filters and file_kind() from pqc/scanner.py, of code_of() from pqc/markup.py and of script_kind() from pqc/coverage.py, with the rules and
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
             fileKind: () => "", scriptKind: () => "", reads: () => false, readable: () => false, whyLeftOut: () => null, readText: () => [], settle: () => ({ kept: [], ignored: [] }), wordFor: () => null };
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
  const GO_RECEIVER = new RegExp(RE.GO_RECEIVER), GIT_LINE = new RegExp(RE.GIT_LINE), GIT_ID = new RegExp(RE.GIT_ID, "g"), GIT_COMMAND = new RegExp(RE.GIT_COMMAND), GIT_VAR = new RegExp(RE.GIT_VAR, "g"), XML_ALG = new RegExp(RE.XML_ALG, "g");
  const IMPORT_START = new RegExp(RE.IMPORT_START), PROTOTYPE = new RegExp(RE.PROTOTYPE, "d"), MEMBER = new RegExp(RE.MEMBER, "d"), HEADER = new RegExp(RE.HEADER, "d"), TF_NAME = new RegExp(RE.TF_NAME), INITIALS = new RegExp(RE.INITIALS, "g");
  const LABEL = new RegExp(RE.LABEL), CHOICE = new RegExp(RE.CHOICE), VALUE = new RegExp("^" + RE.VALUE), USAGE = new RegExp(RE.USAGE, "g"), TEXT_AT = new RegExp(RE.TEMPLATE_LIT, "y"), SHORT = new RegExp(RE.SHORT, "g"), TOOL = new RegExp(RE.TOOL);
  const TRANSLATED = new RegExp(RE.TRANSLATED), SCREEN = new RegExp(RE.SCREEN), PS_DECL = new RegExp(RE.PS_DECL, "d");
  const THROWN = new RegExp(RE.THROWN), ORDINARY = new RegExp(RE.ORDINARY), INNER_LABEL = new RegExp(RE.INNER_LABEL, "g"), PROP_LABEL = new RegExp(RE.PROP_LABEL, "g"), TEXT_NAME = new RegExp(RE.TEXT_NAME, "g"), COUNTRY = new RegExp(RE.COUNTRY), SYMMETRIC_BOX = new RegExp(RE.SYMMETRIC_BOX);
  const SUBJECTS = R.subjects.map((s) => ({ ...s, name: new RegExp(s.name), about: new RegExp(s.about), unless: s.unless ? new RegExp(s.unless) : null }));
  const NUMBERED = new RegExp(RE.NUMBERED, "g"), OTHER_FISH = new RegExp(RE.OTHER_FISH), RELEASE = new RegExp(RE.RELEASE, "g"), RULED_OUT = new RegExp(RE.RULED_OUT, "g"), LISTED = new RegExp(RE.LISTED, "g"), HASH_NAME = new RegExp(RE.HASH_NAME, "y"), BEFORE = R.functionsBefore.map((x) => new RegExp(x)), AFTER = R.functionsAfter.map((x) => new RegExp(x, "y")), OBJECT_ID = new RegExp(RE.OBJECT_ID);
  const FISH_NAME = new RegExp(RE.FISH_NAME, "g"), CIPHERS = new RegExp(RE.CIPHERS), CIPHERS_HERE = "␞";
  const MK = R.markup.re, VUE = new RegExp(MK.VUE, "gd"), SVELTE = new RegExp(MK.SVELTE, "gd"), ATTR = new RegExp(MK.ATTR, "gd"), EXPRESSION = new RegExp(MK.EXPRESSION, "g"), QUOTED = new RegExp(MK.QUOTED, "g"), INSERTED = new RegExp(MK.INSERTED, "g");
  const start = (k) => new RegExp(`^(?:${MK[k]})`), full = (k) => new RegExp(`^(?:${MK[k]})$`);
  const BOUND = start("BOUND"), SHOWN = full("SHOWN"), FOR_THE_PAGE = full("FOR_THE_PAGE"), LABEL_IS_VALUE = full("LABEL_IS_VALUE");
  // HTML pages
  const PAGE = new RegExp(MK.PAGE, "gd"), PAGE_ATTR = new RegExp(MK.PAGE_ATTR, "gd"), PAGE_TEXT = new RegExp(MK.PAGE_TEXT, "g"), DECORATION = new RegExp(MK.DECORATION, "g");
  const SCRIPT_TYPE = new RegExp(MK.SCRIPT_TYPE), IS_SCRIPT = full("IS_SCRIPT"), IS_TEMPLATE = new RegExp(MK.IS_TEMPLATE), STATEMENT = full("STATEMENT"), ARGUMENT = new RegExp(MK.ARGUMENT, "g"), BUTTON = new RegExp(MK.BUTTON), SHOWS_VALUE = full("SHOWS_VALUE");
  const PAGE_BOUND = start("PAGE_BOUND"), PAGE_SHOWN = full("PAGE_SHOWN"), PAGE_LINK = full("PAGE_LINK"), FOR_THIS_PAGE = full("FOR_THIS_PAGE"), PAGE_DATA = full("PAGE_DATA"), TEXT_VALUE = start("TEXT_VALUE"), DATA = new RegExp(MK.DATA), DRAWING = full("DRAWING");
  const THYMELEAF = start("THYMELEAF"), NOT_COMPUTED = new RegExp(MK.NOT_COMPUTED, "g"), COMPUTED = new RegExp(MK.COMPUTED, "g"), SLASH = new RegExp(MK.SLASH, "g");
  const SELECTOR = new RegExp(`^(?:${RE.SELECTOR})$`), REQUEST = new RegExp(RE.REQUEST), EASY_RSA = new RegExp(RE.EASY_RSA, "g"), DEBHELPER = new RegExp(RE.DEBHELPER, "g"), REGISTERS = new RegExp(RE.REGISTERS, "g");
  const ON_PAGE = new RegExp(RE.ON_PAGE), TAG = new RegExp(RE.TAG, "g"), MARKUP_TEXT = new RegExp(RE.MARKUP_TEXT, "g"), REGEX_LIT = new RegExp(RE.REGEX_LIT, "y"), REGEX_AFTER = new RegExp(RE.REGEX_AFTER);
  // Dart, Scala and Groovy
  const TEST_SOURCES = new RegExp(RE.TEST_SOURCES), GO_IMPORT = new RegExp(RE.GO_IMPORT), DART_IMPORT = new RegExp(RE.DART_IMPORT), TYPED = new RegExp(RE.TYPED, "d"), CONSTRUCTOR = new RegExp(RE.CONSTRUCTOR, "d"), FIRST_PARAM = new RegExp(`^(?:${RE.FIRST_PARAM})`);
  const OPENS = new RegExp(RE.OPENS, "d"), EMPTY = new RegExp(RE.EMPTY, "d"), GOES_ON = new RegExp(RE.GOES_ON), GROOVY_VAR = new RegExp(RE.GROOVY_VAR), SHOWN_TEXT = new RegExp(RE.SHOWN_TEXT), TRANSLATES = new RegExp(`^(?:${RE.TRANSLATES})`), HELP = new RegExp(`^(?:${RE.HELP})`);
  const PACKAGING = new RegExp(RE.PACKAGING, "g"), SOUTH_AFRICA = new RegExp(RE.SOUTH_AFRICA, "g"), TYPED_EXT = new Set(R.typedExt), TEXT_EXT = new Set(R.textExt), REGEX_EXT = new Set(R.regexExt);
  const LIBRARY = new RegExp(RE.LIBRARY, "g"), BUILD_EXT = new Set(R.buildExt), KEY_TITLE = new RegExp(RE.KEY_TITLE, "g"), HASHED = new RegExp(RE.HASHED), DEP_YAML = new RegExp(RE.DEP_YAML);
  const BRACE_IMPORT = new Set(R.braceImportExt), C_LIKE = new Set(R.cLike), PLAIN_EXT = new Set(R.plainExt), TEMPLATE_EXT = new Set(R.templateExt);
  const RULES = R.rules.map((r) => ({ ...r, rx: new RegExp(r.re) }));
  // matching(), needles_in() and may_match() of pqc/rules.py: a rule is tried only on a line that contains one of its literal
  // parts, and a line is searched only for the parts its file holds
  const least = (words) => [...new Set(words)].filter((w, _, all) => !all.some((o) => o !== w && w.includes(o)));
  const EVERY = least(RULES.flatMap((r) => r.needles)), FISH = R.rules.find((r) => r.id === "BLOWFISH").needles;
  RULES.forEach((r) => { r.least = least(r.needles); });
  const hasOne = (low, needles) => { for (const n of needles) if (low.includes(n)) return true; return false; };
  const HASH = new Set(R.hashComment), SLASHES = new Set(R.slashComment), EXT = new Set(R.extensions);

  function fileKind(name) {
    name = name.split(/[\\/]/).pop().toLowerCase();
    if (/^\.env(?:\.[\w.-]+)?$/.test(name)) return ".env";
    if ((name === "dockerfile" || name === "containerfile" || /^(?:(?:docker|container)file\.[\w.-]+|[\w.-]+\.(?:dockerfile|containerfile))$/.test(name))
        && !/\.(?:md|txt|rst|adoc|html|orig|bak|dockerignore)$/.test(name)) return ".dockerfile";
    if (/^(?:jenkinsfile[._-][\w.-]+|[\w.-]+[._-]jenkinsfile)$/.test(name) && !/\.(?:md|txt|rst|adoc|html|orig|bak|ya?ml|json)$/.test(name)) return ".groovy";
    if (/\.d\.[cm]?ts$/.test(name)) return ".d.ts";          // TypeScript's declarations describe code that is elsewhere: not read
    if (R.knownNames[name]) return R.knownNames[name];
    const i = name.lastIndexOf("."), ext = i > 0 ? name.slice(i) : "";
    return R.aliases[ext] || ext;
  }

  // script_kind() of pqc/coverage.py: what a file without an extension holds, from its first line; "" if it is not a script
  const HANDS_OVER = new RegExp(R.coverage.handsOver), RUNS = new Map(Object.entries(R.coverage.runs));
  const runs = (word) => RUNS.get(word.slice(word.lastIndexOf("/") + 1).toLowerCase().replace(/[0-9.]+$/, "")) || "";
  function scriptKind(text) {
    const lines = splitLines(text.slice(0, R.coverage.head)).slice(0, 10);
    if (!lines.length || !lines[0].startsWith("#!")) return "";
    const kind = lines[0].slice(2).split(/\s+/).map(runs).find(Boolean) || "";           // env -S and with-contenv come before the program, options after it
    return (kind === ".sh" && lines.slice(1).map((l) => HANDS_OVER.exec(l)).map((m) => (m ? runs(m[1]) : "")).find(Boolean)) || kind;
  }

  const blank = (t) => t.replace(/[^\n]/g, " ");
  const blankWords = (t) => {                                                       // the code a template holds stays: `${fingerprint('md5')} (MD5)`
    let s = "", i = 0;
    if (t[0] === "`") for (const x of t.matchAll(INSERTED)) { s += blank(t.slice(i, x.index)) + x[0]; i = x.index + x[0].length; }
    return s + blank(t.slice(i));
  };

  /** page_code() of pqc/markup.py: an HTML page, everything but its code turned into spaces (same lines). */
  function pageCode(text) {
    let out = "", at = 0;
    const put = (from, to, part) => { if (from >= at) { out += blank(text.slice(at, from)) + part; at = to; } };       // {{ … }} in the text of an <option> has been read with it
    const expression = (from, to, shown, also) => {
      let part = text.slice(from, to).replace(PAGE_TEXT, blank);
      if (also) part = part.replace(also, blank);
      put(from, to, shown ? part.replace(QUOTED, blankWords) : part);
    };
    const inside = (from, to, shown) => {
      for (const m of text.slice(from, to).matchAll(PAGE)) read(m, (k) => m.indices[k].map((i) => i + from), shown);
    };
    function read(m, span, shown) {
      const [, type, script, , template, tag, , inserted, word] = m;
      if (script !== undefined) {
        const kind = SCRIPT_TYPE.exec(type);
        if (!kind || IS_SCRIPT.test(kind[1])) put(...span(2), script);
        else if (IS_TEMPLATE.test(kind[1])) inside(...span(2));
      } else if (tag !== undefined) attributes(tag.toLowerCase(), ...span(6));
      else if (word && word !== "url" && !STATEMENT.test(word)) {
        const from = span(9)[0];
        for (const x of m[9].replace(QUOTED, blankWords).matchAll(ARGUMENT)) expression(from + x.index, from + x.index + x[0].length);
      // not {{> part of a page }}, nor <%@ a directive %>, <%: a translation %>, <%+ a file %>
      } else if (!((inserted && inserted.replace(/^[{\-~ ]+/, "").startsWith(">")) || (template && "@:+".includes(template[0])))) {
        for (const k of [3, 4, 7, 9, 10, 11]) if (m[k] !== undefined) expression(...span(k), shown || word === "url");
      }
    }
    function attributes(tag, from, to) {
      const part = text.slice(from, to), shows = SHOWS_VALUE.test(tag) || (tag === "input" && BUTTON.test(part)), drawing = DRAWING.test(tag);
      let valued = false;
      for (const a of part.matchAll(PAGE_ATTR)) {
        const span = (k) => a.indices[k].map((i) => i + from);
        if (a[1] !== undefined) { inside(...span(1)); continue; }
        const k = [3, 4, 5].find((i) => a[i] !== undefined);
        if (k === undefined) continue;
        const name = a[2].toLowerCase(), bare = name.replace(DECORATION, ""), call = a[k].slice(0, 11).toLowerCase() === "javascript:";      // href="javascript:sign('ES256')"
        const bound = call || PAGE_BOUND.test(name), link = !call && PAGE_LINK.test(bare), hook = !call && FOR_THIS_PAGE.test(bare);
        valued = valued || bare === "value" || bare === "ngvalue";
        const shown = PAGE_SHOWN.test(bare) || (shows && bare === "value");
        const [x, y] = span(k), at0 = span(2)[0], thymeleaf = THYMELEAF.test(name);
        if (thymeleaf && link) {                                                    // th:href="@{/keys/{id}(id=${key.id})}"
          for (const e of a[k].matchAll(COMPUTED)) expression(x + e.index, x + e.index + e[0].length, true);
        } else if (bound) {
          if (hook && !link && bare !== "class" && bare !== "style") continue;
          if (!shown && !link) put(at0, x - (k < 5), text.slice(at0, x - (k < 5)));  // the name and its "="
          expression(x, y, shown || link, thymeleaf && NOT_COMPUTED);
        } else if (shown || link || drawing || (hook && !PAGE_DATA.test(name)) || (k === 5 && a[k].includes("//"))) inside(x, y, shown);
        else if (k < 5) expression(at0, y + 1);                                     // the quotes stay: it is a string
        else put(at0, y, a[0].replace(SLASH, " "));
      }
      if (tag === "textarea" || (tag === "option" && !valued)) {
        const t = TEXT_VALUE.exec(text.slice(to + 1))[0];
        if (tag === "option" || DATA.test(t)) put(to + 1, to + 1 + t.length, t);
      }
    }
    inside(0, text.length);
    put(text.length, text.length, "");
    return out;
  }

  /** code_of() of pqc/markup.py: a Vue or Svelte component, everything but its code turned into spaces (same lines). */
  function codeOf(text, kind) {
    if (kind === ".html") return pageCode(text);
    let out = "", at = 0;
    const skip = (to) => { out += blank(text.slice(at, to)); at = to; };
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
          } else if (!shown && !FOR_THE_PAGE.test(name)) keep(SHOWN.test(name) ? x - 1 : start, y + 1);      // a label that is a value goes without its name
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

  const regexAt = (line, i) => { REGEX_LIT.lastIndex = i; return REGEX_LIT.test(line); };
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
      else if (c === "/" && REGEX_EXT.has(ext) && nxt && nxt !== "/" && nxt !== "*" && REGEX_AFTER.test(out.slice(-12)) && regexAt(line, i)) {
        out += line.slice(i, REGEX_LIT.lastIndex); i = REGEX_LIT.lastIndex; continue;
      } else if (SLASHES.has(ext) && c === "/" && nxt === "/") break;
      else if (SLASHES.has(ext) && c === "/" && nxt === "*") { inBlock = true; i += 2; continue; }
      else if (c === "#" && (HASH.has(ext) || (ext === ".php" && nxt !== "[" && (!out.trim() || (/\s$/.test(out) && " #".includes(nxt)))))) break;        // PHP has both; #[Route('/')] is an attribute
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
    if (!m) {
      code = code.replace(INNER_LABEL, '$1""');
      return ext === ".js" || ext === ".ts" ? code.replace(PROP_LABEL, '$1""') : code;
    }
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
      const before = all.slice(Math.max(0, at - R.before), at), script = ext === ".js" || ext === ".ts", page = script ? ON_PAGE.test(before) : TEXT_EXT.has(ext) && SHOWN_TEXT.test(before);
      if (script && (SELECTOR.test(m) || (m.includes("/") && REQUEST.test(before)))) return '"' + (m.match(INTERP) || []).join(" ") + '"';
      if (page || HELP.test(m) || isProse(m, before) || routeLike(m.slice(1, -1)) || TRANSLATED.test(before) || (ext === ".ps1" && SCREEN.test(before)) || (ext === ".dart" && TRANSLATES.test(all.slice(at + m.length, at + m.length + 20))))
        return '"' + [...(m.match(INTERP) || []), ...((page && m.match(TAG)) || [])].join(" ") + '"';                                 // interpolated code stays, as in mask_prose()
      return m.includes("[-") ? m.replace(USAGE, "") : m;
    });
  }
  const textLine = (code) => (code.match(PROSE_WORD) || []).length >= 5 && !NOT_TEXT.test(code);
  function plainProse(code) {
    const value = PLAIN_VALUE.exec(code)[1];
    return SENTENCE.test(value) && isProse(value) && !COMMAND.test(value);
  }
  const depth = (code) => code.split("{").length - code.split("}").length;
  const hasSha1 = (code) => code.toLowerCase().includes("sha1");
  const maskGit = (code) => (hasSha1(code) && GIT_LINE.test(code) ? code.replace(GIT_ID, "_") : code);
  /** commit_names(): how a file writes the variable that holds a commit id, when its type says it or when nothing in the file computes a hash or checks another. */
  const commitNames = (text) => (text.includes("sha1") && OBJECT_ID.test(text) ? [R.sha1Name] : !hasSha1(text) || !GIT_LINE.test(text) || HASHED.test(text) ? []
    : [...new Set(text.split("\n").filter((l) => hasSha1(l) && GIT_LINE.test(l)).flatMap((l) => [...l.matchAll(GIT_ID)].map((m) => m[0])))].sort());
  const maskCommit = (code) => (hasSha1(code) && (GIT_COMMAND.test(code) || GIT_LINE.test(code)) ? code.replace(GIT_VAR, "_") : code);
  function maskDecl(code, ext, after, before) {
    code = code.replace(GO_RECEIVER, "$1");
    let m = ext === ".ps1" ? PS_DECL.exec(code) : ext === ".groovy" && GROOVY_VAR.test(code) ? null : DECL_NAME.exec(code);
    if (!m && TYPED_EXT.has(ext)) {
      m = TYPED.exec(code) || (ext !== ".cs" ? CONSTRUCTOR.exec(code) : null);
      if (!m && ext === ".dart") m = (FIRST_PARAM.test(after) ? OPENS.exec(code) : null) || (GOES_ON.test(before) ? null : EMPTY.exec(code));
    }
    if (!m && C_LIKE.has(ext)) m = PROTOTYPE.exec(code) || MEMBER.exec(code) || (after.trimStart().startsWith("{") ? HEADER.exec(code) : null);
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
  /** allowed() of pqc/rules.py: without the version numbers, the tools and the country named like an algorithm, the signature of a JAR, the names of keys written for people and what a list of ciphers rules out (HIGH:!aNULL:!MD5). */
  const allowed = (t) => t.replace(EASY_RSA, "_").replace(DEBHELPER, "_").replace(REGISTERS, "_").replace(PACKAGING, "_").replace(KEY_TITLE, "_").replace(SOUTH_AFRICA, "_").replace(RELEASE, "_").replace(RULED_OUT, "_");
  /** without_lists(): the same lines, those of a list of forbidden algorithms emptied (BLACKLISTED_CIPHERS = listOf( and what follows), and without md5 or sha1 among the functions of SQL. */
  const withoutLists = (text) => {
    const low = text.toLowerCase();
    if (hasOne(low, R.listWords) && text.length <= R.dense * text.split("\n").length) text = text.replace(LISTED, (m, a, b) => { const head = a || b; return head + "\n".repeat(m.slice(head.length).split("\n").length - 1); });
    return low.includes("md5") || low.includes("sha") ? withoutFunctions(text) : text;
  };
  /** Where each of these words is, and where it ends. */
  const places = (low, words) => {
    const out = [];
    for (const w of words) for (let i = low.indexOf(w); i >= 0; i = low.indexOf(w, i + 1)) out.push([i, i + w.length]);
    return out.sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  };
  /** without_functions(): the same text without md5 nor sha1 among the functions of a language, three others next to them at least. */
  function withoutFunctions(text) {
    const low = text.toLowerCase();
    let out = "", last = 0;
    if (low.length !== text.length || !hasOne(low, R.functionWords)) return text;
    for (const [i] of places(low, ["md5", "sha"])) {
      HASH_NAME.lastIndex = i;
      const m = HASH_NAME.exec(text);
      if (!m || i < last) continue;
      const end = i + m[0].length, before = text.slice(Math.max(0, i - 150), i), most = (list, test) => list.reduce((n, rx, k) => (test(rx) ? k + 1 : n), 0);
      if (most(BEFORE, (rx) => rx.test(before)) + most(AFTER, (rx) => { rx.lastIndex = end; return rx.test(text); }) > 2) { out += text.slice(last, i) + "_"; last = end; }
    }
    return out + text.slice(last);
  }
  /** subjects() and in_context(): what a file is about, and the line with the marks of the subjects that give their meaning to its names ("EC", dh, DSS, pss, desKey). */
  const subjects = (text, low) => {
    const about = {};
    return SUBJECTS.filter((s) => (about[s.words[0]] ??= hasOne(low, s.words) && s.about.test(text)) && s.name.test(text) && !(s.unless && s.unless.test(text)));
  };
  const inContext = (code, about) => {
    const here = about.filter((s) => s.name.test(code));
    if (!here.length || COUNTRY.test(code)) return code;
    const said = new Set(rulesOf(code).map((r) => r.family));
    return code + [...new Set(here.filter((s) => !said.has(s.family)).map((s) => s.mark))].join("");
  };
  /** numbered(): rc4, arc4, md4, when the file has the third of the series; and gmd5, cmd5 after gmd3, cmd3. */
  const numbered = (text) => [...new Set([...text.matchAll(NUMBERED)].flatMap((m) => (m[1].length > 2 && m[1].endsWith("md") ? ["4", "5"] : ["4"]).map((n) => m[1] + n)))];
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
  const rulesOf = (code) => { const low = code.toLowerCase(), found = code.length > R.long[0] && low.length === code.length ? (r) => near(code, low, r) : (r) => r.rx.test(code); return RULES.filter((r) => hasOne(low, r.least) && found(r)); };
  /** _near(): on a very long line, a rule is only tried around its literal parts. */
  function near(code, low, r) {
    const [, around] = R.long;
    let start = 0, stop = -1;
    // 60 more characters before, for what the rule wants to see there
    const hit = () => { const from = Math.max(0, start - 60), rx = new RegExp(r.rx.source, "g"); rx.lastIndex = start - from; return rx.test(code.slice(from, stop)); };
    for (const [a, b] of places(low, r.least)) {
      if (a - around > stop) { if (stop >= 0 && hit()) return true; start = Math.max(0, a - around); }
      stop = Math.max(stop, b + around);
    }
    return stop >= 0 && hit();
  }

  /** The lines of a file that set off a rule, before what the project ignores: [{ line, raw, code, rules }]. */
  function readLines(lines, ext) {
    let text = lines.join("\n");
    const found = [], shown = lines, low = text.toLowerCase(), needles = EVERY.filter((n) => low.includes(n));
    if (!needles.length) return found;
    const about = subjects(text, low);                                                           // of a page too: what its text speaks of tells what its code is about
    if (R.markup.kinds.includes(ext)) { text = codeOf(text, ext); lines = text.split("\n"); ext = ".ts"; }      // a Vue or Svelte component, an HTML page: its code
    const listed = withoutLists(text);
    if (listed !== text) lines = listed.split("\n");
    const short = needles.some((n) => R.initialsOf.includes(n)) ? initials(text) : [];
    if (["rc4", "md4", "md5"].some((n) => needles.includes(n))) short.push(...numbered(text));
    if (needles.includes("sha")) short.push(...commitNames(text));
    const cipher = needles.some((n) => FISH.includes(n)), fish = cipher && OTHER_FISH.test(text) ? RE.NOT_CIPHER : "";
    const quoted = cipher && !fish && text.search(FISH_NAME) >= 0 && CIPHERS.test(text);
    const initial = short.length ? new RegExp(`(?<![A-Za-z0-9_])(?:${short.join("|")})(?![A-Za-z0-9_])`).source : "";
    const hidden = [initial, fish, SYMMETRIC_BOX.test(text) ? RE.SEALED_BOX : ""].filter(Boolean), names = hidden.length ? new RegExp(hidden.join("|"), "g") : null;
    const start = ext === ".dart" ? DART_IMPORT : BRACE_IMPORT.has(ext) || ext === ".go" ? IMPORT_START : null, [opens, closes] = ext === ".ps1" ? ["<#", "#>"] : ["/*", "*/"];
    const last = text.slice(0, text.lastIndexOf(closes) + 1).split("\n").length;                 // the line where the last comment closes
    let inBlock = false, importing = "", braces = 0;                                             // importing: what closes the imports of a Go or Dart file
    lines.forEach((raw, k) => {
      // nothing to find here, and nothing that changes how the next lines are read
      const named = about.length > 0 && raw.length <= R.minified && about.some((s) => s.name.test(raw));
      if (!inBlock && !braces && !importing && !raw.includes(opens) && !named && !hasOne(raw.toLowerCase(), needles) && !(start && start.test(raw))) return;
      let code; [code, inBlock] = stripComment(raw, ext, inBlock);
      inBlock = inBlock && k + 1 < last;                       // never closed, it was not a comment but a path (static/*) in a text over several lines
      if (BRACE_IMPORT.has(ext)) {
        if (braces > 0) { braces += depth(code); return; }
        if (IMPORT_OPEN.test(code)) { braces = depth(code); return; }
      }
      if (importing || (ext === ".go" && GO_IMPORT.test(code)) || (ext === ".dart" && DART_IMPORT.test(code))) {
        const closing = importing || (ext === ".go" ? ")" : ";");
        importing = code.includes(closing) ? "" : closing;
        return;
      }
      if (ext === ".dockerfile") code = maskDocker(code);
      if (!(named || hasOne(code.toLowerCase(), needles)) || IMPORT_LINE.test(code) || LINT.test(code) || (ext === ".json" && DEP_ENTRY.test(code)) || ((ext === ".yaml" || ext === ".yml") && DEP_YAML.test(code))
          || (PLAIN_EXT.has(ext) && plainProse(code)) || textLine(code)) return;
      const after = lines[k + 1] ?? "";
      code = maskLabel(allowed(code.replace(BLOB, "_").replace(TEXT_NAME, "_").replace(MARKUP_TEXT, "$1")), ext, after);
      if (BUILD_EXT.has(ext)) code = code.replace(LIBRARY, '""');
      code = maskGit(maskDecl(maskProse(maskUrl(maskCommit(code)), ext), ext, after, lines[k - 1] ?? ""));
      if (raw.length > R.minified) code = code.replace(SHORT, "_");
      if (names) code = code.replace(names, "_");
      if (quoted) code = code.replace(FISH_NAME, "$&" + CIPHERS_HERE);
      if (named) code = inContext(code, about);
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

  /** A Qt translation file, in XML; the report of an earlier scan. */
  const notCode = (text, ext) => (ext === ".ts" && QT_TS.test(text)) || (ext === ".json" && INVENTORY.test(text));
  /** The lines of one file's text that set off a rule; `name` picks the comment syntax ("app.js", "Dockerfile", "sshd_config"). */
  function readText(text, name, ext = fileKind(name)) {
    if (text.startsWith("\ufeff")) text = text.slice(1);
    if (ext === ".php" && text.includes("\0") && text.includes(R.halt)) text = text.slice(0, text.indexOf(R.halt));        // what follows is data, the archive that a .phar carries
    if (notCode(text, ext)) return [];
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
    return dirs.some((d) => TEST_DIR.test(d)) || TEST_FILE.test(name) || TEST_SOURCES.test(rel) || (dirs.includes("spec") && name.endsWith(".rb"));
  }

  /** why_left_out(): "vendored", "tests", "translations", or null for a file to read. */
  function whyLeftOut(rel, includeTests) {
    if (rel.split("/").slice(0, -1).some((d) => VENDOR_DIR.test(d))) return "vendored";
    if (!includeTests && isTest(rel)) return "tests";
    return TRANSLATION.test(rel) ? "translations" : null;
  }

  return { supported: true, scanText, readText, settle, wordFor, score, blankDocstrings, fileKind, scriptKind, notCode, reads: (kind) => EXT.has(kind), readable: (name) => EXT.has(fileKind(name)), whyLeftOut, codeOf };
});
