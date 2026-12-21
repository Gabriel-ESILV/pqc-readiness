/* scan-deps.js — pqc/deps.py in the browser: dependency manifests and lock files of a project scanned in the page,
 * judged against the first version of each library with post-quantum support. The tables come from pqc/deps.py
 * through docs/scan-rules.js; tests/test_scan_deps_js.py checks every result against the Python module.
 * Includes the two small readers the manifests need: TOML (pyproject.toml, Cargo.toml, poetry.lock, uv.lock,
 * Cargo.lock) and XML (pom.xml). A file they cannot read is skipped, as the command-line tool skips it. */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory(root.PQC_RULES);
  else root.PQCDeps = factory(root.PQC_RULES);
})(typeof self !== "undefined" ? self : this, function (R) {
  "use strict";
  const D = R.deps;
  const K = (eco, name) => `${eco} ${name}`;
  const PQC_LIBS = new Set(D.pqcLibs), PLATFORMS = new Set(D.platforms), SKIP = new Set(D.skipDirs);
  const KNOWN = new Set([...Object.keys(D.milestones), ...Object.keys(D.renamed), ...D.pqcLibs, ...Object.keys(D.classical)]);
  const has = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
  const cmpStr = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

  /* ------------------------------------------------------------ versions */
  function vtuple(v) {
    const head = String(v).replace(/^[vV=~^><! ]+/, "").split(/[-+]/)[0];
    const nums = (head.match(/\d+/g) || []).slice(0, 4).map(Number);
    return nums.length ? nums : [0];
  }
  function cmpT(a, b) {
    const n = Math.max(a.length, b.length);
    for (let i = 0; i < n; i++) { const x = a[i] || 0, y = b[i] || 0; if (x !== y) return x < y ? -1 : 1; }
    return 0;
  }
  const cmp = (a, b) => cmpT(vtuple(a), vtuple(b));
  const tupleLess = (a, b) => {          // Python tuple order (a shorter prefix is smaller)
    for (let i = 0; i < Math.min(a.length, b.length); i++) if (a[i] !== b[i]) return a[i] - b[i];
    return a.length - b.length;
  };
  const byVersion = (a, b) => tupleLess(vtuple(a), vtuple(b));

  function bounds(spec, eco) {
    spec = (spec || "").trim();
    let lo = null, hi = null, inc = false;
    if (!spec || spec === "*" || spec === "latest" || spec === "x") return [lo, hi, inc];
    for (const part of spec.split(/\s*,\s*|\s+(?=[<>=!~^])/)) {
      const m = /^(==|>=|<=|~=|!=|>|<|\^|~|=)?\s*v?(\d[\w.*-]*)$/.exec(part.trim());
      if (!m) continue;
      const op = m[1] || "", raw = m[2];
      const wild = raw.includes("*") || raw.includes(".x");
      const v = raw.replace(/(\.\*|\.x)+$/, "");
      const t = vtuple(v);
      const bump = (i) => [...t.slice(0, i), t[i] + 1].join(".");
      if (op === "!=") continue;
      if (["", "=", "=="].includes(op) && !(op === "" && (eco === "npm" || eco === "cargo"))) {
        if (wild) [lo, hi, inc] = [v, bump(t.length - 1), false]; else [lo, hi, inc] = [v, v, true];
      } else if (op === ">=" || op === ">") lo = v;
      else if (op === "<") [hi, inc] = [v, false];
      else if (op === "<=") [hi, inc] = [v, true];
      else if (op === "~=") [lo, hi, inc] = [v, t.length > 1 ? bump(t.length - 2) : null, false];
      else if (op === "~") [lo, hi, inc] = [v, t.length > 1 ? bump(1) : bump(0), false];
      else { let i = t.findIndex((x) => x); if (i < 0) i = t.length - 1; [lo, hi, inc] = [v, bump(i), false]; }
    }
    return [lo, hi, inc];
  }

  function status(spec, minimum, eco) {
    const [lo, hi, inc] = bounds(spec, eco);
    if (lo !== null && cmp(lo, minimum) >= 0) return "ready";
    if (hi !== null && (cmp(hi, minimum) < 0 || (cmp(hi, minimum) === 0 && !inc))) return "upgrade";
    return "check";
  }

  /* ------------------------------------------------------------ TOML (the subset manifests and lock files use) */
  function parseToml(text) {
    const root = {};
    let cur = root, i = 0;
    const n = text.length;
    const err = (m) => { throw new SyntaxError(`TOML: ${m} at ${i}`); };
    const ws = () => { while (i < n && (text[i] === " " || text[i] === "\t")) i++; };
    const comment = () => { if (text[i] === "#") while (i < n && text[i] !== "\n") i++; };
    const eol = () => { ws(); comment(); if (i < n && text[i] === "\r") i++; if (i < n && text[i] !== "\n") err("end of line expected"); i++; };
    const blank = () => { for (;;) { ws(); comment(); if (text[i] === "\n" || text[i] === "\r") { i++; continue; } break; } };
    const ESC = { b: "\b", t: "\t", n: "\n", f: "\f", r: "\r", '"': '"', "\\": "\\" };
    function basic() {
      let s = "";
      if (text.startsWith('"""', i)) {
        i += 3; if (text[i] === "\r") i++; if (text[i] === "\n") i++;
        for (;;) {
          if (i >= n) err("unterminated string");
          if (text.startsWith('"""', i)) { let q = 3; while (text[i + q] === '"' && q < 5) q++; s += '"'.repeat(q - 3); i += q; return s; }
          const c = text[i];
          if (c === "\\") {
            const d = text[i + 1];
            if (d === "\n" || d === " " || d === "\t" || d === "\r") { i++; while (i < n && /[ \t\r\n]/.test(text[i])) i++; continue; }
            s += esc(); continue;
          }
          s += c; i++;
        }
      }
      i++;
      for (;;) {
        if (i >= n || text[i] === "\n") err("unterminated string");
        const c = text[i];
        if (c === '"') { i++; return s; }
        if (c === "\\") { s += esc(); continue; }
        s += c; i++;
      }
    }
    function esc() {
      const d = text[i + 1];
      if (has(ESC, d)) { i += 2; return ESC[d]; }
      if (d === "u" || d === "U") {
        const len = d === "u" ? 4 : 8, hex = text.substr(i + 2, len);
        if (!/^[0-9a-fA-F]+$/.test(hex) || hex.length !== len) err("bad escape");
        i += 2 + len; return String.fromCodePoint(parseInt(hex, 16));
      }
      err("bad escape");
    }
    function literal() {
      if (text.startsWith("'''", i)) {
        i += 3; if (text[i] === "\r") i++; if (text[i] === "\n") i++;
        const j = text.indexOf("'''", i); if (j < 0) err("unterminated string");
        let k = j + 3, extra = 0; while (text[k] === "'" && extra < 2) { k++; extra++; }
        const s = text.slice(i, j) + "'".repeat(extra); i = k; return s;
      }
      i++;
      const j = text.indexOf("'", i), nl = text.indexOf("\n", i);
      if (j < 0 || (nl >= 0 && nl < j)) err("unterminated string");
      const s = text.slice(i, j); i = j + 1; return s;
    }
    function key() {
      const parts = [];
      for (;;) {
        ws();
        if (text[i] === '"') parts.push(basic());
        else if (text[i] === "'") parts.push(literal());
        else { const m = /^[A-Za-z0-9_-]+/.exec(text.slice(i, i + 200)); if (!m) err("key expected"); parts.push(m[0]); i += m[0].length; }
        ws();
        if (text[i] === ".") { i++; continue; }
        return parts;
      }
    }
    function value() {
      ws();
      const c = text[i];
      if (c === '"') return basic();
      if (c === "'") return literal();
      if (c === "[") {
        i++; const arr = [];
        for (;;) {
          blank();
          if (text[i] === "]") { i++; return arr; }
          arr.push(value());
          blank();
          if (text[i] === ",") { i++; continue; }
          if (text[i] === "]") { i++; return arr; }
          err("array");
        }
      }
      if (c === "{") {
        i++; const obj = {}; ws();
        if (text[i] === "}") { i++; return obj; }
        for (;;) {
          const k = key(); if (text[i] !== "=") err("= expected"); i++;
          setPath(obj, k, value(), true); ws();
          if (text[i] === ",") { i++; continue; }
          if (text[i] === "}") { i++; return obj; }
          err("inline table");
        }
      }
      const m = /^[^\s,\]}#]+/.exec(text.slice(i, i + 200));      // numbers, booleans, dates: kept as written
      if (!m) err("value expected");
      i += m[0].length;
      if (m[0] === "true") return true;
      if (m[0] === "false") return false;
      if (/^[+-]?(\d[\d_]*)(\.\d[\d_]*)?([eE][+-]?\d+)?$/.test(m[0])) return Number(m[0].replace(/_/g, ""));
      return m[0];
    }
    function setPath(obj, parts, v, fresh) {
      let o = obj;
      parts.slice(0, -1).forEach((p) => { if (!has(o, p)) o[p] = {}; o = o[p]; if (typeof o !== "object" || Array.isArray(o)) err("not a table"); });
      const last = parts[parts.length - 1];
      if (fresh && has(o, last)) err("duplicate key");
      o[last] = v;
    }
    for (;;) {
      blank();
      if (i >= n) return root;
      if (text[i] === "[") {
        const arr = text[i + 1] === "[";
        i += arr ? 2 : 1;
        const k = key();
        if (!text.startsWith(arr ? "]]" : "]", i)) err("] expected");
        i += arr ? 2 : 1; eol();
        let o = root;
        k.slice(0, -1).forEach((p) => { if (!has(o, p)) o[p] = {}; o = o[p]; if (Array.isArray(o)) o = o[o.length - 1]; });
        const last = k[k.length - 1];
        if (arr) { if (!has(o, last)) o[last] = []; if (!Array.isArray(o[last])) err("not an array"); const t = {}; o[last].push(t); cur = t; }
        else { if (!has(o, last)) o[last] = {}; cur = o[last]; if (typeof cur !== "object" || Array.isArray(cur)) err("not a table"); }
        continue;
      }
      const k = key();
      if (text[i] !== "=") err("= expected");
      i++;
      setPath(cur, k, value(), true);
      eol();
    }
  }

  /* ------------------------------------------------------------ XML (enough for pom.xml) */
  function parseXml(text) {
    const ENT = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'" };
    const dec = (s) => s.replace(/&(#x[0-9a-fA-F]+|#\d+|\w+);/g, (m, e) =>
      e[0] === "#" ? String.fromCodePoint(e[1] === "x" ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10)) : has(ENT, e) ? ENT[e] : m);
    const stack = [{ tag: "#doc", children: [], text: null }];
    let i = 0, top = null;
    const addText = (s) => { const el = stack[stack.length - 1]; if (el.children.length === 0) el.text = (el.text || "") + s; };
    while (i < text.length) {
      const lt = text.indexOf("<", i);
      if (lt < 0) { if (text.slice(i).trim()) throw new SyntaxError("XML: text after the root"); break; }
      if (lt > i && stack.length > 1) addText(dec(text.slice(i, lt)));
      if (text.startsWith("<!--", lt)) { const e = text.indexOf("-->", lt); if (e < 0) throw new SyntaxError("XML: comment"); i = e + 3; continue; }
      if (text.startsWith("<![CDATA[", lt)) { const e = text.indexOf("]]>", lt); if (e < 0) throw new SyntaxError("XML: CDATA"); if (stack.length > 1) addText(text.slice(lt + 9, e)); i = e + 3; continue; }
      if (text.startsWith("<?", lt)) { const e = text.indexOf("?>", lt); if (e < 0) throw new SyntaxError("XML: PI"); i = e + 2; continue; }
      if (text.startsWith("<!", lt)) { const e = text.indexOf(">", lt); if (e < 0) throw new SyntaxError("XML: declaration"); i = e + 1; continue; }
      const gt = text.indexOf(">", lt);
      if (gt < 0) throw new SyntaxError("XML: unterminated tag");
      const raw = text.slice(lt + 1, gt);
      if (raw[0] === "/") {
        const name = raw.slice(1).trim(), el = stack.pop();
        if (!el || el.raw !== name) throw new SyntaxError("XML: mismatched tag");
        if (stack.length === 1) top = el;
      } else {
        const self = raw.endsWith("/"), name = (self ? raw.slice(0, -1) : raw).trim().split(/\s+/)[0];
        if (!name) throw new SyntaxError("XML: empty tag");
        const el = { raw: name, tag: name.includes(":") ? name.split(":").pop() : name, children: [], text: null };
        if (stack.length === 1 && top) throw new SyntaxError("XML: two roots");
        stack[stack.length - 1].children.push(el);
        if (self) { if (stack.length === 1) top = el; } else stack.push(el);
      }
      i = gt + 1;
    }
    if (stack.length !== 1 || !top) throw new SyntaxError("XML: unclosed element");
    return top;
  }
  function* iter(el) { yield el; for (const c of el.children) yield* iter(c); }

  /* ------------------------------------------------------------ manifests */
  const lineOf = (text, needle) => { const i = text.indexOf(needle); return i >= 0 ? text.slice(0, i).split("\n").length : 1; };

  function* parseRequirements(text) {
    const lines = text.split(/\r\n|\r|\n/);
    if (lines.length && lines[lines.length - 1] === "") lines.pop();
    for (let k = 0; k < lines.length; k++) {
      const line = lines[k].split(" #")[0].trim();
      if (!line || /^(#|-|git\+|http)/.test(line)) continue;
      const m = /^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*([^;]*)/.exec(line);
      if (m) yield ["pypi", m[1].toLowerCase().replace(/_/g, "-"), m[2].trim(), k + 1];
    }
  }
  function* parsePyproject(text) {
    const data = parseToml(text), project = data.project || {};
    let reqs = [...(project.dependencies || [])];
    for (const extra of Object.values(project["optional-dependencies"] || {})) reqs = reqs.concat(extra);
    for (const r of reqs) for (const [eco, name, spec] of parseRequirements(r)) yield [eco, name, spec, lineOf(text, r)];
    const poetry = ((data.tool || {}).poetry || {}).dependencies || {};
    for (const [name, v] of Object.entries(poetry)) {
      const spec = typeof v === "string" ? v : v && typeof v === "object" && !Array.isArray(v) ? v.version || "" : "";
      if (name.toLowerCase() !== "python") yield ["pypi", name.toLowerCase(), spec, lineOf(text, name)];
    }
  }
  function* parsePackageJson(text) {
    const data = JSON.parse(text);
    for (const section of ["dependencies", "devDependencies", "optionalDependencies"])
      for (const [name, spec] of Object.entries(data[section] || {})) yield ["npm", name, String(spec), lineOf(text, `"${name}"`)];
    const node = (data.engines || {}).node;
    if (node) yield ["npm", "node", String(node), lineOf(text, '"node"')];
  }
  function* parseGoMod(text) {
    let inBlock = false;
    const lines = text.split(/\r\n|\r|\n/);
    for (let k = 0; k < lines.length; k++) {
      const s = lines[k].split("//")[0].trim();
      if (s.startsWith("go ") && !inBlock) yield ["go", "go", s.split(/\s+/)[1], k + 1];
      else if (s.startsWith("toolchain ")) yield ["go", "go", s.split(/\s+/)[1].replace("go", ""), k + 1];
      else if (s.startsWith("require (")) inBlock = true;
      else if (inBlock && s === ")") inBlock = false;
      else if ((inBlock || s.startsWith("require ")) && s) {
        const parts = s.replace("require ", "").split(/\s+/);
        if (parts.length >= 2) yield ["go", parts[0], parts[1], k + 1];
      }
    }
  }
  function* parsePom(text) {
    const root = parseXml(text), props = {};
    const txt = (e) => (e.text || "").trim();
    for (const el of iter(root)) if (el.tag === "properties") el.children.forEach((p) => { props[p.tag] = txt(p); });
    const sub = (v) => (v || "").replace(/\$\{([^}]+)\}/g, (m, k) => (has(props, k) ? props[k] : m));
    for (const key of ["maven.compiler.release", "java.version", "maven.compiler.source"])
      if (has(props, key)) { yield ["maven", "java", sub(props[key]), lineOf(text, `<${key}>`)]; break; }
    for (const dep of iter(root)) {
      if (dep.tag !== "dependency") continue;
      const f = {}; dep.children.forEach((c) => { f[c.tag] = txt(c); });
      if (f.groupId && f.artifactId) yield ["maven", `${f.groupId}:${f.artifactId}`, sub(f.version || ""), lineOf(text, `<artifactId>${f.artifactId}</artifactId>`)];
    }
  }
  function* parseCargo(text) {
    const data = parseToml(text);
    for (const section of ["dependencies", "dev-dependencies", "build-dependencies"])
      for (const [name, v] of Object.entries(data[section] || {})) {
        const spec = typeof v === "string" ? v : v && typeof v === "object" && !Array.isArray(v) ? v.version || "" : "";
        yield ["cargo", name, spec, lineOf(text, name)];
      }
  }
  function* parseCsproj(text) {
    for (const m of text.matchAll(/<TargetFrameworks?>([^<]+)<\/TargetFrameworks?>/g))
      for (const fw of m[1].split(";")) {
        const mm = /^\s*net(\d+\.\d+)/.exec(fw);
        if (mm && parseInt(mm[1].split(".")[0], 10) >= 5) yield ["nuget", "dotnet", mm[1], lineOf(text, m[0])];
      }
  }
  const PARSERS = [[/^requirements.*\.txt$|^.*-requirements\.txt$/, parseRequirements], [/^pyproject\.toml$/, parsePyproject],
    [/^package\.json$/, parsePackageJson], [/^go\.mod$/, parseGoMod], [/^pom\.xml$/, parsePom], [/^Cargo\.toml$/, parseCargo], [/\.csproj$/, parseCsproj]];

  function judge(eco, name, spec, lang) {
    const key = K(eco, name), T = (k) => D.txt[k][lang];
    if (PQC_LIBS.has(key)) return ["pqc", T("pqc"), null, null];
    if (has(D.classical, key)) return ["classical", T("classical").replace("{a}", D.classical[key]), null, null];
    if (has(D.renamed, key)) return ["upgrade", T("renamed").replace("{n}", D.renamed[key]), "1.79", D.milestones[K("maven", D.renamed[key])][2]];
    if (!has(D.milestones, key)) return null;
    const [minimum, what, src] = D.milestones[key];
    const st = status(spec, minimum, eco);
    const keyTxt = st === "check" && PLATFORMS.has(name) ? "check_runtime" : st;
    let msg = what[lang] + " — " + T(keyTxt).replace("{v}", minimum);
    if (key === "maven java") msg += " (" + T("java_note") + ")";
    if (key === "go go" && st !== "ready") msg += " (" + T("go_note") + ")";
    return [st, msg, minimum, src];
  }

  /* ------------------------------------------------------------ lock files */
  const add = (out, k, v) => { if (!out.has(k)) out.set(k, new Set()); out.get(k).add(v); };
  function lockNpm(text) {
    const data = JSON.parse(text), out = new Map();
    for (const [key, v] of Object.entries(data.packages || {}))
      if (key.startsWith("node_modules/") && v && typeof v === "object" && !Array.isArray(v) && v.version) add(out, key.split("node_modules/").pop(), v.version);
    const walk = (deps) => { for (const [name, v] of Object.entries(deps || {})) if (v && typeof v === "object" && !Array.isArray(v)) { if (v.version) add(out, name, v.version); walk(v.dependencies); } };
    walk(data.dependencies);
    return out;
  }
  function lockYarn(text) {
    const out = new Map();
    for (const m of text.matchAll(/^"?(@?[^@\s"]+)@[^\n]*:\n(?:[ \t]+[^\n]*\n)*?[ \t]+version:? "?([^"\s]+)"?/gm)) add(out, m[1], m[2]);
    return out;
  }
  function lockPnpm(text) {
    const out = new Map();
    for (const m of text.matchAll(/^\s{2}'?\/?(@?[^@\s'/]+(?:\/[^@\s']+)?)@(\d[^:'(\s]*)/gm)) add(out, m[1], m[2]);
    return out;
  }
  function lockToml(text) {
    const out = new Map();
    for (const pkg of parseToml(text).package || [])
      if (pkg && pkg.name && pkg.version) add(out, String(pkg.name).toLowerCase().replace(/_/g, "-"), String(pkg.version));
    return out;
  }
  function lockPipfile(text) {
    const data = JSON.parse(text), out = new Map();
    for (const section of ["default", "develop"])
      for (const [name, v] of Object.entries(data[section] || {})) {
        const ver = v && typeof v === "object" && !Array.isArray(v) ? (v.version || "").replace(/^=+/, "") : "";
        if (ver) add(out, name.toLowerCase().replace(/_/g, "-"), ver);
      }
    return out;
  }
  const LOCKS = [["package-lock.json", "npm", lockNpm], ["npm-shrinkwrap.json", "npm", lockNpm], ["yarn.lock", "npm", lockYarn],
    ["pnpm-lock.yaml", "npm", lockPnpm], ["poetry.lock", "pypi", lockToml], ["uv.lock", "pypi", lockToml],
    ["Pipfile.lock", "pypi", lockPipfile], ["Cargo.lock", "cargo", lockToml]];

  const lowest = (versions) => [...versions].sort(byVersion)[0];
  const base = (rel) => rel.split("/").pop();
  const dirOf = (rel) => rel.split("/").slice(0, -1);

  /** Would scan_dependencies() open this file? (a manifest or a lock file outside the folders it skips) */
  function wanted(rel) {
    if (dirOf(rel).some((d) => SKIP.has(d))) return false;
    const fn = base(rel);
    return LOCKS.some(([l]) => l === fn) || PARSERS.some(([rx]) => rx.test(fn));
  }

  /** scan_dependencies() for already-read files [{rel, text}], in the same order and with the same fields. */
  function scan(files, lang) {
    const dirs = new Map();
    files.filter((f) => wanted(f.rel)).forEach((f) => { const d = dirOf(f.rel).join("/"); if (!dirs.has(d)) dirs.set(d, []); dirs.get(d).push(f); });
    // os.walk order: a folder, then its sub-folders in name order
    const order = [...dirs.keys()].sort((a, b) => {
      const x = a ? a.split("/") : [], y = b ? b.split("/") : [];
      for (let i = 0; i < Math.min(x.length, y.length); i++) if (x[i] !== y[i]) return cmpStr(x[i], y[i]);
      return x.length - y.length;
    });
    const out = [];
    for (const d of order) {
      const here = new Map(dirs.get(d).map((f) => [base(f.rel), f]));
      const locks = new Map();
      for (const [fn, eco, parse] of LOCKS) {
        const f = here.get(fn);
        if (!f) continue;
        let locked;
        try { locked = parse(f.text); } catch (_) { continue; }
        const prev = locks.get(eco);
        if (prev) locked.forEach((v, k) => v.forEach((x) => add(prev[2], k, x)));
        else locks.set(eco, [f.rel, f.text, locked]);
      }
      const declared = new Set();
      for (const fn of [...here.keys()].sort(cmpStr)) {
        const p = PARSERS.find(([rx]) => rx.test(fn));
        if (!p) continue;
        const f = here.get(fn);
        let entries;
        try { entries = [...p[1](f.text)]; } catch (_) { continue; }
        for (const [eco, name, spec, line] of entries) {
          declared.add(K(eco, name));
          const lock = locks.get(eco), versions = lock ? lock[2].get(name) : null;
          const locked = versions ? lowest(versions) : null;
          const j = judge(eco, name, locked ? "=" + locked : spec, lang);
          if (!j) continue;
          const [st, msg, minimum, src] = j;
          const o = { file: f.rel, line, ecosystem: eco, name, declared: spec || "*", status: st, minimum, message: msg, source: src };
          if (locked) { o.locked = locked; o.lockfile = lock[0]; if (versions.size > 1) o.locked_all = [...versions].sort(byVersion); }
          out.push(o);
        }
      }
      for (const [eco, [lrel, ltext, locked]] of locks) {
        for (const name of [...locked.keys()].sort(cmpStr)) {
          if (!KNOWN.has(K(eco, name)) || declared.has(K(eco, name))) continue;
          const v = lowest(locked.get(name)), j = judge(eco, name, "=" + v, lang);
          if (!j) continue;
          const [st, msg, minimum, src] = j;
          const o = { file: lrel, line: lineOf(ltext, name), ecosystem: eco, name, declared: "", status: st, minimum, message: msg,
            source: src, locked: v, lockfile: lrel, transitive: true };
          if (locked.get(name).size > 1) o.locked_all = [...locked.get(name)].sort(byVersion);
          out.push(o);
        }
      }
    }
    const rank = { upgrade: 0, classical: 1, check: 2, ready: 3, pqc: 4 };
    return out.map((o, i) => [o, i]).sort((a, b) => rank[a[0].status] - rank[b[0].status] || cmpStr(a[0].file, b[0].file) || a[0].line - b[0].line || a[1] - b[1]).map((p) => p[0]);
  }

  /** to_markdown() of pqc/deps.py. */
  function markdown(deps, lang) {
    if (!deps.length) return "";
    const rows = [D.md.head[lang], D.md.cols[lang], "|---|---|---|---|---|"];
    for (const d of deps) {
      const det = d.message + (d.source ? ` ([source](${d.source}))` : "");
      let dec = d.declared ? `\`${d.declared}\`` : D.md.pulled[lang];
      if (d.locked) dec += ` → \`${d.locked}\`` + (d.locked_all ? " " + D.md.lowest[lang] + d.locked_all.join(", ") + ")" : "");
      rows.push(`| \`${d.name}\` | ${dec} | ${D.label[d.status][lang]} | ${det} | \`${d.file}:${d.line}\` |`);
    }
    return rows.join("\n") + "\n";
  }

  return { vtuple, bounds, status, parseToml, parseXml, wanted, scan, markdown, SKIP_DIRS: SKIP };
});
