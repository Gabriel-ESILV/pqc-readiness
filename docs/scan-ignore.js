/* scan-ignore.js — what a project asks the scanner not to count: its pqc-ignore.txt, one entry per line ("dsa: shared
 * memory areas", "sha1 in bin/: Git commit ids", "* in docs/: examples"). A port of pqc/ignore.py, where the format is
 * explained; the patterns come from it through scan-rules.js, and tests/test_ignore_js.py requires the same entries, the
 * same masked code and the same report as Python. Nothing leaves the page. */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory(root.PQC_RULES);
  else root.PQCIgnore = factory(root.PQC_RULES);
})(typeof self !== "undefined" ? self : this, function (R) {
  "use strict";
  const P = R.ignore, NAME = P.name, MARK = P.mark;
  let longerRx = null;                                   // compiled on first use: older browsers have no look-behind
  const escape = (s) => s.replace(/[^A-Za-z0-9_\u0080-\uffff]/g, "\\$&");
  const namePattern = (word) => P.starts + [...word].map((c) => (/[A-Za-z]/.test(c) ? `[${c.toLowerCase()}${c.toUpperCase()}]` : escape(c))).join("") + P.ends;

  function pathPattern(where) {
    const parts = where.replace(/\\/g, "/").split("/").filter((p) => p !== "" && p !== ".");
    while (parts.length && parts[parts.length - 1] === "**") parts.pop();
    const out = parts.map((p) => (p === "**" ? "(?:[^/]+/)*" : p.split("*").map(escape).join("[^/]*") + "/")).join("");
    return parts.length ? out.slice(0, -1) + "(?:/.*)?" : ".*";
  }

  const label = (e) => (e.where ? `${e.word} in ${e.where}` : e.word);
  function entry(word, where = "", reason = "") {
    return { word, where, reason, label: label({ word, where }), name: new RegExp(namePattern(word), "g"), path: new RegExp(`^(?:${pathPattern(where)})$`) };
  }

  /** The code without the word: whole or as a part of a name, but not inside the name of another algorithm. */
  function mask(e, code) {
    if (e.word === "*") return "";
    longerRx = longerRx || new RegExp(P.longer, "g");
    let longer = null;
    return code.replace(e.name, (m, i) => {
      longer = longer || [...code.matchAll(longerRx)].map((x) => [x.index, x.index + x[0].length]);
      const j = i + m.length;
      return longer.some(([a, b]) => a <= i && j <= b && b - a > j - i) ? m : "_".repeat(m.length);
    });
  }

  const splitLines = (t) => { const L = t.split(/\r\n|[\n\r\v\f\x1c\x1d\x1e\x85\u2028\u2029]/); if (L[L.length - 1] === "") L.pop(); return L; };   // str.splitlines()
  /** { entries, wrong: [[line number, text]] } of a pqc-ignore.txt. */
  function parse(text) {
    const rx = new RegExp(`^(?:${P.entry})$`), entries = [], wrong = [];
    splitLines(text.replace(/^\ufeff+/, "")).forEach((raw, k) => {
      const line = raw.replace(/[\x00-\x08\x0e-\x1b\x7f-\x9f]/g, "").trim();
      if (!line || line.startsWith("#")) return;
      const m = rx.exec(line);
      if (!m || (m[1] === "*" && !m[2])) wrong.push([k + 1, line]);        // "*" alone would ignore the whole project
      else entries.push(entry(m[1], m[2] || "", (m[3] || m[4] || "").trim()));
    });
    return { entries, wrong };
  }

  const at = (entries, rel) => entries.filter((e) => !e.where || e.path.test(rel));

  /** [[rule, null or the label of the entry that takes it out]]; rulesOf(code) gives the rules a text sets off. */
  function judge(code, ids, rulesOf, entries) {
    const by = new Map();
    if (entries.length && ids.length) {
      const left = new Set(ids);
      for (const e of entries) {
        const masked = mask(e, code);
        if (masked === code) continue;
        code = masked;
        const now = new Set(rulesOf(code));
        for (const r of [...left]) if (!now.has(r)) { by.set(r, e.label); left.delete(r); }
        if (!left.size) break;
      }
    }
    return ids.map((r) => [r, by.get(r) || null]);
  }

  /** The "ignored" part of a report. list: { file, entries, wrong } or null; out: the findings taken out, with ignored_by. */
  function summary(list, out) {
    if (!(list && list.file) && !out.length) return {};
    const n = new Map(), entries = list ? list.entries : [];
    out.forEach((f) => n.set(f.ignored_by, (n.get(f.ignored_by) || 0) + 1));
    const take = (k) => { const v = n.get(k) || 0; n.delete(k); return v; };
    return { file: list && list.file ? list.file : null, entries: entries.map((e) => ({ word: e.word, where: e.where, reason: e.reason, findings: take(e.label) })),
      lines: n.get(MARK) || 0, wrong: list ? list.wrong : [],
      findings: out.map(({ rule, algorithm, risk, file, line, snippet, ignored_by }) => ({ rule, algorithm, risk, file, line, snippet, ignored_by })) };
  }

  /** [[label, number of findings, reason]] of a report's "ignored" part; the label of the marked lines is MARK. */
  const rows = (ig) => [...((ig && ig.entries) || []).map((e) => [label(e), e.findings, e.reason]), ...(ig && ig.lines ? [[MARK, ig.lines, ""]] : [])];

  return { NAME, MARK, entry, mask, parse, at, judge, summary, rows };
});
