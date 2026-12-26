/* scan-export.js — the report of the in-page project scan, turned into what the command-line tool writes: the full HTML
 * dashboard (`pqc dashboard`, same template: dashboard-template.html is a copy of pqc/dashboard_template.html) and the
 * CycloneDX 1.6 cryptography bill of materials (`pqc scan --cbom`, port of pqc/cbom.py and of the cbom_components() of
 * pqc/deps.py and pqc/certs.py). Tables come from the Python code through scan-rules.js; tests/test_scan_export_js.py
 * requires the same page data and the same components. Nothing leaves the page. */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory(root.PQC_RULES, root.PQCIgnore);
  else root.PQCExport = factory(root.PQC_RULES, root.PQCIgnore);
})(typeof self !== "undefined" ? self : this, function (R, IGN) {
  "use strict";
  const attr = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#x27;");   // html.escape(quote=True)

  /** build() of pqc/dashboard.py for a code report alone. The scanned text goes into a script: every "<" is escaped there. */
  function dashboard(template, report, lang, generated) {
    const data = JSON.stringify({ generated, code: report, tls: [] }).replace(/</g, "\\u003c");
    return template.replace("/*__DATA__*/null", () => data).replace('lang="__LANG__"', () => `lang="${lang}"`)
      .split("__TITLE__").join(R.dashboard.title[lang]).split("__DESC__").join(attr(R.dashboard.desc[lang].code));
  }

  // ---- CycloneDX
  const P = R.cbom;
  /** _pqc_profile(): ML-KEM, ML-DSA or SLH-DSA, with the level when the code shows it. */
  function pqcProfile(snippets) {
    const text = snippets.join(" "), m = /(?:ML[-_]?KEM|Kyber|ML[-_]?DSA|Dilithium)[-_ ]?(512|768|1024|44|65|87)/i.exec(text), size = m && m[1], level = m ? P.levels[size] : null;
    if (/ML[-_]?KEM|Kyber/i.test(text)) return [["512", "768", "1024"].includes(size) ? `ML-KEM-${size}` : "ML-KEM", "kem", ["keygen", "encapsulate", "decapsulate"], level, null];
    if (/SLH[-_]?DSA|SPHINCS/i.test(text)) return ["SLH-DSA", "signature", ["sign", "verify", "keygen"], null, null];
    return [["44", "65", "87"].includes(size) ? `ML-DSA-${size}` : "ML-DSA", "signature", ["sign", "verify", "keygen"], level, null];
  }
  const prop = (name, value) => ({ name: `pqc-readiness:${name}`, value });
  const cut = (s, n) => (s.length > n ? [...s].slice(0, n).join("") : s);

  function algorithms(findings) {
    const groups = {};
    findings.forEach((f) => (groups[f.rule] = groups[f.rule] || []).push(f));
    return Object.keys(groups).sort().map((rule) => {
      const fs = groups[rule], [name, primitive, cryptoFunctions, level, oid] = rule === "PQC" ? pqcProfile(fs.map((f) => f.snippet || "")) : P.profile[rule];
      return { type: "cryptographic-asset", "bom-ref": `crypto/algorithm/${name.toLowerCase()}`, name,
        cryptoProperties: { assetType: "algorithm", algorithmProperties: { primitive, cryptoFunctions, ...(level === null ? {} : { nistQuantumSecurityLevel: level }) }, ...(oid ? { oid } : {}) },
        evidence: { occurrences: fs.map((f) => ({ location: f.file, line: f.line, additionalContext: cut(f.snippet || "", 200) })) },
        properties: [prop("risk", fs[0].risk), prop("threat", fs[0].threat), prop("recommendation", fs[0].recommendation), prop("occurrences", String(fs.length))] };
    });
  }

  function libraries(deps) {
    return deps.map((d) => {
      const platform = ["go", "node", "java", "dotnet"].includes(d.name);
      const c = { type: platform ? "platform" : "library", "bom-ref": `dependency/${d.ecosystem}/${d.name}/${d.file}`, name: d.name,
        properties: [prop("dependency-status", d.status), prop("declared", d.declared || "(transitive)"), prop("manifest", `${d.file}:${d.line}`)] };
      if (d.minimum) c.properties.push(prop("first-pqc-version", d.minimum));
      if (!platform) {
        const n = d.ecosystem === "maven" ? d.name.replace(/:/g, "/") : d.name;
        const v = d.locked || (/^[=v]*\d[\w.-]*$/.test(d.declared) ? d.declared.replace(/^[^\d]*/, "") : "");
        c.purl = `pkg:${P.purl[d.ecosystem]}/${n}` + (v ? `@${v}` : "");
      }
      return c;
    });
  }

  function certificates(items) {
    return items.map((c, i) => {
      const base = { type: "cryptographic-asset", "bom-ref": `crypto/${c.kind}/${c.file}#${i}` }, evidence = { occurrences: [{ location: c.file }] };
      if (c.kind === "certificate") return { ...base, name: c.subject || c.file,
        cryptoProperties: { assetType: "certificate", certificateProperties: { subjectName: c.subject, issuerName: c.issuer,
          notValidBefore: `${c.not_before}T00:00:00Z`, notValidAfter: `${c.not_after}T00:00:00Z`, certificateFormat: "X.509" } }, evidence,
        properties: [prop("public-key", c.key + (c.key_size ? ` ${c.key_size}` : "")), prop("signature-algorithm", c.signature), prop("risk", c.risk)] };
      return { ...base, name: `private key (${c.key})`,
        cryptoProperties: { assetType: "related-crypto-material", relatedCryptoMaterialProperties: { type: "private-key", ...(c.key_size ? { size: c.key_size } : {}) } }, evidence,
        properties: [prop("risk", c.risk)] };
    });
  }

  function uuid() {
    const c = typeof crypto !== "undefined" ? crypto : null;
    if (c && c.randomUUID) return c.randomUUID();                       // https pages only
    const b = c.getRandomValues(new Uint8Array(16)); b[6] = (b[6] & 15) | 64; b[8] = (b[8] & 63) | 128;
    return [...b].map((x, i) => ([4, 6, 8, 10].includes(i) ? "-" : "") + x.toString(16).padStart(2, "0")).join("");
  }

  const decimal = (x) => (Number.isInteger(x) ? `${x}.0` : String(x));         // as Python writes it: 1.0
  /** build() of pqc/cbom.py. */
  function cbom(report, now = new Date()) {
    return { bomFormat: "CycloneDX", specVersion: "1.6", serialNumber: `urn:uuid:${uuid()}`, version: 1,
      metadata: { timestamp: now.toISOString().replace(/\.\d+Z$/, "Z"),
        tools: { components: [{ type: "application", name: "pqc-readiness", version: P.version, externalReferences: [{ type: "vcs", url: "https://github.com/Gabriel-ESILV/pqc-readiness" }] }] },
        component: { type: "application", "bom-ref": "target", name: String(report.target) },
        properties: [...(report.score === null ? [] : [prop("score", String(report.score)), prop("grade", report.grade)]),
          ...(report.score === null || (report.read_share ?? null) === null ? [] : [prop("read-share", decimal(report.read_share))]),
          ...IGN.rows(report.ignored).map(([label, n, reason]) => prop("ignored", `${label} (${n})` + (reason ? `: ${reason}` : "")))] },
      components: [...algorithms(report.findings), ...libraries(report.dependencies || []), ...certificates(report.certificates || [])],
      ...(report.partial ? { compositions: [{ aggregate: "incomplete", assemblies: ["target"] }] } : {}) };
  }

  return { dashboard, cbom };
});
