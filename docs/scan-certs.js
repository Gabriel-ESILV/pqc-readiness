/* scan-certs.js — pqc/certs.py in the browser: X.509 certificates and private keys found in a project scanned in the
 * page. Reads PEM and DER with a small DER reader; for each certificate: subject, issuer, validity, public key,
 * signature algorithm and what a quantum computer, or plain age, does to them. A private key is only described
 * (type, size, file): its content never leaves this function. The tables come from pqc/certs.py (and the OID names
 * of the `cryptography` package) through docs/scan-rules.js; tests/test_scan_certs_js.py checks every result
 * against the Python module. */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory(root.PQC_RULES);
  else root.PQCCerts = factory(root.PQC_RULES);
})(typeof self !== "undefined" ? self : this, function (R) {
  "use strict";
  const C = R.certs;
  const EXTS = new Set(C.exts), SKIP = new Set(C.skipDirs);
  const has = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
  const cmpStr = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

  /* ------------------------------------------------------------ DER */
  function tlv(b, i, end) {
    if (i + 2 > end) throw new Error("DER: truncated");
    const tag = b[i];
    let len = b[i + 1], h = 2;
    if (len & 0x80) {
      const n = len & 0x7f;
      if (n < 1 || n > 4 || i + 2 + n > end) throw new Error("DER: length");
      len = 0;
      for (let k = 0; k < n; k++) len = len * 256 + b[i + 2 + k];
      h = 2 + n;
    }
    if (i + h + len > end) throw new Error("DER: overrun");
    return { tag, start: i, body: i + h, end: i + h + len };
  }
  function kids(b, node) {
    const out = [];
    for (let i = node.body; i < node.end;) { const t = tlv(b, i, node.end); out.push(t); i = t.end; }
    return out;
  }
  function expect(node, tag) { if (node.tag !== tag) throw new Error(`DER: tag ${node.tag} instead of ${tag}`); return node; }
  function oid(b, node) {
    expect(node, 0x06);
    const parts = [];
    let v = 0;
    for (let i = node.body; i < node.end; i++) {
      v = v * 128 + (b[i] & 0x7f);
      if (!(b[i] & 0x80)) { parts.push(v); v = 0; }
    }
    if (!parts.length) throw new Error("DER: empty OID");
    const f = parts[0], first = f < 40 ? [0, f] : f < 80 ? [1, f - 40] : [2, f - 80];
    return [...first, ...parts.slice(1)].join(".");
  }
  function intBits(b, node) {             // the bit length of a positive INTEGER (int.bit_length())
    expect(node, 0x02);
    let i = node.body;
    while (i < node.end - 1 && b[i] === 0) i++;
    if (i >= node.end || b[i] === 0) return 0;
    let x = b[i], bits = 0;
    while (x) { bits++; x >>= 1; }
    return (node.end - i - 1) * 8 + bits;
  }
  const bitStringBody = (b, node) => { expect(node, 0x03); return { tag: 0x03, start: node.body + 1, body: node.body + 1, end: node.end }; };

  /* ------------------------------------------------------------ names */
  const SHORT = { "2.5.4.3": "CN", "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.6": "C", "2.5.4.9": "STREET",
    "0.9.2342.19200300.100.1.25": "DC", "0.9.2342.19200300.100.1.1": "UID" };
  function str(b, node) {
    const bytes = b.subarray(node.body, node.end);
    switch (node.tag) {
      case 0x0c: return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
      case 0x1e: { let s = ""; for (let i = 0; i + 1 < bytes.length; i += 2) s += String.fromCharCode((bytes[i] << 8) | bytes[i + 1]); return s; }
      case 0x1c: { let s = ""; for (let i = 0; i + 3 < bytes.length; i += 4) s += String.fromCodePoint(((bytes[i] << 24) | (bytes[i + 1] << 16) | (bytes[i + 2] << 8) | bytes[i + 3]) >>> 0); return s; }
      case 0x13: case 0x16: case 0x12: case 0x1a: case 0x14: return String.fromCharCode(...bytes);
      default: throw new Error("DER: name value type");
    }
  }
  function name(b, node) {
    return kids(b, expect(node, 0x30)).map((set) => kids(b, expect(set, 0x31)).map((atv) => {
      const [o, v] = kids(b, expect(atv, 0x30));
      return [oid(b, o), str(b, v)];
    }));
  }
  function escape(v) {
    if (!v) return "";
    v = v.replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/\+/g, "\\+").replace(/,/g, "\\,").replace(/;/g, "\\;")
      .replace(/</g, "\\<").replace(/>/g, "\\>").replace(/\0/g, "\\00");
    if (v[0] === "#" || v[0] === " ") v = "\\" + v;
    if (v[v.length - 1] === " ") v = v.slice(0, -1) + "\\ ";
    return v;
  }
  function display(rdns) {                // _name(): the CN, or the RFC 4514 string when there is none
    for (const rdn of rdns) for (const [o, v] of rdn) if (o === "2.5.4.3") return v;
    return [...rdns].reverse().map((rdn) => rdn.map(([o, v]) => `${SHORT[o] || o}=${escape(v)}`).join("+")).join(",");
  }
  const sameName = (a, b) => JSON.stringify(a.map((r) => r.map((x) => x.join("\u0001")).sort())) === JSON.stringify(b.map((r) => r.map((x) => x.join("\u0001")).sort()));

  /* ------------------------------------------------------------ time */
  function time(b, node) {
    const s = String.fromCharCode(...b.subarray(node.body, node.end));
    let m;
    if (node.tag === 0x17 && (m = /^(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)Z$/.exec(s))) {
      const y = +m[1] < 50 ? 2000 + +m[1] : 1900 + +m[1];
      return Date.UTC(y, +m[2] - 1, +m[3], +m[4], +m[5], +m[6]);
    }
    if (node.tag === 0x18 && (m = /^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(?:\.\d+)?Z$/.exec(s))) return Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]);
    throw new Error("DER: time");
  }
  const day = (t) => new Date(t).toISOString().slice(0, 10);

  /* ------------------------------------------------------------ keys */
  const MLDSA = { "2.16.840.1.101.3.4.3.17": "ML-DSA-44", "2.16.840.1.101.3.4.3.18": "ML-DSA-65", "2.16.840.1.101.3.4.3.19": "ML-DSA-87" };
  const XDH = { "1.3.101.110": "X25519", "1.3.101.111": "X448" };
  function keyInfo(b, alg, keyBits, isPrivate) {
    const [o, params] = kids(b, expect(alg, 0x30));
    const id = oid(b, o);
    if (id === "1.2.840.113549.1.1.1") {
      const seq = kids(b, expect(tlv(b, keyBits.body, keyBits.end), 0x30));
      return ["RSA", intBits(b, seq[isPrivate ? 1 : 0])];
    }
    if (id === "1.2.840.10045.2.1") {
      let curve = params && params.tag === 0x06 ? oid(b, params) : null;
      if (!curve && isPrivate) curve = ecPrivateCurve(b, tlv(b, keyBits.body, keyBits.end));
      if (!curve || !has(C.curves, curve)) throw new Error("EC curve");
      return [`EC ${C.curves[curve][0]}`, C.curves[curve][1]];
    }
    if (id === "1.3.101.112") return ["Ed25519", 256];
    if (id === "1.3.101.113") return ["Ed448", 456];
    if (id === "1.2.840.10040.4.1") {
      if (!params || params.tag !== 0x30) throw new Error("DSA parameters");
      return ["DSA", intBits(b, kids(b, params)[0])];
    }
    if (has(MLDSA, id)) return [MLDSA[id], null];
    if (has(XDH, id)) return [XDH[id] + (isPrivate ? "PrivateKey" : "PublicKey"), null];
    throw new Error("unsupported key");
  }
  function ecPrivateCurve(b, seq) {         // ECPrivateKey: version, privateKey, [0] parameters, [1] publicKey
    const k = kids(b, expect(seq, 0x30));
    const p = k.find((x) => x.tag === 0xa0);
    if (!p) return null;
    const inner = tlv(b, p.body, p.end);
    return inner.tag === 0x06 ? oid(b, inner) : null;
  }

  /* ------------------------------------------------------------ PEM */
  const latin1 = (u8) => { let s = ""; for (let i = 0; i < u8.length; i += 8192) s += String.fromCharCode(...u8.subarray(i, i + 8192)); return s; };
  function b64(s) {
    const clean = s.replace(/\s+/g, "");
    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(clean) || clean.length % 4 === 1) throw new Error("PEM: base64");
    const bin = atob(clean), out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function pemBody(block) {
    const lines = block.split(/\r?\n/).slice(1, -1);
    if (lines.some((l) => l.includes(":"))) throw new Error("PEM: headers");   // Proc-Type / DEK-Info: an encrypted key
    return b64(lines.join(""));
  }

  /* ------------------------------------------------------------ certificates */
  const T = (k, lang, vars = {}) => C.t[k][lang].replace(/\{(\w+)\}/g, (_, v) => vars[v]);

  function certEntry(der, rel, now, lang) {
    const top = tlv(der, 0, der.length);
    if (top.end !== der.length) throw new Error("DER: trailing data");
    const [tbs, sigAlg] = kids(der, expect(top, 0x30));
    let f = kids(der, expect(tbs, 0x30));
    if (f[0].tag === 0xa0) f = f.slice(1);
    const [, , issuerN, validity, subjectN, spki, ...rest] = f;
    const issuer = name(der, issuerN), subject = name(der, subjectN);
    const [nb, na] = kids(der, expect(validity, 0x30));
    const notBefore = time(der, nb), notAfter = time(der, na);
    const [alg, bits] = kids(der, expect(spki, 0x30));
    const pkOid = oid(der, kids(der, alg)[0]);
    let algo, size;
    try { [algo, size] = keyInfo(der, alg, bitStringBody(der, bits), false); }
    catch (_) { algo = has(C.pubkeyOid, pkOid) ? C.pubkeyOid[pkOid] : pkOid; size = null; }
    const sigOid = oid(der, kids(der, expect(sigAlg, 0x30))[0]);
    const sig = has(C.sigOid, sigOid) ? C.sigOid[sigOid] : has(C.oidNames, sigOid) ? C.oidNames[sigOid] : "Unknown OID";
    let isCa = false;
    try {
      const ext = rest.find((x) => x.tag === 0xa3);
      if (ext) for (const e of kids(der, expect(tlv(der, ext.body, ext.end), 0x30))) {
        const parts = kids(der, expect(e, 0x30));
        if (oid(der, parts[0]) !== "2.5.29.19") continue;
        const val = parts[parts.length - 1], bc = kids(der, expect(tlv(der, expect(val, 0x04).body, val.end), 0x30));
        isCa = bc.length > 0 && bc[0].tag === 0x01 && der[bc[0].body] !== 0;
      }
    } catch (_) { isCa = false; }
    const issues = [];
    let risk = "INFO";
    if (algo.startsWith("ML-DSA")) issues.push(T("pq", lang));
    else { issues.push(T("quantum", lang)); risk = "CRITICAL"; }
    if (algo === "RSA" && size && size < 2048) issues.push(T("weak_rsa", lang));
    if (/^(md5|sha1|ecdsa-with-SHA1|dsa-with-SHA1)/i.test(sig)) issues.push(T("weak_sig", lang, { s: sig }));
    const days = Math.floor((notAfter - now) / 864e5);
    if (notAfter < now) issues.push(T("expired", lang, { d: day(notAfter) }));
    else if (days <= C.soonDays) issues.push(T("soon", lang, { d: day(notAfter), n: days }));
    let subj = "", iss = "";
    try { subj = display(subject); } catch (_) { /* as _name() */ }
    try { iss = display(issuer); } catch (_) { /* as _name() */ }
    return { kind: "certificate", file: rel, subject: subj, issuer: iss, self_signed: sameName(subject, issuer), ca: !!isCa,
      not_before: day(notBefore), not_after: day(notAfter), expired: notAfter < now, key: algo, key_size: size,
      signature: sig, risk, issues };
  }

  const FALLBACK = { "RSA PRIVATE KEY": "RSA", "EC PRIVATE KEY": "EC", "DSA PRIVATE KEY": "DSA", "OPENSSH PRIVATE KEY": "OpenSSH" };
  function privateEntry(block, label, rel, lang) {
    if (label.includes("ENCRYPTED"))
      return { kind: "private-key", file: rel, key: "?", key_size: null, risk: "HIGH", issues: [T("private", lang), T("encrypted", lang)] };
    let algo, size;
    try {
      const der = pemBody(block), top = tlv(der, 0, der.length);
      if (top.end !== der.length) throw new Error("DER: trailing data");
      const k = kids(der, expect(top, 0x30));
      if (label === "PRIVATE KEY") [algo, size] = keyInfo(der, k[1], expect(k[2], 0x04), true);
      else if (label === "RSA PRIVATE KEY") [algo, size] = ["RSA", intBits(der, k[1])];
      else if (label === "DSA PRIVATE KEY") [algo, size] = ["DSA", intBits(der, k[1])];
      else if (label === "EC PRIVATE KEY") {
        const curve = ecPrivateCurve(der, top);
        if (!curve || !has(C.curves, curve)) throw new Error("EC curve");
        [algo, size] = [`EC ${C.curves[curve][0]}`, C.curves[curve][1]];
      } else throw new Error("unsupported");
    } catch (_) { algo = has(FALLBACK, label) ? FALLBACK[label] : "?"; size = null; }
    return { kind: "private-key", file: rel, key: algo, key_size: size, risk: "HIGH", issues: [T("private", lang)] };
  }

  /** read_file(): every certificate and private key in one file (bytes). */
  function readFile(bytes, rel, now, lang) {
    if (bytes.length > C.maxBytes) return [];
    const text = latin1(bytes), out = [];
    const blocks = [...text.matchAll(/-----BEGIN ([A-Z0-9 ]+)-----\r?\n[\s\S]*?-----END \1-----/g)];
    for (const m of blocks) {
      const label = m[1];
      if (label === "CERTIFICATE" || label === "TRUSTED CERTIFICATE" || label === "X509 CERTIFICATE") {
        try { out.push(certEntry(pemBody(m[0]), rel, now, lang)); } catch (_) { /* unreadable: skipped, as in the tool */ }
      } else if (label.endsWith("PRIVATE KEY")) out.push(privateEntry(m[0], label, rel, lang));
    }
    if (!blocks.length && bytes[0] === 0x30) {
      try { out.push(certEntry(bytes, rel, now, lang)); } catch (_) { /* not a certificate */ }
    }
    return out;
  }

  const dirOf = (rel) => rel.split("/").slice(0, -1);
  /** Would scan_certificates() open this file? */
  function wanted(rel) {
    if (dirOf(rel).some((d) => SKIP.has(d))) return false;
    const fn = rel.split("/").pop(), dot = fn.lastIndexOf(".");
    return dot > 0 && EXTS.has(fn.slice(dot).toLowerCase());
  }

  /** scan_certificates() for already-read files [{rel, bytes}], in os.walk order. now: a time in ms (Date.now()). */
  function scan(files, lang, now = Date.now()) {
    const parts = (rel) => rel.split("/");
    const order = files.filter((f) => wanted(f.rel)).sort((a, b) => {
      const x = parts(a.rel), y = parts(b.rel);
      for (let i = 0; i < Math.min(x.length, y.length) - 1; i++) if (x[i] !== y[i]) return cmpStr(x[i], y[i]);
      if (x.length !== y.length) return x.length - y.length;        // a folder's own files before its sub-folders
      return cmpStr(x[x.length - 1], y[y.length - 1]);
    });
    return order.flatMap((f) => readFile(f.bytes, f.rel, now, lang));
  }

  /** to_markdown() of pqc/certs.py. */
  function markdown(items, lang) {
    if (!items.length) return "";
    const rows = [C.md.head[lang], C.md.cols[lang], "|---|---|---|---|---|---|"], sep = C.md.sep[lang];
    for (const c of items) {
      const key = c.key + (c.key_size && (c.key === "RSA" || c.key === "DSA") ? ` ${c.key_size}` : "");
      if (c.kind === "certificate") rows.push(`| \`${c.file}\` | ${c.subject.replace(/\|/g, "/") + (c.ca ? " (CA)" : "")} | ${key} | ${c.signature} | ${c.not_after} | ${c.issues.join(sep)} |`);
      else rows.push(`| \`${c.file}\` | 🔑 ${C.md.private[lang]} | ${key} | — | — | **${c.issues.join(sep)}** |`);
    }
    return rows.join("\n") + "\n";
  }

  return { readFile, wanted, scan, markdown, SKIP_DIRS: SKIP };
});
