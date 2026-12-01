"""Les démonstrations du site doivent être exactes :
- docs/mlkem.js (ML-KEM-768 en JavaScript) identique octet par octet à kyber-py ;
- docs/shor.js : distribution de mesure exacte et attaque réussie sur chaque clé RSA miniature."""
import hashlib
import json
import os
import shutil
import subprocess

import pytest
from kyber_py.ml_kem import ML_KEM_768 as K

DOCS = os.path.join(os.path.dirname(__file__), "..", "docs")
NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(NODE is None, reason="Node.js absent")


def run_node(script, payload):
    out = subprocess.run([NODE, "-e", script, os.path.abspath(DOCS), json.dumps(payload)],
                         capture_output=True, text=True, check=True)
    return json.loads(out.stdout)


def test_mlkem_js_matches_reference():
    vecs = []
    for i in range(3):
        d, z, m = bytes([i] * 32), bytes([i + 7] * 32), bytes([i + 13] * 32)
        ek, dk = K._keygen_internal(d, z)
        key, c = K._encaps_internal(ek, m)
        bad = bytearray(c); bad[0] ^= 1
        vecs.append({"d": d.hex(), "z": z.hex(), "m": m.hex(), "bad": bytes(bad).hex(),
                     "ek": ek.hex(), "dk": dk.hex(), "c": c.hex(), "K": key.hex(),
                     "Kbad": K._decaps_internal(dk, bytes(bad)).hex()})
    script = """
const M = require(process.argv[1] + '/mlkem.js'), V = JSON.parse(process.argv[2]);
const hx = (b) => Buffer.from(b).toString('hex'), bx = (h) => new Uint8Array(Buffer.from(h, 'hex'));
console.log(JSON.stringify(V.map((v) => { const {ek, dk} = M.keygenInternal(bx(v.d), bx(v.z)); const {K, c} = M.encapsInternal(ek, bx(v.m));
  return {ek: hx(ek), dk: hx(dk), c: hx(c), K: hx(K), K2: hx(M.decapsInternal(dk, c)), Kbad: hx(M.decapsInternal(dk, bx(v.bad)))}; })));
"""
    for v, r in zip(vecs, run_node(script, vecs)):
        assert (r["ek"], r["dk"], r["c"], r["K"]) == (v["ek"], v["dk"], v["c"], v["K"])
        assert r["K2"] == v["K"]          # Alice retrouve le secret de Bob
        assert r["Kbad"] == v["Kbad"]     # rejet implicite d'un chiffré altéré, comme la référence


def test_sha3_js_matches_hashlib():
    msgs = ["", "616263", bytes(range(256)).hex() * 2]
    script = """
const M = require(process.argv[1] + '/mlkem.js'), V = JSON.parse(process.argv[2]);
const hx = (b) => Buffer.from(b).toString('hex'), bx = (h) => new Uint8Array(Buffer.from(h, 'hex'));
console.log(JSON.stringify(V.map((m) => [hx(M.sha3_256(bx(m))), hx(M.sha3_512(bx(m))), hx(M.shake128(bx(m), 500)), hx(M.shake256(bx(m), 200))])));
"""
    for m, r in zip(msgs, run_node(script, msgs)):
        b = bytes.fromhex(m)
        assert r == [hashlib.sha3_256(b).hexdigest(), hashlib.sha3_512(b).hexdigest(),
                     hashlib.shake_128(b).hexdigest(500), hashlib.shake_256(b).hexdigest(200)]


def test_shor_js_is_exact_and_breaks_every_key():
    script = """
const S = require(process.argv[1] + '/shor.js'); let st = 3; const rng = () => ((st = (st * 1664525 + 1013904223) >>> 0) / 4294967296);
const out = {};
// distribution exacte vs transformée de Fourier explicite (N = 21, a = 2)
const D = S.distribution(21, 2), vals = []; for (let x = 0; x < D.Q; x++) vals.push(S.powmod(2, x, 21));
let err = 0; for (const y of [0, 3, 85, 170, 300]) { let tot = 0; for (const c of new Set(vals)) { let re = 0, im = 0;
  for (let x = 0; x < D.Q; x++) if (vals[x] === c) { re += Math.cos(2 * Math.PI * x * y / D.Q); im += Math.sin(2 * Math.PI * x * y / D.Q); } tot += re * re + im * im; }
  err = Math.max(err, Math.abs(tot / D.Q ** 2 - D.P[y])); }
out.err = err;
out.keys = [[7, 13], [11, 13], [11, 17], [13, 17], [13, 19]].map(([p, q]) => { const k = S.rsaKey(p, q), N = k.N; let ok = 0;
  for (let t = 0; t < 20; t++) { const a = S.pickBase(N, rng), D = S.distribution(N, a), draw = S.sampler(D.P, rng); let res, n = 0;
    do { res = S.tryMeasurement(draw(), D.Q, N, a); n++; } while (!res.r && n < 60);
    const f = res.r ? S.factorFromPeriod(a, res.r, N) : {ok: false};
    if (f.ok && f.p * f.q === N && S.decrypt(S.encrypt(80, k.e, N), S.modinv(k.e, (f.p - 1) * (f.q - 1)), N) === 80) ok++; }
  return ok; });
console.log(JSON.stringify(out));
"""
    r = run_node(script, {})
    assert r["err"] < 1e-12
    assert all(ok >= 19 for ok in r["keys"])


def test_aes_js_matches_cryptography():
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    script = """
const A = require(process.argv[1] + "/aes.js"), cases = JSON.parse(process.argv[2]);
console.log(JSON.stringify(cases.map(([k, p]) => A.hex(A.encrypt(A.fromHex(k), A.fromHex(p))))));
"""
    rng = __import__("random").Random(7)
    cases = [[bytes(rng.randrange(256) for _ in range(16)).hex(), bytes(rng.randrange(256) for _ in range(16)).hex()] for _ in range(20)]
    out = run_node(script, cases)
    for (k, p), c in zip(cases, out):
        enc = Cipher(algorithms.AES(bytes.fromhex(k)), modes.ECB()).encryptor()
        assert enc.update(bytes.fromhex(p)) + enc.finalize() == bytes.fromhex(c)


def test_lattice_js_estimate_and_attack():
    from pqc.lattice import predicted_beta
    script = """
const L = require(process.argv[1] + "/lattice.js"), ns = JSON.parse(process.argv[2]);
const est = ns.map((n) => L.predictedBeta(n));
const atk = [20, 35].map((n) => { const r = L.run(L.instance(n, 5), 10); return r.ok; });
console.log(JSON.stringify({est, atk}));
"""
    ns = [60, 90, 120, 200, 512, 768]
    out = run_node(script, ns)
    assert out["est"] == [predicted_beta(n, n, best_m=False) for n in ns]
    assert all(out["atk"])
