# Scanner accuracy

How often `pqc scan` is right, measured with `python -m bench.accuracy` on hand-labelled code. Labelling rules: [`bench/corpus/README.md`](corpus/README.md). The tests fail if any score drops.

**Method.** Each round, the scanner is improved while looking at the errors on the corpora of the previous rounds, then measured **once** on a new control corpus written afterwards. The control score is the honest one; the corpora used for improvements score high by construction. A control corpus is never edited to flatter the scanner.

| Round | Control corpus | Precision | Recall | Recall on file types the scanner reads |
|---|---|---|---|---|
| 1 | `bench/round1/` (10 files) | 0.96 | 0.84 | 0.84 |
| 2 | `bench/round2/` (9 files) | 0.96 | 0.77 | 0.91 |
| 3 | `bench/round3/` (10 files) | 1.00 | 0.82 | 0.91 |
| 4 | `bench/round4/` (9 files) | 1.00 | 0.86 | 0.90 |
| 5 | `bench/round5/` (12 files) | 0.98 | 0.89 | 0.93 |
| 6 | `bench/round6/` (13 files) | 1.00 | 0.95 | 1.00 |
| 7 | `bench/round7/` (15 files) | 1.00 | 0.95 | 0.95 |
| 8 | `bench/round8/` (12 files) | 0.98 | 0.98 | 0.98 |
| 9 | `bench/round9/` (12 files) | 0.96 | 0.98 | 0.98 |
| 10 (current) | `bench/round10/` (12 files) | 0.98 | 0.88 | 0.88 |

## Round 10 control: `bench/round10/` (never tuned on)

Written after the round-10 fixes (addresses are not uses even without quotes, nor nginx / Apache `location` paths; Crypto++ `DES_EDE3` and OpenSSL `EVP_des_*`) and committed before the scanner was run on it (`a306f48`), then measured once. Aimed at post-quantum code, which earlier corpora barely had: liboqs, Botan, Go `crypto/mlkem`, Java's KEM API, the Rust `ml-kem` crate, Python `mlkem`, hybrid group names, plus Vault, Istio, an SSH client configuration, `.tfvars` and a C header. The eight errors were reviewed against the rules above: all are the scanner's, no label was changed.

**Precision 0.98 · recall 0.88 · F1 0.93** (12 files, 58 labelled uses: 51 found, 1 false alarm, 7 missed). Among asymmetric findings, the exact algorithm (RSA, ECDSA, ECDH…) is right 89% of the time.

| Language | Precision | Recall | Found | False alarms | Missed |
|---|---|---|---|---|---|
| .hcl | 1.00 | 1.00 | 5 | 0 | 0 |
| .tfvars | 1.00 | 1.00 | 3 | 0 | 0 |
| C | 1.00 | 0.90 | 9 | 0 | 1 |
| C++ | 0.83 | 1.00 | 5 | 1 | 0 |
| Config | 1.00 | 0.92 | 11 | 0 | 1 |
| Go | 1.00 | 0.80 | 4 | 0 | 1 |
| Java | 1.00 | 0.83 | 5 | 0 | 1 |
| Python | 1.00 | 0.67 | 4 | 0 | 2 |
| Rust | 1.00 | 1.00 | 2 | 0 | 0 |
| Shell | 1.00 | 0.75 | 3 | 0 | 1 |

<details><summary>Every error</summary>

| File | Line | Family | Expected | Reported |
|---|---|---|---|---|
| yaml/istio.yaml | 21 | asym | ECDSA | — |
| go/mlkem.go | 24 | asym | ECDH | — |
| java/KemService.java | 24 | asym | DH | — |
| python/pqc_hybrid.py | 6 | PQC | PQC | — |
| python/pqc_hybrid.py | 6 | asym | ECDH | — |
| shell/rotate.bash | 7 | asym | ECDSA | — |
| c/legacy_keys.h | 7 | asym | DH | — |
| cpp/botan_tls.cpp | 10 | asym | — | ECDH |

</details>

## Improvement corpora: `bench/corpus/` + earlier rounds

Optimistic by construction.

**Precision 1.00 · recall 1.00 · F1 1.00** (115 files, 611 labelled uses: 611 found, 1 false alarm, 0 missed). Among asymmetric findings, the exact algorithm (RSA, ECDSA, ECDH…) is right 94% of the time.

| Language | Precision | Recall | Found | False alarms | Missed |
|---|---|---|---|---|---|
| C | 1.00 | 1.00 | 25 | 0 | 0 |
| C# | 1.00 | 1.00 | 54 | 0 | 0 |
| C++ | 1.00 | 1.00 | 9 | 0 | 0 |
| Config | 1.00 | 1.00 | 117 | 0 | 0 |
| Docker | 1.00 | 1.00 | 13 | 0 | 0 |
| Go | 1.00 | 1.00 | 82 | 0 | 0 |
| Java | 1.00 | 1.00 | 50 | 0 | 0 |
| JavaScript | 1.00 | 1.00 | 34 | 0 | 0 |
| Kotlin | 1.00 | 1.00 | 18 | 0 | 0 |
| PHP | 1.00 | 1.00 | 19 | 0 | 0 |
| Python | 1.00 | 1.00 | 65 | 0 | 0 |
| Ruby | 1.00 | 1.00 | 17 | 0 | 0 |
| Rust | 1.00 | 1.00 | 42 | 0 | 0 |
| Shell | 1.00 | 1.00 | 13 | 0 | 0 |
| Swift | 1.00 | 1.00 | 22 | 0 | 0 |
| TypeScript | 0.97 | 1.00 | 31 | 1 | 0 |

<details><summary>Every error</summary>

| File | Line | Family | Expected | Reported |
|---|---|---|---|---|
| round8/typescript/keys.ts | 7 | MD5 | — | MD5 |

</details>

## Known weaknesses

- Classical names that post-quantum code still carries are missed: `EdDSA` as a JWT algorithm, Java's `DHKEM`, the `ffdhe2048` group, OpenSSL's `ec_paramgen_curve`, and parameters or variables named after the algorithm in a camel or snake case the rules do not split (`peer_x25519`, `ecdhShared`): 7 of the 58 uses of round 10.
- A hybrid name written with underscores (`HYBRID_X25519_ML_KEM_768` in Botan) is reported as plain X25519 (the round-10 false alarm).
- An identifier that only mentions an algorithm (`md5Audit` as a route key) is reported, like a variable that holds one (round 8): telling them apart would need to know what the variable holds.
- Line by line, no data flow: `cipher.decrypt(data)` after `cipher = DES3.new(...)` is not linked to DES; a key size set on another line (`g.init(128)` after `KeyGenerator.getInstance("AES")`) is not seen.
- Rounds 6 to 10 (278 uses in 64 files): 4 false alarms in all. Precision holds; recall depends on how far a corpus is from what the rules know: 0.95–0.98 on familiar code, 0.88 on round 10's post-quantum code.

