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
| 10 | `bench/round10/` (12 files) | 0.98 | 0.88 | 0.88 |
| 11 (current) | `bench/round11/` (12 files) | 1.00 | 0.98 | 0.98 |

## Round 11 control: `bench/round11/` (never tuned on)

Written after the round-11 fixes (`EdDSA`, `DHKEM`, `ffdhe` groups, `ec_paramgen_curve`, camelCase `ecdh…` names, hybrid names with underscores, Python parameters named after the primitive) and committed before the scanner was run on it (`2312f27`), then measured once. Code from the migration period, classical and post-quantum side by side, with frameworks not seen before: .NET 10 `MLKem`, CryptoKit `MLKEM768` and X-Wing, Ktor, phpseclib, Spring, AWS ACM, GitLab CI, Helm, Python `ssl`, Go `crypto/tls`; traps: URLs without quotes in YAML, explanations in strings. The one error was reviewed: it is the scanner's.

**Precision 1.00 · recall 0.98 · F1 0.99** (12 files, 56 labelled uses: 55 found, 0 false alarms, 1 missed). Among asymmetric findings, the exact algorithm (RSA, ECDSA, ECDH…) is right 88% of the time.

| Language | Precision | Recall | Found | False alarms | Missed |
|---|---|---|---|---|---|
| C# | 1.00 | 1.00 | 5 | 0 | 0 |
| Config | 1.00 | 1.00 | 13 | 0 | 0 |
| Go | 1.00 | 1.00 | 4 | 0 | 0 |
| JavaScript | 1.00 | 1.00 | 6 | 0 | 0 |
| Kotlin | 1.00 | 1.00 | 6 | 0 | 0 |
| PHP | 1.00 | 1.00 | 5 | 0 | 0 |
| Python | 1.00 | 1.00 | 6 | 0 | 0 |
| Ruby | 1.00 | 0.75 | 3 | 0 | 1 |
| Swift | 1.00 | 1.00 | 7 | 0 | 0 |

<details><summary>Every error</summary>

| File | Line | Family | Expected | Reported |
|---|---|---|---|---|
| ruby/token.rb | 6 | asym | ECDSA | — |

</details>

## Improvement corpora: `bench/corpus/` + earlier rounds

Optimistic by construction.

**Precision 1.00 · recall 1.00 · F1 1.00** (127 files, 669 labelled uses: 669 found, 1 false alarm, 0 missed). Among asymmetric findings, the exact algorithm (RSA, ECDSA, ECDH…) is right 94% of the time.

| Language | Precision | Recall | Found | False alarms | Missed |
|---|---|---|---|---|---|
| .hcl | 1.00 | 1.00 | 5 | 0 | 0 |
| .tfvars | 1.00 | 1.00 | 3 | 0 | 0 |
| C | 1.00 | 1.00 | 35 | 0 | 0 |
| C# | 1.00 | 1.00 | 54 | 0 | 0 |
| C++ | 1.00 | 1.00 | 14 | 0 | 0 |
| Config | 1.00 | 1.00 | 129 | 0 | 0 |
| Docker | 1.00 | 1.00 | 13 | 0 | 0 |
| Go | 1.00 | 1.00 | 87 | 0 | 0 |
| Java | 1.00 | 1.00 | 56 | 0 | 0 |
| JavaScript | 1.00 | 1.00 | 34 | 0 | 0 |
| Kotlin | 1.00 | 1.00 | 18 | 0 | 0 |
| PHP | 1.00 | 1.00 | 19 | 0 | 0 |
| Python | 1.00 | 1.00 | 71 | 0 | 0 |
| Ruby | 1.00 | 1.00 | 17 | 0 | 0 |
| Rust | 1.00 | 1.00 | 44 | 0 | 0 |
| Shell | 1.00 | 1.00 | 17 | 0 | 0 |
| Swift | 1.00 | 1.00 | 22 | 0 | 0 |
| TypeScript | 0.97 | 1.00 | 31 | 1 | 0 |

<details><summary>Every error</summary>

| File | Line | Family | Expected | Reported |
|---|---|---|---|---|
| round8/typescript/keys.ts | 7 | MD5 | — | MD5 |

</details>

## Known weaknesses

- An elliptic-curve key named only `EC` (Ruby's `OpenSSL::PKey::EC.generate`) is missed: `EC` alone is too short to match without context (the round-11 miss).
- An identifier that only mentions an algorithm (`md5Audit` as a route key) is reported, like a variable that holds one (round 8): telling them apart would need to know what the variable holds.
- Line by line, no data flow: `cipher.decrypt(data)` after `cipher = DES3.new(...)` is not linked to DES; a key size set on another line (`g.init(128)` after `KeyGenerator.getInstance("AES")`) is not seen.
- Rounds 6 to 11 (334 uses in 76 files): 4 false alarms in all. Recall depends on how far a corpus is from what the rules know: 0.88 on round 10, the first aimed at post-quantum code; 0.98 on round 11, migration-period code written after fixing round 10.

