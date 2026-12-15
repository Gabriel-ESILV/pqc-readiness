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
| 7 (current) | `bench/round7/` (15 files) | 1.00 | 0.95 | 0.95 |

## Round 7 control: `bench/round7/` (never tuned on)

Written after the round-7 fixes (Dockerfiles and Containerfiles are read; image names on `FROM` lines and `COPY --from=<stage>` are not uses) and committed before the scanner was run on it, then measured once (commit `744f232`, measured in the next one). Half of it is Docker: a multi-stage Dockerfile, a Containerfile, an nginx image and a compose file, plus eleven other files with traps (prose, image and stage names, a key size on another line).

**Precision 1.00 · recall 0.95 · F1 0.97** (15 files, 60 labelled uses: 57 found, 0 false alarms, 3 missed). Among asymmetric findings, the exact algorithm (RSA, ECDSA, ECDH…) is right 88% of the time.

| Language | Precision | Recall | Found | False alarms | Missed |
|---|---|---|---|---|---|
| C# | 1.00 | 1.00 | 5 | 0 | 0 |
| Config | 1.00 | 1.00 | 12 | 0 | 0 |
| Docker | 1.00 | 1.00 | 10 | 0 | 0 |
| Go | 1.00 | 1.00 | 6 | 0 | 0 |
| Java | 1.00 | 1.00 | 6 | 0 | 0 |
| Kotlin | 1.00 | 0.33 | 1 | 0 | 2 |
| Python | 1.00 | 0.80 | 4 | 0 | 1 |
| Rust | 1.00 | 1.00 | 7 | 0 | 0 |
| Shell | 1.00 | 1.00 | 3 | 0 | 0 |
| TypeScript | 1.00 | 1.00 | 3 | 0 | 0 |

<details><summary>Every error</summary>

| File | Line | Family | Expected | Reported |
|---|---|---|---|---|
| kotlin/Pairing.kt | 12 | asym | ECDH | — |
| kotlin/Pairing.kt | 18 | asym | ECDH | — |
| python/tokens.py | 21 | PQC | PQC | — |

</details>

## Improvement corpora: `bench/corpus/` + earlier rounds

Optimistic by construction.

**Precision 1.00 · recall 1.00 · F1 1.00** (76 files, 448 labelled uses: 448 found, 0 false alarms, 0 missed). Among asymmetric findings, the exact algorithm (RSA, ECDSA, ECDH…) is right 96% of the time.

| Language | Precision | Recall | Found | False alarms | Missed |
|---|---|---|---|---|---|
| .cpp | 1.00 | 1.00 | 5 | 0 | 0 |
| C | 1.00 | 1.00 | 16 | 0 | 0 |
| C# | 1.00 | 1.00 | 49 | 0 | 0 |
| Config | 1.00 | 1.00 | 76 | 0 | 0 |
| Docker | 1.00 | 1.00 | 3 | 0 | 0 |
| Go | 1.00 | 1.00 | 66 | 0 | 0 |
| Java | 1.00 | 1.00 | 38 | 0 | 0 |
| JavaScript | 1.00 | 1.00 | 28 | 0 | 0 |
| Kotlin | 1.00 | 1.00 | 13 | 0 | 0 |
| PHP | 1.00 | 1.00 | 12 | 0 | 0 |
| Python | 1.00 | 1.00 | 52 | 0 | 0 |
| Ruby | 1.00 | 1.00 | 13 | 0 | 0 |
| Rust | 1.00 | 1.00 | 29 | 0 | 0 |
| Shell | 1.00 | 1.00 | 10 | 0 | 0 |
| Swift | 1.00 | 1.00 | 18 | 0 | 0 |
| TypeScript | 1.00 | 1.00 | 20 | 0 | 0 |

<details><summary>Every error</summary>

| File | Line | Family | Expected | Reported |
|---|---|---|---|---|

</details>

## Known weaknesses

- Java's `"XDH"` algorithm name (X25519 / X448 key agreement in `KeyPairGenerator` and `KeyAgreement`) is not recognised (2 of the 3 uses missed in round 7).
- The Python `cryptography` post-quantum classes (`mldsa.MLDSA65PrivateKey`) are not recognised as post-quantum (the third miss): they are informational, so nothing vulnerable is hidden, but the inventory is incomplete.
- Line by line, no data flow: `cipher.decrypt(data)` after `cipher = DES3.new(...)` is not linked to DES; a key size set on another line (`g.init(128)` after `KeyGenerator.getInstance("AES")`) is not seen.
- Two controls in a row without a false alarm (rounds 6 and 7, 117 uses in 28 files): the masks for prose, declarations and image names hold. Recall stays the weak side: each new corpus finds a few identifiers the rules do not know yet.

