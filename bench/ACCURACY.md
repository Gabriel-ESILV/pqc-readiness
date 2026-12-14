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
| 6 (current) | `bench/round6/` (13 files) | 1.00 | 0.95 | 1.00 |

## Round 6 control: `bench/round6/` (never tuned on)

Written after the round-6 fixes (shell scripts are read: `openssl genrsa`, `-newkey rsa:N`, `-des3`, `ssh-keygen -t …`; Nimbus `RSASSA*`; OpenSSL `EVP_EC_gen` / `EVP_PKEY_EC`; every `secpNNN[kr]1` curve; `3DES_EDE` in TLS suite names; C and C++ function declarations no longer count as uses) and committed before the scanner was run on it, then measured once. It includes a Dockerfile, a file type the scanner does not read yet: its uses count as missed.

**Precision 1.00 · recall 0.95 · F1 0.97** (13 files, 57 labelled uses: 54 found, 0 false alarms, 3 missed). Among asymmetric findings, the exact algorithm (RSA, ECDSA, ECDH…) is right 94% of the time.

| Language | Precision | Recall | Found | False alarms | Missed |
|---|---|---|---|---|---|
| .cpp | 1.00 | 1.00 | 5 | 0 | 0 |
| .sh | 1.00 | 1.00 | 7 | 0 | 0 |
| Config | 1.00 | 0.73 | 8 | 0 | 3 |
| Go | 1.00 | 1.00 | 5 | 0 | 0 |
| Java | 1.00 | 1.00 | 3 | 0 | 0 |
| JavaScript | 1.00 | 1.00 | 6 | 0 | 0 |
| Kotlin | 1.00 | 1.00 | 3 | 0 | 0 |
| PHP | 1.00 | 1.00 | 3 | 0 | 0 |
| Python | 1.00 | 1.00 | 4 | 0 | 0 |
| Ruby | 1.00 | 1.00 | 3 | 0 | 0 |
| Swift | 1.00 | 1.00 | 7 | 0 | 0 |

<details><summary>Every error</summary>

| File | Line | Family | Expected | Reported |
|---|---|---|---|---|
| docker/Dockerfile | 3 | asym | RSA | — |
| docker/Dockerfile | 4 | AES128 | AES128 | — |
| docker/Dockerfile | 4 | asym | ECDH | — |

</details>

## Improvement corpora: `bench/corpus/` + earlier rounds

Optimistic by construction.

**Precision 1.00 · recall 1.00 · F1 1.00** (63 files, 391 labelled uses: 391 found, 0 false alarms, 0 missed). Among asymmetric findings, the exact algorithm (RSA, ECDSA, ECDH…) is right 96% of the time.

| Language | Precision | Recall | Found | False alarms | Missed |
|---|---|---|---|---|---|
| .sh | 1.00 | 1.00 | 3 | 0 | 0 |
| C | 1.00 | 1.00 | 16 | 0 | 0 |
| C# | 1.00 | 1.00 | 49 | 0 | 0 |
| Config | 1.00 | 1.00 | 68 | 0 | 0 |
| Go | 1.00 | 1.00 | 61 | 0 | 0 |
| Java | 1.00 | 1.00 | 35 | 0 | 0 |
| JavaScript | 1.00 | 1.00 | 22 | 0 | 0 |
| Kotlin | 1.00 | 1.00 | 10 | 0 | 0 |
| PHP | 1.00 | 1.00 | 9 | 0 | 0 |
| Python | 1.00 | 1.00 | 48 | 0 | 0 |
| Ruby | 1.00 | 1.00 | 10 | 0 | 0 |
| Rust | 1.00 | 1.00 | 29 | 0 | 0 |
| Swift | 1.00 | 1.00 | 11 | 0 | 0 |
| TypeScript | 1.00 | 1.00 | 20 | 0 | 0 |

<details><summary>Every error</summary>

| File | Line | Family | Expected | Reported |
|---|---|---|---|---|

</details>

## Known weaknesses

- Dockerfiles are not read: `RUN openssl genrsa …`, `ENV TLS_CIPHERS=…` (the 3 uses missed in round 6).
- Line by line, no data flow: `cipher.decrypt(data)` after `cipher = DES3.new(...)` is not linked to DES; a key size set on another line (`g.init(128)` after `KeyGenerator.getInstance("AES")`) is not seen.
- Round 6 is the first control without a false alarm and without a miss on the file types read; with 13 files and 57 uses, that is a good sign, not a proof: the next control will tell.
