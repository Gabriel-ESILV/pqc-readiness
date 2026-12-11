# Scanner accuracy

How often `pqc scan` is right, measured with `python -m bench.accuracy` on hand-labelled code. Labelling rules: [`bench/corpus/README.md`](corpus/README.md). The tests fail if any score drops.

**Method.** Each round, the scanner is improved while looking at the errors on the corpora of the previous rounds, then measured **once** on a new control corpus written afterwards. The control score is the honest one; the corpora used for improvements score high by construction. A control corpus is never edited to flatter the scanner.

| Round | Control corpus | Precision | Recall | Recall on file types the scanner reads |
|---|---|---|---|---|
| 1 | `bench/round1/` (10 files) | 0.96 | 0.84 | 0.84 |
| 2 | `bench/round2/` (9 files) | 0.96 | 0.77 | 0.91 |
| 3 | `bench/round3/` (10 files) | 1.00 | 0.82 | 0.91 |
| 4 | `bench/round4/` (9 files) | 1.00 | 0.86 | 0.90 |
| 5 (current) | `bench/round5/` (12 files) | 0.98 | 0.89 | 0.93 |

## Round 5 control: `bench/round5/` (never tuned on)

Written after the round-5 fixes (`.env` files are read; jwt-go `SigningMethodRS256` / `ES384`; Go `x509.ECDSAWithSHA1` and `DSAWithSHA1`; Android `KeyProperties.KEY_ALGORITHM_EC` and `KEY_ALGORITHM_3DES`; unquoted JWT algorithms at the end of a configuration line, such as `JWT_ALGORITHM=ES256`) and committed before the scanner was run on it, then measured once. It includes a shell script, a file type the scanner does not read yet: its uses count as missed.

**Precision 0.98 · recall 0.89 · F1 0.93** (12 files, 70 labelled uses: 62 found, 1 false alarms, 8 missed). Among asymmetric findings, the exact algorithm (RSA, ECDSA, ECDH…) is right 97% of the time.

| Language | Precision | Recall | Found | False alarms | Missed |
|---|---|---|---|---|---|
| .sh | 1.00 | 0.00 | 0 | 0 | 3 |
| C | 0.83 | 0.83 | 5 | 1 | 1 |
| C# | 1.00 | 1.00 | 5 | 0 | 0 |
| Config | 1.00 | 1.00 | 9 | 0 | 0 |
| Go | 1.00 | 0.90 | 9 | 0 | 1 |
| Java | 1.00 | 0.75 | 6 | 0 | 2 |
| PHP | 1.00 | 1.00 | 5 | 0 | 0 |
| Python | 1.00 | 1.00 | 7 | 0 | 0 |
| Ruby | 1.00 | 0.75 | 3 | 0 | 1 |
| Rust | 1.00 | 1.00 | 8 | 0 | 0 |
| TypeScript | 1.00 | 1.00 | 5 | 0 | 0 |

<details><summary>Every error</summary>

| File | Line | Family | Expected | Reported |
|---|---|---|---|---|
| go/server.go | 17 | DES | DES | — |
| java/TokenVerifier.java | 15 | asym | RSA | — |
| java/TokenVerifier.java | 18 | asym | RSA | — |
| shell/bootstrap.sh | 4 | asym | RSA | — |
| shell/bootstrap.sh | 5 | SHA1 | SHA1 | — |
| shell/bootstrap.sh | 6 | asym | ECDSA | — |
| c/keys.c | 4 | asym | — | RSA |
| c/keys.c | 22 | asym | ECDSA | — |
| ruby/sso.rb | 14 | asym | ECDSA | — |

</details>

## Improvement corpora: `bench/corpus/` + earlier rounds

Optimistic by construction.

**Precision 1.00 · recall 1.00 · F1 1.00** (51 files, 321 labelled uses: 321 found, 0 false alarms, 0 missed). Among asymmetric findings, the exact algorithm (RSA, ECDSA, ECDH…) is right 96% of the time.

| Language | Precision | Recall | Found | False alarms | Missed |
|---|---|---|---|---|---|
| C | 1.00 | 1.00 | 10 | 0 | 0 |
| C# | 1.00 | 1.00 | 44 | 0 | 0 |
| Config | 1.00 | 1.00 | 59 | 0 | 0 |
| Go | 1.00 | 1.00 | 51 | 0 | 0 |
| Java | 1.00 | 1.00 | 27 | 0 | 0 |
| JavaScript | 1.00 | 1.00 | 22 | 0 | 0 |
| Kotlin | 1.00 | 1.00 | 10 | 0 | 0 |
| PHP | 1.00 | 1.00 | 4 | 0 | 0 |
| Python | 1.00 | 1.00 | 41 | 0 | 0 |
| Ruby | 1.00 | 1.00 | 6 | 0 | 0 |
| Rust | 1.00 | 1.00 | 21 | 0 | 0 |
| Swift | 1.00 | 1.00 | 11 | 0 | 0 |
| TypeScript | 1.00 | 1.00 | 15 | 0 | 0 |

<details><summary>Every error</summary>

| File | Line | Family | Expected | Reported |
|---|---|---|---|---|

</details>

## Known weaknesses

- Shell scripts are not read: `openssl genrsa`, `openssl req -sha1`, `ssh-keygen -t ecdsa` (3 of the 8 uses missed in round 5).
- Line by line, no data flow: `cipher.decrypt(data)` after `cipher = DES3.new(...)` is not linked to DES; a key size set on another line is not seen.
- Round 5 also missed Nimbus `RSASSAVerifier`, OpenSSL `EVP_EC_gen` and Ruby's `secp384r1` (only `secp256r1`/`k1` are known), and the 3DES in Go's `TLS_RSA_WITH_3DES_EDE_CBC_SHA`; it flagged a C function named `make_rsa_key` (function declarations are only recognised in the other languages).
