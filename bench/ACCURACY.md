# Scanner accuracy

How often `pqc scan` is right, measured with `python -m bench.accuracy` on hand-labelled code. Labelling rules: [`bench/corpus/README.md`](corpus/README.md). The tests fail if any score drops.

**Method.** Each round, the scanner is improved while looking at the errors on the corpora of the previous rounds, then measured **once** on a new control corpus written afterwards. The control score is the honest one; the corpora used for improvements score high by construction. A control corpus is never edited to flatter the scanner.

| Round | Control corpus | Precision | Recall | Recall on file types the scanner reads |
|---|---|---|---|---|
| 1 | `bench/round1/` (10 files) | 0.96 | 0.84 | 0.84 |
| 2 | `bench/round2/` (9 files) | 0.96 | 0.77 | 0.91 |
| 3 | `bench/round3/` (10 files) | 1.00 | 0.82 | 0.91 |
| 4 (current) | `bench/round4/` (9 files) | 1.00 | 0.86 | 0.90 |

## Round 4 control: `bench/round4/` (never tuned on)

Written after the round-4 fixes (Swift is now read, with CryptoKit and Security framework names; all-capital names such as `HMACMD5`; the DSA in `SHA1withDSA`; X448 and Ed448; cloud KMS key specs such as `EC_SIGN_P256_SHA256`) and measured once. It includes a `.env` file, which the scanner does not read yet: its uses count as missed.

**Precision 1.00 · recall 0.86 · F1 0.92** (9 files, 42 labelled uses: 36 found, 0 false alarms, 6 missed). Among asymmetric findings, the exact algorithm (RSA, ECDSA, ECDH…) is right 95% of the time.

| Language | Precision | Recall | Found | False alarms | Missed |
|---|---|---|---|---|---|
| C# | 1.00 | 1.00 | 6 | 0 | 0 |
| Config | 1.00 | 0.78 | 7 | 0 | 2 |
| Go | 1.00 | 0.57 | 4 | 0 | 3 |
| JavaScript | 1.00 | 1.00 | 4 | 0 | 0 |
| Kotlin | 1.00 | 0.83 | 5 | 0 | 1 |
| Python | 1.00 | 1.00 | 4 | 0 | 0 |
| Swift | 1.00 | 1.00 | 6 | 0 | 0 |

<details><summary>Every error</summary>

| File | Line | Family | Expected | Reported |
|---|---|---|---|---|
| kotlin/DeviceKeys.kt | 11 | asym | ECDSA | — |
| config/service.env | 3 | asym | ECDSA | — |
| config/service.env | 5 | SHA1 | SHA1 | — |
| go/tokens.go | 15 | asym | RSA | — |
| go/tokens.go | 19 | asym | ECDSA | — |
| go/tokens.go | 30 | asym | ECDSA | — |

</details>

## Improvement corpora: `bench/corpus/` + earlier rounds

Optimistic by construction.

**Precision 1.00 · recall 1.00 · F1 1.00** (42 files, 279 labelled uses: 279 found, 0 false alarms, 0 missed). Among asymmetric findings, the exact algorithm (RSA, ECDSA, ECDH…) is right 96% of the time.

| Language | Precision | Recall | Found | False alarms | Missed |
|---|---|---|---|---|---|
| C | 1.00 | 1.00 | 10 | 0 | 0 |
| C# | 1.00 | 1.00 | 38 | 0 | 0 |
| Config | 1.00 | 1.00 | 50 | 0 | 0 |
| Go | 1.00 | 1.00 | 44 | 0 | 0 |
| Java | 1.00 | 1.00 | 27 | 0 | 0 |
| JavaScript | 1.00 | 1.00 | 18 | 0 | 0 |
| Kotlin | 1.00 | 1.00 | 4 | 0 | 0 |
| PHP | 1.00 | 1.00 | 4 | 0 | 0 |
| Python | 1.00 | 1.00 | 37 | 0 | 0 |
| Ruby | 1.00 | 1.00 | 6 | 0 | 0 |
| Rust | 1.00 | 1.00 | 21 | 0 | 0 |
| Swift | 1.00 | 1.00 | 5 | 0 | 0 |
| TypeScript | 1.00 | 1.00 | 15 | 0 | 0 |

<details><summary>Every error</summary>

| File | Line | Family | Expected | Reported |
|---|---|---|---|---|

</details>

## Known weaknesses

- `.env` files are not read (2 of the 6 uses missed in round 4).
- Line by line, no data flow: `cipher.decrypt(data)` after `cipher = DES3.new(...)` is not linked to DES; a key size set on another line is not seen.
- Round 4 also missed Android's `KeyProperties.KEY_ALGORITHM_EC`, jwt-go's `SigningMethodRS256` / `SigningMethodES384` and Go's `x509.ECDSAWithSHA1`.
