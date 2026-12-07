# Scanner accuracy

How often `pqc scan` is right, measured with `python -m bench.accuracy` on hand-labelled code. Labelling rules: [`bench/corpus/README.md`](corpus/README.md). The tests fail if any score drops.

**Method.** Each round, the scanner is improved while looking at the errors on some corpora, then measured **once** on a new control corpus written afterwards. The control score is the honest one; the corpora used for improvements score high by construction. A control corpus is never edited to flatter the scanner.

| Round | Control corpus | Precision | Recall | Recall on file types the scanner reads |
|---|---|---|---|---|
| 1 | `bench/holdout/` (10 files) | 0.96 | 0.84 | 0.84 |
| 2 (current) | `bench/control/` (9 files) | 0.96 | 0.77 | 0.91 |

Round 1 is frozen history: since then `bench/holdout/` has been used for improvements and now scores 0.96 / 1.00.

## Round 2 control: `bench/control/` (never tuned on)

Written after the round-2 fixes (compound names such as `RSAKeyPairGenerator` and `HmacMD5`, Python names, Go, Rust and C# APIs) and measured once. It includes file types the scanner does not read yet (`sshd_config`, `openssl.cnf`, Terraform): their uses count as missed.

**Precision 0.96 · recall 0.77 · F1 0.85** (9 files, 56 labelled uses: 43 found, 2 false alarms, 13 missed). Among asymmetric findings, the exact algorithm (RSA, ECDSA, ECDH…) is right 100% of the time.

| Language | Precision | Recall | Found | False alarms | Missed |
|---|---|---|---|---|---|
| C# | 1.00 | 0.82 | 9 | 0 | 2 |
| Config | 1.00 | 0.00 | 0 | 0 | 9 |
| Go | 1.00 | 0.91 | 10 | 0 | 1 |
| Java | 1.00 | 0.80 | 4 | 0 | 1 |
| Python | 0.86 | 1.00 | 6 | 1 | 0 |
| Rust | 1.00 | 1.00 | 7 | 0 | 0 |
| TypeScript | 0.88 | 1.00 | 7 | 1 | 0 |

<details><summary>Every error</summary>

| File | Line | Family | Expected | Reported |
|---|---|---|---|---|
| config/main.tf | 3 | asym | RSA | — |
| config/main.tf | 13 | asym | ECDSA | — |
| config/main.tf | 14 | asym | ECDSA | — |
| config/openssl.cnf | 3 | SHA1 | SHA1 | — |
| config/sshd_config | 5 | PQC | PQC | — |
| config/sshd_config | 5 | asym | ECDH | — |
| config/sshd_config | 6 | asym | ECDSA | — |
| config/sshd_config | 7 | AES128 | AES128 | — |
| config/sshd_config | 8 | SHA1 | SHA1 | — |
| go/kms.go | 24 | asym | ECDSA | — |
| csharp/LegacyVault.cs | 51 | asym | RSA | — |
| csharp/LegacyVault.cs | 52 | asym | RSA | — |
| java/SecurityConfig.java | 19 | asym | RSA | — |
| python/kms_client.py | 23 | SHA1 | — | SHA1 |
| typescript/tokens.ts | 18 | asym | — | ECDH |

</details>

## Improvement corpora: `bench/corpus/` + `bench/holdout/`

Optimistic by construction.

**Precision 0.98 · recall 1.00 · F1 0.99** (23 files, 174 labelled uses: 174 found, 3 false alarms, 0 missed). Among asymmetric findings, the exact algorithm (RSA, ECDSA, ECDH…) is right 94% of the time.

| Language | Precision | Recall | Found | False alarms | Missed |
|---|---|---|---|---|---|
| C | 1.00 | 1.00 | 10 | 0 | 0 |
| C# | 1.00 | 1.00 | 21 | 0 | 0 |
| Config | 1.00 | 1.00 | 25 | 0 | 0 |
| Go | 1.00 | 1.00 | 26 | 0 | 0 |
| Java | 1.00 | 1.00 | 18 | 0 | 0 |
| JavaScript | 0.90 | 1.00 | 18 | 2 | 0 |
| Kotlin | 1.00 | 1.00 | 4 | 0 | 0 |
| PHP | 1.00 | 1.00 | 4 | 0 | 0 |
| Python | 1.00 | 1.00 | 27 | 0 | 0 |
| Ruby | 1.00 | 1.00 | 6 | 0 | 0 |
| Rust | 0.91 | 1.00 | 10 | 1 | 0 |
| TypeScript | 1.00 | 1.00 | 5 | 0 | 0 |

<details><summary>Every error</summary>

| File | Line | Family | Expected | Reported |
|---|---|---|---|---|
| rust/keys.rs | 20 | asym | — | ECDSA |
| holdout/javascript/forge.js | 9 | SHA1 | — | SHA1 |
| holdout/javascript/forge.js | 15 | MD5 | — | MD5 |

</details>

## Known weaknesses

- `sshd_config`, `openssl.cnf` and Terraform files are not read at all (9 of the 13 uses missed in round 2).
- Line by line, no data flow: `cipher.decrypt(data)` after `cipher = DES3.new(...)` is not linked to DES; a key size set on another line is not seen.
- BouncyCastle C# names (`RsaKeyPairGenerator`), enum constants without quotes (`SignatureAlgorithm.RS256`) and an EC key parsed without naming its use (`ParseECPrivateKey`) are missed.
- Function names such as `md5Hex()` are reported although the labels count only variables, APIs and identifiers; `ECDSA_SHA_256` is wrongly read as SHA-1.
