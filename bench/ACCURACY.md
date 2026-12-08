# Scanner accuracy

How often `pqc scan` is right, measured with `python -m bench.accuracy` on hand-labelled code. Labelling rules: [`bench/corpus/README.md`](corpus/README.md). The tests fail if any score drops.

**Method.** Each round, the scanner is improved while looking at the errors on the corpora of the previous rounds, then measured **once** on a new control corpus written afterwards. The control score is the honest one; the corpora used for improvements score high by construction. A control corpus is never edited to flatter the scanner.

| Round | Control corpus | Precision | Recall | Recall on file types the scanner reads |
|---|---|---|---|---|
| 1 | `bench/round1/` (10 files) | 0.96 | 0.84 | 0.84 |
| 2 | `bench/round2/` (9 files) | 0.96 | 0.77 | 0.91 |
| 3 (current) | `bench/round3/` (10 files) | 1.00 | 0.82 | 0.91 |

## Round 3 control: `bench/round3/` (never tuned on)

Written after the round-3 fixes (`sshd_config`/`ssh_config`, `openssl.cnf` and Terraform files are now read; BouncyCastle `Rsa…` names; unquoted `SignatureAlgorithm.RS256`; `ECPrivateKey`; OpenSSH `sntrup761`; function names ignored where they are declared) and measured once. It includes Swift, which the scanner does not read yet: its uses count as missed.

**Precision 1.00 · recall 0.82 · F1 0.90** (10 files, 49 labelled uses: 40 found, 0 false alarms, 9 missed). Among asymmetric findings, the exact algorithm (RSA, ECDSA, ECDH…) is right 100% of the time.

| Language | Precision | Recall | Found | False alarms | Missed |
|---|---|---|---|---|---|
| C# | 1.00 | 0.83 | 5 | 0 | 1 |
| Config | 1.00 | 0.94 | 15 | 0 | 1 |
| Go | 1.00 | 1.00 | 7 | 0 | 0 |
| Java | 1.00 | 0.50 | 2 | 0 | 2 |
| Python | 1.00 | 1.00 | 4 | 0 | 0 |
| Rust | 1.00 | 1.00 | 4 | 0 | 0 |
| Swift | 1.00 | 0.00 | 0 | 0 | 5 |
| TypeScript | 1.00 | 1.00 | 3 | 0 | 0 |

<details><summary>Every error</summary>

| File | Line | Family | Expected | Reported |
|---|---|---|---|---|
| config/keys.tf | 17 | asym | ECDSA | — |
| csharp/Webhooks.cs | 11 | MD5 | MD5 | — |
| java/LegacySigner.java | 18 | asym | DSA | — |
| java/LegacySigner.java | 35 | asym | ECDH | — |
| swift/Keychain.swift | 5 | asym | ECDSA | — |
| swift/Keychain.swift | 6 | asym | ECDSA | — |
| swift/Keychain.swift | 9 | asym | ECDH | — |
| swift/Keychain.swift | 10 | asym | ECDH | — |
| swift/Keychain.swift | 14 | MD5 | MD5 | — |

</details>

## Improvement corpora: `bench/corpus/` + earlier rounds

Optimistic by construction.

**Precision 1.00 · recall 1.00 · F1 1.00** (32 files, 230 labelled uses: 230 found, 0 false alarms, 0 missed). Among asymmetric findings, the exact algorithm (RSA, ECDSA, ECDH…) is right 95% of the time.

| Language | Precision | Recall | Found | False alarms | Missed |
|---|---|---|---|---|---|
| C | 1.00 | 1.00 | 10 | 0 | 0 |
| C# | 1.00 | 1.00 | 32 | 0 | 0 |
| Config | 1.00 | 1.00 | 34 | 0 | 0 |
| Go | 1.00 | 1.00 | 37 | 0 | 0 |
| Java | 1.00 | 1.00 | 23 | 0 | 0 |
| JavaScript | 1.00 | 1.00 | 18 | 0 | 0 |
| Kotlin | 1.00 | 1.00 | 4 | 0 | 0 |
| PHP | 1.00 | 1.00 | 4 | 0 | 0 |
| Python | 1.00 | 1.00 | 33 | 0 | 0 |
| Ruby | 1.00 | 1.00 | 6 | 0 | 0 |
| Rust | 1.00 | 1.00 | 17 | 0 | 0 |
| TypeScript | 1.00 | 1.00 | 12 | 0 | 0 |

<details><summary>Every error</summary>

| File | Line | Family | Expected | Reported |
|---|---|---|---|---|

</details>

## Known weaknesses

- Swift (`.swift`) is not read (5 of the 9 uses missed in round 3).
- Line by line, no data flow: `cipher.decrypt(data)` after `cipher = DES3.new(...)` is not linked to DES; a key size set on another line is not seen.
- Round 3 also missed `HMACMD5` (all capitals), the DSA in `SHA1withDSA`, the X448 curve and cloud KMS identifiers such as `EC_SIGN_P256_SHA256`.
