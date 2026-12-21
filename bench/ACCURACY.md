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
| 11 | `bench/round11/` (12 files) | 1.00 | 0.98 | 0.98 |
| 12 | `bench/round12/` (12 files) | 0.98 | 0.89 | 0.89 |
| 13 (current) | `bench/round13/` (12 files) | 1.00 | 0.95 | 0.95 |

## Round 13 control: `bench/round13/` (never tuned on)

Written after the round-13 fixes (Bouncy Castle `EC…` classes and `ECDSASigner`, the OpenSSL 3 `"EC"` key type, code interpolated inside a URL or a message, a bare `PKCS1` treated as a key format) and committed before the scanner was run on it (`f48cf69`), then measured once. Code around SSH and platform key stores, with APIs not seen before: paramiko, `golang.org/x/crypto/ssh`, PHP `openssl_*`, .NET `ECDsa` and `ECDiffieHellman`, the Secure Enclave, Botan TLS policies, AWS KMS and Azure Key Vault key specs, Terraform `tls_private_key`, JVM `jdk.tls` properties, a `.env` file, a Dockerfile and a release workflow; traps: messages naming algorithms, `description` and `designTokens`. The three errors were reviewed: they are the scanner's.

**Precision 1.00 · recall 0.95 · F1 0.97** (12 files, 61 labelled uses: 58 found, 0 false alarms, 3 missed). Among asymmetric findings, the exact algorithm (RSA, ECDSA, ECDH…) is right 91% of the time.

| Language | Precision | Recall | Found | False alarms | Missed |
|---|---|---|---|---|---|
| C# | 1.00 | 1.00 | 6 | 0 | 0 |
| C++ | 1.00 | 1.00 | 5 | 0 | 0 |
| Config | 1.00 | 1.00 | 19 | 0 | 0 |
| Docker | 1.00 | 1.00 | 4 | 0 | 0 |
| Go | 1.00 | 1.00 | 4 | 0 | 0 |
| JavaScript | 1.00 | 1.00 | 4 | 0 | 0 |
| PHP | 1.00 | 0.83 | 5 | 0 | 1 |
| Python | 1.00 | 0.67 | 4 | 0 | 2 |
| Swift | 1.00 | 1.00 | 7 | 0 | 0 |

<details><summary>Every error</summary>

| File | Line | Family | Expected | Reported |
|---|---|---|---|---|
| python/ssh_deploy.py | 14 | asym | DSA | — |
| python/ssh_deploy.py | 18 | asym | ECDSA | — |
| php/Keys.php | 12 | asym | ECDSA | — |

</details>

## Improvement corpora: `bench/corpus/` + earlier rounds

Optimistic by construction.

**Precision 1.00 · recall 1.00 · F1 1.00** (151 files, 790 labelled uses: 790 found, 1 false alarm, 0 missed). Among asymmetric findings, the exact algorithm (RSA, ECDSA, ECDH…) is right 94% of the time.

| Language | Precision | Recall | Found | False alarms | Missed |
|---|---|---|---|---|---|
| .hcl | 1.00 | 1.00 | 5 | 0 | 0 |
| .tfvars | 1.00 | 1.00 | 3 | 0 | 0 |
| C | 1.00 | 1.00 | 42 | 0 | 0 |
| C# | 1.00 | 1.00 | 59 | 0 | 0 |
| C++ | 1.00 | 1.00 | 14 | 0 | 0 |
| Config | 1.00 | 1.00 | 150 | 0 | 0 |
| Docker | 1.00 | 1.00 | 13 | 0 | 0 |
| Go | 1.00 | 1.00 | 95 | 0 | 0 |
| Java | 1.00 | 1.00 | 66 | 0 | 0 |
| JavaScript | 1.00 | 1.00 | 45 | 0 | 0 |
| Kotlin | 1.00 | 1.00 | 29 | 0 | 0 |
| PHP | 1.00 | 1.00 | 24 | 0 | 0 |
| Python | 1.00 | 1.00 | 82 | 0 | 0 |
| Ruby | 1.00 | 1.00 | 26 | 0 | 0 |
| Rust | 1.00 | 1.00 | 50 | 0 | 0 |
| Shell | 1.00 | 1.00 | 22 | 0 | 0 |
| Swift | 1.00 | 1.00 | 29 | 0 | 0 |
| TypeScript | 0.97 | 1.00 | 36 | 1 | 0 |

<details><summary>Every error</summary>

| File | Line | Family | Expected | Reported |
|---|---|---|---|---|
| round8/typescript/keys.ts | 7 | MD5 | — | MD5 |

</details>

## Known weaknesses

- An elliptic-curve key named only by `EC` inside a longer name the rules do not know is missed: PHP's `OPENSSL_KEYTYPE_EC`, Python's `ec.EllipticCurvePrivateKey` in a signature (round 13). Known names are found (Ruby `OpenSSL::PKey::EC`, Bouncy Castle `ECKeyPairGenerator`, OpenSSL 3 `"EC"`).
- The SSH name of DSA keys, `ssh-dss`, is missed (round 13).
- An identifier that only mentions an algorithm (`md5Audit` as a route key) is reported, like a variable that holds one (round 8): telling them apart would need to know what the variable holds.
- Line by line, no data flow: `cipher.decrypt(data)` after `cipher = DES3.new(...)` is not linked to DES; a key size set on another line (`g.init(128)` after `KeyGenerator.getInstance("AES")`) is not seen.
- Rounds 6 to 13 (460 uses in 100 files): 5 false alarms in all. Recall depends on how far a corpus is from what the rules know: 0.88 on round 10, the first aimed at post-quantum code; 0.98 on round 11; 0.89 on round 12, whose libraries name keys by class rather than by algorithm; 0.95 on round 13.
