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
| 8 (current) | `bench/round8/` (12 files) | 0.98 | 0.98 | 0.98 |

## Round 8 control: `bench/round8/` (never tuned on)

Written after the round-8 fixes (Java's `"XDH"`; Python post-quantum names without underscore such as `mldsa.MLDSA65PrivateKey`) and committed before the scanner was run on it (`9c0e9e3`), then measured once. C with OpenSSL, PHP, Ruby, Swift, Terraform, Node, Python with paramiko and pycryptodome, Go SSH, `openssl.cnf`, `sshd_config` and WebCrypto, with traps (URL paths that contain an algorithm name, prose, an algorithm that is disabled rather than used). Reviewing that single measurement showed two labels missing under the rules above (`ecdh.generateKeys()`, `ecdh.computeSecret()`: a variable named after the primitive); they were added in a separate commit. Raw measurement before that fix: precision 0.94, recall 0.98 (3 false alarms, 1 miss).

**Precision 0.98 · recall 0.98 · F1 0.98** (12 files, 52 labelled uses: 51 found, 1 false alarms, 1 missed). Among asymmetric findings, the exact algorithm (RSA, ECDSA, ECDH…) is right 97% of the time.

| Language | Precision | Recall | Found | False alarms | Missed |
|---|---|---|---|---|---|
| C | 1.00 | 1.00 | 9 | 0 | 0 |
| Config | 1.00 | 1.00 | 13 | 0 | 0 |
| Go | 1.00 | 1.00 | 5 | 0 | 0 |
| JavaScript | 1.00 | 0.83 | 5 | 0 | 1 |
| PHP | 1.00 | 1.00 | 4 | 0 | 0 |
| Python | 1.00 | 1.00 | 4 | 0 | 0 |
| Ruby | 1.00 | 1.00 | 4 | 0 | 0 |
| Swift | 1.00 | 1.00 | 4 | 0 | 0 |
| TypeScript | 0.75 | 1.00 | 3 | 1 | 0 |

<details><summary>Every error</summary>

| File | Line | Family | Expected | Reported |
|---|---|---|---|---|
| typescript/keys.ts | 7 | MD5 | — | MD5 |
| javascript/upload.js | 8 | asym | ECDSA | — |

</details>

## Improvement corpora: `bench/corpus/` + earlier rounds

Optimistic by construction.

**Precision 1.00 · recall 1.00 · F1 1.00** (91 files, 508 labelled uses: 508 found, 0 false alarms, 0 missed). Among asymmetric findings, the exact algorithm (RSA, ECDSA, ECDH…) is right 95% of the time.

| Language | Precision | Recall | Found | False alarms | Missed |
|---|---|---|---|---|---|
| .cpp | 1.00 | 1.00 | 5 | 0 | 0 |
| C | 1.00 | 1.00 | 16 | 0 | 0 |
| C# | 1.00 | 1.00 | 54 | 0 | 0 |
| Config | 1.00 | 1.00 | 88 | 0 | 0 |
| Docker | 1.00 | 1.00 | 13 | 0 | 0 |
| Go | 1.00 | 1.00 | 72 | 0 | 0 |
| Java | 1.00 | 1.00 | 44 | 0 | 0 |
| JavaScript | 1.00 | 1.00 | 28 | 0 | 0 |
| Kotlin | 1.00 | 1.00 | 16 | 0 | 0 |
| PHP | 1.00 | 1.00 | 12 | 0 | 0 |
| Python | 1.00 | 1.00 | 57 | 0 | 0 |
| Ruby | 1.00 | 1.00 | 13 | 0 | 0 |
| Rust | 1.00 | 1.00 | 36 | 0 | 0 |
| Shell | 1.00 | 1.00 | 13 | 0 | 0 |
| Swift | 1.00 | 1.00 | 18 | 0 | 0 |
| TypeScript | 1.00 | 1.00 | 23 | 0 | 0 |

<details><summary>Every error</summary>

| File | Line | Family | Expected | Reported |
|---|---|---|---|---|

</details>

## Known weaknesses

- Node's `generateKeyPairSync("ec", …)` (and `"rsa"`, `"dsa"`) is not recognised: the key type is a lowercase word too common to match alone (the round-8 miss).
- A URL path or route name that contains an algorithm name (`"/admin/audit/md5-usage"`) is reported: strings without spaces are read as identifiers (the round-8 false alarm).
- Line by line, no data flow: `cipher.decrypt(data)` after `cipher = DES3.new(...)` is not linked to DES; a key size set on another line (`g.init(128)` after `KeyGenerator.getInstance("AES")`) is not seen.
- Rounds 6 to 8 (169 uses in 40 files): 1 false alarm in all. The masks for prose, declarations and image names hold; each new corpus still finds one or two identifiers the rules do not know yet.

