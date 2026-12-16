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
| 9 (current) | `bench/round9/` (12 files) | 0.96 | 0.98 | 0.98 |

## Round 9 control: `bench/round9/` (never tuned on)

Written after the round-9 fixes (Node `generateKeyPair("ec" | "dh")`; URLs and route paths in quoted strings are not uses) and committed before the scanner was run on it (`6b6ade2`), then measured once. BouncyCastle, Go JWT, the Rust `openssl` crate, Crypto++, GitHub Actions, Ansible, nginx, a production `.env`, Laravel, Android Keystore, Node and Python, with traps (documentation links, Next.js route matchers, URLs with and without quotes). The three errors were reviewed: all are the scanner's, no label was changed.

**Precision 0.96 · recall 0.98 · F1 0.97** (12 files, 51 labelled uses: 50 found, 2 false alarms, 1 missed). Among asymmetric findings, the exact algorithm (RSA, ECDSA, ECDH…) is right 89% of the time.

| Language | Precision | Recall | Found | False alarms | Missed |
|---|---|---|---|---|---|
| C++ | 1.00 | 0.75 | 3 | 0 | 1 |
| Config | 0.89 | 1.00 | 16 | 2 | 0 |
| Go | 1.00 | 1.00 | 5 | 0 | 0 |
| Java | 1.00 | 1.00 | 6 | 0 | 0 |
| Kotlin | 1.00 | 1.00 | 2 | 0 | 0 |
| PHP | 1.00 | 1.00 | 3 | 0 | 0 |
| Python | 1.00 | 1.00 | 4 | 0 | 0 |
| Rust | 1.00 | 1.00 | 6 | 0 | 0 |
| TypeScript | 1.00 | 1.00 | 5 | 0 | 0 |

<details><summary>Every error</summary>

| File | Line | Family | Expected | Reported |
|---|---|---|---|---|
| config/.env.production | 7 | MD5 | — | MD5 |
| nginx/site.conf | 15 | MD5 | — | MD5 |
| cpp/vault.cpp | 18 | DES | DES | — |

</details>

## Improvement corpora: `bench/corpus/` + earlier rounds

Optimistic by construction.

**Precision 1.00 · recall 1.00 · F1 1.00** (103 files, 560 labelled uses: 560 found, 1 false alarms, 0 missed). Among asymmetric findings, the exact algorithm (RSA, ECDSA, ECDH…) is right 95% of the time.

| Language | Precision | Recall | Found | False alarms | Missed |
|---|---|---|---|---|---|
| C | 1.00 | 1.00 | 25 | 0 | 0 |
| C# | 1.00 | 1.00 | 54 | 0 | 0 |
| C++ | 1.00 | 1.00 | 5 | 0 | 0 |
| Config | 1.00 | 1.00 | 101 | 0 | 0 |
| Docker | 1.00 | 1.00 | 13 | 0 | 0 |
| Go | 1.00 | 1.00 | 77 | 0 | 0 |
| Java | 1.00 | 1.00 | 44 | 0 | 0 |
| JavaScript | 1.00 | 1.00 | 34 | 0 | 0 |
| Kotlin | 1.00 | 1.00 | 16 | 0 | 0 |
| PHP | 1.00 | 1.00 | 16 | 0 | 0 |
| Python | 1.00 | 1.00 | 61 | 0 | 0 |
| Ruby | 1.00 | 1.00 | 17 | 0 | 0 |
| Rust | 1.00 | 1.00 | 36 | 0 | 0 |
| Shell | 1.00 | 1.00 | 13 | 0 | 0 |
| Swift | 1.00 | 1.00 | 22 | 0 | 0 |
| TypeScript | 0.96 | 1.00 | 26 | 1 | 0 |

<details><summary>Every error</summary>

| File | Line | Family | Expected | Reported |
|---|---|---|---|---|
| round8/typescript/keys.ts | 7 | MD5 | — | MD5 |

</details>

## Known weaknesses

- A URL without quotes in a configuration file (`DOCS_URL=https://…/md5-removal` in a `.env`, `location = /legacy/md5-check` in nginx) is reported: only URLs in quoted strings are recognised as addresses (the 2 round-9 false alarms).
- Crypto++'s `DES_EDE3` (triple DES) is not recognised (the round-9 miss).
- An identifier that only mentions an algorithm (`md5Audit` as a route key) is reported, like a variable that holds one (round 8): telling them apart would need to know what the variable holds.
- Line by line, no data flow: `cipher.decrypt(data)` after `cipher = DES3.new(...)` is not linked to DES; a key size set on another line (`g.init(128)` after `KeyGenerator.getInstance("AES")`) is not seen.
- Rounds 6 to 9 (220 uses in 52 files): 3 false alarms in all, each a name that is not a use (a URL, a route key). Each new corpus still finds one identifier the rules do not know yet.

