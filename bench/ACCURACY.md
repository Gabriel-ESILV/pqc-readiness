# Scanner accuracy

How often `pqc scan` is right, measured with `python -m bench.accuracy` on hand-labelled code. Labelling rules: [`bench/corpus/README.md`](corpus/README.md). The tests fail if either score drops.

**The number to quote is the control corpus.** The development corpus was used to fix the scanner, so its score is optimistic by construction.

## Control corpus (never tuned on)

`bench/holdout/`: written after the scanner was improved, measured once. PHP, Ruby and Kotlin appear only here.

**Precision 0.96 · recall 0.84 · F1 0.89** (10 files, 55 labelled uses: 46 found, 2 false alarms, 9 missed). Among asymmetric findings, the exact algorithm (RSA, ECDSA, ECDH…) is right 92% of the time.

| Language | Precision | Recall | Found | False alarms | Missed |
|---|---|---|---|---|---|
| C# | 1.00 | 1.00 | 5 | 0 | 0 |
| Config | 1.00 | 0.90 | 9 | 0 | 1 |
| Go | 1.00 | 0.88 | 7 | 0 | 1 |
| Java | 1.00 | 0.43 | 3 | 0 | 4 |
| JavaScript | 0.71 | 1.00 | 5 | 2 | 0 |
| Kotlin | 1.00 | 1.00 | 4 | 0 | 0 |
| PHP | 1.00 | 1.00 | 4 | 0 | 0 |
| Python | 1.00 | 0.50 | 3 | 0 | 3 |
| Ruby | 1.00 | 1.00 | 6 | 0 | 0 |

<details><summary>Every error</summary>

| File | Line | Family | Expected | Reported |
|---|---|---|---|---|
| config/haproxy.conf | 5 | asym | DH | — |
| go/sshd.go | 33 | asym | RSA | — |
| java/BouncyKeys.java | 18 | asym | RSA | — |
| java/BouncyKeys.java | 19 | asym | RSA | — |
| java/BouncyKeys.java | 32 | MD5 | MD5 | — |
| java/BouncyKeys.java | 33 | MD5 | MD5 | — |
| python/deploy_keys.py | 15 | asym | RSA | — |
| python/deploy_keys.py | 22 | asym | ECDSA | — |
| python/deploy_keys.py | 44 | asym | RSA | — |
| javascript/forge.js | 9 | SHA1 | — | SHA1 |
| javascript/forge.js | 15 | MD5 | — | MD5 |

</details>

## Development corpus

`bench/corpus/`: the scanner was improved while looking at these errors.

**Precision 0.98 · recall 0.99 · F1 0.99** (13 files, 119 labelled uses: 118 found, 2 false alarms, 1 missed). Among asymmetric findings, the exact algorithm (RSA, ECDSA, ECDH…) is right 94% of the time.

| Language | Precision | Recall | Found | False alarms | Missed |
|---|---|---|---|---|---|
| C | 1.00 | 1.00 | 10 | 0 | 0 |
| C# | 0.94 | 1.00 | 16 | 1 | 0 |
| Config | 1.00 | 1.00 | 15 | 0 | 0 |
| Go | 1.00 | 1.00 | 18 | 0 | 0 |
| Java | 1.00 | 1.00 | 11 | 0 | 0 |
| JavaScript | 1.00 | 0.92 | 12 | 0 | 1 |
| Python | 1.00 | 1.00 | 21 | 0 | 0 |
| Rust | 0.91 | 1.00 | 10 | 1 | 0 |
| TypeScript | 1.00 | 1.00 | 5 | 0 | 0 |

<details><summary>Every error</summary>

| File | Line | Family | Expected | Reported |
|---|---|---|---|---|
| csharp/TokenService.cs | 21 | asym | — | RSA |
| rust/keys.rs | 20 | asym | — | ECDSA |
| javascript/api.js | 32 | asym | DH | — |

</details>

## Known weaknesses

- Line by line, no data flow: `cipher.decrypt(data)` after `cipher = DES3.new(...)` is not linked to DES; a key size set on another line is not seen.
- Compound class names such as `RSAKeyPairGenerator`, `HmacMD5` or `paramiko.RSAKey` are missed (control corpus).
- Function names such as `md5Hex()` are reported although the labels count only variables, APIs and identifiers.
