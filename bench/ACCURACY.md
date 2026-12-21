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
| 12 (current) | `bench/round12/` (12 files) | 0.98 | 0.89 | 0.89 |

## Round 12 control: `bench/round12/` (never tuned on)

Written after the round-12 fix (Ruby `OpenSSL::PKey::EC` and `PKey::DH`) and committed before the scanner was run on it (`bc52748`), then measured once. Libraries and APIs not seen before: rustls with aws-lc-rs and ring, the Bouncy Castle lightweight API, OpenSSL 3.5 `EVP_PKEY_Q_keygen`, WebCrypto, jose, Go `crypto/mlkem`, cert-manager, Android Keystore, webhook signatures; traps: messages and UI text naming algorithms, a URL built around a hash call. Raw result: precision 0.98, recall 0.88. One label broke the corpus rules (a function name in its own definition, `fn sha1_fingerprint`, unlabelled in every round since round 2) and was removed in a separate commit (`7617df6`); the rule is now written down. The other errors were reviewed: they are the scanner's.

**Precision 0.98 · recall 0.89 · F1 0.94** (12 files, 65 labelled uses: 58 found, 1 false alarm, 7 missed). Among asymmetric findings, the exact algorithm (RSA, ECDSA, ECDH…) is right 94% of the time.

| Language | Precision | Recall | Found | False alarms | Missed |
|---|---|---|---|---|---|
| C | 1.00 | 0.86 | 6 | 0 | 1 |
| Config | 0.89 | 1.00 | 8 | 1 | 0 |
| Go | 1.00 | 1.00 | 4 | 0 | 0 |
| Java | 1.00 | 0.50 | 5 | 0 | 5 |
| JavaScript | 1.00 | 1.00 | 5 | 0 | 0 |
| Kotlin | 1.00 | 1.00 | 5 | 0 | 0 |
| Python | 1.00 | 1.00 | 5 | 0 | 0 |
| Ruby | 1.00 | 0.80 | 4 | 0 | 1 |
| Rust | 1.00 | 1.00 | 6 | 0 | 0 |
| Shell | 1.00 | 1.00 | 5 | 0 | 0 |
| TypeScript | 1.00 | 1.00 | 5 | 0 | 0 |

<details><summary>Every error</summary>

| File | Line | Family | Expected | Reported |
|---|---|---|---|---|
| yaml/certificates.yaml | 29 | asym | — | RSA |
| java/BcSigner.java | 25 | asym | ECDSA | — |
| java/BcSigner.java | 26 | asym | ECDSA | — |
| java/BcSigner.java | 27 | asym | ECDSA | — |
| java/BcSigner.java | 28 | asym | ECDSA | — |
| java/BcSigner.java | 39 | asym | ECDSA | — |
| c/keys.c | 11 | asym | ECDSA | — |
| ruby/session.rb | 18 | MD5 | MD5 | — |

</details>

## Improvement corpora: `bench/corpus/` + earlier rounds

Optimistic by construction.

**Precision 1.00 · recall 1.00 · F1 1.00** (139 files, 725 labelled uses: 725 found, 1 false alarm, 0 missed). Among asymmetric findings, the exact algorithm (RSA, ECDSA, ECDH…) is right 94% of the time.

| Language | Precision | Recall | Found | False alarms | Missed |
|---|---|---|---|---|---|
| .hcl | 1.00 | 1.00 | 5 | 0 | 0 |
| .tfvars | 1.00 | 1.00 | 3 | 0 | 0 |
| C | 1.00 | 1.00 | 35 | 0 | 0 |
| C# | 1.00 | 1.00 | 59 | 0 | 0 |
| C++ | 1.00 | 1.00 | 14 | 0 | 0 |
| Config | 1.00 | 1.00 | 142 | 0 | 0 |
| Docker | 1.00 | 1.00 | 13 | 0 | 0 |
| Go | 1.00 | 1.00 | 91 | 0 | 0 |
| Java | 1.00 | 1.00 | 56 | 0 | 0 |
| JavaScript | 1.00 | 1.00 | 40 | 0 | 0 |
| Kotlin | 1.00 | 1.00 | 24 | 0 | 0 |
| PHP | 1.00 | 1.00 | 24 | 0 | 0 |
| Python | 1.00 | 1.00 | 77 | 0 | 0 |
| Ruby | 1.00 | 1.00 | 21 | 0 | 0 |
| Rust | 1.00 | 1.00 | 44 | 0 | 0 |
| Shell | 1.00 | 1.00 | 17 | 0 | 0 |
| Swift | 1.00 | 1.00 | 29 | 0 | 0 |
| TypeScript | 0.97 | 1.00 | 31 | 1 | 0 |

<details><summary>Every error</summary>

| File | Line | Family | Expected | Reported |
|---|---|---|---|---|
| round8/typescript/keys.ts | 7 | MD5 | — | MD5 |

</details>

## Known weaknesses

- Elliptic-curve keys named only by `EC` are missed: Bouncy Castle's lightweight classes (`ECKeyPairGenerator`, `ECDomainParameters`, `ECNamedCurveTable`) and the `"EC"` key type of OpenSSL 3 `EVP_PKEY_Q_keygen` (round 12). `EC` alone is too short to match without context; Ruby's `OpenSSL::PKey::EC`, the round-11 miss, is now found.
- A hash called inside a URL string (`"https://…/#{Digest::MD5.hexdigest(email)}"`) is masked with the URL (round 12).
- `encoding: PKCS1` in a cert-manager key is reported as RSA (the round-12 false alarm): it is an RSA key format, but the labels count algorithm names only.
- An identifier that only mentions an algorithm (`md5Audit` as a route key) is reported, like a variable that holds one (round 8): telling them apart would need to know what the variable holds.
- Line by line, no data flow: `cipher.decrypt(data)` after `cipher = DES3.new(...)` is not linked to DES; a key size set on another line (`g.init(128)` after `KeyGenerator.getInstance("AES")`) is not seen.
- Rounds 6 to 12 (399 uses in 88 files): 5 false alarms in all. Recall depends on how far a corpus is from what the rules know: 0.88 on round 10, the first aimed at post-quantum code; 0.98 on round 11; 0.89 on round 12, whose libraries name keys by class rather than by algorithm.
