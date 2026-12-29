# Scanner accuracy

## On real projects

130 open-source projects the scanner had never seen, in 5 rounds. The list of a round is committed before any scan; lines are then drawn at random and read one by one. Protocol, projects and the verdict on every line: [`bench/real_code/`](real_code/README.md).

| Round | Projects | Files read | Findings | Findings read | False alarms | Precision | Weighted by project size | Candidate lines read | Misses | Recall, lines drawn | Recall, second look |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | 26 | 30,105 | 2,400 | 521 | 85 | 0.84 | 0.82 | 298 | 63 | 0.96 | **0.87** |
| 2 | 26 | 89,203 | 13,712 | 553 | 86 | 0.84 | 0.85 | 433 | 96 | 0.96 | **0.89** |
| 3 | 26 | 56,472 | 8,240 | 299 | 38 | 0.87 | 0.78 | 225 | 14 | 0.98 | **0.75** |
| 4 | 26 | 71,954 | 6,987 | 311 | 32 | 0.90 | 0.93 | 191 | 33 | 0.96 | **0.78** |
| 9 | 26 | 67,276 | 3,906 | 295 | 41 | 0.86 | 0.86 | 279 | 13 | 0.96 | **0.95** |

Over the 5 rounds, 282 of the 1,979 findings read were wrong: **about one in 7**. These are the honest figures, taken before the errors of a round are fixed. "Weighted" counts each project by its number of findings. Both recalls are maxima, since a miss only shows if somebody knows the name. The first one goes by the lines drawn; the second look, by all that turns up when every name close to cryptography is read as well. It came on 29 December 2026 for rounds 1 to 4 and was part of the round from round 9 on: the scanners of these rounds had found 24,749 of the 29,394 lines, **84 %** ([how it was done](real_code/README.md#the-second-look-at-every-round-29-december-2026)).

Round 5 read only the `.vue`, `.svelte`, `.ps1`, `.psm1` files of 26 other projects, as soon as the scanner could open them: 14,741 files, 423 findings, 158 of them read, 7 wrong, **precision 0.96**; 81 candidate lines read, 6 misses, recall at most 0.98 going by them, 0.88 with the names known since.

Round 6 read only what the scanner says of RC4, MD4 and Blowfish, which no rule knew before, in 26 other projects: 57,074 files, 1,151 findings, 198 of them read, 23 wrong, **precision 0.88**; 201 candidate lines read, 3 misses, recall at most 0.98 going by them, 0.98 with the names known since.

Round 7 read only the `.html`, `.htm`, `.xhtml` files of 26 other projects, as soon as the scanner could open them: 14,387 files, 555 findings, 147 of them read, 18 wrong, **precision 0.88**; 144 candidate lines read, 11 misses, recall at most 0.94 going by them, 0.77 with the names known since.

Round 8 read only the `.dart`, `.scala`, `.groovy`, `.gradle`, `.sbt` files of 26 other projects, as soon as the scanner could open them: 18,730 files, 680 findings, 263 of them read, 21 wrong, **precision 0.92**; 158 candidate lines read, 22 misses, recall at most 0.93 going by them, 0.66 with the names known since.

With today's rules the same lines must give at least 0.965 and 0.99 (`python -m bench.real --check`, every week in CI). That figure flatters the scanner: these lines served to correct it.

## On code written for the measurement

Measured with `python -m bench.accuracy` on hand-labelled code. Labelling rules: [`bench/corpus/README.md`](corpus/README.md). The tests fail if any score drops.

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
| 13 | `bench/round13/` (12 files) | 1.00 | 0.95 | 0.95 |
| 14 (current) | `bench/round14/` (12 files) | 1.00 | 1.00 | 1.00 |

## Round 14 control: `bench/round14/` (never tuned on)

Written after the round-14 fixes (`ssh-dss`, PHP `OPENSSL_KEYTYPE_EC`, pyca `EllipticCurve…Key` types) and committed before the scanner was run on it (`7672ee1`), then measured once. Authentication and server configuration: Django settings, jsonwebtoken, ASP.NET `SecurityAlgorithms`, RustCrypto `rsa` and `p256`, the JCA (`KeyFactory`, `SecretKeyFactory`, `Mac`), keytool, Apache `SSLOpenSSLConfCmd`, `openssl.cnf`, Kafka client properties, Kubernetes ingress annotations, golang-jwt, Tink key templates; traps: names imported under another name (`SigningKey`), environment variables ending in `_ES` / `_RS`, `bcrypt`, messages naming algorithms. No error: this corpus stayed within what the rules know, so the next one has to go further from it.

**Precision 1.00 · recall 1.00 · F1 1.00** (12 files, 50 labelled uses: 50 found, 0 false alarms, 0 missed). Among asymmetric findings, the exact algorithm (RSA, ECDSA, ECDH…) is right 86% of the time.

| Language | Precision | Recall | Found | False alarms | Missed |
|---|---|---|---|---|---|
| C# | 1.00 | 1.00 | 6 | 0 | 0 |
| Config | 1.00 | 1.00 | 14 | 0 | 0 |
| Go | 1.00 | 1.00 | 4 | 0 | 0 |
| Java | 1.00 | 1.00 | 4 | 0 | 0 |
| JavaScript | 1.00 | 1.00 | 4 | 0 | 0 |
| Kotlin | 1.00 | 1.00 | 4 | 0 | 0 |
| Python | 1.00 | 1.00 | 2 | 0 | 0 |
| Rust | 1.00 | 1.00 | 8 | 0 | 0 |
| Shell | 1.00 | 1.00 | 4 | 0 | 0 |

<details><summary>Every error</summary>

| File | Line | Family | Expected | Reported |
|---|---|---|---|---|

</details>

## Improvement corpora: `bench/corpus/` + earlier rounds

Optimistic by construction.

**Precision 1.00 · recall 1.00 · F1 1.00** (163 files, 845 labelled uses: 845 found, 0 false alarms, 0 missed). Among asymmetric findings, the exact algorithm (RSA, ECDSA, ECDH…) is right 94% of the time.

| Language | Precision | Recall | Found | False alarms | Missed |
|---|---|---|---|---|---|
| .hcl | 1.00 | 1.00 | 5 | 0 | 0 |
| .tfvars | 1.00 | 1.00 | 3 | 0 | 0 |
| C | 1.00 | 1.00 | 42 | 0 | 0 |
| C# | 1.00 | 1.00 | 65 | 0 | 0 |
| C++ | 1.00 | 1.00 | 19 | 0 | 0 |
| Config | 1.00 | 1.00 | 162 | 0 | 0 |
| Docker | 1.00 | 1.00 | 17 | 0 | 0 |
| Go | 1.00 | 1.00 | 99 | 0 | 0 |
| Java | 1.00 | 1.00 | 67 | 0 | 0 |
| JavaScript | 1.00 | 1.00 | 50 | 0 | 0 |
| Kotlin | 1.00 | 1.00 | 29 | 0 | 0 |
| PHP | 1.00 | 1.00 | 30 | 0 | 0 |
| Python | 1.00 | 1.00 | 87 | 0 | 0 |
| Ruby | 1.00 | 1.00 | 26 | 0 | 0 |
| Rust | 1.00 | 1.00 | 50 | 0 | 0 |
| Shell | 1.00 | 1.00 | 22 | 0 | 0 |
| Swift | 1.00 | 1.00 | 36 | 0 | 0 |
| TypeScript | 1.00 | 1.00 | 36 | 0 | 0 |

<details><summary>Every error</summary>

| File | Line | Family | Expected | Reported |
|---|---|---|---|---|

</details>

## Known weaknesses

- **Words with another meaning.** DSA is the Digital Services Act in Discourse and dynamic shared memory in PostgreSQL, `sha1` a commit id in Git, `dss` a DNS server in HAProxy. The rules know the cases met so far; the next project will bring its own. `# pqc: ignore` at the end of a line dismisses it, a line in `pqc-ignore.txt` dismisses the word in a folder or in the whole project.
- An elliptic-curve key behind an imported alias is not seen: `SigningKey` from `p256::ecdsa` names no algorithm on the line where it is used. The corpus rules do not label it either (round 14): finding it would need to follow imports.
- An identifier that only mentions an algorithm (`md5Audit` as a route key) is reported, like a variable that holds one (round 8): telling them apart would need to know what the variable holds.
- Line by line, no data flow: `cipher.decrypt(data)` after `cipher = DES3.new(...)` is not linked to DES; a key size set on another line (`g.init(128)` after `KeyGenerator.getInstance("AES")`) is not seen.
- Rounds 6 to 14 (511 uses in 112 files): 5 false alarms in all. Recall depends on how far a corpus is from what the rules know: 0.88 on round 10, the first aimed at post-quantum code; 0.98 on round 11; 0.89 on round 12, whose libraries name keys by class rather than by algorithm; 0.95 on round 13; 1.00 on round 14, which stayed within what the rules know.
