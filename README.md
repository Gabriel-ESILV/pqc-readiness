# pqc-readiness 🔐⚛️

**English** · [Français](README.fr.md)

[![CI](https://github.com/Gabriel-ESILV/pqc-readiness/actions/workflows/ci.yml/badge.svg)](https://github.com/Gabriel-ESILV/pqc-readiness/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%20%E2%86%92%203.13-blue)
![License](https://img.shields.io/badge/license-MIT-green)

🔗 **[See the project website](https://gabriel-esilv.github.io/pqc-readiness/)**. Everything runs live in your browser, from scratch in JavaScript, and is checked against reference implementations:
- **Shor vs ML-KEM**: Shor's algorithm breaks a miniature RSA key (exact simulation) while a real ML-KEM-768 key exchange runs, byte for byte identical to the reference.
- **Attack ML-KEM yourself**: the primal lattice attack (LLL, then BKZ with enumeration) on miniature ML-KEM keys. Watch the Gram–Schmidt profile collapse until the secret pops out, then make the key bigger.
- **Grover vs real AES-128**: 16 unknown key bits, an exact 65,536-amplitude simulation racing brute force with the same oracle budget (201 calls vs 32,768).
- A ranking of 35 French websites and an in-browser code scanner: paste a snippet, or pick a whole project folder and get the same score and reports as `pqc scan` (code, dependency manifests, certificates and keys): JSON, Markdown, CycloneDX CBOM and the full dashboard, ready to save as a PDF. Nothing is installed or uploaded.

**A post-quantum readiness audit tool**: it inventories the cryptography in a codebase, tests whether a TLS server is protected, measures what migration costs, and presents everything in a dashboard.

> A large enough quantum computer would break RSA, ECDSA and Diffie-Hellman with Shor's algorithm.
> The risk already exists today through *“Harvest Now, Decrypt Later”*: encrypted data stolen now can be decrypted later.
> In 2024 NIST published **FIPS 203 (ML-KEM)**, **FIPS 204 (ML-DSA)** and **FIPS 205 (SLH-DSA)**. Banks and public bodies now have to inventory their cryptography and migrate.

## 🇫🇷 Real-world ranking (27 Nov 2026)

35 French websites scanned with `pqc tls --file samples/classement_fr.txt`: **25 out of 35 (71%) already protect their traffic** with the X25519MLKEM768 hybrid exchange.

| Category | Protected |
|---|---|
| Traditional banks | 6 / 10 |
| Online banks | 4 / 5 |
| Public services | 7 / 10 |
| Everyday services | 4 / 5 |
| Tech giants | 4 / 5 |

- **Still on TLS 1.2**: Crédit Agricole, Crédit Mutuel, CIC. The only ones in the list.
- **TLS 1.3 without post-quantum**: Société Générale, BoursoBank, Service-Public.gouv.fr, CAF, ANTS, Orange, GitHub.
- **Details, method and limits**: [project website](https://gabriel-esilv.github.io/pqc-readiness/#classement) · [raw data](docs/data/classement_2026-11-27.json)

## 📈 The French post-quantum observatory

Every month, a GitHub Actions workflow runs the TLS test on **~460 French domains in 12 sectors** (banks, insurers, ministries, local authorities, hospitals, universities, telecoms, retail, media, transport and energy, large companies, French tech) and publishes the result on the [website](https://gabriel-esilv.github.io/pqc-readiness/#observatoire): share of protected domains per sector, month-by-month curve, domains that changed state, and the hosting effect by certificate authority. It also measures **the real cost of post-quantum** on ~300 protected servers: ClientHello 1,391 vs 205 bytes, ServerHello 1,210 vs 122 bytes, and well under a millisecond of extra server time in the median (a few milliseconds at the 90th percentile, varying from run to run): the price is bandwidth, not latency. Domain list: [data/domains_fr.csv](data/domains_fr.csv); monthly measurements: [data/observatory/](data/observatory/) (a month keeps its first one). Run it yourself: `pqc observatory scan && pqc observatory build`.

## 🆕 Breaking ML-KEM: measured, then extrapolated

![The wall](docs/img/lattice_wall.png)

`pqc lattice` attacks miniature ML-KEM public keys (q = 3329, η = 2, m = n samples) with the primal uSVP attack, using [fpylll](https://github.com/fplll/fpylll), and implements the “2016 estimate” used by NIST submissions to size their parameters.

**1. The estimator reproduces the official numbers** (within one bit):

| | β | core-SVP cost | Kyber specification |
|---|---|---|---|
| ML-KEM-512 | 406 | 2¹¹⁹ | 2¹¹⁸ |
| ML-KEM-768 | 623 | 2¹⁸² | 2¹⁸³ |
| ML-KEM-1024 | 873 | 2²⁵⁵ | 2²⁵⁶ |

**2. Real attacks need a bit more than predicted.** Smallest BKZ block size that revealed the secret (progressive BKZ-10, 12, 14…, 4 tours each, 4 keys per size):

| Secret size n | β predicted | β measured (mean) | Gap | Time per key |
|---|---|---|---|---|
| 90 | 7 | 15 | +8 | ≈ 9 s |
| 100 | 14 | 21.5 | +7.5 | ≈ 22 s |
| 110 | 22 | 28 | +6 | ≈ 1 min |
| 120 | 29 | 36.5 | +7.5 | ≈ 3 min |

The estimate is **conservative**: it assumes a slightly stronger attacker than a real one, which is what a formula sizing a security standard should do.

**3. Extrapolated, the wall is absolute:** ML-KEM-768 needs about 2¹⁸² operations; on an exascale supercomputer that is ≈ 2 × 10²⁹ years.

```bash
pip install -e ".[attack]"          # fpylll + cysignals
pqc lattice estimate                 # β and cost for ML-KEM-512/768/1024
pqc lattice demo --n 100 --beta 30   # break one miniature key
pqc lattice study                    # the full measurement (≈ 30 min on 2 cores) -> results/lattice_thresholds.csv
```
One key at n = 120 hit a numerical abort in fplll (“infinite loop in Babai”), unrelated to its hardness; it was replaced by a fresh random key.

## 🤖 Use it in your CI (GitHub Action)

Add this to `.github/workflows/pqc.yml` in any repository: every pull request gets a comment that starts with what the change adds and removes (➕ RSA in `auth.py`, ➖ MD5…, compared with the base branch; moved code and shifted lines are not counted) followed by the full report, updated on each push, every quantum-vulnerable use becomes a GitHub code scanning alert (Security tab, and an annotation on the changed line of a pull request), the CycloneDX 1.6 CBOM is attached to the run, and the check can fail below a minimum score.

```yaml
name: Post-quantum readiness
on: [pull_request]
permissions:
  contents: read
  pull-requests: write
  security-events: write   # for code-scanning: true
jobs:
  pqc:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Gabriel-ESILV/pqc-readiness@main
        with:
          path: .               # folder to scan
          code-scanning: true   # alerts in the Security tab and on pull requests
          min-score: 60         # optional: fail below this score
```

Outputs: `score`, `grade`, `read-share` (the share of the code that was read), `cbom`, `sarif`, `dashboard`, `diff`. The run's `pqc-cbom` download holds the JSON report, the CBOM, the SARIF file, the HTML dashboard and, on pull requests, the before/after page (`pqc_diff.html`, the same page as [this demo](https://gabriel-esilv.github.io/pqc-readiness/diff.html)); `lang: fr` writes them in French. `compare-base: false` turns off the comparison with the base branch (it costs a second scan). Without the Action: `pqc scan . --sarif` writes `pqc_report.sarif` (SARIF 2.1.0, checked against the official schema in the tests). Code scanning is free on public repositories; private ones need GitHub Advanced Security. See [an example report](https://github.com/Gabriel-ESILV/pqc-readiness/pull/1).

## Check a site without installing anything

Open a [“Check my site” issue](https://github.com/Gabriel-ESILV/pqc-readiness/issues/new?template=site-check.yml) with the domain: a robot probes it (one TLS handshake per name, port 443, the site and its www twin) and answers in about a minute, in English or French, then closes the issue. Public websites only: the name must resolve to public addresses; 3 checks per person and 25 in total per day.

## Installation

```bash
git clone https://github.com/Gabriel-ESILV/pqc-readiness && cd pqc-readiness
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest -q
```

## Commands

| Command | What it does |
|---|---|
| `pqc scan <folder>` | Crypto inventory (CBOM): risk, migration advice, score /100 and A–F grade |
| `pqc tls <domains…>` | TLS audit: **X25519MLKEM768** support, TLS version, certificate, score /100 |
| `pqc dashboard --code … --tls …` | Self-contained HTML dashboard (KPIs, interactive charts, filterable findings, dependencies and certificates, light/dark theme, prints or saves as a clean PDF) |
| `pqc diff before.json after.json` | What changed between two scans: findings added, removed or moved, dependencies upgraded or replaced, certificates and private keys added; `--fail-on critical` to block a regression |
| `pqc bench` | RSA / ECDSA / X25519 vs ML-KEM / ML-DSA (time and sizes) |
| `pqc hybrid` | Demo of a **X25519 + ML-KEM-768** hybrid key exchange combined with HKDF |
| `pqc lattice` | Lattice attack on miniature ML-KEM keys and security estimate for the real ones |
| `pqc scan <folder> --cbom` | Also exports a **CycloneDX 1.6 CBOM** (`<out>.cdx.json`), the standard Cryptography Bill of Materials: one cryptographic-asset per algorithm, primitive, NIST quantum security level and every occurrence; validated against the official schema |

```bash
pqc scan samples/legacy_bank_app --out report
pqc tls --file samples/domaines.txt --out tls_report
pqc dashboard --code report.json --tls tls_report.json --out dashboard.html
```

`python -m pqc.scanner …` (and equivalents) also works without installing.

Messages, Markdown reports and dashboards are in English by default; add `--lang fr` (or set `PQC_LANG=fr`) for French. Risk levels are stable codes in every JSON report (`CRITICAL`, `HIGH`, `MEDIUM`, `INFO`); reports from version 0.7 and earlier, with French codes, are still read.

## Code scanner

**Measured accuracy.** The test that counts is code the scanner has never seen: 234 open-source projects, in nine rounds of 26. The list of a round is committed before any scan, lines are drawn at random and read one by one, and the errors of a round are fixed only once it is measured.

| Round | Precision | Recall (at most) |
|---|---|---|
| 1 to 4: ordinary projects in 14 languages, from curl and PostgreSQL to WordPress and Spring Boot | **0.84, 0.84, 0.87, 0.90** | 0.87, 0.89, 0.75, 0.78 |
| 5: Vue, Svelte and PowerShell files only | **0.96** | 0.88 |
| 6: RC4, MD4 and Blowfish only | **0.88** | 0.98 |
| 7: HTML pages only | **0.88** | 0.77 |
| 8: Dart, Scala and Groovy files only | **0.92** | 0.66 |
| 9: ordinary projects again, drawn at random, from Argo CD and Apache to Magento and calibre | **0.86** | **0.95** |

- **On a new project, about one finding in seven is wrong**: 41 of 295 in round 9 (the true precision lies between 0.78 and 0.93), 282 of 1,979 over the five rounds of ordinary projects. It has hardly moved, since every project brings its own words, and the errors come in clusters: DSA is a European law in Discourse, `sha1` a commit id in Git, `EC` an error code in Mumble, and Apache lists 276 cipher suites in order to refuse them. In 12 of the 25 projects of round 9 with findings, none of the lines read was one.
- **It now misses one use in twenty**, nearly always in files where others are found. In rounds 1 to 4 it had found 83% of them, and two out of three for RSA, Diffie-Hellman and elliptic curves, which go by many more names than a hash function. In round 9, where every name close to cryptography was read before anything was fixed, it finds 95% (3,109 of 3,277), and 93% for these. The recalls first published with rounds 1 to 4, 0.96 to 0.98, only counted the misses that a search could see.
- **Today's rules** give 0.98 and over 0.99 on the lines that were read, which flatters the scanner since they served to correct it. The next project will bring its own names.
- **It was also asked about 4,919 names, one by one** (39 cryptographic libraries, the registries of the standards, the values two clouds take). It knows them now; in a library never looked at before, about one name in four goes unnoticed ([bench/api_names](bench/api_names/README.md)).
- Before that, 14 rounds on code written for the purpose had given 0.96 to 1.00 (precision) and 0.77 to 1.00 (recall): too flattering, hence the real projects.

Protocol, projects and every verdict: [bench/real_code](bench/real_code/README.md); every error of the written corpora: [bench/ACCURACY.md](bench/ACCURACY.md). The tests and the weekly CI fail if these scores drop.

**Files read:** Python (syntax tree), Java, Kotlin, JavaScript, TypeScript (not its `.d.ts` declarations), Vue and Svelte components, HTML pages and templates (their scripts and expressions, not their text), Go, Rust, Swift, Dart, C, C++, C#, Scala, Groovy (Gradle build files and Jenkinsfiles included), PHP, Ruby, shell, PowerShell, scripts without an extension (their first line, `#!/bin/sh`, says what they are), and configuration files: YAML, JSON, `.conf` (nginx, HAProxy…), `.properties`, OpenSSL `.cnf`, `sshd_config` / `ssh_config`, Terraform (`.tf`, `.tfvars`, `.hcl`).

**How it avoids false positives:**
- **Python: AST analysis.** The tool detects real *calls* (`rsa.generate_private_key()`, `hashlib.md5()`…) and resolves aliases (`from hashlib import md5 as h`). Comments, docstrings and bare `import`s are ignored.
- **Other languages (Java, JS/TS, Go, C/C++, C#…): regex**, applied after stripping comments (`//`, `/* */`, `#`) and import lines.
- **One finding per line and family.** `createECDH('prime256v1')` counts once, as ECDH. `SHA1withRSA` counts twice (RSA and SHA-1), since those are two separate problems.
- **Prose is not a use.** A string written for humans (a log line, an error message) is ignored, so `log("rotated the RSA key")` raises no alert.
- **What a list rules out is not a use.** `ssl_ciphers HIGH:!aNULL:!MD5`, `jdk.tls.disabledAlgorithms=RC4, DES`, `DISALLOWED_CIPHERS = arrayOf("…")`: the algorithms named there are the ones the project refuses, so they raise no alert. The same goes for a list that the comment above announces: `/* Black Listed Ciphers from RFC 7540 */`.
- **The rest of the file explains a short name.** `EC`, `dh`, `pss` or `desKey` only count in a file that speaks of elliptic curves, Diffie-Hellman, RSA or DES. Elsewhere they are Ecuador, a directory, a share of memory or a destination.
- **Explicit suppression.** Adding `# pqc: ignore` (or `// pqc: ignore`) at the end of a line dismisses an accepted use, e.g. an MD5 used only as a file checksum. For a whole project, see [below](#names-that-mean-something-else-in-your-project).
- **Your code first.** Test code (`tests/` folders, `src/integTest/`, `foo_test.go`, `foo.spec.ts`, `FooTest.java`…), copies of third-party code (`vendor/`, `third_party/`, `Pods/`…) and translation files are left out by default, and the report says how many. `--include-tests` and `--include-vendored` bring the first two back. Lock files are read by the dependency check only.
- **Not what the last build left behind.** The folders that `.gitignore` sets aside (`target/`, `out/`, `coverage/`, a virtual environment…) are not read, nor is `dist/`; `build/` is, when `.gitignore` leaves it in, since it often holds scripts. The report names the folders it did not read, `--all-folders` reads them. A single file named in `.gitignore`, such as `.env`, is still read, and the certificate inventory looks everywhere. A file of more than 20 MB is not read either (1 MB on the page): it is data, or what a tool wrote.

### What was not read

The rules do not cover every language: about a hundred languages and templates, from Elixir and Solidity to COBOL, are only recognised. A project written in one of them used to get 100/100 for the few files that were read. The report now gives **the share of the code that was read** (`read_share` in the JSON) and names the languages of the rest. Under half, the result is marked **partial**:

- the score is given as a maximum, `at most 100/100`: what was not read can only lower it;
- the page draws the grade as an outline, the GitHub Action writes a warning, and the CBOM declares itself incomplete, as its format provides for.

The share is measured in bytes. Templates (ERB, Razor, Twig…), notebooks and SQL count for a quarter of their size, being mostly text or data; JSON, minified code and files over 1 MB for nothing, and no file for more than 100 KB. What is left out on purpose (test code, third-party copies, folders set aside) is not part of it: the report names it. A folder of installed packages such as `node_modules` is named when no `.gitignore` sets it aside, in case it holds your own code. How this was checked: [bench/real_code](bench/real_code/README.md#the-share-of-the-code-that-is-read).

### Names that mean something else in your project

In PostgreSQL, `dsa` is a memory area, not a signature. Say it once, in a file called `pqc-ignore.txt` at the root of the project: one name per line, then the reason.

```
# names that are not cryptography here
dsa in src/: dynamic shared memory areas, not the signature
sha1 in bin/release.sh: commit ids
* in docs/: examples for the documentation
```

- **Read everywhere:** `pqc scan`, the GitHub Action, the commit hook and [the page](https://gabriel-esilv.github.io/pqc-readiness/#projet), in the scanned folder or above it in the same Git repository. The page proposes the names found in your files and builds the list with you.
- **What it covers:** the name alone or inside another (`dsa_free`, `ParallelQueryDSA`), capitals or not, everywhere or in a folder or file (`*` stands for any name, `**` for any depth). `*` as a name means everything in that folder.
- **What stays counted:** keys, signatures and other algorithms built on the name (`dsa_private_key`, `EdDSA`, `HMAC-SHA1`) and TLS cipher suites. Certificates and private key files always are, even in a folder ignored with `*`.
- **Nothing disappears silently:** every report gives each entry, its reason and the number of findings it takes out, as well as the lines marked `pqc: ignore`. `pqc diff` and the pull request comment never present an ignored finding as fixed. `--no-ignore` counts everything.

Prefer a folder when the name is also the algorithm elsewhere in the project. In PostgreSQL 19, `dsa` alone takes out 549 findings of 993, 20 of which are the fields of a real DSA key in `contrib/pgcrypto`; limited to `src/` and `contrib/pg_stash_advice/`, it takes out the 529 others and nothing else.

### Score

It does not depend on the size of the project:
- Each *distinct* vulnerable algorithm costs its risk weight: critical 20, high 8, medium 4.
- That cost is increased by at most ×2 depending on how widely it is used, on a log scale.
- Example: RSA used once gives 80/100; RSA used 500 times gives 60/100 (floor reached at 64 uses), not 0.
- Grades go from **A** (≥ 90) to **F** (< 20).

**In CI:** `pqc scan . --min-score 60` exits with code 1 when the score drops below the threshold, failing the build.

On the sample “legacy” banking app, the scanner reports 10 findings and gives **3/100, grade F**: RSA (RS256 JWT, SHA1withRSA), ECDSA P-256, ECDH, 3DES, SHA-1, MD5 and AES-128. It is a deliberately bad student. Its manifests also show old dependencies (`cryptography` 41, BouncyCastle `jdk15on`, Java 17, the `rsa` package) and it ships a 1024-bit SHA-1 CA certificate: the [demo dashboard](https://gabriel-esilv.github.io/pqc-readiness/dashboard.html) shows them in their own sections.

## Dependencies

`pqc scan` also reads the dependency manifests (`requirements*.txt`, `pyproject.toml`, `package.json`, `go.mod`, `pom.xml`, `Cargo.toml`, `*.csproj`) and tells, for each library or platform it knows, whether the declared version already supports post-quantum cryptography: **upgrade** (and to which version), **check** (the range allows both; the lock file or the runtime decides), **ready**, **classical only** (`rsa`, `ecdsa`, `node-rsa`, `elliptic`…: plan a replacement) or **post-quantum** (liboqs, `@noble/post-quantum`, CIRCL, RustCrypto `ml-kem`…). The section is added to the report and to the CBOM (library components); it does not change the score; `--no-deps` turns it off. Example: [`samples/dependencies_demo/`](samples/dependencies_demo/).

| Library / platform | First post-quantum version | What it brings | Checked on |
|---|---|---|---|
| Python `cryptography` | 48 | ML-KEM, ML-DSA | [Trail of Bits](https://blog.trailofbits.com/2026/06/30/shipping-post-quantum-cryptography-to-python/) |
| Node.js | 24.5.0 | X25519MLKEM768 in TLS by default (OpenSSL 3.5); ML-KEM in WebCrypto from 24.7.0 | [nodejs.org](https://nodejs.org/en/blog/release/v24.5.0) |
| Go | 1.24 | `crypto/mlkem`, X25519MLKEM768 by default | [go.dev](https://go.dev/doc/go1.24) |
| `golang.org/x/crypto` | v0.38.0 | SSH `mlkem768x25519-sha256` | [Filippo Valsorda](https://words.filippo.io/2025-state/) |
| Java | 24 (27 for hybrid TLS by default) | ML-KEM, ML-DSA; X25519MLKEM768 in TLS | [JEP 496](https://openjdk.org/jeps/496), [JEP 527](https://openjdk.org/jeps/527) |
| Bouncy Castle `bcprov-jdk18on` | 1.79 | final ML-KEM, ML-DSA, SLH-DSA | [bouncycastle.org](https://bouncycastle.org/resources/latest-nist-pqc-standards-and-more-bouncy-castle-java-1-79/) |
| `rustls` | 0.23.27 | X25519MLKEM768 with aws-lc-rs | [summary citing the rustls release](https://hackernoon.com/x25519mlkem768-explained-how-the-web-is-preparing-for-quantum-attacks) |
| .NET | 10 | `MLKem`, `MLDsa`, `SlhDsa` | [learn.microsoft.com](https://learn.microsoft.com/dotnet/core/whats-new/dotnet-10/libraries) |

**Lock files.** When the folder has one (`package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `Cargo.lock`), the installed version decides instead of the range: `cryptography>=41` locked at 46.0.1 becomes *upgrade*, not *check*. If a lock holds several versions of a library, the oldest one decides. Known libraries that only appear in the lock file, pulled in by another package (an old `node-rsa` under an SDK, say), are listed too, marked *pulled in*. `go.sum` is not read: it also lists versions that are not used, and `go.mod` already holds the selected ones after `go mod tidy`.

Limits: a lock file says what is installed, not what runs in production; and the language level in `pom.xml` or the `go` directive does not say which JDK or toolchain actually runs the code.

## Certificates and keys

`pqc scan` also looks for X.509 certificates (`.pem`, `.crt`, `.cer`, `.der`, bundles included) and private keys (`.pem`, `.key`) committed to the repository. For each certificate: subject, issuer, validity, public key (algorithm and size), signature algorithm, and what threatens it: Shor for RSA, ECDSA and EdDSA keys; RSA under 2048 bits or a SHA-1/MD5 signature, already weak today; expired, or expiring within 90 days. An ML-DSA certificate is recognised as post-quantum. A committed **private key** is flagged (remove it from the history and replace it): it is described, never copied into the report. In the report, the CBOM (CycloneDX `certificate` and `related-crypto-material` assets) and the PR comment; not counted in the score; `--no-certs` turns it off.

## Compare two scans

`pqc diff` compares two JSON reports on your machine, for example before and after a migration branch:

```bash
pqc scan . --out before            # on main
git switch migrate-crypto
pqc scan . --out after
pqc diff before.json after.json --fail-on critical
```

It prints a Markdown summary: the score before and after; findings added and removed (line numbers are ignored, and code moved to another file counts as moved); dependencies added, removed, upgraded or replaced (`bcprov-jdk15on` → `bcprov-jdk18on` is one change); certificates and private keys added, removed or newly expired. `--fail-on critical|high|medium|any` exits with code 1 when the change adds a finding at that level or above, or a private key. `--json` writes the differences for other tools, `--out` the Markdown. A report made without dependency or certificate analysis (before 0.9, or with `--no-deps` / `--no-certs`) is not compared on that part, instead of everything showing as added.

`--html page.html` writes a self-contained before/after page: score, what is fixed, what is left (with what to do), post-quantum cryptography in place, dependencies and certificates. Example on the demo app before and after a realistic migration (`samples/legacy_bank_app_migrated`): [before/after page](https://gabriel-esilv.github.io/pqc-readiness/diff.html).

## pre-commit hook

Stops a commit that **adds** cryptography a quantum computer breaks (RSA, ECDSA, ECDH, DH, DSA) or that is already weak (MD5, SHA-1, DES, 3DES, RC4, MD4, Blowfish), and any private key. Only the lines the commit adds are judged: editing an old file does not block on its existing RSA, and a file that only moves passes. In `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/Gabriel-ESILV/pqc-readiness
    rev: main          # or a commit SHA; `pre-commit autoupdate --bleeding-edge` pins the latest one
    hooks:
      - id: pqc-scan
        # args: [--fail-on, medium]   # also block AES-128 (default: CRITICAL and HIGH block, MEDIUM warns)
        # verbose: true               # show the warnings of commits that pass
```

A reviewed line is kept with `# pqc: ignore` (or `// pqc: ignore`) at its end, a name that means something else with a line in [`pqc-ignore.txt`](#names-that-mean-something-else-in-your-project); a one-off skip with `SKIP=pqc-scan git commit …`. `pre-commit run --all-files` judges only staged changes; for whole files, use `args: [--all]` or `pqc scan`.

## TLS scanner

**How it works:** the tool builds its own TLS 1.3 ClientHello offering the `X25519MLKEM768` hybrid group (0x11EC) first, with a real ML-KEM-768 key and a real X25519 key. It then reads the server's answer:
- a ServerHello selecting 0x11EC → ✅ post-quantum;
- a **HelloRetryRequest** asking for X25519 → ❌ classical TLS 1.3;
- a `protocol_version` alert or a TLS 1.2 ServerHello → ❌ outdated configuration.

The test does not depend on your machine's OpenSSL version.

**Scoring:**

| Check | Penalty |
|---|---|
| No post-quantum key exchange | −40 |
| Version below TLS 1.3 | −20 |
| RSA key < 2048 bits | −20 |
| Certificate signed with SHA-1 or MD5 | −20 |
| Invalid certificate | −10 |
| Cipher suite < 256 bits | −5 |
| Certificate close to expiry | −5 |

RSA or ECDSA certificates are reported but **not penalized**: ML-DSA certificates are not deployed in the web PKI yet. A well-configured site can therefore reach 100/100.

## Benchmark

| Algorithm | Post-quantum | Public key | Ciphertext / signature |
|---|---|---|---|
| X25519 | ❌ | 32 B | 32 B |
| RSA-3072 | ❌ | 422 B | 384 B |
| **ML-KEM-768** | ✅ | **1,184 B** | **1,088 B** |
| ECDSA P-256 | ❌ | 65 B | ~70 B |
| **ML-DSA-65** | ✅ | **1,952 B** | **3,309 B** |

**Takeaway:** post-quantum is not necessarily slow, but it is **heavy**. Signatures are about 47 times larger than ECDSA, which weighs on certificates, TLS, IoT and smart cards.
⚠️ Timings come from pure-Python implementations (`kyber-py`, `dilithium-py`), meant for learning. Sizes are exact.

## Risk levels

- **CRITICAL**, broken by Shor: RSA, ECDSA/EdDSA, ECDH/X25519, DH, DSA → move to ML-KEM / ML-DSA, in hybrid mode
- **HIGH**, already weak without quantum: MD5, SHA-1, DES/3DES, RC4, MD4, Blowfish
- **MEDIUM**, weakened by Grover: AES-128 → AES-256
- **INFO**: already post-quantum, inventoried without penalty

## Roadmap

- [x] v0.1: multi-language scanner, benchmark, hybrid demo, tests
- [x] v0.2: TLS scanner (`X25519MLKEM768` probe via a handcrafted ClientHello)
- [x] v0.5: HTML dashboard
- [x] v0.6: Python AST analysis, deduplication, `pqc: ignore`, recalibrated scores, `pqc` CLI, GitHub CI
- [x] v0.7 to v0.9: CycloneDX 1.6 CBOM, GitHub Action, dependencies and X.509 certificates, `pqc diff`, commit hook, observatory, scan in the browser, Mosca's theorem on the site
- [x] Accuracy measured on 234 real projects and on 4,919 names of libraries and standards; names to ignore in a project (`pqc-ignore.txt`)
- [ ] Benchmark with `liboqs` (C) for realistic timings

The full history is in [ROADMAP.md](ROADMAP.md).

## Limitations

- Outside Python, detection is regex-based: an algorithm name inside a string can still trigger a finding.
- Crypto hidden in binaries, third-party libraries or external services is not visible.

It is a **first-pass inventory** tool, not a compliance audit.

## License

MIT
