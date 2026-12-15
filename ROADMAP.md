# pqc-readiness — roadmap (2026-2027)

**Vision.** A personal project: build **the French post-quantum observatory**, a public, self-updating view of how fast France (then Europe) moves to post-quantum cryptography, plus open tools to audit your own code and servers and live demos that show why ML-KEM holds.

Each working session follows the same recipe: **one visible “wow” piece + one measured, validated result + one clean-up**. This file is read at the start of every session and updated at the end.

## Done

| Date | What |
|---|---|
| 2026-11-27 | Code scanner (AST + regex), TLS scanner with a handcrafted X25519MLKEM768 ClientHello, dashboard, benchmark; **ranking of 35 French sites** (25/35 protected) |
| 2026-11-28 | Site: Shor vs ML-KEM live duel (exact Shor simulation, ML-KEM-768 from scratch, byte-exact) |
| 2026-11-29 | Site in English by default, French under `/fr/` |
| 2026-12-15 | **Scanner round 7.** Dockerfiles and Containerfiles are read (`Dockerfile`, `Dockerfile.*`, `*.Dockerfile`, `Containerfile`; not `Dockerfile.md`); image names on `FROM` lines and `COPY --from=<stage>` are not counted as uses. Round 6 now fully found (1.00 / 1.00). New blind control `bench/round7/` (15 files, 60 uses, half Docker), committed before measuring (`744f232`), measured once: **precision 1.00, recall 0.95**, Docker 10/10. Misses: Java `"XDH"` (×2), Python `mldsa.MLDSA65PrivateKey` as post-quantum. Second control in a row without a false alarm |
| 2026-12-15 | **`pqc diff`.** Compares two scan reports locally: score, findings added / removed / moved (same rules as the PR comment), dependencies added / removed / upgraded / replaced (the BouncyCastle artifact rename counts as one change), certificates and private keys added / removed / newly expired. `--fail-on` (critical, high, medium, any; a committed private key always counts), `--json`, `--out`, EN/FR. Reports without dependency or certificate analysis are not compared on that part. 7 tests on a realistic migration of the demo app |
| 2026-12-14 | **Dashboard: dependencies and certificates.** The HTML dashboard now has a "Dependencies and post-quantum support" section (status filters, declared → installed version, what to do with its source) and a "Certificates and keys" section, plus two tiles. One block per row on phones. The demo app gained a `requirements.txt`, a `pom.xml` and a public SHA-1 CA certificate so the published dashboard shows both; still 10 findings, 3/100. No release planned: the project stays on `main`. |
| 2026-12-14 | **Scanner round 6.** Round-5 misses fixed (shell scripts read: `openssl genrsa`, `-newkey rsa:N`, `-des3`, `ssh-keygen`; `RSASSA*`; `EVP_EC_gen`/`EVP_PKEY_EC`; all `secpNNN[kr]1`; `3DES_EDE`; C/C++ function declarations masked): round 5 now 70/70. New control `bench/round6/` (13 files, committed before any run), measured once: **precision 1.00, recall 0.95, 1.00 on file types read**; the 3 misses are in a Dockerfile (not read). First control with no false alarm and no miss on read types |
| 2026-12-14 | **pre-commit hook** (`.pre-commit-hooks.yaml`, `pqc-hook`). Judges only the lines a commit adds (`git diff --cached -M`: moved files add nothing), blocks CRITICAL/HIGH and any private key, warns on MEDIUM (`--fail-on` to change), `# pqc: ignore` for reviewed lines, `--all` for whole files. Tested end to end with the real pre-commit 4.7 on 7 scenarios, plus 7 unit tests in a temporary git repository |
| 2026-12-14 | **Lock files in the dependency analysis.** package-lock / npm-shrinkwrap (v1–v3), yarn.lock (v1), pnpm-lock, poetry.lock, uv.lock, Pipfile.lock, Cargo.lock: the installed version replaces the range (the oldest one when several are locked), so *check* becomes a clear verdict; known crypto libraries only present in the lock file are reported as *pulled in*. go.sum deliberately not read (it lists unused versions). Report shows `declared → locked`; CBOM purls use the locked version. 9 tests, Python 3.10 included |
| 2026-12-11 | **Share previews.** 1200×630 images in the site's own style (EN and FR) and Open Graph / Twitter tags on every published page, so a link pasted on LinkedIn, WhatsApp, Discord or X shows a title, a description and the image. `tools/share_meta.py` re-applies the tags after a page is regenerated; a test fails if a page loses them or the image is not 1200×630 |
| 2026-12-11 | **Certificate and key inventory.** `pqc scan` finds X.509 certificates (PEM, DER, bundles) and private keys in the repository: key algorithm and size, signature algorithm, validity; flags Shor-vulnerable keys, RSA < 2048, SHA-1/MD5 signatures, expired or expiring (< 90 days) certificates, recognises ML-DSA certificates, and flags committed private keys without ever copying them. Report, CBOM (`certificate` / `related-crypto-material`, schema-valid) and PR comment; not in the score; `--no-certs`. Tests use certificates generated on the fly plus one public SHA-1 certificate made with OpenSSL |
| 2026-12-11 | **Dependency analysis.** `pqc scan` reads requirements/pyproject/package.json/go.mod/pom.xml/Cargo.toml/csproj and says whether each declared version supports post-quantum cryptography (upgrade / check / ready / classical only / post-quantum), with the first PQC version of each library checked on its official page (rustls via a summary citing its release). In the report, the CBOM (library and platform components, schema-valid) and the PR comment (dependencies to act on). Not counted in the score; `--no-deps`. Example `samples/dependencies_demo/` |
| 2026-12-11 | **Scanner round 5.** Round-4 misses fixed (`.env` files read; jwt-go `SigningMethodRS256`/`ES384`; Go `x509.ECDSAWithSHA1`/`DSAWithSHA1`; Android `KEY_ALGORITHM_EC`/`3DES`; unquoted `ES256` at the end of a config line): round 4 now 42/42. New control `bench/round5/` (12 files, 11 languages/formats, committed before any run), measured once: **precision 0.98, recall 0.89, 0.93 on file types read** (best so far). Misses: shell scripts (not read), Nimbus `RSASSAVerifier`, `EVP_EC_gen`, `secp384r1`, Go's `_3DES_`; one false alarm on a C function name |
| 2026-12-11 | **“Check my site” via a GitHub issue.** Issue form (domain + EN/FR) and workflow `site-check.yml`: the robot reduces the input to a bare host name with a strict syntax, refuses IPs, local names and any name resolving to a non-public address (checked for the www twin too), probes the site and its twin like the observatory, comments the verdict (protected / half / not protected / unreachable) with what to do and the observatory figures, then closes the issue. Body passed through an environment variable only; quotas 3 per person and 25 per day; failure comment if the robot crashes. Linked from the site and the README |
| 2026-12-11 | **Pull request comment: what the change adds and removes.** The Action also scans the base branch (same scanner and options) and starts the comment with ➕/➖ rows and the score change; line shifts are ignored, code moved to another file counts as moved, duplicates are counted (`pqc/pr_comment.py: diff`). Full inventory folded underneath. Input `compare-base` (default true) |
| 2026-12-09 | **Observatory feed** (Atom, `docs/feed.xml` and `docs/fr/feed.xml`): one entry per monthly measurement, written by `pqc observatory build` and published by the monthly robot: French share and its change, sites that switched to post-quantum or lost it, world reference, European comparison, half-protected sites. Validated with feedparser; linked from the pages |
| 2026-12-09 | **Accessibility audit** (Lighthouse 95 → 100, axe-core, keyboard): text on amber now 4.85:1 contrast (was 3.4:1); heading order fixed in the opening duel; scrollable code snippets reachable by keyboard; dashboards get a `<main>` landmark; fonts no longer block the first paint |
| 2026-12-08 | **France and its neighbours**: top 500 of .fr .de .es .it .nl .be in Tranco, same rule for all, scanned monthly. First measurement: .be 60%, .nl 59%, .es 56%, .de 54%, .it 53%, **.fr 49%** (the curated French list: 68%) |
| 2026-12-08 | **GitHub code scanning**: `pqc scan --sarif` writes SARIF 2.1.0 (validated against the official OASIS schema in the tests; stable fingerprints); the Action uploads it with `code-scanning: true`, checked on a real run (upload accepted and processed by GitHub) |
| 2026-12-08 | **Scanner round 4**: Swift read (CryptoKit and Security framework names), all-capital `HMACMD5`, `withDSA`, X448/Ed448, cloud KMS key specs (`EC_SIGN_…`, `ECC_NIST_…`, `EC-HSM`). New control `bench/round4/`, measured once: **precision 1.00, recall 0.86** (0.90 on the file types read) |
| 2026-12-08 | **Scanner round 3**: reads `sshd_config`/`ssh_config`, OpenSSL `.cnf` and Terraform; BouncyCastle `Rsa…` names, unquoted `SignatureAlgorithm.RS256`, `ECPrivateKey`, OpenSSH `sntrup761`; function names ignored where declared (their signature still counts). Corpora renamed by round (`bench/round1/` was `holdout`, `bench/round2/` was `control`). New control `bench/round3/`, measured once: **precision 1.00, recall 0.82** (0.91 on the file types read) |
| 2026-12-08 | **Half-protected sites** on the observatory: sites whose two names (with and without www) both answer but differ. December: 84, of which 76 are post-quantum only with www, 6 only without, 2 neither. From the next month on: fixed, new, still split and for how long (`split_report`, tested on a synthetic two-month history). The method note no longer says domains are tested only as listed |
| 2026-12-07 | **Scanner round 2**: compound names (`RSAKeyPairGenerator`, `HmacMD5`, `ParsePKCS1PublicKey`), Python names as written (`paramiko.RSAKey`, `ossl.TYPE_RSA`), Go/Rust/C# APIs (`elliptic.P256`, `tls.CurveP256`, `RSACryptoServiceProvider`, `SHA1Managed`), `dh` only in a crypto context. New control corpus `bench/control/`, measured once: precision 0.96, recall 0.77 (0.91 on the file types the scanner reads) |
| 2026-12-07 | **Measured scanner accuracy**: hand-labelled corpora (`bench/corpus/` for development, `bench/holdout/` as a control written afterwards), `python -m bench.accuracy`, floors enforced by the tests. Control: precision 0.96, recall 0.84. Fixes found on the way: C# `using var` lines were skipped as imports, Go import blocks raised alerts, log messages raised alerts, TLS suite names (ECDHE, AES_128, -SHA) and X25519MLKEM768 were missed, Python PQC was detected on imports instead of calls |
| 2026-12-06 | **v0.8: English by default** for CLI messages, Markdown reports and dashboards, `--lang fr` / `PQC_LANG=fr` for French; stable risk codes (`CRITICAL`, `HIGH`, `MEDIUM`, `INFO`) and a machine-readable probe `status`; older French reports still read; published dashboards regenerated in both languages (`docs/` and `docs/fr/`) |
| 2026-12-02 | Observatory v1.1: both site names tested (www and apex), 14 dead domains removed (461 left), **world reference: Tranco top 10,000** (France 66 % vs world 62 %; .fr domains of the world top 10,000: 55 %); 84 sites give different results on their two names |
| 2026-12-02 | **Observatory v1**: 475 French domains in 12 sectors, monthly GitHub Actions scan (1st of the month), site section with sectors, trend, movers, hosting effect, search |
| 2026-12-01 | Live “Attack ML-KEM yourself” (LLL + BKZ in JS), Grover vs real AES-128. New result: **measured lattice-attack thresholds vs the 2016 estimate** (+6 to +8 in β, the estimate is conservative), estimator matching the Kyber spec within one bit |

## The year

### Q1 · Dec–Feb — The observatory
- [x] **Monthly automated scan** in GitHub Actions (v1: 475 French domains; the Tranco top 10,000 reference is still to do) (scheduled workflow, runners have internet access): ~500 French domains in sectors (banks, insurers, ministries and public services, hospitals, universities, telecoms, e-commerce, media) + the Tranco top 10,000 worldwide as a reference. One polite handshake per domain per month; method and opt-out published.
- [x] Results committed as `data/observatory/YYYY-MM.json`; the site shows adoption **over time** per sector, “who moved this month”, and the French vs world gap.
- [x] Measured result: **cost of the hybrid handshake** in the wild (2026-12-02, monthly from now on) (ServerHello size, extra round trips from HelloRetryRequest, handshake latency X25519MLKEM768 vs X25519) across thousands of servers.

### Q2 · Mar–May — Tooling people adopt
- [x] **CycloneDX 1.6 CBOM** export (`pqc scan --cbom`), validated against the official schema (2026-12-02).
- [x] Reusable **GitHub Action** (2026-12-02, documented as `@main`; **Gabriel: create the tag/release `v1`** (pushing tags is not allowed from the agent session), then switch the docs to `@v1` and list it on the Marketplace) (`uses: Gabriel-ESILV/pqc-readiness@v1`): comment on every pull request with the crypto inventory and the score.
- [ ] Publish on **PyPI** (`pip install pqc-readiness`): package and release workflow ready (0.7.0, Trusted Publishing); **waiting for Gabriel to add the pending publisher on pypi.org**, then publish a GitHub release v0.7.0.
- [x] Dependency analysis (requirements.txt, pom.xml, package.json, go.mod, Cargo.toml, csproj): done 2026-12-11.
- [x] X.509 certificate inventory: done 2026-12-11.

### Q3 · Jun–Aug — Deeper experiments
- [ ] Lattice attack study extended to n = 130–160 (overnight on Gabriel's PC) and to the *module* structure (k = 2, 3) of real ML-KEM.
- [ ] A “six months of observatory” page on the site: who moved, which sectors lag, animated month by month.

### Q4 · Sep–Nov — Europe
- [ ] Extend the observatory to Germany, Spain, Italy, Netherlands (EU roadmap: national plans due end of 2026, critical infrastructure by 2030).
- [ ] Post-quantum certificates (ML-DSA) detection, as soon as browsers start experimenting.

## Next session — queue (take the first item that is not blocked)

1. Scanner round 8 (optional): recognise Java's `"XDH"` and the post-quantum classes of Python's `cryptography` (round-7 misses); then a new control corpus `bench/round8/`.
2. **Month-by-month animated observatory page**: build it once three monthly points exist (after the 1 Feb 2027 scan); until then a single month makes no animation. Include the half-protected sites over time.

## Waiting for resources

| Resource | When | What it unlocks |
|---|---|---|
| PyPI pending publisher (Gabriel, 5 minutes on pypi.org) | any time | `pip install pqc-readiness` |
| Time (monthly data points) | one per month from the first scan | the adoption curves need several months to show a trend |
| Gabriel's PC overnight (optional) | any night | lattice study at n = 130–160 |
| fpylll on GitHub Actions | available now | could rerun the lattice study in CI if ever needed |
