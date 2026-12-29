# Accuracy on real code

The corpora in `bench/corpus` and `bench/round1` to `bench/round14` were written for the measurement, by the same author as
the rules. They cannot show what nobody thinks of writing. This benchmark uses real open-source projects instead.

## Why it exists

On 23 December 2026 the scanner was run on 20 published packages that are not about cryptography (Django, pip, Celery,
requests, cargo, axios…). 24 of its 150 findings were false alarms (16 %), against about 1 % on the written corpora. 22 of
them came from one cause: a variable called `sha` (`head_sha`, `GITHUB_SHA`) holds a git commit id, not a use of SHA-1. Other
gaps showed up at the same time: `.mjs`, `.tsx` or `.hpp` files never opened, `createSha1()` not recognised, a private key
pasted in a Python string not seen, and a score of 100/100 for a project where no file had been read. They were fixed
first. Those 20 packages served to write the fixes, so they are not used below.

## Results

| Round | Projects | Findings read | False alarms | Precision | Recall, going by the lines drawn | Recall, going by all that is known since |
|---|---|---|---|---|---|---|
| 1 | 26: gin, Hugo, Caddy, Laravel, Composer, Rails, Jekyll, Jellyfin, ShareX, OkHttp, Nextcloud (Android), Jenkins, SDWebImage, Alamofire, Redis, nginx, Transmission, Excalidraw, Outline, webpack, Ansible, Tornado, Paperless-ngx, Vaultwarden, ripgrep, terraform-aws-eks | 521 | 85 | 0.84 | 0.96 | **0.87** |
| 2 | 26: Prometheus, Traefik, Gitea, Symfony, phpMyAdmin, Discourse, fastlane, PowerShell, Umbraco, Ktor, NewPipe, Tomcat, AFNetworking, Vapor, curl, Git, qBittorrent, Strapi, Mermaid, Fastify, Salt, yt-dlp, Black, Meilisearch, Starship, terraform-aws-vpc | 553 | 86 | 0.84 | 0.96 | **0.89** |
| 3 | 26: etcd, Syncthing, containerd, WordPress, Nextcloud, Mastodon, Homebrew, Sonarr, Orchard Core, Thunderbird (Android), AntennaPod, Kafka, Facebook iOS SDK, Kingfisher, PostgreSQL, HAProxy, OBS Studio, Nest, Directus, Ghost, certbot, Werkzeug, Poetry, bat, axum, terraform-google-kubernetes-engine | 299 | 38 | 0.87 | 0.98 | **0.75** |
| 4 | 26: Helm, Rclone, Moby, PrestaShop, Matomo, Redmine, Chatwoot, nopCommerce, Duplicati, Home Assistant (Android), WordPress (Android), Spring Boot, Nextcloud (iOS), Firebase iOS SDK, systemd, Mosquitto, Godot, n8n, Immich, Uptime Kuma, Zulip, aiohttp, NetBox, Deno, Alacritty, terraform-azurerm-aks | 311 | 32 | 0.90 | 0.96 | **0.78** |
| 9 | 26, drawn at random: Argo CD, frp, AdGuard Home, Magento, BookStack, diaspora\*, Huginn, Jackett, ABP, DuckDuckGo (Android), Wikipedia (Android), DBeaver, Sequel Ace, WordPress (iOS), Apache httpd, libgit2, Mumble, Payload, PeerTube, Etherpad, calibre, JupyterHub, mitmproxy, Atuin, Zellij, terraform-aws-s3-bucket | 295 | 41 | 0.86 | 0.96 | **0.95** |

Rounds 1 to 4 were measured on 23 December 2026, round 9 on the 29th, after everything the eight others had taught. The precision has not moved much, although every error of a round was fixed before the next: a new project brings its own
words. The 95 % intervals overlap: 0.72 to 0.93, 0.75 to 0.93, 0.79 to 0.95, 0.83 to 0.95 and, for round 9, 0.78 to 0.93. The recall has: [round 9](#round-9-ordinary-projects-again-drawn-at-random-with-the-second-look-from-the-start) finds 95 % of the uses instead of 75 to 89 %. DSA is the Digital Services Act in Discourse and a shared memory area in PostgreSQL; `sha1` is a commit id in Git;
`.ts` files are Qt translations in qBittorrent; `des` is a word in French and German; `rSA` is a security association in an IPsec implementation. That is also why
false alarms come in clusters: in 14 of the 23 projects of round 3 with findings and in 12 of the 24 of round 4, none of the lines read was one.

Both recalls are maxima. The first one, published with each round, was too kind: [the second look](#the-second-look-at-every-round-29-december-2026) says why, and by how much. Round 9 had this second look from the start.

What the rounds changed beyond single rules: test code is recognised by file name too (a fifth of the files read were tests), copies of third-party code,
translation files and lock files are left out, and the report counts what was left out.

### Round 5: Vue, Svelte and PowerShell files only

These file types were not opened until 23 December 2026: the report counted them as code it could not read. The scanner reads them since `2592dbf`. In the 104 projects
above, used to write that part, they rarely hold cryptography (7 lines in 5,154 components, 18 in 123 scripts), so a new round of ordinary projects would have said
nothing about them. The 26 projects of round 5 were therefore chosen because they are likely to use some in such files (certificate tools, administration panels, API clients), and only
their `.vue`, `.svelte`, `.ps1` and `.psm1` files are read. Its result stands apart from the four rounds.

| Files | Findings read | False alarms | Precision | Candidate lines read | Misses |
|---|---|---|---|---|---|
| Vue and Svelte components: Hoppscotch, IT Tools, 1Panel, Koel, NocoDB, GitLab, JumpServer, Halo, Kestra, Kong Manager, DataEase, wg-easy, Open WebUI, GitButler, Windmill | 72 | 6 | 0.92 | 34 | 0 |
| PowerShell scripts: Scoop, Chocolatey, GitHub's runner images, Posh-ACME, CertificateDsc, CSS-Exchange, PSAppDeployToolkit, dbatools, Pester, .NET Arcade | 86 | 1 | 0.99 | 47 | 6 |
| Both | 158 | 7 | **0.96** (95 % interval 0.91 to 0.99) | 81 | 6 (recall at most 0.98) |

The 26th project of the list, PocketBase, no longer has any such file at the pinned release. In 14,741 files the scanner reported 423 lines, most of them in the scripts: 12 of the 26 projects
have none. The interface of an application chooses or shows an algorithm far more often than it uses one: the lists of a JWT form, the cipher suites a panel suggests, a fingerprint on a page.

What it changed: a text shown to people is recognised in the middle of a line too (`{ label: 'ECC', value: … }`), and so is what an error carries when it is short (`throw "Invalid RSA JWK."`).
`"EC"` is the name of elliptic-curve keys in Java and in web keys, and the code of Ecuador: the rest of the file now settles it. On the 130 projects that brought 26 real uses in 11 of them
and no country. The lines of this round are part of the weekly check like the others.

### Round 6: RC4, MD4 and Blowfish only

No rule knew these three algorithms until 24 December 2026. They are too rare in ordinary projects for a round like the first four to say anything about them, so the 26 projects of round 6 were chosen,
from general knowledge and before opening any, for what they are likely to hold: 17 where one of the three has a reason to be (Kerberos, NTLM, SSH and SQL Server clients, readers of old PDF and Office
files, remote desktops), and 9 ordinary ones, where their namesakes live (emoji, CSS grids, release candidates). Only the findings and the candidate lines of the three algorithms are drawn.

| Algorithm | Findings read | False alarms | Precision | Candidate lines read | Misses |
|---|---|---|---|---|---|
| RC4 | 124 | 10 | 0.92 | 84 | 0 |
| MD4 | 41 | 3 | 0.93 | 18 | 0 |
| Blowfish | 33 | 10 | 0.70 | 99 | 3 |
| The three | 198 | 23 | **0.88** (95 % interval 0.79 to 0.95) | 201 | 3 (recall at most 0.98) |

The projects: OpenVPN, FreeRDP, MIT Kerberos, rsync, FFmpeg, radare2, qpdf, KeePassXC, Apache POI, PDFBox, JSch, Hutool, Impacket, Paramiko, PDF.js, SSH.NET, go-mssqldb; Mattermost, Rocket.Chat, Wagtail,
Forem, Spring Framework, Joomla, Keycloak, Element, Oh My Zsh. In 57,074 files the scanner reported 1,151 lines; 6 projects have none, Paramiko included, where no line names them any more.

Three causes make 17 of the 23 false alarms: `BLOWFISH_NUM_ROUNDS` in three copies of the same bcrypt (7), a C++ or Java function where it is defined (6), the guard of a header file (`#ifndef RC4_NATIVE_HH`, 4).

The broader pattern was badly written: it takes the hexadecimal number `0xBF` for the initials of Blowfish and FFmpeg's `src4` for RC4, so most of the candidate lines drawn say nothing. All the 3,629
candidate lines were therefore read or sorted afterwards, not only the 201 drawn: 29 uses are missing, 16 in radare2 (`struct blowfish_state`) and 13 in FFmpeg (`struct AVRC4`, `BF_set_key`). Recall at most 0.97.

What it changed, for every algorithm: the guard of a header file is no longer read as a use, nor a C++ function or a constructor where it is defined with its type on the line above, nor what a module hands on
(`export { md4 } from './md4'`), nor 32 bytes of base64. On the 130 projects of the first rounds that removes 52 findings, all of them guards or definitions, and adds none. In the 26 projects of this round,
63 lines go and 27 of the 29 missing ones are found.

### Round 7: HTML pages only

HTML files were not opened until 25 December 2026. In the 156 projects above, used to write that part, 541 lines of 4,052 pages name an algorithm and none uses one: documentation, help, licences, the name of a task in
a diagram. A round of ordinary projects would again have said nothing. The 26 projects of round 7 were therefore chosen, from general knowledge and before opening any, for what their pages are likely to hold:

- 9 applications whose screens are templates (a certificate manager, a password manager, identity servers, a VPN server, a container registry, Node-RED…);
- 10 whose server writes the pages (malware analysis, a package index, two certificate authorities, the administration of routers and of clouds, security lessons…);
- 6 made of pages with scripts in them (wallets, encrypted pages, WebRTC and WebAuthn demonstrations, a tracing tool), and one made of help pages, where algorithms are only talked about.

Only their `.html`, `.htm` and `.xhtml` files are read, for all the algorithms together. The candidate lines are taken from the whole page, text and comments included. As in components, the text between the tags, titles, labels,
captions of buttons, `id`, `name` and `class` are not uses; the value of a form (`<option value="RS256">`), a condition of a template and a field it shows (`{{ file.md5 }}`) are.

| Pages | Findings read | False alarms | Precision | Candidate lines read | Misses |
|---|---|---|---|---|---|
| Templates of the interface: Bitwarden, Lemur, Zitadel, ThingsBoard, Harbor, TheHive, MITREid Connect, Pritunl, Node-RED | 46 | 0 | 1.00 | 6 | 0 |
| Written by the server: Horizon, CAPEv2, MobSF, Warehouse, CTFd, WebGoat, EJBCA, Dogtag, OpenVPN UI, LuCI | 64 | 15 | 0.77 | 75 | 11 |
| Scripts in the page, or help: bitaddress.org, coinb.in, StatiCrypt, WebRTC samples, webauthn.io, Catapult; ZAP's add-ons | 37 | 3 | 0.92 | 63 | 0 |
| All | 147 | 18 | **0.88** (95 % interval 0.68 to 0.99) | 144 | 11 (recall at most 0.94) |

In 14,387 pages the scanner reported 555 lines. 11 of the 26 projects have none, among them Bitwarden (893 pages) and ThingsBoard (1,314), where the pages name no algorithm at all; in 11 of the 15 others no line read was a false alarm.
The interval is wide because 13 of the 18 errors are one name in one project: `EasyRSAReqCity`, a field named after the tool EasyRSA. In the same way 10 of the 11 misses are one form in MobSF, a variable given to the tag that
builds an address (`{% url 'report' checksum=md5 %}`).

All 555 findings and all 947 candidate lines were then read or sorted. 30 findings are wrong, 25 of them because of EasyRSA (precision 0.95 over all the lines), and 44 uses are missing: the 29 addresses of MobSF, 3 lines of
`SHA256withEC` and 12 of webauthn.io (`algES256`, `'rs256'`), which the broader pattern did not know either. Recall at most 0.92.

What it changed, for every language: `SHA256withEC`, `algES256` and `'es256'` are known; EasyRSA is a tool, except for the size of its keys; a series such as `gmd3`, `gmd4`, `gmd5` is not MD5; the text a script puts on a page
(`cell.title = "MD5"`), the place of an element (`$("#md5token")`) and the address of a request are not uses. In the 26 projects the 30 false alarms go and the 44 missing uses are found.

No page of Node-RED had been read. Its own code lives in `packages/node_modules`, a folder the scanner never opened although the project's `.gitignore` names it to keep it. Scanned whole, Node-RED went from 31 files, no finding and
100/100 to 786 files and 62/100, for an RSA key (SSH), MD5 and SHA-1. Its copy of the types of Node's `crypto` module alone had given 561 findings: type declarations (`.d.ts`) describe code that is elsewhere and are no longer read
(350 findings of the 156 other projects, nearly all in Deno's copies; none of them had been drawn).

### Round 8: Dart, Scala and Groovy files only

These three languages were only named in the report until 28 December 2026. In the 130 projects above that were cloned whole, 2,118 files in these languages give two findings, the names of SSH keys that a build leaves alone. The part that reads them was therefore written on 56 other projects that use them, among them
the cryptographic libraries of Dart and Scala, and this round measures it on 26 more, chosen from general knowledge and before opening any:

- 11 in Dart: Flutter itself, the package manager of Dart, a remote desktop, a messenger, a wallet, a VPN client, an encrypted storage service, and four ordinary applications;
- 8 in Scala: Spark, a serverless platform, a chess server, a Git server, a Lightning node and a blockchain node, two HTTP libraries;
- 7 where Groovy is found: plugins of a package repository, two servers, device drivers, a library of pipelines, and two builds with Gradle.

Only their `.dart`, `.scala`, `.sc`, `.sbt`, `.groovy`, `.gvy` and `.gradle` files and their `Jenkinsfile` are read, for all the algorithms together. Three points of the rules, decided before the scan: the values of an enumeration
are constants, so uses, `case object Ed25519 extends Curve` included; `object RsaKeys {` only names a module, like a class; a getter (`String get md5 => …`) is a field.

| Files | Findings read | False alarms | Precision | Candidate lines read | Misses |
|---|---|---|---|---|---|
| Dart: Flutter, pub, RustDesk, Mixin Messenger, Cake Wallet, Hiddify, Zulip, FlutterFire, Open Food Facts, Spotube, atPlatform | 95 | 3 | 0.97 | 48 | 11 |
| Scala: Spark, OpenWhisk, Lichess, GitBucket, eclair, Waves, http4s, sttp | 105 | 2 | 0.98 | 85 | 11 |
| Groovy: Artifactory's plugins, Rundeck, Clouddriver, SmartThings, SAP's pipeline library, Nebula's packaging plugin, Elasticsearch | 63 | 16 | 0.75 | 25 | 0 |
| All | 263 | 21 | **0.92** (95 % interval 0.80 to 0.99) | 158 | 22 (recall at most 0.93) |

In 18,730 files the scanner reported 680 lines, in 20 of the 26 projects; in 14 of these 20 no line read was a false alarm. 14 of the 21 errors are one list in the build files of Elasticsearch, the classes of an optional library that may be
missing (`'com.google.crypto.tink.subtle.Ed25519Sign',`). The 22 misses are four names: `ECPrivate` and `ECPublic`, the keys of a Bitcoin library; `DHFunctions`, Diffie-Hellman in the Noise protocol; `SECP256VERIFY`; and `md5` called inside an
address that goes on over the next line. Spotube has no Dart file left at the release that was pinned and counts for nothing.

All 680 findings and all 500 candidate lines were then read or sorted: 37 findings are wrong (precision 0.95 over all the lines) and 55 uses are missing.

**The recall of the draw was too kind.** Listing the identifiers that look like a key, a signature or a curve, on the lines where nothing had been found (`python -m bench.real names`), brought up 168 more uses that neither the scanner nor the
broader pattern knew. 144 of them are in Waves, a blockchain whose nodes sign with BLS (`BlsPublicKey`) and check proofs on the curve BN254. The others: libsignal's class `Curve`, which is Curve25519; ed25519_edwards, a library imported under the
name `ed` (`ed.PrivateKey`); and in Zulip, where the scan had found nothing at all, a sealed box of libsodium (`sodium.crypto.box.seal`). In all, 223 uses were missing for 643 found, a recall of 0.74 where the draw says 0.93 at most (0.88 without
Waves). What is only called `PublicKey`, as in eclair, does not count as a miss: nothing on the line says which algorithm it is. With the names learned since, the recall of this round is 0.66 (below).

What it changed, for every language:

- **Names:** BLS signatures, the pairing curves BN254 and BLS12 whatever follows, `secp256` alone, `ECPair`, `ECPrivate`, `ECPublic`, `DHFunctions`, libsignal's `Curve`, `ed.sign()`, and libsodium's other spellings (`Sodium.cryptoBoxSeal`, `sodium.box.seal`).
- **Build files** (Gradle, sbt, `pubspec.yaml`): the libraries, classes and modules they name are not uses.
- **`sha1`, a commit id:** once a line has said so (`val sha1 = oid.getName`), the variable is one in the whole file, unless that file computes or checks a hash.
- **Texts:** a kind of key written for people (`'RSA Private Key'`), what Scala returns as an error (`Left("…")`), what Flutter's tools log.

In the 26 projects 30 of the 37 false alarms go and the 223 missing uses are found. Among the seven that stay: `'rc4' => 'weak_cipher'`, where a VPN client marks RC4 as weak, and `'crypto_box'`, the name a messenger gave to a box of its local storage.
In the 182 projects of the earlier rounds 64 findings go, 56 of them commit ids in Git, Gitea and Discourse, and 18 come, the web keys of Keycloak (`ECPublicJWK`).

### The second look at every round (29 December 2026)

A miss could only show if the broader pattern knew the name, and the same person had written the pattern and the rules. Round 8 had shown the gap (0.93 going by the draw, 0.74 with the names listed afterwards), so the seven other rounds were searched again:

1. the broader pattern of round 8, the widest, on every project: 9,301 lines without a finding in the 104 projects of rounds 1 to 4, sorted then read;
2. then every identifier **one word of which is an algorithm, whatever the capitals** (`python -m bench.real names`): `desKey`, `pssSaltLength`, `MissingEcParameters`, `camelliaWithDSS`. It is the most useful of the two: nobody has to think of the name first.

The scanner that each round measured was then run again on its projects, and compared with today's in the files that both open and for the algorithms it knew (`python -m bench.real since`). The first scanners also read some test code and third-party copies, which are left out by default today and not counted here:

| Round | Lines known today | Found at the time | Recall | Files with a finding at the time | Projects where nothing was missing |
|---|---|---|---|---|---|
| 1 | 1,978 | 1,711 | **0.87** | 386 of 401 | 8 of 22 |
| 2 | 11,290 | 10,090 | **0.89** | 1,731 of 1,811 | 7 of 23 |
| 3 | 4,588 | 3,421 | **0.75** | 652 of 695 | 8 of 23 |
| 4 | 8,273 | 6,416 | **0.78** | 954 of 1,002 | 11 of 24 |
| 5: Vue, Svelte, PowerShell | 465 | 410 | **0.88** | 110 of 120 | 9 of 13 |
| 6: RC4, MD4, Blowfish | 1,114 | 1,087 | **0.98** | 226 of 229 | 16 of 18 |
| 7: HTML pages | 678 | 525 | **0.77** | 79 of 83 | 7 of 13 |
| 8: Dart, Scala, Groovy | 983 | 650 | **0.66** | 216 of 282 | 11 of 21 |

What was missing in the first four rounds:

- **It is the asymmetric algorithms, those a quantum computer breaks.** MD5 was found on 99 % of its lines, SHA-1 on 98 %, AES-128 on 86 %, DES on 84 %; RSA, Diffie-Hellman and elliptic curves together on **67 %** (8,225 of 12,197). A hash has one name;
  an elliptic curve is called `P-256`, `crv`, `EC_POINT`, `ecSpec`, `scalarmult`, `vapidPublicKey` or `ge_p3`.
- **Lines rather than projects.** 95 % of the files concerned already had a finding for the same algorithms, and of the 292 times a project uses a kind of algorithm, 287 had been seen.
- **Two thirds of the 4,491 lines are in five projects** that hold a copy or an interface of a cryptographic library: Deno (1,153), WordPress (548, its copy of libsodium), Tomcat (477, OpenSSL's cipher suites), HAProxy (425) and systemd (397).

What that changes today: of the 130 projects cloned whole, 13 have another score and 4 another grade. Two lose about 30 points, Uptime Kuma (56 to 23) and Chatwoot (31 to 0), whose browser notifications rest on elliptic curves under names nobody had thought of (`vapidPublicKey`, `p256dh`);
Matomo gains 24, since the code of a region (`'EDH'`) is no longer taken for Diffie-Hellman.

360 of the lines that came up were drawn and read, 200 among those of the second look and 160 among all that the first four rounds had missed: about 3 in 100 were not uses, hardly more than among the others, and half of these are fixed since. The recall hardly depends on them.

How the names met were judged: `named_curve`, `curveName`, `crv` and `CurvePreferences` say an elliptic curve, a bare `curve`, `point` or `key` does not. The arithmetic inside an implementation (`fe_mul`, `ge_add`) does not count, the multiplication of a point does.
Web Push's keys (VAPID) are always on P-256, WireGuard's always on Curve25519, except its pre-shared key, a secret that protects from a quantum computer. Not counted, since the line does not say which algorithm it is: TLS groups, passkeys, HPKE, BIP 32.

What it changed, for every language:

- **Names that their file explains.** `"EC"`, `ec`, `dh`, `DSS`, `pss`, `crv`, `desKey` or `bf_init` mean nothing alone: Ecuador, an exit code, a directory, a payment standard, a share of memory, a curve on a drawing, the key of a destination, the B-frames of a video. They count in a file that speaks of their
  subject, unless it also has another one of that name (Scala's `ec: ExecutionContext`).
- **More than a hundred ways to write a name**, most of them of elliptic curves, Diffie-Hellman and the paddings of RSA.
- **Fewer false alarms too:** a short message written to a journal (`log(INFO, "SSH_MSG_KEXDH_INIT sent")`), a `#` comment in PHP, the registers `AH, BH, CH, DH`, a function given to a member of an object (`md5: function (text) {`), the codes of regions.

In the 208 projects 2,992 lines come and 82 go. All of these projects have now served to correct the scanner: only a new round will tell what it is worth on the next one.

### Round 9: ordinary projects again, drawn at random, with the second look from the start

The projects of rounds 1 to 8 have all served to correct the scanner. Round 9 goes back to ordinary ones, with the same places per language as rounds 1 to 4, and two differences:

- **Nobody picked them one by one.** `pool.json` lists 104 well-known projects that had never been opened, four for each place; the seed of the draw is the name of the round and the language (`bench.real.drawn`, checked by a test). One was
  replaced by the next in the draw, OsmAnd, whose only release tag dates from 2019.
- **The recall counts everything that is found missing, not only the lines drawn.** All the lines that match the broader pattern without a finding are read or sorted, then all the identifiers one word of which is an algorithm. The pattern itself is
  wider than in round 8, by the names that the second look had brought up.

The precision is measured as before, on at most 15 findings per project. The scanner is the one of the commit that froze the list (`ff49b3e`).

| Projects | Findings read | False alarms | Precision | Candidate lines read | Misses |
|---|---|---|---|---|---|
| Go: Argo CD, frp, AdGuard Home | 40 | 10 | 0.75 | 39 | 0 |
| PHP, Ruby: Magento, BookStack, diaspora\*, Huginn | 50 | 1 | 0.98 | 40 | 0 |
| C#, Java, Kotlin: Jackett, ABP, DBeaver, DuckDuckGo, Wikipedia | 54 | 9 | 0.83 | 57 | 0 |
| C, C++: Apache httpd, libgit2, Mumble | 45 | 10 | 0.78 | 45 | 11 |
| Objective-C, Swift: Sequel Ace, WordPress | 21 | 4 | 0.81 | 21 | 0 |
| TypeScript, JavaScript: Payload, PeerTube, Etherpad | 30 | 1 | 0.97 | 29 | 1 |
| Python: calibre, JupyterHub, mitmproxy | 37 | 5 | 0.86 | 34 | 1 |
| Rust, Terraform: Atuin, Zellij, terraform-aws-s3-bucket | 18 | 1 | 0.94 | 14 | 0 |
| All | 295 | 41 | **0.86** (95 % interval 0.78 to 0.93) | 279 | 13 (recall at most 0.96) |

In 67,276 files the scanner reported 3,906 lines, in 25 of the 26 projects (nothing in Zellij, where nothing is missing either). In 12 of these 25 no line read was a false alarm.

**The recall, this time over everything.** The 1,867 candidate lines and the 3,191 names were all read or sorted: 168 uses are missing for 3,109 found, a recall of **0.95**. In 15 of the 25 projects nothing is missing, and 448 of the 457 files concerned have a finding.
For RSA, Diffie-Hellman and elliptic curves it is **0.93**, where the first four rounds had 0.67: that is what the second look was for. It remains a maximum, since one reader looked for the names, and a copy of SHA-1 in libgit2 counts for 743 of the lines found; without libgit2 the recall is 0.94.

| | Found | Missing | Recall |
|---|---|---|---|
| RSA, Diffie-Hellman, elliptic curves | 1,254 | 89 | 0.93 |
| SHA-1 | 1,289 | 34 | 0.97 |
| MD5 | 350 | 2 | 0.99 |
| DES | 86 | 41 | 0.68 |
| AES-128 | 82 | 2 | 0.98 |
| RC4, MD4, Blowfish, ML-KEM, ML-DSA | 48 | 0 | 1.00 |

What was missing, by cause: SRP, a password-based key exchange built on Diffie-Hellman, in Apache's names (44 lines: `HAVE_SRP`, `srp_vfile`, `SRP_VBASE_new`); the library that computes SHA-1, in a build option (30: `GIT_SHA1_OPENSSL`); calibre's own copy of DES (32: `msdes.deskey`, `des2key`, `D3des`);
a curve reached through a structure (13: `params.ec.curve`); a DES key made from a password (9); `HAVE_ECC` (9), Diffie-Hellman in a build option of Qt (8), WireGuard's keys (8), and ten other names, one to four lines each.

**The precision, over everything.** All 3,906 findings were sorted too: 797 are wrong, 0.80 where the draw says 0.86. The gap has one cause: 426 of them are a single list, the cipher suites that HTTP/2 forbids and that Apache therefore refuses. Without Apache's httpd it is 0.88. By cause:

- a list that rules the algorithm out (453: Apache's, and AdGuard Home's suites judged less safe);
- `MUMBLE_EC_…`, where EC is an error code (100);
- interface text and its translations (81), nearly all in files such as `__locales/de.json` and `Messages_de.properties`;
- a commit or object id called `sha1` (49), in libgit2;
- documentation (42), messages and help (19), the functions of a dialect of SQL (16), the size of an AES block, the same for any key (11), and 26 others, among them letters of the Elbasan and Avestan alphabets called DHE.

Seven lines of the draw were first judged as uses, in the two lists that rule algorithms out, and corrected before anything was published. Every error is in `round9_errors.csv`: 797 false alarms and 168 misses, with their reason.
The first version of that file, published before any fix, had 795 and 154: correcting the scanner showed that two `#include` lines had been sorted as uses, and brought up 14 more uses in calibre's copy of DES.

What it changed, for every language:

- **Names:** SRP the way OpenSSL and Apache write it, `HAVE_ECC` and `params.ec.curve` in a file about elliptic curves, the option that picks a library for SHA-1 (`GIT_SHA1_OPENSSL`), Outerbridge's DES, which many programs copy (`des3key`, `D3des`), `A128_HS256`,
  `AES_KEY_SIZE_BITS 128`, `cv25519`, the keys of WireGuard (`wg genkey`, `WIREGUARD_PRIVATE_KEY`), and in Kotlin the type that a function is added to (`fun RsaJwk.toPem()`). In Python the bytes are read like text (`b"ssh-rsa"`).
- **Lists that rule algorithms out:** also when only the comment above says so (`/* Black Listed Ciphers from RFC 7540 */`), and those of key types and curves. Not a `switch` whose cases do nothing, as in AdGuard Home.
- **Texts:** a short sentence (`"MD5 algorithm."`), the help of an option, `"MD5_Init() failed"`, the key of a translation, Java's translated files whatever their prefix (`MySQLUIMessages_ko.properties`, `index_ja.properties`), MD5 among the functions of SQL.
- **Other meanings:** an error code (`X_EC_INVALID_…`), an object of Git going by its type (`git_oid sha1`), the size of an AES block, letters of Unicode, the names of sites.
- **Speed:** on a very long line, minified, the rules are only tried around their literal parts; a file of more than 20 MB is not read, and the report says so (in 234 projects, three security reports of Argo CD). The 234 projects take 621 seconds instead of 890.

In the 26 projects 695 of the 797 false alarms go and 163 of the 168 missing uses are found. What stays is documentation for the most part (41), since a folder called `docs/` can hold a project's own code, and AdGuard Home's list (27). In the 208 projects of the earlier rounds 50 findings go and
5 come, all of them rightly: the names learned this time bring no new error there.

## The share of the code that is read

Since 26 December 2026 a report gives the share of the project's code that was read, and marks the result as partial under half (`pqc/coverage.py`). The languages the rules do not cover are recognised by their extension, and scripts without
one by their first line.

The measure was written on 18 projects (Flutter, Elixir, Perl, COBOL, a book in notebooks…) and on the 130 projects cloned whole for the rounds above. The figure to believe comes from **40 other projects**, listed before the first line of
code was written, cloned once the code was frozen and measured once (`shares.csv`, with the commits). For comparison, each file of a project was also given a language by [linguist-js](https://github.com/Nixinova/Linguist) 3.0.5, which applies
the list behind GitHub's language bar, and the same share computed from it, on whole sizes and without any estimate (build files, shaders and style sheets apart).

- The two shares fall on the same side of one half for 39 projects of 40. The other one is rstudio/shiny: 0.492 here, 0.632 there.
- They are 0.014 apart for the median project, and more than 0.1 apart for 4: CoffeeScript, rstudio/shiny and the Salesforce application NPSP hold copies of minified libraries, which count for nothing here, and utPLSQL is written in SQL,
  which counts for a quarter of its size.
- 27 of the 40 are read for less than half. Before, 19 of them had an A, 7 a B, and only one no score, since nothing in it could be read. Four of the A did not come with a word on the language that was left out.
- In the 130 projects of the rounds, all written in languages the scanner reads, no result is partial; 127 are read for 90% or more. The three others: Immich (its mobile application is in Dart), Discourse (Ember components) and Redmine (ERB pages). Dart is read since 28 December: Immich is now at 99%.

Scripts without an extension brought 52 findings in these 130 projects, `.rake` and `.podspec` files 40 more, and no finding was lost. All 92 were read: 9 are wrong, help or log text and `openssl sha1 -sha256`, which computes SHA-256.
easy-rsa went from 8 files and 100/100 to 62 findings and 0/100, once its only script was read.

Limits: a file whose extension is in no list is not counted at all, and a few extensions that several languages share (`.v`, `.d`) are left out on purpose. MATLAB is still taken for Objective-C (`.m`).

## Protocol

1. **Choose, then freeze.** `projects.json` lists well-known projects by language and use (web frameworks, servers, desktop,
   mobile, CI, infrastructure), each at a release, pinned to the exact commit. None is a cryptography library. The
   list of a round is committed before any of its projects is scanned, and no project serves twice. Rounds 5 to 8 have their own choice, explained above, and the projects of round 9 were drawn at random.
2. **Scan once** with the scanner as it is (the commit that freezes the list names it).
3. **Draw the lines to judge**, with a fixed seed: for each project at most 30 findings (15 from round 3 on), and as many lines that name an
   algorithm according to a separate, broader pattern (`WIDE` in `bench/real.py`, wider from round 5 on, wider again from rounds 7, 8 and 9) but gave no finding. The cap keeps one
   project with a table of 300 cipher suites from deciding the result.
4. **Read each line in its file** and decide with the rules of `bench/corpus/README.md`: does the code name or use the
   algorithm? The verdicts are in `verdicts.csv`, with a reason for every "no" and every miss.
5. **Publish the raw result** (`history.json`), then fix what can be fixed. The published figure is the one measured before those fixes.
6. **Look again, with another eye** (from round 8 on; the seven others on 29 December 2026; before anything is fixed from round 9 on): `python -m bench.real names` lists what looks like a key, a signature or a curve, and every name one word of which is an algorithm, where nothing
   was found. The uses it brings up are counted apart from the draw. `python -m bench.real since` then runs again the scanner that each round measured, and counts what it had found of what today's finds in the same files.

How doubtful cases are judged:

- **Not a use:** commit ids, documentation and examples, imports and dependency names, the name of a function or type where it is defined, log and help text,
  interface text, addresses, the functions of a language in the list of all of them, random base64 or hexadecimal, a bare `PKCS1` format name, an algorithm that a list rules out (`HIGH:!MD5`, `disabledAlgorithms=…`, `DISALLOWED_CIPHERS`).
- **A use:** a variable, field, parameter, type or constant named after the primitive; a cipher-suite list; the file name of a key;
  the address that identifies an algorithm in XML signatures; an algorithm in a schema or an API description.

One of these rules changed after five rounds. Until 24 December 2026 a list that forbids an algorithm counted as a use, as any check of it does. For the owner of the project it is a false alarm:
`!MD5` says that MD5 is refused. The published figures and `verdicts.csv` stay as they were; the 19 lines that the new rule decides otherwise are in `rejudged.csv`, which the measure of today applies.
Round 9 added one: `MD5` among all the functions of a language, in a list, is a word of that language. It decides one earlier line otherwise, in phpMyAdmin.
The scanner follows the same rule since. In the 26 projects of round 6, none of which served to write it, it takes out 14 findings (OpenVPN's `!kRSA`, a map of insecure signatures in Mattermost), all rightly.

## Limits

- A miss is only visible if somebody knows the name. The recall is therefore an upper bound, the second look's as well: it went from 0.96 to 0.98 down to 0.75 to 0.89 in the first four rounds once more names were known. `bench/api_names` measures that blind spot from the other end, with the names
  of the libraries and of the standards; what it showed (`DH_new`, `EC_KEY`, `crypto_box`, `P-256`…) is in the broader pattern of the next rounds, and so is what round 7 showed (`algES256`).
- One reader judged the lines, the same who wrote the rules.
- Until the end of round 5 a folder called `build/` or `dist/` was skipped without a word: 597 and 573 files of the 130 projects, hand-written code for most of the first and
  bundles for most of the second (97 of the scripts of GitHub's runner images are in `build/`). What such files hold was therefore not measured. The scanner now goes by `.gitignore` and names the folders it does not read; in the
  130 projects that is 399 more files and 22 more findings.
- Test code, copies of third-party code, translation files and lock files are left out, as `pqc scan` does by default. Lines judged in such files in rounds 1 and 2, when
  they were still read, are kept in `verdicts.csv` but no longer count in the measure of today.
- The projects' code is not copied here: `python -m bench.real fetch` clones the pinned commits, `fetch --judged` only the files that hold a verdict.
