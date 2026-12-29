# pqc-readiness 🔐⚛️

[English](README.md) · **Français**

[![CI](https://github.com/Gabriel-ESILV/pqc-readiness/actions/workflows/ci.yml/badge.svg)](https://github.com/Gabriel-ESILV/pqc-readiness/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%20%E2%86%92%203.13-blue)
![Licence](https://img.shields.io/badge/licence-MIT-green)

🔗 **[Voir le site du projet](https://gabriel-esilv.github.io/pqc-readiness/fr/)**. Tout tourne en direct dans le navigateur, écrit de zéro en JavaScript et vérifié contre des implémentations de référence :
- **Shor contre ML-KEM** : l'algorithme de Shor casse une clé RSA miniature (simulation exacte) pendant qu'un vrai échange ML-KEM-768 s'exécute, identique octet par octet à la référence.
- **Attaquez ML-KEM vous-même** : l'attaque primale par réseaux (LLL, puis BKZ avec énumération) sur des clés ML-KEM miniatures. Le profil de Gram–Schmidt s'effondre jusqu'à faire sortir le secret ; agrandissez ensuite la clé.
- **Grover contre un vrai AES-128** : 16 bits de clé inconnus, une simulation exacte à 65 536 amplitudes qui fait la course avec la force brute à budget d'oracle égal (201 appels contre 32 768).
- Le classement de 35 sites français et un scanner de code dans le navigateur : collez un extrait, ou choisissez tout un dossier de projet pour obtenir le même score et les mêmes rapports que `pqc scan` (code, manifestes de dépendances, certificats et clés) : JSON, Markdown, CBOM CycloneDX et le tableau de bord complet, prêt à enregistrer en PDF. Rien n'est installé ni envoyé.

**Outil d'audit de maturité post-quantique** : il inventorie la cryptographie d'un code source, teste si un site TLS est protégé, mesure ce que coûte la migration et présente le tout dans un dashboard.

> Un ordinateur quantique suffisamment puissant casserait RSA, ECDSA et Diffie-Hellman grâce à l'algorithme de Shor.
> Le risque existe dès aujourd'hui avec l'attaque *« Harvest Now, Decrypt Later »* : des données chiffrées volées maintenant pourront être déchiffrées plus tard.
> Le NIST a publié en 2024 les standards **FIPS 203 (ML-KEM)**, **FIPS 204 (ML-DSA)** et **FIPS 205 (SLH-DSA)**. Les banques et les administrations doivent maintenant faire l'inventaire de leur cryptographie puis migrer.

## 🇫🇷 Classement réel (27/11/2026)

35 sites français scannés avec `pqc tls --file samples/classement_fr.txt` : **25 sur 35 (71 %) protègent déjà leur trafic** avec l'échange hybride X25519MLKEM768.

| Catégorie | Protégés |
|---|---|
| Banques traditionnelles | 6 / 10 |
| Banques en ligne | 4 / 5 |
| Services publics | 7 / 10 |
| Services du quotidien | 4 / 5 |
| Géants de la tech | 4 / 5 |

- **Encore en TLS 1.2** : Crédit Agricole, Crédit Mutuel, CIC. Ce sont les seuls de la liste.
- **TLS 1.3 sans post-quantique** : Société Générale, BoursoBank, Service-Public.gouv.fr, CAF, ANTS, Orange, GitHub.
- **Détail, méthode et limites** : [site du projet](https://gabriel-esilv.github.io/pqc-readiness/fr/#classement) · [données brutes](docs/data/classement_2026-11-27.json)

## 📈 L'observatoire français du post-quantique

Chaque mois, un workflow GitHub Actions fait passer le test TLS à **~460 domaines français de 12 secteurs** (banques, assurances, ministères, collectivités, hôpitaux, universités, télécoms, commerce, médias, transport et énergie, grandes entreprises, French tech) et publie le résultat sur le [site](https://gabriel-esilv.github.io/pqc-readiness/fr/#observatoire) : part des domaines protégés par secteur, courbe mois par mois, domaines qui ont changé d'état, et effet de l'hébergeur selon l'autorité de certification. Il mesure aussi **le coût réel du post-quantique** sur ~300 serveurs protégés : ClientHello de 1 391 contre 205 octets, ServerHello de 1 210 contre 122 octets, et bien moins d’une milliseconde de temps serveur en plus en médiane (quelques millisecondes au 90e centile, variable d’une mesure à l’autre) : le prix se paie en octets, pas en latence. Liste des domaines : [data/domains_fr.csv](data/domains_fr.csv) ; mesures mensuelles : [data/observatory/](data/observatory/) (un mois garde la première). Pour le lancer vous-même : `pqc observatory scan && pqc observatory build`.

## 🆕 Casser ML-KEM : mesuré, puis extrapolé

![Le mur](docs/img/lattice_wall_fr.png)

`pqc lattice` attaque des clés publiques ML-KEM miniatures (q = 3329, η = 2, m = n échantillons) avec l'attaque primale uSVP, grâce à [fpylll](https://github.com/fplll/fpylll), et implémente « l'estimation de 2016 » qu'utilisent les candidats au NIST pour dimensionner leurs paramètres.

**1. L'estimateur retrouve les chiffres officiels** (à un bit près) :

| | β | Coût core-SVP | Spécification Kyber |
|---|---|---|---|
| ML-KEM-512 | 406 | 2¹¹⁹ | 2¹¹⁸ |
| ML-KEM-768 | 623 | 2¹⁸² | 2¹⁸³ |
| ML-KEM-1024 | 873 | 2²⁵⁵ | 2²⁵⁶ |

**2. Les vraies attaques demandent un peu plus que prévu.** Plus petite taille de bloc BKZ qui a révélé le secret (BKZ progressif 10, 12, 14…, 4 tours chacun, 4 clés par taille) :

| Taille du secret n | β prédit | β mesuré (moyenne) | Écart | Temps par clé |
|---|---|---|---|---|
| 90 | 7 | 15 | +8 | ≈ 9 s |
| 100 | 14 | 21,5 | +7,5 | ≈ 22 s |
| 110 | 22 | 28 | +6 | ≈ 1 min |
| 120 | 29 | 36,5 | +7,5 | ≈ 3 min |

L'estimation est **prudente** : elle suppose un attaquant un peu plus fort qu'un attaquant réel, ce qu'on attend d'une formule qui dimensionne un standard de sécurité.

**3. Extrapolé, le mur est absolu :** ML-KEM-768 demande environ 2¹⁸² opérations ; sur un supercalculateur exascale, cela fait ≈ 2 × 10²⁹ ans.

```bash
pip install -e ".[attack]"          # fpylll + cysignals
pqc lattice estimate                 # β et coût pour ML-KEM-512/768/1024
pqc lattice demo --n 100 --beta 30   # casser une clé miniature
pqc lattice study                    # la mesure complète (≈ 30 min sur 2 cœurs) -> results/lattice_thresholds.csv
```
Une clé à n = 120 a provoqué un arrêt numérique de fplll (« infinite loop in Babai »), sans rapport avec sa difficulté ; elle a été remplacée par une nouvelle clé aléatoire.

## 🤖 L'utiliser dans votre CI (action GitHub)

Ajoutez ceci dans `.github/workflows/pqc.yml` de n'importe quel dépôt : chaque pull request reçoit un commentaire qui commence par ce que la modification ajoute et retire (➕ RSA dans `auth.py`, ➖ MD5…, par rapport à la branche de base ; le code déplacé et les lignes décalées ne comptent pas), suivi du rapport complet, mis à jour à chaque push, chaque usage vulnérable au quantique devient une alerte GitHub code scanning (onglet Security, et annotation sur la ligne modifiée d'une pull request), le CBOM CycloneDX 1.6 est joint à l'exécution, et la vérification peut échouer sous un score minimum.

```yaml
name: Post-quantum readiness
on: [pull_request]
permissions:
  contents: read
  pull-requests: write
  security-events: write   # pour code-scanning: true
jobs:
  pqc:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Gabriel-ESILV/pqc-readiness@main
        with:
          path: .               # dossier à analyser
          code-scanning: true   # alertes dans l'onglet Security et sur les pull requests
          min-score: 60         # optionnel : échoue sous ce score
```

Sorties : `score`, `grade`, `read-share` (la part du code qui a été lue), `cbom`, `sarif`, `dashboard`, `diff`. Le téléchargement `pqc-cbom` de l'exécution contient le rapport JSON, la CBOM, le fichier SARIF, le dashboard HTML et, sur les pull requests, la page avant/après (`pqc_diff.html`, la même page que [cette démo](https://gabriel-esilv.github.io/pqc-readiness/fr/diff.html)) ; `lang: fr` les écrit en français. `compare-base: false` désactive la comparaison avec la branche de base (elle coûte un second scan). Sans l'action : `pqc scan . --sarif` écrit `pqc_report.sarif` (SARIF 2.1.0, vérifié contre le schéma officiel dans les tests). Le code scanning est gratuit sur les dépôts publics ; les dépôts privés demandent GitHub Advanced Security. Voir [un exemple de rapport](https://github.com/Gabriel-ESILV/pqc-readiness/pull/1).

## Tester un site sans rien installer

Ouvrez une [issue « Tester mon site »](https://github.com/Gabriel-ESILV/pqc-readiness/issues/new?template=site-check.yml) avec le domaine : un robot le sonde (une poignée de main TLS par nom, port 443, le site et son jumeau en www) et répond en une minute environ, en français ou en anglais, puis ferme l'issue. Sites publics uniquement : le nom doit pointer vers des adresses publiques ; 3 tests par personne et 25 au total par jour.

## Installation

```bash
git clone https://github.com/Gabriel-ESILV/pqc-readiness && cd pqc-readiness
python -m venv .venv && source .venv/bin/activate   # Windows : .venv\Scripts\activate
pip install -e ".[dev]"
pytest -q
```

## Commandes

| Commande | Rôle |
|---|---|
| `pqc scan <dossier>` | Inventaire crypto (CBOM) : risque, recommandation de migration, score /100 et note A–F |
| `pqc tls <domaines…>` | Audit TLS : support de **X25519MLKEM768**, version TLS, certificat, score /100 |
| `pqc dashboard --code … --tls …` | Dashboard HTML autonome (KPI, graphiques interactifs, constats filtrables, dépendances et certificats, thème clair/sombre, s'imprime ou s'enregistre proprement en PDF) |
| `pqc diff avant.json apres.json` | Ce qui a changé entre deux scans : constats ajoutés, retirés ou déplacés, dépendances mises à jour ou remplacées, certificats et clés privées ajoutés ; `--fail-on critical` pour bloquer une régression |
| `pqc bench` | Comparaison RSA / ECDSA / X25519 face à ML-KEM / ML-DSA (temps et tailles) |
| `pqc hybrid` | Démo d'échange de clés hybride **X25519 + ML-KEM-768** combiné par HKDF |
| `pqc lattice` | Attaque par réseaux sur des clés ML-KEM miniatures et estimation de sécurité des vraies |
| `pqc scan <dossier> --cbom` | Exporte aussi un **CBOM CycloneDX 1.6** (`<out>.cdx.json`), l'inventaire cryptographique standard : un actif cryptographique par algorithme, sa primitive, son niveau de sécurité quantique NIST et chaque occurrence ; validé contre le schéma officiel |

```bash
pqc scan samples/legacy_bank_app --out rapport
pqc tls --file samples/domaines.txt --out tls_report
pqc dashboard --code rapport.json --tls tls_report.json --out dashboard.html
```

`python -m pqc.scanner …` (et équivalents) fonctionne aussi sans installation.

Les messages, rapports Markdown et dashboards sont en anglais par défaut ; ajoutez `--lang fr` (ou `PQC_LANG=fr`) pour le français. Dans les rapports JSON, les niveaux de risque sont des codes stables (`CRITICAL`, `HIGH`, `MEDIUM`, `INFO`) ; les rapports des versions 0.7 et antérieures, avec des codes en français, restent lisibles.

## Scanner de code

**Fiabilité mesurée.** Le test qui compte, c'est du code que le scanner n'a jamais vu : 234 projets open source, en neuf manches de 26. La liste d'une manche est enregistrée avant le moindre scan, des lignes sont tirées au hasard et lues une par une, et les erreurs d'une manche ne sont corrigées qu'une fois la mesure faite.

| Manche | Précision | Rappel (au plus) |
|---|---|---|
| 1 à 4 : des projets ordinaires dans 14 langages, de curl et PostgreSQL à WordPress et Spring Boot | **0,84, 0,84, 0,87, 0,90** | 0,87, 0,89, 0,75, 0,78 |
| 5 : fichiers Vue, Svelte et PowerShell seulement | **0,96** | 0,88 |
| 6 : RC4, MD4 et Blowfish seulement | **0,88** | 0,98 |
| 7 : pages HTML seulement | **0,88** | 0,77 |
| 8 : fichiers Dart, Scala et Groovy seulement | **0,92** | 0,66 |
| 9 : de nouveau des projets ordinaires, tirés au hasard, d'Argo CD et Apache à Magento et calibre | **0,86** | **0,95** |

- **Sur un nouveau projet, environ un constat sur sept est faux** : 41 sur 295 à la manche 9 (la vraie précision se situe entre 0,78 et 0,93), 282 sur 1 979 sur les cinq manches de projets ordinaires. Cela n'a guère bougé, car chaque projet apporte ses propres mots, et les erreurs viennent par paquets : DSA est une loi européenne dans Discourse, `sha1` un identifiant de commit dans Git, `EC` un code d'erreur dans Mumble, et Apache énumère 276 suites de chiffrement pour les refuser. Dans 12 des 25 projets de la manche 9 où quelque chose a été trouvé, aucune des lignes lues n'en était une.
- **Un usage sur vingt lui échappe maintenant**, presque toujours dans des fichiers où il en trouve d'autres. Dans les manches 1 à 4, il en avait trouvé 83 %, et deux sur trois pour RSA, Diffie-Hellman et les courbes elliptiques, qui portent bien plus de noms qu'une fonction de hachage. À la manche 9, où chaque nom proche de la cryptographie a été lu avant la moindre correction, il en trouve 95 % (3 109 sur 3 277), et 93 % pour ceux-là. Les premiers rappels publiés avec les manches 1 à 4, 0,96 à 0,98, ne comptaient que les manques qu'une recherche pouvait voir.
- **Les règles d'aujourd'hui** donnent 0,98 et plus de 0,99 sur les lignes qui ont été lues, ce qui flatte le scanner puisqu'elles ont servi à le corriger. Le prochain projet apportera ses propres noms.
- **Il a aussi été interrogé sur 4 919 noms, un par un** (39 bibliothèques de cryptographie, les registres des standards, les valeurs que prennent deux clouds). Il les connaît maintenant ; dans une bibliothèque jamais regardée auparavant, environ un nom sur quatre passe inaperçu ([bench/api_names](bench/api_names/README.md)).
- Avant cela, 14 manches sur du code écrit pour l'occasion avaient donné de 0,96 à 1,00 (précision) et de 0,77 à 1,00 (rappel) : trop flatteur, d'où les vrais projets.

Protocole, projets et chaque verdict : [bench/real_code](bench/real_code/README.md) ; chaque erreur des corpus écrits : [bench/ACCURACY.md](bench/ACCURACY.md). Les tests et la CI hebdomadaire échouent si ces scores baissent.

**Fichiers lus :** Python (arbre syntaxique), Java, Kotlin, JavaScript, TypeScript (pas ses déclarations `.d.ts`), composants Vue et Svelte, pages et modèles HTML (leurs scripts et leurs expressions, pas leur texte), Go, Rust, Swift, Dart, C, C++, C#, Scala, Groovy (fichiers de build Gradle et Jenkinsfiles compris), PHP, Ruby, shell, PowerShell, scripts sans extension (leur première ligne, `#!/bin/sh`, dit ce qu'ils sont), et fichiers de configuration : YAML, JSON, `.conf` (nginx, HAProxy…), `.properties`, OpenSSL `.cnf`, `sshd_config` / `ssh_config`, Terraform (`.tf`, `.tfvars`, `.hcl`).

**Comment il évite les faux positifs :**
- **Python, analyse AST.** L'outil repère les *appels* réels (`rsa.generate_private_key()`, `hashlib.md5()`…) et résout les alias (`from hashlib import md5 as h`). Les commentaires, docstrings et simples `import` sont ignorés.
- **Autres langages (Java, JS/TS, Go, C/C++, C#…), regex.** Elles s'appliquent après retrait des commentaires (`//`, `/* */`, `#`) et des lignes d'import.
- **Un seul constat par ligne et par famille.** `createECDH('prime256v1')` compte une seule fois, en ECDH. `SHA1withRSA` compte deux fois (RSA et SHA-1), car ce sont deux problèmes distincts.
- **La prose n'est pas un usage.** Une chaîne écrite pour des humains (ligne de log, message d'erreur) est ignorée : `log("rotated the RSA key")` ne déclenche pas d'alerte.
- **Ce qu'une liste interdit n'est pas un usage.** `ssl_ciphers HIGH:!aNULL:!MD5`, `jdk.tls.disabledAlgorithms=RC4, DES`, `DISALLOWED_CIPHERS = arrayOf("…")` : les algorithmes nommés là sont ceux que le projet refuse, ils ne déclenchent donc pas d'alerte. Il en va de même d'une liste que le commentaire du dessus annonce : `/* Black Listed Ciphers from RFC 7540 */`.
- **Le reste du fichier explique un nom court.** `EC`, `dh`, `pss` ou `desKey` ne comptent que dans un fichier qui parle de courbes elliptiques, de Diffie-Hellman, de RSA ou de DES. Ailleurs, ce sont l'Équateur, un dossier, une part de mémoire ou une destination.
- **Suppression explicite.** Ajouter `# pqc: ignore` (ou `// pqc: ignore`) en fin de ligne écarte un usage assumé, par exemple un MD5 qui ne sert qu'au checksum d'un fichier. Pour tout un projet, voir [plus bas](#les-noms-qui-veulent-dire-autre-chose-dans-votre-projet).
- **Votre code d'abord.** Le code de test (dossiers `tests/`, `src/integTest/`, `foo_test.go`, `foo.spec.ts`, `FooTest.java`…), les copies de code tiers (`vendor/`, `third_party/`, `Pods/`…) et les fichiers de traduction sont laissés de côté par défaut, et le rapport dit combien. `--include-tests` et `--include-vendored` réintègrent les deux premiers. Les fichiers de verrouillage ne sont lus que par le contrôle des dépendances.
- **Pas ce que la dernière compilation a laissé.** Les dossiers écartés par `.gitignore` (`target/`, `out/`, `coverage/`, un environnement virtuel…) ne sont pas lus, `dist/` non plus ; `build/` l'est quand `.gitignore` le garde, car il contient souvent des scripts. Le rapport nomme les dossiers non lus, `--all-folders` les lit. Un fichier nommé seul dans `.gitignore`, comme `.env`, est toujours lu, et l'inventaire des certificats regarde partout. Un fichier de plus de 20 Mo n'est pas lu non plus (1 Mo sur la page) : ce sont des données, ou ce qu'un outil a écrit.

### Ce qui n'a pas été lu

Les règles ne couvrent pas tous les langages : une centaine de langages et de modèles de page, d'Elixir et Solidity à COBOL, sont seulement reconnus. Un projet écrit dans l'un d'eux obtenait 100/100 pour les quelques fichiers lus. Le rapport donne maintenant **la part du code qui a été lue** (`read_share` dans le JSON) et nomme les langages du reste. En dessous de la moitié, le résultat est marqué **partiel** :

- le score est donné comme un maximum, `au mieux 100/100` : ce qui n'a pas été lu ne peut que le faire baisser ;
- la page dessine la note en contour, l'action GitHub écrit un avertissement, et la CBOM se déclare incomplète, comme son format le prévoit.

La part se mesure en octets. Les modèles de page (ERB, Razor, Twig…), les notebooks et le SQL comptent pour un quart de leur taille, car ce sont surtout du texte ou des données ; le JSON, le code minifié et les fichiers de plus de 1 Mo pour rien, et aucun fichier pour plus de 100 Ko. Ce qui est laissé de côté exprès (code de test, copies de code tiers, dossiers écartés) n'entre pas dans le calcul : le rapport le nomme. Un dossier de paquets installés comme `node_modules` est nommé quand aucun `.gitignore` ne l'écarte, au cas où il contiendrait votre propre code. Comment c'est vérifié : [bench/real_code](bench/real_code/README.md#the-share-of-the-code-that-is-read) (en anglais).

### Les noms qui veulent dire autre chose dans votre projet

Dans PostgreSQL, `dsa` désigne une zone de mémoire, pas une signature. Dites-le une fois, dans un fichier `pqc-ignore.txt` à la racine du projet : un nom par ligne, puis la raison.

```
# noms qui ne sont pas de la cryptographie ici
dsa in src/: zones de mémoire partagée, pas la signature
sha1 in bin/release.sh: numéros de commit
* in docs/: exemples de la documentation
```

- **Lu partout :** par `pqc scan`, l'Action GitHub, le hook de commit et [la page](https://gabriel-esilv.github.io/pqc-readiness/fr/#projet), dans le dossier scanné ou au-dessus dans le même dépôt Git. La page propose les noms trouvés dans vos fichiers et construit la liste avec vous.
- **Ce qu'il couvre :** le nom seul ou à l'intérieur d'un autre (`dsa_free`, `ParallelQueryDSA`), en majuscules ou non, partout ou dans un dossier ou un fichier (`*` remplace un nom, `**` n'importe quelle profondeur). `*` à la place du nom veut dire tout ce que contient ce dossier.
- **Ce qui reste compté :** les clés, les signatures et les autres algorithmes construits sur le nom (`dsa_private_key`, `EdDSA`, `HMAC-SHA1`) et les suites de chiffrement TLS. Les certificats et les fichiers de clés privées le sont toujours, même dans un dossier ignoré avec `*`.
- **Rien ne disparaît en silence :** chaque rapport donne chaque entrée, sa raison et le nombre de constats qu'elle retire, ainsi que les lignes marquées `pqc: ignore`. `pqc diff` et le commentaire de pull request ne présentent jamais un constat ignoré comme corrigé. `--no-ignore` compte tout.

Préférez un dossier quand le nom désigne aussi l'algorithme ailleurs dans le projet. Dans PostgreSQL 19, `dsa` seul retire 549 constats sur 993, dont 20 sont les champs d'une vraie clé DSA dans `contrib/pgcrypto` ; limité à `src/` et `contrib/pg_stash_advice/`, il retire les 529 autres et rien de plus.

### Score

Il ne dépend pas de la taille du projet :
- Chaque algorithme vulnérable *distinct* coûte son poids de risque : critique 20, élevé 8, moyen 4.
- Ce coût est majoré au plus ×2 selon l'étendue de l'usage, sur une échelle logarithmique.
- Exemple : RSA utilisé une fois donne 80/100 ; RSA utilisé 500 fois donne 60/100 (plancher atteint dès 64 usages), et non 0.
- La note va de **A** (≥ 90) à **F** (< 20).

**En CI :** `pqc scan . --min-score 60` renvoie le code de sortie 1 si le score passe sous le seuil, ce qui fait échouer le build.

Sur l'appli bancaire « legacy » d'exemple, le scanner relève 10 constats et donne **3/100, note F**. On y trouve RSA (JWT RS256, SHA1withRSA), ECDSA P-256, ECDH, 3DES, SHA-1, MD5 et AES-128 : c'est volontairement un mauvais élève. Ses manifestes montrent aussi des dépendances anciennes (`cryptography` 41, BouncyCastle `jdk15on`, Java 17, le paquet `rsa`) et elle embarque un certificat d'AC RSA 1024 bits signé en SHA-1 : le [dashboard de démo](https://gabriel-esilv.github.io/pqc-readiness/fr/dashboard.html) les montre dans leurs propres sections.

## Dépendances

`pqc scan` lit aussi les manifestes de dépendances (`requirements*.txt`, `pyproject.toml`, `package.json`, `go.mod`, `pom.xml`, `Cargo.toml`, `*.csproj`) et indique, pour chaque bibliothèque ou plateforme connue, si la version déclarée prend déjà en charge le post-quantique : **à mettre à jour** (et vers quelle version), **à vérifier** (la plage autorise les deux ; le fichier de verrouillage ou l'environnement d'exécution tranche), **prêt**, **classique uniquement** (`rsa`, `ecdsa`, `node-rsa`, `elliptic`… : prévoir un remplacement) ou **post-quantique** (liboqs, `@noble/post-quantum`, CIRCL, `ml-kem` de RustCrypto…). La section s'ajoute au rapport et au CBOM (composants de type bibliothèque) ; elle ne change pas le score ; `--no-deps` la désactive. Exemple : [`samples/dependencies_demo/`](samples/dependencies_demo/).

| Bibliothèque / plateforme | Première version post-quantique | Ce qu'elle apporte | Vérifié sur |
|---|---|---|---|
| `cryptography` (Python) | 48 | ML-KEM, ML-DSA | [Trail of Bits](https://blog.trailofbits.com/2026/06/30/shipping-post-quantum-cryptography-to-python/) |
| Node.js | 24.5.0 | X25519MLKEM768 en TLS par défaut (OpenSSL 3.5) ; ML-KEM dans WebCrypto dès 24.7.0 | [nodejs.org](https://nodejs.org/en/blog/release/v24.5.0) |
| Go | 1.24 | `crypto/mlkem`, X25519MLKEM768 par défaut | [go.dev](https://go.dev/doc/go1.24) |
| `golang.org/x/crypto` | v0.38.0 | SSH `mlkem768x25519-sha256` | [Filippo Valsorda](https://words.filippo.io/2025-state/) |
| Java | 24 (27 pour le TLS hybride par défaut) | ML-KEM, ML-DSA ; X25519MLKEM768 en TLS | [JEP 496](https://openjdk.org/jeps/496), [JEP 527](https://openjdk.org/jeps/527) |
| Bouncy Castle `bcprov-jdk18on` | 1.79 | ML-KEM, ML-DSA, SLH-DSA finaux | [bouncycastle.org](https://bouncycastle.org/resources/latest-nist-pqc-standards-and-more-bouncy-castle-java-1-79/) |
| `rustls` | 0.23.27 | X25519MLKEM768 avec aws-lc-rs | [synthèse citant la version rustls](https://hackernoon.com/x25519mlkem768-explained-how-the-web-is-preparing-for-quantum-attacks) |
| .NET | 10 | `MLKem`, `MLDsa`, `SlhDsa` | [learn.microsoft.com](https://learn.microsoft.com/dotnet/core/whats-new/dotnet-10/libraries) |

**Fichiers de verrouillage.** Quand le dossier en contient un (`package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `Cargo.lock`), c'est la version installée qui décide, pas la plage : `cryptography>=41` verrouillé en 46.0.1 devient *à mettre à jour*, et non plus *à vérifier*. Si un verrou contient plusieurs versions d'une bibliothèque, la plus ancienne décide. Les bibliothèques connues qui n'apparaissent que dans le verrou, tirées par un autre paquet (un vieux `node-rsa` sous un SDK, par exemple), sont aussi listées, marquées *indirectes*. `go.sum` n'est pas lu : il liste aussi des versions inutilisées, et `go.mod` contient déjà les versions retenues après `go mod tidy`.

Limites : un fichier de verrouillage dit ce qui est installé, pas ce qui tourne en production ; et le niveau de langage du `pom.xml` ou la directive `go` ne disent pas quel JDK ou quelle chaîne d'outils exécute vraiment le code.

## Certificats et clés

`pqc scan` cherche aussi les certificats X.509 (`.pem`, `.crt`, `.cer`, `.der`, chaînes comprises) et les clés privées (`.pem`, `.key`) versionnés dans le dépôt. Pour chaque certificat : sujet, émetteur, validité, clé publique (algorithme et taille), algorithme de signature, et ce qui le menace : Shor pour les clés RSA, ECDSA et EdDSA ; un RSA de moins de 2048 bits ou une signature SHA-1/MD5, déjà faibles aujourd'hui ; expiré, ou qui expire dans moins de 90 jours. Un certificat ML-DSA est reconnu comme post-quantique. Une **clé privée** versionnée est signalée (la retirer de l'historique et la remplacer) : elle est décrite, jamais copiée dans le rapport. Dans le rapport, le CBOM (actifs CycloneDX `certificate` et `related-crypto-material`) et le commentaire de PR ; non compté dans le score ; `--no-certs` le désactive.

## Comparer deux scans

`pqc diff` compare deux rapports JSON sur votre machine, par exemple avant et après une branche de migration :

```bash
pqc scan . --out avant             # sur main
git switch migration-crypto
pqc scan . --out apres
pqc diff avant.json apres.json --fail-on critical --lang fr
```

Il affiche un résumé Markdown : le score avant et après ; les constats ajoutés et retirés (les numéros de ligne sont ignorés, et du code déplacé dans un autre fichier compte comme déplacé) ; les dépendances ajoutées, retirées, mises à jour ou remplacées (`bcprov-jdk15on` → `bcprov-jdk18on` compte pour un seul changement) ; les certificats et clés privées ajoutés, retirés ou nouvellement expirés. `--fail-on critical|high|medium|any` renvoie le code 1 si le changement ajoute un constat de ce niveau ou plus, ou une clé privée. `--json` écrit les différences pour d'autres outils, `--out` le Markdown. Un rapport fait sans analyse des dépendances ou des certificats (avant la 0.9, ou avec `--no-deps` / `--no-certs`) n'est pas comparé sur cette partie, au lieu de tout montrer comme ajouté.

`--html page.html` écrit une page avant/après autonome : score, ce qui est corrigé, ce qui reste (avec quoi faire), la cryptographie post-quantique en place, les dépendances et les certificats. Exemple sur l'appli de démo avant et après une migration réaliste (`samples/legacy_bank_app_migrated`) : [page avant/après](https://gabriel-esilv.github.io/pqc-readiness/fr/diff.html).

## Hook pre-commit

Bloque un commit qui **ajoute** de la cryptographie cassée par un ordinateur quantique (RSA, ECDSA, ECDH, DH, DSA) ou déjà faible (MD5, SHA-1, DES, 3DES, RC4, MD4, Blowfish), et toute clé privée. Seules les lignes ajoutées par le commit sont jugées : modifier un ancien fichier ne bloque pas sur son RSA existant, et un fichier simplement déplacé passe. Dans `.pre-commit-config.yaml` :

```yaml
repos:
  - repo: https://github.com/Gabriel-ESILV/pqc-readiness
    rev: main          # ou un SHA de commit ; `pre-commit autoupdate --bleeding-edge` fixe le plus récent
    hooks:
      - id: pqc-scan
        # args: [--fail-on, medium]   # bloquer aussi l'AES-128 (par défaut : CRITICAL et HIGH bloquent, MEDIUM avertit)
        # verbose: true               # afficher les avertissements des commits qui passent
```

Une ligne relue se garde avec `# pqc: ignore` (ou `// pqc: ignore`) en fin de ligne, un nom qui veut dire autre chose avec une ligne dans [`pqc-ignore.txt`](#les-noms-qui-veulent-dire-autre-chose-dans-votre-projet) ; une exception ponctuelle avec `SKIP=pqc-scan git commit …`. `pre-commit run --all-files` ne juge que les changements indexés ; pour des fichiers entiers, `args: [--all]` ou `pqc scan`.

## Scanner TLS

**Fonctionnement :** l'outil construit lui-même un ClientHello TLS 1.3 qui propose en premier le groupe hybride `X25519MLKEM768` (0x11EC), avec une vraie clé ML-KEM-768 et une vraie clé X25519. Il lit ensuite la réponse du serveur :
- un ServerHello qui retient 0x11EC → ✅ post-quantique ;
- un **HelloRetryRequest** vers X25519 → ❌ TLS 1.3 classique ;
- une alerte `protocol_version` ou un ServerHello en TLS 1.2 → ❌ ancienne configuration.

Le test ne dépend pas de la version d'OpenSSL de ta machine.

**Calcul du score :**

| Point vérifié | Pénalité |
|---|---|
| Pas d'échange post-quantique | −40 |
| Version inférieure à TLS 1.3 | −20 |
| Clé RSA < 2048 bits | −20 |
| Certificat signé en SHA-1 ou MD5 | −20 |
| Certificat invalide | −10 |
| Suite de chiffrement < 256 bits | −5 |
| Certificat proche de l'expiration | −5 |

Le certificat RSA ou ECDSA est signalé mais **non pénalisé** : les certificats ML-DSA ne sont pas encore déployés dans la PKI web. Un site bien configuré peut donc atteindre 100/100.

## Benchmark

| Algorithme | Post-quantique | Clé publique | Chiffré / signature |
|---|---|---|---|
| X25519 | ❌ | 32 o | 32 o |
| RSA-3072 | ❌ | 422 o | 384 o |
| **ML-KEM-768** | ✅ | **1 184 o** | **1 088 o** |
| ECDSA P-256 | ❌ | 65 o | ~70 o |
| **ML-DSA-65** | ✅ | **1 952 o** | **3 309 o** |

**Ce qu'on en retient :** le post-quantique n'est pas forcément lent, mais il est **lourd**. Les signatures sont environ 47 fois plus grosses qu'avec ECDSA, ce qui pèse sur les certificats, TLS, l'IoT et les cartes à puce.
⚠️ Les temps viennent d'implémentations en Python pur (`kyber-py`, `dilithium-py`), qui servent à apprendre. Les tailles, elles, sont exactes.

## Classification des risques

- **CRITIQUE** (`CRITICAL`), cassé par Shor : RSA, ECDSA/EdDSA, ECDH/X25519, DH, DSA → passer à ML-KEM / ML-DSA, en hybride
- **ÉLEVÉ** (`HIGH`), déjà faible sans quantique : MD5, SHA-1, DES/3DES, RC4, MD4, Blowfish
- **MOYEN** (`MEDIUM`), affaibli par Grover : AES-128 → AES-256
- **INFO** : algorithme déjà post-quantique, inventorié sans pénalité

## Feuille de route

- [x] v0.1 : scanner multi-langages, benchmark, démo hybride, tests
- [x] v0.2 : scanner TLS (sonde `X25519MLKEM768` par ClientHello forgé à la main)
- [x] v0.5 : dashboard HTML
- [x] v0.6 : analyse AST Python, déduplication, `pqc: ignore`, scores recalibrés, CLI `pqc`, CI GitHub
- [x] v0.7 à v0.9 : CBOM CycloneDX 1.6, Action GitHub, dépendances et certificats X.509, `pqc diff`, hook de commit, observatoire, scan dans le navigateur, théorème de Mosca sur le site
- [x] Fiabilité mesurée sur 234 vrais projets et sur 4 919 noms de bibliothèques et de standards ; noms à ignorer dans un projet (`pqc-ignore.txt`)
- [ ] Benchmark avec `liboqs` (C) pour des temps réalistes

Tout l'historique est dans [ROADMAP.md](ROADMAP.md) (en anglais).

## Limites

- Hors Python, la détection reste à base de regex : un nom d'algorithme dans une chaîne de caractères peut encore déclencher un constat.
- La crypto cachée dans des binaires, des bibliothèques tierces ou des services externes n'est pas visible.

C'est un outil de **premier inventaire**, pas un audit de conformité.

## Licence

MIT
