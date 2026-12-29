"""Messages of the tool in English (default) and French.

Choose the language with `--lang fr` on `pqc scan`, `pqc tls` and `pqc dashboard`, or with the
environment variable PQC_LANG=fr. Risk levels are stable English codes in every report
(CRITICAL, HIGH, MEDIUM, INFO, OK); reports written by versions ≤ 0.7 used French codes,
which `normalize_risk` maps back.
"""
import os

_lang = "fr" if os.environ.get("PQC_LANG", "").lower().startswith("fr") else "en"

LEGACY_RISK = {"CRITIQUE": "CRITICAL", "ÉLEVÉ": "HIGH", "ELEVE": "HIGH", "MOYEN": "MEDIUM"}


def normalize_risk(risk: str) -> str:
    return LEGACY_RISK.get(risk, risk)


def set_lang(lang):
    global _lang
    if lang:
        _lang = "fr" if lang.lower().startswith("fr") else "en"


def lang() -> str:
    return _lang


def pick(d):
    """{'en': ..., 'fr': ...} -> text in the current language."""
    return d.get(_lang) or d["en"]


def t(key, **kw) -> str:
    """The message in the current language; for one ("1 file") the text of key_1, when there is one. In French, zero is singular too."""
    one = kw.get("n") == 1 or (kw.get("n") == 0 and _lang == "fr")
    return pick(MSG[key + "_1" if one and key + "_1" in MSG else key]).format(**kw)


def add_lang_arg(p):
    p.add_argument("--lang", choices=["en", "fr"], default=None,
                   help="language of messages and reports (default: en, or $PQC_LANG)")


MSG = {
    # ------------------------------------------------ CLI
    "usage": {"en": "usage: pqc <command> [options]\n\nCommands:\n{cmds}\n\n`pqc <command> -h` for detailed help.",
              "fr": "usage : pqc <commande> [options]\n\nCommandes :\n{cmds}\n\n`pqc <commande> -h` pour l'aide détaillée."},
    "unknown_cmd": {"en": "unknown command: {cmd}", "fr": "commande inconnue : {cmd}"},
    # ------------------------------------------------ code scanner
    "scan_desc": {"en": "Post-quantum readiness scanner for source code (cryptographic inventory, score A-F)",
                  "fr": "Scanner de maturité post-quantique du code source (inventaire crypto, note A-F)"},
    "scan_path": {"en": "folder to analyse", "fr": "dossier à analyser"},
    "scan_out": {"en": "prefix of the output files", "fr": "préfixe des fichiers de sortie"},
    "scan_tests": {"en": "also analyse test code (tests/ folders, foo_test.go, foo.spec.ts, FooTest.java...)", "fr": "analyser aussi le code de test (dossiers tests/, foo_test.go, foo.spec.ts, FooTest.java...)"},
    "scan_vendored": {"en": "also analyse copies of third-party code (vendor/, third_party/, Pods/...)", "fr": "analyser aussi les copies de code tiers (vendor/, third_party/, Pods/...)"},
    "scan_all_folders": {"en": "also analyse the folders that .gitignore sets aside, and those called dist or build", "fr": "analyser aussi les dossiers écartés par .gitignore, et ceux qui s'appellent dist ou build"},
    "scan_noignore": {"en": "count what the project asks to ignore as well (pqc-ignore.txt, lines marked pqc: ignore)", "fr": "compter aussi ce que le projet demande d'ignorer (pqc-ignore.txt, lignes marquées pqc: ignore)"},
    "scan_ignored": {"en": "Not counted, at the project's request: {x}", "fr": "Non comptés, à la demande du projet : {x}"},
    "scan_cbom": {"en": "also export a CycloneDX 1.6 CBOM (<out>.cdx.json)", "fr": "exporter aussi un CBOM CycloneDX 1.6 (<out>.cdx.json)"},
    "scan_sarif": {"en": "also export SARIF 2.1.0 for GitHub code scanning (<out>.sarif)", "fr": "exporter aussi un SARIF 2.1.0 pour GitHub code scanning (<out>.sarif)"},
    "scan_min": {"en": "exit with code 1 if the score is lower (useful in CI)", "fr": "code de sortie 1 si le score est inférieur (utile en CI)"},
    "scan_noscore": {"en": "No score: no file that pqc reads was found in {path}", "fr": "Pas de score : aucun fichier que pqc lit n'a été trouvé dans {path}"},
    "scan_files": {"en": "{n} files", "fr": "{n} fichiers"}, "scan_files_1": {"en": "{n} file", "fr": "{n} fichier"},
    "scan_found": {"en": "{n} findings", "fr": "{n} constats"}, "scan_found_1": {"en": "{n} finding", "fr": "{n} constat"},
    "scan_score": {"en": "PQC score {most}{score}/100 (grade {grade})", "fr": "score PQC {most}{score}/100 (note {grade})"},
    "scan_nodeps": {"en": "Do not read the dependency manifests (requirements.txt, package.json, go.mod, pom.xml...)", "fr": "Ne pas lire les manifestes de dépendances (requirements.txt, package.json, go.mod, pom.xml...)"},
    "scan_nocerts": {"en": "Do not look for certificates and private keys (.pem, .crt, .cer, .der, .key)", "fr": "Ne pas chercher les certificats et clés privées (.pem, .crt, .cer, .der, .key)"},
    "md_title": {"en": "# Post-quantum readiness report — `{name}`", "fr": "# Rapport de maturité post-quantique — `{name}`"},
    "md_generated": {"en": "_Generated on {date} — {n} files analysed_\n", "fr": "_Généré le {date} — {n} fichiers analysés_\n"},
    "md_generated_1": {"en": "_Generated on {date} — {n} file analysed_\n", "fr": "_Généré le {date} — {n} fichier analysé_\n"},
    "md_noscore": {"en": "## PQC readiness score: **none**, no file that pqc reads was found\n", "fr": "## Score de maturité PQC : **aucun**, aucun fichier que pqc lit n'a été trouvé\n"},
    "md_left": {"en": "> Left out: {x}.\n", "fr": "> Laissés de côté : {x}.\n"},
    "md_left_tests": {"en": "{n} test files (`--include-tests` reads them)", "fr": "{n} fichiers de test (`--include-tests` les lit)"},
    "md_left_tests_1": {"en": "{n} test file (`--include-tests` reads it)", "fr": "{n} fichier de test (`--include-tests` le lit)"},
    "md_left_vendored": {"en": "{n} files of copied third-party code (`--include-vendored` reads them)", "fr": "{n} fichiers de code tiers recopié (`--include-vendored` les lit)"},
    "md_left_vendored_1": {"en": "{n} file of copied third-party code (`--include-vendored` reads it)", "fr": "{n} fichier de code tiers recopié (`--include-vendored` le lit)"},
    "md_left_translations": {"en": "{n} translation files", "fr": "{n} fichiers de traduction"},
    "md_left_translations_1": {"en": "{n} translation file", "fr": "{n} fichier de traduction"},
    "md_left_large": {"en": "{n} files of more than 20 MB, data or generated ({x})", "fr": "{n} fichiers de plus de 20 Mo, des données ou du code généré ({x})"},
    "md_left_large_1": {"en": "{n} file of more than 20 MB, data or generated ({x})", "fr": "{n} fichier de plus de 20 Mo, des données ou du code généré ({x})"},
    "md_left_folders": {"en": "{n} folders set aside by `.gitignore` or by their name ({x}; `--all-folders` reads them)", "fr": "{n} dossiers écartés par `.gitignore` ou par leur nom ({x} ; `--all-folders` les lit)"},
    "md_left_folders_1": {"en": "{n} folder set aside by `.gitignore` or by its name ({x}; `--all-folders` reads it)", "fr": "{n} dossier écarté par `.gitignore` ou par son nom ({x} ; `--all-folders` le lit)"},
    "md_left_packages": {"en": "{n} folders of installed packages, going by their name ({x}; to be scanned on their own if they hold your code)",
                         "fr": "{n} dossiers de paquets installés, d'après leur nom ({x} ; à scanner à part s'ils contiennent votre code)"},
    "md_left_packages_1": {"en": "{n} folder of installed packages, going by its name ({x}; to be scanned on its own if it holds your code)",
                           "fr": "{n} dossier de paquets installés, d'après son nom ({x} ; à scanner à part s'il contient votre code)"},
    "md_ignored": {"en": "\n| Ignored by this project, not counted | Findings | Reason |", "fr": "\n| Ignoré par ce projet, non compté | Constats | Raison |"},
    "md_ignored_lines": {"en": "lines marked `pqc: ignore`", "fr": "lignes marquées `pqc: ignore`"},
    "md_ignored_online": {"en": "on each line", "fr": "sur chaque ligne"},
    "md_ignored_noreason": {"en": "no reason given", "fr": "aucune raison donnée"},
    "md_ignored_wrong": {"en": "⚠️ `pqc-ignore.txt`, line {n} not understood: `{x}`. Write `word: reason`, or `word in folder/: reason`.",
                         "fr": "⚠️ `pqc-ignore.txt`, ligne {n} non comprise : `{x}`. Écrire `mot: raison`, ou `mot in dossier/: raison`."},
    # what was not read (pqc/coverage.py)
    "md_share": {"en": "{x} of the code was read.", "fr": "{x} du code a été lu."},
    "md_partial": {"en": "**Partial result: {x} of the code was read.**", "fr": "**Résultat partiel : {x} du code a été lu.**"},
    "md_nocode": {"en": "**Partial result: no source code was read, only data.**", "fr": "**Résultat partiel : aucun code source n'a été lu, seulement des données.**"},
    "md_unread": {"en": "The rules do not cover these languages (files): {x}.", "fr": "Les règles ne couvrent pas ces langages (fichiers) : {x}."},
    "md_silent": {"en": "The score says nothing about them.", "fr": "Le score ne dit rien d'eux."},
    "md_silent_most": {"en": "The score says nothing about them: what was not read can only lower it.", "fr": "Le score ne dit rien d'eux : ce qui n'a pas été lu ne peut que le faire baisser."},
    "md_most": {"en": "at most ", "fr": "au mieux "},
    "md_score": {"en": "## PQC readiness score: **{most}{score}/100 (grade {grade})**\n", "fr": "## Score de maturité PQC : **{most}{score}/100 (note {grade})**\n"},
    "md_table": {"en": "| Risk | Occurrences |", "fr": "| Risque | Occurrences |"},
    "md_plan": {"en": "\n## Migration plan by algorithm\n", "fr": "\n## Plan de migration par algorithme\n"},
    "md_threat": {"en": "- **Threat:** {x}", "fr": "- **Menace :** {x}"},
    "md_migration": {"en": "- **Migration:** {x}", "fr": "- **Migration :** {x}"},
    "md_more": {"en": "  - … and {n} more", "fr": "  - … et {n} autre(s)"},
    "risk_CRITICAL": {"en": "CRITICAL", "fr": "CRITIQUE"},
    "risk_HIGH": {"en": "HIGH", "fr": "ÉLEVÉ"},
    "risk_MEDIUM": {"en": "MEDIUM", "fr": "MOYEN"},
    "risk_INFO": {"en": "INFO", "fr": "INFO"},
    "risk_OK": {"en": "OK", "fr": "OK"},
    # ------------------------------------------------ TLS audit
    "tls_desc": {"en": "Post-quantum TLS audit of one or more domains", "fr": "Audit TLS post-quantique d'un ou plusieurs domaines"},
    "tls_domains": {"en": "e.g. google.com github.com:443", "fr": "ex : google.com github.com:443"},
    "tls_file": {"en": "text file, one domain per line", "fr": "fichier texte, un domaine par ligne"},
    "tls_need": {"en": "give at least one domain", "fr": "donne au moins un domaine"},
    "yes": {"en": "yes", "fr": "oui"}, "no": {"en": "no", "fr": "non"},
    "pq_error": {"en": "error: {e}", "fr": "erreur : {e}"},
    "pq_alert_version": {"en": "protocol_version alert: the server does not speak TLS 1.3, so no post-quantum",
                         "fr": "alerte protocol_version : le serveur ne parle pas TLS 1.3, donc pas de post-quantique"},
    "pq_alert": {"en": "TLS alert {a} (group probably not supported)", "fr": "alerte TLS {a} (groupe probablement non supporté)"},
    "pq_tls12": {"en": "server limited to TLS 1.2: no post-quantum key exchange possible",
                 "fr": "serveur limité à TLS 1.2 : pas d'échange post-quantique possible"},
    "pq_only12": {"en": "the server only speaks TLS 1.2: no post-quantum key exchange possible",
                  "fr": "le serveur ne parle que TLS 1.2 : pas d'échange post-quantique possible"},
    "pq_hrr": {"en": "HelloRetryRequest: the server demands {g}", "fr": "HelloRetryRequest : le serveur exige {g}"},
    "pq_accepted": {"en": "the server accepted {g}", "fr": "le serveur a accepté {g}"},
    "pq_chose": {"en": "the server chose {g}", "fr": "le serveur a choisi {g}"},
    "tls_conn": {"en": "TLS connection failed: {e}", "fr": "connexion TLS impossible : {e}"},
    "f_pq_ok": {"en": "Hybrid X25519MLKEM768 key exchange supported: protected against “harvest now, decrypt later”",
                "fr": "Échange de clés hybride X25519MLKEM768 supporté : protégé contre « Harvest Now, Decrypt Later »"},
    "f_pq_no": {"en": "No post-quantum key exchange ({d}). Traffic recorded today could be decrypted tomorrow.",
                "fr": "Pas d'échange de clés post-quantique ({d}). Le trafic enregistré aujourd'hui pourra être déchiffré demain."},
    "f_tls13": {"en": "{v} negotiated: TLS 1.3 is required for post-quantum", "fr": "{v} négocié : TLS 1.3 requis pour le post-quantique"},
    "f_rsa_short": {"en": "RSA-{b} key too short", "fr": "Clé RSA-{b} trop courte"},
    "f_cert_info": {"en": "{k} {b}-bit certificate — vulnerable to Shor, but ML-DSA certificates are not yet deployed in the web PKI: to watch (not penalised).",
                    "fr": "Certificat {k} {b} bits — vulnérable à Shor, mais les certificats ML-DSA ne sont pas encore déployés dans la PKI web : à surveiller (non pénalisé)."},
    "f_sig_hash": {"en": "Certificate signed with {h}", "fr": "Certificat signé avec {h}"},
    "f_cipher": {"en": "Cipher suite {c} ({b} bits): AES-256 advised against Grover", "fr": "Suite {c} ({b} bits) : AES-256 conseillé face à Grover"},
    "f_invalid": {"en": "Invalid certificate: {e}", "fr": "Certificat non valide : {e}"},
    "f_chain": {"en": "Certificate chain not verifiable by a standard client ({e}). Browsers often complete it: check the server configuration.",
                "fr": "Chaîne de certificats non vérifiable par un client standard ({e}). Les navigateurs la complètent souvent : à vérifier côté serveur."},
    "f_expiry": {"en": "Certificate expires in {d} days", "fr": "Certificat expire dans {d} jours"},
    "tls_md_title": {"en": "# Post-quantum TLS report — {date}\n", "fr": "# Rapport TLS post-quantique — {date}\n"},
    "tls_md_head": {"en": "| Domain | Score | X25519MLKEM768 | TLS | Certificate |", "fr": "| Domaine | Score | X25519MLKEM768 | TLS | Certificat |"},
    # ------------------------------------------------ dashboard
    "dash_desc": {"en": "Build the HTML dashboard from the JSON reports", "fr": "Génère le dashboard HTML à partir des rapports JSON"},
    "dash_code": {"en": "JSON report of pqc scan", "fr": "rapport JSON de pqc scan"},
    "dash_tls": {"en": "JSON report of pqc tls", "fr": "rapport JSON de pqc tls"},
    "dash_need": {"en": "give at least --code or --tls", "fr": "donne au moins --code ou --tls"},
    # ------------------------------------------------ hybrid demo / bench
    "hy_client": {"en": "Client key  : {k}", "fr": "Clé client  : {k}"},
    "hy_server": {"en": "Server key  : {k}", "fr": "Clé serveur : {k}"},
    "hy_match": {"en": "Agreement   : {ok}", "fr": "Accord      : {ok}"},
    "hy_bytes": {"en": "Bytes exchanged: {n} (vs 64 with X25519 alone)", "fr": "Octets échangés : {n} (vs 64 en X25519 seul)"},
}
