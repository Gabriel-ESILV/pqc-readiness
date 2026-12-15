"""Single entry point: `pqc <command> [options]` (add `--lang fr` for French messages)."""
import sys

from . import __version__
from .i18n import t, pick

COMMANDS = {
    "scan": ("pqc.scanner", {"en": "Cryptographic inventory of source code (score + A-F grade)", "fr": "Inventaire crypto d'un code source (score + note A-F)"}),
    "tls": ("pqc.tls", {"en": "Post-quantum TLS audit of one or more domains", "fr": "Audit TLS post-quantique d'un ou plusieurs domaines"}),
    "diff": ("pqc.diff", {"en": "Compare two scan reports: findings, dependencies and certificates added or removed", "fr": "Compare deux rapports de scan : constats, dépendances et certificats ajoutés ou retirés"}),
    "dashboard": ("pqc.dashboard", {"en": "Build the HTML dashboard from the JSON reports", "fr": "Génère le dashboard HTML à partir des rapports JSON"}),
    "bench": ("pqc.bench", {"en": "Classical vs post-quantum benchmark (time, sizes)", "fr": "Benchmark classique vs post-quantique (temps, tailles)"}),
    "hybrid": ("pqc.hybrid", {"en": "Hybrid X25519 + ML-KEM-768 key exchange demo", "fr": "Démo d'échange de clés hybride X25519 + ML-KEM-768"}),
    "lattice": ("pqc.lattice", {"en": "Lattice attack on miniature ML-KEMs + security estimate", "fr": "Attaque par réseaux sur des ML-KEM miniatures + estimation de sécurité"}),
    "observatory": ("pqc.observatory", {"en": "Monthly observatory: post-quantum adoption on ~460 French sites and the world top 10k", "fr": "Observatoire mensuel : adoption du post-quantique sur ~460 sites français et le top 10k mondial"}),
}


def usage():
    return t("usage", cmds="\n".join(f"  {name:<12} {pick(desc)}" for name, (_, desc) in COMMANDS.items()))


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if "--lang" in argv[:1]:          # `pqc --lang fr scan ...` also works
        from .i18n import set_lang
        set_lang(argv[1] if len(argv) > 1 else "en"); argv = argv[2:]
    if not argv or argv[0] in ("-h", "--help"):
        print(usage())
        return 0
    if argv[0] in ("-V", "--version"):
        print(f"pqc-readiness {__version__}")
        return 0
    cmd, rest = argv[0], argv[1:]
    if cmd not in COMMANDS:
        print(t("unknown_cmd", cmd=cmd) + "\n\n" + usage(), file=sys.stderr)
        return 2
    if "--lang" in rest:
        from .i18n import set_lang
        i = rest.index("--lang")
        set_lang(rest[i + 1] if i + 1 < len(rest) else "en")
    module = __import__(COMMANDS[cmd][0], fromlist=["main"])
    if cmd == "hybrid":
        return 0 if module.demo() else 1
    sys.argv = [f"pqc {cmd}"] + rest
    module.main(rest)
    return 0


if __name__ == "__main__":
    sys.exit(main())
