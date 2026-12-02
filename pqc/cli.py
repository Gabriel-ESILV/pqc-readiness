"""Point d'entrée unique : `pqc <commande> [options]`."""
import sys

from . import __version__

COMMANDS = {
    "scan": ("pqc.scanner", "Inventaire crypto d'un code source (score + note A-F)"),
    "tls": ("pqc.tls", "Audit TLS post-quantique d'un ou plusieurs domaines"),
    "dashboard": ("pqc.dashboard", "Génère le dashboard HTML à partir des rapports JSON"),
    "bench": ("pqc.bench", "Benchmark classique vs post-quantique (temps, tailles)"),
    "hybrid": ("pqc.hybrid", "Démo d'échange de clés hybride X25519 + ML-KEM-768"),
    "lattice": ("pqc.lattice", "Attaque par réseaux sur des ML-KEM miniatures + estimation de sécurité"),
    "observatory": ("pqc.observatory", "Observatoire mensuel : adoption du post-quantique sur ~475 sites français"),
}

USAGE = "usage : pqc <commande> [options]\n\nCommandes :\n" + "\n".join(
    f"  {name:<10} {desc}" for name, (_, desc) in COMMANDS.items()
) + "\n\n`pqc <commande> -h` pour l'aide détaillée."


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if not argv or argv[0] in ("-h", "--help"):
        print(USAGE)
        return 0
    if argv[0] in ("-V", "--version"):
        print(f"pqc-readiness {__version__}")
        return 0
    cmd, rest = argv[0], argv[1:]
    if cmd not in COMMANDS:
        print(f"commande inconnue : {cmd}\n\n{USAGE}", file=sys.stderr)
        return 2
    module = __import__(COMMANDS[cmd][0], fromlist=["main"])
    if cmd == "hybrid":
        return 0 if module.demo() else 1
    sys.argv = [f"pqc {cmd}"] + rest
    module.main(rest)
    return 0


if __name__ == "__main__":
    sys.exit(main())
