"""Build docs/diff.html and docs/fr/diff.html: the demo bank app before (samples/legacy_bank_app) and after a
realistic, unfinished migration (samples/legacy_bank_app_migrated), compared with `pqc diff --html`.

    python tools/build_demo_diff.py
"""
import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def main():
    os.chdir(ROOT)
    for lg, out in (("en", "docs/diff.html"), ("fr", "docs/fr/diff.html")):
        with tempfile.TemporaryDirectory() as t:
            env = dict(os.environ, PQC_LANG=lg)
            for name, src in (("before", "samples/legacy_bank_app"), ("after", "samples/legacy_bank_app_migrated")):
                subprocess.run([sys.executable, "-m", "pqc.cli", "scan", src, "--out", f"{t}/{name}", "--lang", lg],
                               check=True, capture_output=True, env=env)
            subprocess.run([sys.executable, "-m", "pqc.cli", "diff", f"{t}/before.json", f"{t}/after.json", "--html", out, "--lang", lg],
                           check=True, capture_output=True, env=env)
        print("wrote", out)
    subprocess.run([sys.executable, "tools/share_meta.py"], check=True, capture_output=True)


if __name__ == "__main__":
    main()
