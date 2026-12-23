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

## Protocol

1. **Choose, then freeze.** `projects.json` lists well-known projects by language and use (web frameworks, servers, desktop,
   mobile, CI, infrastructure), each at its latest release, pinned to the exact commit. None is a cryptography library. The
   list is committed before any of them is scanned.
2. **Scan once** with the scanner as it is.
3. **Draw the lines to judge**, with a fixed seed: for each project at most 30 findings, and at most 30 lines that name an
   algorithm according to a separate, broader pattern (`WIDE` in `bench/real.py`) but gave no finding. The cap keeps one
   project with a table of 300 cipher suites from deciding the result.
4. **Read each line in its file** and decide with the rules of `bench/corpus/README.md`: does the code name or use the
   algorithm? The verdicts are in `verdicts.csv`, with a reason for every "no" and every miss.
5. **Publish the raw result**, then fix what can be fixed. The published figure is the one measured before those fixes.

## Limits

- A miss is only visible if the broader pattern knows the name. The recall is therefore an upper bound.
- Test folders are left out, as `pqc scan` does by default.
- The projects' code is not copied here: `python -m bench.real fetch` clones the pinned commits.
