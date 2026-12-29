"""The observatory of the site, with the measurements of today and with those of the months to come: every block is filled, in both languages."""
import copy
import glob
import json
import os
import re
import shutil
import subprocess

import pytest

from pqc import observatory as obs

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NODE = shutil.which("node")
# just enough of a page for docs/observatory.js: elements that keep what is written in them
PAGE = """
const fs = require("fs"), [, script, data, lang] = process.argv, els = {}, errors = [];
const element = (id) => els[id] = els[id] || { dataset: { src: "x" }, innerHTML: "", textContent: "", value: "", parentElement: { clientWidth: 342 }, classList: { add() {} }, setAttribute() {}, addEventListener() {} };
global.document = { getElementById: element, documentElement: { lang } };
global.ResizeObserver = class { observe() {} };
global.matchMedia = () => ({ matches: false });
global.fetch = async () => ({ ok: true, json: async () => JSON.parse(fs.readFileSync(data, "utf8")) });
console.error = (e) => errors.push(String(e));
require(script);
setTimeout(() => console.log(JSON.stringify({ errors, ...Object.fromEntries(Object.entries(els).map(([k, e]) => [k, e.innerHTML || e.textContent])) })), 50);
"""


def show(tmp_path, lang, months=1):
    """The blocks of the page, by id, after `months` measurements. The made-up ones change a few states each month."""
    folder, out = tmp_path / "months", tmp_path / "docs" / "data" / "observatory.json"
    folder.mkdir()
    first = json.load(open(sorted(f for f in glob.glob(os.path.join(obs.MONTHS_DIR, "20*.json")))[0], encoding="utf-8"))
    for k in range(months):
        m = copy.deepcopy(first)
        m["month"] = f"{2026 + (11 + k) // 12}-{(11 + k) % 12 + 1:02d}"
        for i, r in enumerate(m["results"]):          # each month, one classical server in ten more is protected, and one protected server in a hundred no longer is
            if r["state"] == "tls13" and i % 10 < k or r["state"] == "protected" and k and i % 100 == k:
                r["state"] = "tls13" if r["state"] == "protected" else "protected"
        (folder / f"{m['month']}.json").write_text(json.dumps(m), encoding="utf-8")
    os.makedirs(tmp_path / "docs" / "fr")
    obs.build(str(folder), str(out))
    run = subprocess.run([NODE, "-e", PAGE, os.path.join(ROOT, "docs", "observatory.js"), str(out), lang], capture_output=True, text=True, check=True)
    page = json.loads(run.stdout)
    assert page.pop("errors") == []
    assert [k for k, v in page.items() if not v] == ["obsRoot", "obsSearch"]          # the frame and the search field
    assert not re.search(r"undefined|NaN|Invalid Date|\+-|\[object", "".join(page.values()))
    return page, json.load(open(out, encoding="utf-8"))


@pytest.mark.skipif(NODE is None, reason="Node.js absent")
@pytest.mark.parametrize("lang", ["en", "fr"])
def test_first_month(tmp_path, lang):
    page, data = show(tmp_path, lang)
    assert page["obsTrend"].count("<circle") == 1 and ("Dec 2026" if lang == "en" else "déc. 2026") in page["obsTrend"]
    assert ("second month" if lang == "en" else "deuxième mois") in page["obsMovers"]


@pytest.mark.skipif(NODE is None, reason="Node.js absent")
@pytest.mark.parametrize("lang,months", [("en", 2), ("fr", 2), ("en", 14), ("fr", 14)])
def test_following_months(tmp_path, lang, months):
    page, data = show(tmp_path, lang, months)
    assert page["obsTrend"].count("<circle") == months and "<polyline" in page["obsTrend"]
    assert 2 <= page["obsTrend"].count("text-anchor=\"middle\"") <= 5          # as many months as a phone can show, the last one always
    share = [obs_share(s["total"]) for s in data["series"][-2:]]
    assert re.sub(r"\s", " ", page["obsTrendNote"]).startswith((f"+{share[1] - share[0]} point" if share[1] > share[0] else "−" if share[1] < share[0] else "Same" if lang == "en" else "Même"))
    # every site that moved is named, the arrivals first
    names = re.findall(r"<span>([^<]+?),?</span>", page["obsMovers"])
    assert sorted(names) == sorted(m["domain"] for m in data["movers"]) != []
    kinds = re.findall(r'class="tag (\w+)"', page["obsMovers"])
    assert kinds[0] == "safe" and "safe" not in kinds[1:]


def obs_share(total):
    return int(100 * total["protected"] / (total["protected"] + total["tls13"] + total["tls12"]) + 0.5)
