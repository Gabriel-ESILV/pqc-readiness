"""Vue and Svelte components, PowerShell scripts: what is code is read, the rest is not, in the tool and in the page alike."""
import json
import os
import shutil
import subprocess
import time

import pytest

from pqc.markup import KINDS, code_of
from pqc.scanner import scan_file, strip_powershell

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NODE = shutil.which("node")

VUE = """<script setup lang="ts" generic="T extends Record<string, any>">
import { sha1 } from './hash'        // an import uses nothing
const alg = ref('RS256')
/* the DES key of the old server */
const label = t('ssh.rsa.title')
</script>

<template>
  <!-- the RSA key of the server -->
  <h2 class="rsa-title" id="md5" title="RSA key">RSA key, SHA-1 fingerprint</h2>
  <p>{{ file.sha1 }}</p>
  <p>{{ $t('ssh.rsa.title') }} {{ size > 1
      ? rsaKey : null }}</p>
  <KeyRow v-if="alg === 'ES256' && size > 1" :label="ok ? 'RSA key' : ''" :md5="info.checksum"
          @click="() => open(dsaKey)" data-test="rsa" />
  <el-select v-model="form.type"><el-option label="ECDSA" value="ecdsa" /></el-select>
  <el-radio label="ed25519">Ed25519</el-radio>
  <HashField algorithm="sha1" placeholder="MD5 or SHA-1" />
  <i18n-t keypath="rsa.help" />
</template>

<i18n>{ "en": { "rsa": "RSA key" } }</i18n>
<style scoped>
.rsa { background: url("md5.png") }
</style>
"""
VUE_FOUND = [(3, "RSA"), (11, "SHA1"), (13, "RSA"), (14, "ECDSA"), (14, "MD5"), (15, "DSA"), (16, "ECDSA"), (17, "ECDSA"), (18, "SHA1")]

SVELTE = """<script lang="ts">
  import { md5 } from './hash';
  export let alg = 'RS256';
</script>

<!-- RSA only -->
<p title="RSA">RSA {alg} {$_('keys.rsa')} {#if alg === 'ES256'}yes{:else if alg === 'EdDSA'}no{/if}</p>
<p>{@html md5(text)}</p>
<button on:click={() => { if (a > 1) { save({ alg: 'ES384' }); } }} class="rsa {alg === 'PS256' ? 'on' : ''}" label={'RSA'}>MD5</button>
<select bind:value={alg}><option value="rsa">RSA</option></select>
<Key {dsaKey} {...sha1Props} />
<style>
  .md5 { color: red }
</style>
"""
SVELTE_FOUND = [(3, "RSA"), (7, "ECDSA"), (8, "MD5"), (9, "RSA"), (10, "RSA"), (11, "SHA1"), (11, "DSA")]

POWERSHELL = r"""<#
.SYNOPSIS
  Rotates the RSA key and prints its MD5.
#>
using namespace System.Security.Cryptography
Import-Module Sha1Tools
# an MD5 comment
function global:New-RsaKey([string]$Path = "C:\Keys\", [int]$Bits) {      # RSA again
    $key = [RSACng]::new($Bits)
    Write-Host "RSA key written"
    write-verbose "SHA1: $($h.Hash)" -Verbose
    Write-Host "MD5: $md5"
    throw "no RSA key in the store"
}
$h = Get-FileHash -Path $f `
    -Algorithm SHA1
"{`"md5`":`"$x`"}"
$p = "D:\a\"; $alg = 'MD5' # RSA
<# RSA #> $c = New-SelfSignedCertificate -KeyAlgorithm RSA <# MD5
SHA1 #> -HashAlgorithm SHA1
[ValidateSet('MD5', 'SHA256')][string]$Algorithm
$x = 'a`'; $y = "SHA1#1"
"""
POWERSHELL_FOUND = [(9, "RSA"), (12, "MD5"), (16, "SHA1"), (17, "MD5"), (18, "MD5"), (19, "RSA"), (20, "SHA1"), (21, "MD5"), (22, "SHA1")]


def _found(tmp_path, name, text):
    (tmp_path / name).write_text(text, encoding="utf-8")
    return sorted((f["line"], f["rule"]) for f in scan_file(str(tmp_path / name), str(tmp_path)))


@pytest.mark.parametrize("name, text, found", [("Key.vue", VUE, VUE_FOUND), ("Key.svelte", SVELTE, SVELTE_FOUND), ("Rotate-Key.ps1", POWERSHELL, POWERSHELL_FOUND), ("Keys.psm1", POWERSHELL, POWERSHELL_FOUND)])
def test_code_is_read_and_the_rest_is_not(tmp_path, name, text, found):
    assert _found(tmp_path, name, text) == sorted(found)


def test_a_line_can_be_accepted_in_the_markup(tmp_path):
    assert _found(tmp_path, "a.vue", '<template>\n<option value="rsa">RSA</option> <!-- pqc: ignore -->\n<option value="dsa">DSA</option>\n</template>\n') == [(3, "DSA")]
    assert _found(tmp_path, "a.ps1", "$a = 'RSA' # pqc: ignore\n$b = 'MD5'\n") == [(2, "MD5")]


ODD = ["", "\n", "<", "<a", "<!-- RSA", "<script>let a = md5(x)", "<script>\nlet a = `</div>`;\n</script>x", "<style>.a{}", "{{ rsa", "<p a='>' :b=\"x > 1\">{{ md5 }}</p>", "<p :a=\"md5>", "{", "{a{b{c{d{e{f}}}}}}", "<b {x}/>",
       "<b on:c={() => { if (x) { y({ a: { b: 'rsa' } }) } }}>md5</b>", "<b c=\"{rsa} and {md5}\" d='{x}' e=f g>h</b>", "é « {{ clé.md5 }} » 🔑 <k :v=\"rsa\" w=\"dsa\"/>", "<Script>md5()</Script>", "<template lang=\"pug\">\np RSA {{ md5 }}\n</template>",
       "a < b && c > d {{ md5(x) }}", "<x\n  :y=\"[\n    'RS256',\n    'ES256'\n  ]\"\n  z=\"sha1\"\n/>"]


def test_lines_and_columns_do_not_move():
    for kind in KINDS:
        for text in [VUE, SVELTE, *ODD]:
            code = code_of(text, kind)
            assert len(code) == len(text) and all(c in (t, " ") for c, t in zip(code, text)), (kind, text)


def test_a_broken_component_does_not_take_minutes():
    t = time.time()
    for text in ("<a " * 3000, "<a \"" * 3000, "{" * 3000, "{a" * 2000 + "}" * 1000, "<p>" + "don't < \"" * 2000, "{{" * 3000, "<b x={" * 1500, "<!--" * 3000):
        for kind in KINDS:
            code_of(text, kind)
    assert time.time() - t < 20


@pytest.mark.skipif(NODE is None, reason="node not installed")
def test_the_page_reads_them_the_same_way(tmp_path):
    script = ("global.self = global; const [r, i, e] = process.argv.slice(1); require(r); global.PQCIgnore = require(i); const E = require(e);"
              "const d = JSON.parse(require('fs').readFileSync(0, 'utf8'));"
              "console.log(JSON.stringify([d.kinds.map((k) => d.texts.map((t) => E.codeOf(t, k))), d.files.map(([n, t]) => E.scanText(t, n).map((x) => [x.line, x.rule, x.snippet]))]));")
    texts, files = [VUE, SVELTE, *ODD], [["Key.vue", VUE], ["Key.svelte", SVELTE], ["Rotate-Key.ps1", POWERSHELL], ["k.psm1", POWERSHELL.replace("\n", "\r\n")]]
    code, found = json.loads(subprocess.run([NODE, "-e", script] + [os.path.join(ROOT, "docs", f"scan-{n}.js") for n in ("rules", "ignore", "engine")],
                                            input=json.dumps({"kinds": KINDS, "texts": texts, "files": files}), capture_output=True, text=True, check=True).stdout)
    for kind, got in zip(KINDS, code):
        for t, g in zip(texts, got):
            assert g.replace("  ", " ").split() == code_of(t, kind).replace("  ", " ").split() and g.count("\n") == t.count("\n"), (kind, t)
    for (name, text), got in zip(files, found):
        (tmp_path / name).write_text(text, encoding="utf-8", newline="")
        assert got == [[f["line"], f["rule"], f["snippet"]] for f in scan_file(str(tmp_path / name), str(tmp_path))], name


def test_powershell_strings_come_out_as_in_other_languages():
    assert strip_powershell(r'$p = "C:\Keys\" # RSA', False) == ('$p = "C:/Keys/" ', False)
    assert strip_powershell('"a `"RSA`" b" #x', False) == (r'"a \"RSA\" b" ', False)
    assert strip_powershell("a#b $x <# c", False) == ("a#b $x ", True) and strip_powershell("d #> e", True) == (" e", False)


@pytest.mark.skipif(NODE is None, reason="node not installed")
def test_files_in_utf_16(tmp_path):
    """An older Windows script: two bytes per letter, announced by a mark at the start."""
    text = "# an RSA comment\n$h = [MD5]::Create()\n"
    script = ("global.self = global; const [r, i, e, p, ...files] = process.argv.slice(1); require(r); global.PQCIgnore = require(i); global.PQCScan = require(e); const P = require(p);"
              "console.log(JSON.stringify(files.map((f) => { const b = require('fs').readFileSync(f); return P.read({ rel: 'a.ps1', text: P.decode(b.buffer.slice(b.byteOffset, b.byteOffset + b.length)) }).found.map((x) => [x.line, x.raw]); })));")
    paths = []
    for enc in ("utf-8", "utf-8-sig", "utf-16", "utf-16-be"):
        p = tmp_path / f"{enc}.ps1"
        p.write_bytes((b"\xfe\xff" if enc == "utf-16-be" else b"") + text.replace("\n", "\r\n").encode(enc))
        assert [(f["line"], f["rule"], f["snippet"]) for f in scan_file(str(p), str(tmp_path))] == [(2, "MD5", "$h = [MD5]::Create()")], enc
        paths.append(str(p))
    got = json.loads(subprocess.run([NODE, "-e", script] + [os.path.join(ROOT, "docs", f"scan-{n}.js") for n in ("rules", "ignore", "engine", "project")] + paths, capture_output=True, text=True, check=True).stdout)
    assert got == [[[2, "$h = [MD5]::Create()"]]] * 4


def test_an_empty_file(tmp_path):
    (tmp_path / "a.ps1").write_bytes(b""), (tmp_path / "b.vue").write_bytes(b"\xff")
    assert scan_file(str(tmp_path / "a.ps1"), str(tmp_path)) == scan_file(str(tmp_path / "b.vue"), str(tmp_path)) == []


@pytest.mark.parametrize("code, rule", [("const e = new JSEncrypt();", "RSA"), ("sm2.doEncrypt(msg, key, 1)", "ECDSA"), ("p256.sign(m, k)", "ECDSA"), ("await eccrypto.encrypt(pub, m)", "ECDSA"),
                                        ("$k = 'HKLM:\\SYSTEM\\SCHANNEL\\Hashes\\SHA'", "SHA1"), ("$k = 'SCHANNEL\\KeyExchangeAlgorithms\\PKCS'", "RSA"), ("$k = 'SCHANNEL\\Ciphers\\Triple DES 168'", "DES"),
                                        ("New-SelfSignedCertificate -KeyAlgorithm ECDSA_nistP256", "ECDSA"), ("signtool sign /fd sha1 $f", "SHA1")])
def test_idioms_of_browser_libraries_and_windows(tmp_path, code, rule):
    assert _found(tmp_path, "a.ps1" if code[0] in "$Ns" and "sm2" not in code else "a.js", code + "\n") == [(1, rule)]


@pytest.mark.parametrize("code", ["die(_(\"SHA1 COLLISION FOUND WITH %s !\"));", "throw new Error($t('login.md5.expected'));", "Choice(X, __('RSA'));", "import x from './p256.js';", "sm2.review(card);",
                                  "$k = 'SCHANNEL\\Hashes\\SHA256'"])
def test_translated_texts_and_other_words(tmp_path, code):
    assert _found(tmp_path, "a.ps1" if code[0] == "$" else "a.js", code + "\n") == []
