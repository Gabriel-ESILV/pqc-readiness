# The names the cryptographic libraries use

`python -m bench.api` asks the scanner about 4,919 names, one by one: the public interface of 39 libraries, the registries of the standards, the values two clouds take.

## Why it exists

The four rounds on real projects (`bench/real_code`) draw the lines to read with a wider pattern than the rules. A name that the wider pattern does not know either
stays invisible. While fixing the errors of round 4, a list of every identifier that looks like an algorithm showed such names: Diffie-Hellman written `DH`
(`DH_new`, `SSL_OP_SINGLE_DH_USE`), OpenSSL's elliptic curves (`EC_KEY_new_by_curve_name`), NaCl's `crypto_box`, .NET's `GetECDsaPrivateKey()`.

So this measure starts from the libraries instead of from the code that uses them. Which algorithm a name stands for is read from the library itself:
its header file, its package, the class it extends, the build option that removes it (`bench/api_sources.py` says which, library by library). Never from the scanner's patterns.

## First list: 2,576 names, 20 libraries

The rules of commit `2a618f5`, before any change, recognised **62 %** of them.

| Library | Names | Recognised before |
|---|---|---|
| OpenSSL 3.5 | 626 | 57 % |
| Mbed TLS 3.6 | 235 | 54 % |
| wolfCrypt 5.9 | 406 | 42 % |
| libsodium 1.0.22 | 169 | 51 % |
| PKCS #11 3.1 | 155 | 82 % |
| TPM 2.0 TSS 4.2 | 22 | 50 % |
| Windows CNG and CryptoAPI | 116 | 84 % |
| Apple CommonCrypto | 21 | 81 % |
| Apple Security | 106 | 80 % |
| Java 25 | 55 | 82 % |
| Bouncy Castle | 149 | 44 % |
| .NET 10 | 58 | 81 % |
| Go 1.27 | 178 | 95 % |
| Python `cryptography` 51 | 52 | 92 % |
| PyCryptodome 3.24 | 30 | 83 % |
| rust-openssl 0.10 | 64 | 66 % |
| PHP 8.5 | 57 | 37 % |
| Node.js 26 | 18 | 72 % |
| AWS KMS | 26 | 81 % |
| OpenSSH 10.6 | 33 | 100 % |

The rules were then extended with this list in hand: they know all of it but two names, `ERR_load_EC_strings` and, since round 9 on real projects, `kCCBlockSizeAES128`, the size of a block of AES, the same for any key. That second figure measures nothing, the tests only
keep it from falling (`floor.json`).

On the 104 projects of `bench/real_code` the new names add about 2,000 findings to 23,000. They were read by sampling every project; the handful that were wrong
(a two-letter variable in minified JavaScript, a surname in a list, the name of a Go module) are fixed and tested.

## Second list: 1,421 names, 16 libraries

The rules had been written with the first list in hand, so another one was needed to know what they are worth: 16 libraries that had never been used to write a rule,
chosen, extracted and committed (`0551b54`) before the scanner was asked about any of them. Each figure is a single measure.

| Library | Names | Rules of `2a618f5`, before the first list | Rules of `362c211`, after it |
|---|---|---|---|
| GnuTLS 3.8 | 245 | 64 % | 79 % |
| Libgcrypt 1.12 | 80 | 34 % | 36 % |
| NSS 3.135 | 264 | 77 % | 81 % |
| Nettle 4.0 | 187 | 81 % | 85 % |
| LibTomCrypt 1.18 | 101 | 52 % | 57 % |
| Botan 3.14 | 40 | 40 % | 62 % |
| Crypto++ 8.9 | 91 | 49 % | 66 % |
| phpseclib 3.0 | 138 | 70 % | 83 % |
| node-forge 1.4 | 24 | 71 % | 71 % |
| PyNaCl 1.6 | 46 | 24 % | 74 % |
| JJWT 0.13 | 31 | 77 % | 100 % |
| Tink for Java 1.24 | 55 | 91 % | 91 % |
| Swift Crypto 5.4 | 58 | 95 % | 95 % |
| HashiCorp Vault 2.2 (transit engine) | 20 | 100 % | 100 % |
| Google Cloud KMS | 29 | 100 % | 100 % |
| Ruby OpenSSL 4.1 | 12 | 100 % | 100 % |
| **All** | **1,421** | **68 %** | **77 %** |

**77 %** is the honest figure: about one name in four of a library never looked at before is unknown to the scanner. Learning the first list by heart gained nine points
on the second one, no more.

The rules were extended again with this second list: 1,384 of the 1,421 names are now known (97 %), which measures nothing either. What is left out on purpose: `ecc_size`,
`ecc_test` or `ecc_free` (a memory's error-correcting code uses the same names), the bare type `P256`, and the names of Fortezza's KEA, which nobody uses any more.
On the 104 real projects this second list adds 69 findings, all read, all real: PyNaCl's `PrivateKey` and `SealedBox` in Salt and Zulip (the class does not say X25519, its
package does), pgcrypto's `des_init` in PostgreSQL, `CALG_SHA` and `MBEDTLS_PK_ECKEY` in curl, the Russian curves in HAProxy, the SRP cipher suites in Tomcat.

## Third list: 687 names of the standards and of the cloud services

Libraries say how code calls an algorithm; a configuration file, a web key or a certificate names it as the standards do. While looking for what else could stay invisible,
one name turned out to be unknown to every rule: `P-256`, the usual curve of web keys. No benchmark had shown it, because the wider pattern of
`bench/real_code` did not know it either. So a third list was made from the registries of the standards and from two clouds, and committed (`2f7b4a1`) before any rule changed.

| Source | Names | Rules of `2a618f5`, before any list | Rules of `d50c4a0`, after two lists |
|---|---|---|---|
| TLS: groups, signature schemes, HPKE (IANA, from Wireshark 5.0) | 92 | 75 % | 90 % |
| IPsec: keywords of a proposal (strongSwan 6.2) | 53 | 49 % | 51 % |
| IPsec: constants (strongSwan 6.2) | 32 | 25 % | 31 % |
| DNSSEC: mnemonics (BIND 9.21) | 18 | 44 % | 72 % |
| JOSE: `kty`, `crv`, `alg`, `enc` of web keys and tokens (jwx 4.8) | 43 | 53 % | 70 % |
| OpenPGP: RFC 9580 (OpenPGP.js 6.3) | 31 | 84 % | 90 % |
| XML signature and encryption (Apache Santuario 4.0) | 103 | 91 % | 94 % |
| X.509 and CMS object names (OpenSSL 3.5) | 204 | 61 % | 76 % |
| AWS services other than KMS | 38 | 97 % | 97 % |
| Azure Key Vault (SDK for Go) | 60 | 43 % | 48 % |
| Web Cryptography interface types (TypeScript 7.1) | 13 | 77 % | 100 % |
| **All** | **687** | **66 %** | **76 %** |

About one name in four was missing again: the curves of web keys, the Diffie-Hellman groups of IPsec (`modp2048`, `ecp256`), the names inside certificates (`id-ecPublicKey`,
`dsaEncryption`).

The rules were extended a third time: 663 of the 687 are now known. Left out: `aes`, `des` and `sha` as keywords of an IPsec proposal, `"EC"` or `"DH"` alone in quotes (Ecuador, a region),
the drafts of HPKE and a few rare signatures. On the 104 real projects this third list adds 478 findings, all read: one is a log message that names a constant, the others are real uses, such as web keys in Nextcloud, n8n, Gitea and Ghost, Salt's default
`OAEP-SHA1`, the pre-computed groups and curves in Deno, the parsing of private keys in Spring Boot.

## Fourth list: 235 names of RC4, MD4 and Blowfish

Until 24 December 2026 no rule knew these three. The rules were written from what the 130 projects of `bench/real_code` hold and from memory; the list, taken from 28 of the same interfaces,
was committed (`03825ca`) before the scanner was asked. The cipher suites are left out, as in the first lists.

Its first answer, with the rules of `2d0da99`: **221 of 235, 94 %**. Better than the 62 to 77 % of the other lists, because three algorithms with one name each leave less to forget than RSA, elliptic curves and their thousand functions.

| Source | Names | Recognised at first | What was missing |
|---|---|---|---|
| IPsec proposals (strongSwan) | 4 | 0 | `blowfish128` in `proposals = …` |
| OpenPGP.js | 1 | 0 | `enums.symmetric.blowfish` |
| Ruby OpenSSL | 3 | 2 | `OpenSSL::Cipher::BF` |
| PHP's mcrypt | 8 | 6 | `'blowfish'` alone in quotes, `'blowfish-compat'` |
| Crypto++ | 9 | 7 | `MARC4`, a variant of RC4 |
| Go x/crypto | 13 | 11 | `ssh.InsecureCipherRC4128` |
| Nettle, LibTomCrypt | 33 | 31 | `blowfish128_set_key`, `blowfish_test` |
| The 20 others | 164 | 164 | |

They are all known now, which measures nothing, as above.

## What it changed

| | Findings on the 104 projects |
|---|---|
| Rules of `2a618f5`, before any list | 23,022 |
| After the errors of round 4 and the first list | 24,713 |
| After the second list | 24,782 |
| After the third list | 25,256 |

2,510 more lines in 42 of the 104 projects, nearly all of them real uses that had been missed. `bench/real_code` had not seen them: its broader pattern, which finds the candidates for misses, did not know these names either.
It does from round 5 on.

## Limits

- Functions weigh as much as each other: 215 functions of OpenSSL share the prefix `EC_`.
- One name per line of code. How a project wraps or renames these functions is what `bench/real_code` measures.
- The second list is not entirely foreign to the first: PyNaCl's bindings carry libsodium's names, which explains most of its jump from 24 % to 74 %.
- Names of general functions that take the algorithm as an argument (`EVP_PKEY_Q_keygen`, `Signature.getInstance`) are not in the list.
