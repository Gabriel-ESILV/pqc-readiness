# Scanner accuracy corpus

Hand-labelled source files used to measure the precision and recall of `pqc scan`
(`python -m bench.accuracy`, also run by the tests).

## Labelling rules

A line is labelled with a trailing comment `expect: RULE` (several: `expect: RSA, SHA1`),
or by a comment line `expect-next: RULE` just above it where a trailing comment would not be
valid (`.properties` files), when its code **names** a primitive in a cryptographic context: an API, a type, a constant, an
algorithm identifier, or a variable named after the primitive. For example:

- a call that creates, configures or runs it (`rsa.generate_private_key(...)`,
  `MessageDigest.getInstance("MD5")`, `crypto.createECDH("prime256v1")`, `md5.ComputeHash(body)`);
- a type in a signature (`func NewKey() (*rsa.PrivateKey, error)`, `RSAPublicKey pub`);
- an algorithm identifier handed to an API or a configuration (`"RS256"`, `ssl_ciphers ...DES...`,
  `KeyPairGenerator.getInstance("RSA")`).

A line that only works on the result without naming the primitive (`cipher.decrypt(data)` after
`cipher = DES3.new(...)`) is not labelled: finding it would need data-flow analysis, which
neither the labels nor the scanner attempt. Key sizes chosen on another line follow the same rule.

A line is **not** labelled (nothing should be reported) when the name only appears in:

- an import, a `using` or `use` declaration, a comment or a docstring;
- the name of a function in its own definition (`def md5sum(path):`, `pub fn md5_of(...)`): the calls inside it are
  what gets labelled. A type that names the primitive in the signature is still labelled (`-> RsaPrivateKey`);
- prose meant for humans (log messages, error messages, UI text);
- an unrelated identifier or word (`address`, `cursor`, `desktop`, `RSAT` …);
- a list that rules the algorithm out: `HIGH:!aNULL:!MD5`, `jdk.tls.disabledAlgorithms=RC4, DES`, `disabled_algorithms={"pubkeys": ["ssh-dss"]}`. This rule
  dates from 24 December 2026: until then such a line was labelled, like a check. The six lines concerned lost their label.

One deliberate choice in favour of recall: code that *checks* for an algorithm
(`if alg == "MD5": raise ...`) is labelled. The scanner cannot know the intent, and an
inventory should list every place that handles the algorithm.

One label per line and per family, as the scanner reports: RSA, ECDH, DH, ECDSA, DSA
(the asymmetric family: one finding per line), MD5, SHA1, DES, RC4, MD4, BLOWFISH, AES128, PQC.

The corpus was written before measuring the scanner on it, and is not edited to make the
scanner look better: a wrong label is fixed only if it breaks the rules above.
