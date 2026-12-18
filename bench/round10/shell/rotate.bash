#!/usr/bin/env bash
set -euo pipefail
# Rotate the internal CA. Docs: https://wiki.acme.example/pki/sha1-sunset
DAYS=825
openssl genpkey -algorithm ML-DSA-65 -out ca-mldsa.key  # expect: PQC
openssl req -new -x509 -key ca-mldsa.key -days "$DAYS" -subj "/CN=Acme Internal CA" -out ca.crt  # expect: PQC
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out legacy-ca.key  # expect: ECDSA
openssl x509 -in old-ca.crt -noout -fingerprint -sha1  # expect: SHA1
curl -fsS https://pki.acme.example/crl/md5-legacy.crl -o /tmp/legacy.crl
echo "CA rotated"
