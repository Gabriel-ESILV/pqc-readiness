#!/usr/bin/env bash
set -euo pipefail
# Issue the internal CA and a server certificate. See docs/pki.md before changing algorithms.
OUT=${1:-./pki}
mkdir -p "$OUT"

openssl genpkey -algorithm ML-DSA-65 -out "$OUT/ca.key" # expect: PQC
openssl req -x509 -new -key "$OUT/ca.key" -subj "/CN=Internal Root" -days 3650 -out "$OUT/ca.crt"

# Old load balancers cannot verify ML-DSA yet: they keep an ECDSA chain.
openssl ecparam -name prime256v1 -genkey -noout -out "$OUT/lb.key" # expect: ECDSA
openssl req -new -key "$OUT/lb.key" -subj "/CN=lb.internal" -sha256 -out "$OUT/lb.csr"
openssl x509 -req -in "$OUT/lb.csr" -CA "$OUT/legacy-ca.crt" -CAkey "$OUT/legacy-ca.key" -md5 -days 365 -out "$OUT/lb.crt" # expect: MD5
openssl dhparam -out "$OUT/dhparam.pem" 2048 # expect: DH
openssl x509 -noout -fingerprint -sha1 -in "$OUT/lb.crt" # expect: SHA1
echo "Certificates written to $OUT (CA: ML-DSA-65, load balancer: ECDSA P-256)"
