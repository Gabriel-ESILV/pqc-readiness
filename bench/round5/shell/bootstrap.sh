#!/bin/sh
# Creates the development certificates.
set -eu
openssl genrsa -out dev.key 2048  # expect: RSA
openssl req -new -x509 -key dev.key -sha1 -days 30 -subj "/CN=localhost" -out dev.crt  # expect: SHA1
ssh-keygen -t ecdsa -b 256 -f deploy_key -N ""  # expect: ECDSA
echo "Certificates created for the local desktop"
