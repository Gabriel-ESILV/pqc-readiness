#!/usr/bin/env bash
# Rotates the internal certificates every 90 days.
set -euo pipefail
DAYS=90
openssl ecparam -name secp384r1 -genkey -noout -out ca.key  # expect: ECDSA
openssl req -new -x509 -key ca.key -sha256 -days "$DAYS" -subj "/CN=Internal CA" -out ca.crt
openssl req -newkey rsa:3072 -nodes -keyout svc.key -out svc.csr -subj "/CN=svc"  # expect: RSA
openssl dhparam -out dhparam.pem 2048  # expect: DH
openssl enc -des3 -pbkdf2 -in backup.tar -out backup.tar.enc  # expect: DES
openssl dgst -md5 backup.tar > backup.md5  # expect: MD5
ssh-keygen -t rsa -b 4096 -f deploy_key -N ""  # expect: RSA
ssh-keygen -t ed25519 -f signing_key -N ""  # expect: ECDSA
echo "Rotation finished, keys stored in the vault"
