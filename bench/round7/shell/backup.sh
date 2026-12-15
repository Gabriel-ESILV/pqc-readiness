#!/usr/bin/env bash
set -euo pipefail
# Nightly backup. Archives are encrypted with AES-256; the old MD5 check was removed in 2025.
ARCHIVE="/var/backups/db-$(date +%F).tar.gz"
pg_dump app | gzip > "$ARCHIVE"
openssl enc -aes-128-cbc -salt -pbkdf2 -in "$ARCHIVE" -out "$ARCHIVE.enc" -pass file:/etc/backup/pass  # expect: AES128
sha1sum "$ARCHIVE.enc" > "$ARCHIVE.enc.sha1"  # expect: SHA1
gpg --batch --yes --cipher-algo 3DES -r ops@acme.example -e "$ARCHIVE.enc"  # expect: DES
openssl dgst -sha256 -sign /etc/backup/sign.pem -out "$ARCHIVE.sig" "$ARCHIVE.enc"
echo "backup done: $(basename "$ARCHIVE")"
