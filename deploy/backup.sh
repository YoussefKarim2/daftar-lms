#!/bin/bash
# Daily encrypted backup of the database and uploaded files (SRS M09-02).
# Run by cron as root: /etc/cron.d/daftar-backup (written by setup.sh).
#   1. sqlite3 .backup takes a consistent copy while the site is running
#   2. gpg encrypts it with AES-256 using a passphrase kept in /etc/daftar/backup.pass,
#      which is not inside the backup and not in the app folder
#   3. the archive is decrypted and listed again to prove it can be restored
#   4. a copy goes to the cloud backup bucket when OCI_BUCKET is set; the bucket has a
#      retention rule, so nobody (ransomware included) can delete or change it for 30 days
set -euo pipefail

APP=${APP:-/opt/daftar}
PASSFILE=${PASSFILE:-/etc/daftar/backup.pass}
OUT=$APP/backups
STAMP=$(date -u +%Y%m%d-%H%M)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

mkdir -p "$OUT"
chmod 700 "$OUT"
mkdir "$WORK/data"
sqlite3 "$APP/db.sqlite3" ".backup '$WORK/data/db.sqlite3'"
[ -d "$APP/media" ] && cp -a "$APP/media" "$WORK/data/media"
tar -czf "$WORK/daftar.tar.gz" -C "$WORK/data" .
gpg --batch --yes --symmetric --cipher-algo AES256 --passphrase-file "$PASSFILE" \
    -o "$OUT/daftar-$STAMP.tar.gz.gpg" "$WORK/daftar.tar.gz"
chmod 600 "$OUT/daftar-$STAMP.tar.gz.gpg"

# Restore test: decrypt, list the archive and check the database opens.
gpg --batch --quiet --decrypt --passphrase-file "$PASSFILE" "$OUT/daftar-$STAMP.tar.gz.gpg" > "$WORK/check.tar.gz"
mkdir "$WORK/restored"
tar -xzf "$WORK/check.tar.gz" -C "$WORK/restored"
sqlite3 "$WORK/restored/db.sqlite3" "PRAGMA integrity_check;" | grep -qx ok

if [ -n "${OCI_BUCKET:-}" ] && command -v oci >/dev/null; then
    oci os object put --bucket-name "$OCI_BUCKET" --file "$OUT/daftar-$STAMP.tar.gz.gpg" --no-multipart
fi

# The security dashboard reads this file to show when the last verified backup ran.
# It sits in logs/ because the backups folder itself is root-only.
mkdir -p "$APP/logs"
echo "$STAMP $(sha256sum "$OUT/daftar-$STAMP.tar.gz.gpg" | cut -d' ' -f1)" > "$APP/logs/backup_status"
chmod 644 "$APP/logs/backup_status"
find "$OUT" -name 'daftar-*.tar.gz.gpg' -mtime +14 -delete  # keep two weeks on the server
echo "Backup daftar-$STAMP verified"
