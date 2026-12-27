#!/bin/sh
# Uncompressed on purpose: restic deduplicates and compresses.
set -eu
mkdir -p /backup/db
pg_dump --format=custom --compress=0 --file=/backup/db/db.dump
# An unreadable archive must fail here, not on the day of the restore.
pg_restore --list /backup/db/db.dump >/dev/null
ls -l /backup/db/db.dump
