#!/bin/sh
# restore.sh PATH... : put the paths back from snapshot $SNAPSHOT of $APP.
# Files absent from the snapshot are deleted, except under */html: only
# Nextcloud's version.php is saved there, the rest comes from the image.
set -eu
. /scripts/repo.sh
open_repo existing
for path in "$@"; do
  delete=--delete
  case "$path" in */html) delete= ;; esac
  # shellcheck disable=SC2086
  restic restore "$SNAPSHOT:$path" --host "$APP" --target "$path" $delete
done
