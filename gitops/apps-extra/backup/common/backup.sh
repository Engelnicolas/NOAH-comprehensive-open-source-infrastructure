#!/bin/sh
# backup.sh PATH... : save the paths into the repository of $APP.
set -eu
. /scripts/repo.sh
open_repo init
# Removes only locks whose owner is dead; two runs never overlap (Forbid).
restic unlock
# Exit code 3 (a file could not be read) stops here: nothing is pruned after an
# incomplete snapshot.
restic backup --host "$APP" "$@"
restic forget --host "$APP" --group-by host \
  --keep-last 4 --keep-daily 7 --keep-weekly 4 --keep-monthly 6 --prune
restic check
restic snapshots --compact
