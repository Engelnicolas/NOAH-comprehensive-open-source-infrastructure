#!/bin/sh
# Copies the live RocksDB of Stalwart from /source to /backup/stalwart.
#
# Stalwart locks its store, so nothing can export it while mail is served. But
# RocksDB data files never change once written, and the log (*.log) only grows:
# if the list of files and the MANIFEST are the same before and after the copy,
# the copy is the store as it was at one instant. Otherwise, start again.
set -eu
state() {
  cat /source/CURRENT
  stat -c '%s %n' /source/MANIFEST-*
  ls /source | grep -E '\.(sst|blob|log)$'
}
for attempt in 1 2 3 4 5 6 7 8 9 10; do
  rm -rf /backup/stalwart
  mkdir -p /backup/stalwart
  before=$(state)
  if cp -p /source/* /backup/stalwart/ && [ "$before" = "$(state)" ]; then
    rm -f /backup/stalwart/LOG /backup/stalwart/LOG.old.*
    echo "consistent copy on attempt $attempt"
    exit 0
  fi
  echo "the store changed during attempt $attempt" >&2
  sleep 5
done
exit 1
