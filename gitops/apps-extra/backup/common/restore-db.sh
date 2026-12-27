#!/bin/sh
# Loads the dump into a NEW database, then swaps the names: a dump that fails to
# load leaves the current database untouched. The replaced one is kept as
# <name>_before_restore until the next restore.
set -eu
sql() { psql --dbname=postgres --set=ON_ERROR_STOP=1 --quiet --command="$1"; }
new="$DB_NAME"_restore
old="$DB_NAME"_before_restore
sql "DROP DATABASE IF EXISTS $new WITH (FORCE)"
sql "CREATE DATABASE $new OWNER $DB_OWNER TEMPLATE template0"
pg_restore --exit-on-error --dbname="$new" /backup/db/db.dump
sql "DROP DATABASE IF EXISTS $old WITH (FORCE)"
sql "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '$DB_NAME'" >/dev/null
psql --dbname=postgres --set=ON_ERROR_STOP=1 --quiet --single-transaction \
  --command="ALTER DATABASE $DB_NAME RENAME TO $old" \
  --command="ALTER DATABASE $new RENAME TO $DB_NAME"
echo "database $DB_NAME restored, previous one kept as $old"
