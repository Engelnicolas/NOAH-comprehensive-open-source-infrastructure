# Sourced by backup.sh and restore.sh. Picks the first Garage node that answers.
# Exit codes of `restic cat config`: 0 repository found, 10 no repository.
# $1 = init: create the repository when it does not exist yet.
open_repo() {
  for node in $S3_NODES; do
    # restic retries a dead node for minutes; this gives up after 5 seconds.
    if ! nc -z -w 5 "$node" 443; then
      echo "node $node: port 443 does not answer" >&2
      continue
    fi
    RESTIC_REPOSITORY="s3:https://$node/backups/$APP"
    export RESTIC_REPOSITORY
    rc=0
    timeout 60 restic cat config >/dev/null || rc=$?
    if [ "$rc" = 10 ] && [ "$1" = init ]; then
      echo "creating the repository of $APP on $node"
      restic init && return 0
    fi
    [ "$rc" = 0 ] && return 0
    echo "node $node: no usable repository (restic exit code $rc)" >&2
  done
  return 1
}
