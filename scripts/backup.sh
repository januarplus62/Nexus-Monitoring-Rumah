#!/usr/bin/env bash
# NEXUS backup: verified online database backup (SQLite backup API) and, optionally, the master key.
#   scripts/backup.sh [--dest DIR] [--keep N] [--with-key]
# Run as the NEXUS service user (or root: it switches to the owner of the data directory).
# Without the master key (data/secrets/master.key) stored camera passwords and tokens cannot be decrypted:
# keep a copy of it OFFLINE and separate from the database backups. --with-key copies it next to the backup (0600).
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEST=""; KEEP=""; WITH_KEY=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --dest) DEST="${2:?}"; shift 2 ;;
    --keep) KEEP="${2:?}"; shift 2 ;;
    --with-key) WITH_KEY=1; shift ;;
    -h|--help) sed -n '2,6p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

DATA_DIR=$(cd "$DIR" && "$DIR/.venv/bin/python" -c 'from config import load_settings; print(load_settings().data_dir)')
OWNER=$(stat -c %U "$DATA_DIR")
run_as_owner() {
  if [[ $(id -un) == "$OWNER" ]]; then "$@"
  elif [[ $EUID -eq 0 ]]; then runuser -u "$OWNER" -- "$@"
  else echo "run as $OWNER or root (the data directory belongs to $OWNER)" >&2; exit 1; fi
}

args=(backup)
[[ -n "$DEST" ]] && args+=(--dest "$DEST")
[[ -n "$KEEP" ]] && args+=(--keep "$KEEP")
file=$(cd "$DIR" && run_as_owner "$DIR/.venv/bin/python" -m database.manage "${args[@]}")
echo "database backup: $file"
if [[ $WITH_KEY -eq 1 ]]; then
  key="$DATA_DIR/secrets/master.key"
  run_as_owner install -m 600 "$key" "${file%.db}.master.key"
  echo "master key copy: ${file%.db}.master.key (move it OFFLINE; anyone with key + database can decrypt secrets)"
fi
