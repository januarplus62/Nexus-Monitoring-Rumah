#!/usr/bin/env bash
# NEXUS one-click update worker. Runs as ROOT, started only by nexus-updater.service (systemd .path unit),
# never by the dashboard directly. The dashboard only creates the trigger file; this script decides what to do.
#
# Installed by scripts/install.sh to /usr/local/libexec/nexus-update.sh (root-owned, not writable by the service
# account), so the code that runs as root never comes from a directory the NEXUS service user can modify.
#
#   NEXUS_DIR          installation folder (git clone of the NEXUS repository)
#   NEXUS_SVC_USER     service account that runs NEXUS (database backup runs as this user)
#   NEXUS_UPDATE_DIR   /var/lib/nexus-update: trigger (created by the dashboard) and status.json (written here)
#
# Steps and the percentage shown on the dashboard:
#   5 preflight · 10 database backup · 25 download new version · 45 install requirements & migrate
#   70 restart NEXUS · 90 health check · 100 done
# On failure after the new version was downloaded, the previous version is restored and started again.
set -euo pipefail
umask 022

NEXUS_DIR="${NEXUS_DIR:?NEXUS_DIR not set}"
NEXUS_SVC_USER="${NEXUS_SVC_USER:-nexus}"
NEXUS_UPDATE_DIR="${NEXUS_UPDATE_DIR:-/var/lib/nexus-update}"
TRIGGER="$NEXUS_UPDATE_DIR/trigger"
STATUS="$NEXUS_UPDATE_DIR/status.json"
LOG="/var/log/nexus-update.log"
PY=/usr/bin/python3                                # system interpreter: root never runs code from the NEXUS folder here

[[ $EUID -eq 0 ]] || { echo "must run as root" >&2; exit 1; }
[[ -d "$NEXUS_DIR/.git" ]] || { echo "$NEXUS_DIR is not a git clone; cannot update" >&2; exit 1; }

# one run at a time
exec 9>/run/nexus-update.lock
flock -n 9 || { echo "another update is running" >&2; exit 0; }

log() { printf '%s %s\n' "$(date -Is)" "$*" >> "$LOG"; }

# status.json is written atomically (temp file + rename): the dashboard never reads half a file, and a
# rename replaces a symlink instead of following it.
write_status() {  # state percent step message [previous_commit] [new_commit]
  "$PY" -I -c '
import json, os, sys, tempfile, time
d, state, pct, step, msg, prev, new = sys.argv[1:8]
path = os.path.join(d, "status.json")
data = {"state": state, "percent": int(pct), "step": step, "message": msg, "updated_at": time.time(),
        "previous_commit": prev or None, "new_commit": new or None}
fd, tmp = tempfile.mkstemp(dir=d, prefix=".status-")
with os.fdopen(fd, "w") as f:
    json.dump(data, f, ensure_ascii=False)
os.chmod(tmp, 0o640)
os.chown(tmp, 0, os.stat(d).st_gid)
os.replace(tmp, path)
' "$NEXUS_UPDATE_DIR" "$1" "$2" "$3" "$4" "${5:-}" "${6:-}"
  log "[$2%] $3: $4"
}

# the trigger is consumed first: one click = at most one run, and a leftover file cannot restart it forever
rm -f -- "$TRIGGER"

PREV=$(runuser -u "$(stat -c %U "$NEXUS_DIR")" -- git -c safe.directory="$NEXUS_DIR" -C "$NEXUS_DIR" rev-parse HEAD)
write_status running 5 preflight "Memeriksa pemasangan" "$PREV"

OWNER=$(stat -c %U "$NEXUS_DIR")
as_owner() { runuser -u "$OWNER" -- git -c safe.directory="$NEXUS_DIR" -C "$NEXUS_DIR" "$@"; }

fail() {  # message; restores the previous version when the new one was already downloaded
  local msg="$1"
  if [[ "${DOWNLOADED:-0}" == 1 && -n "$PREV" ]]; then
    write_status running 80 rollback "Pembaruan gagal, mengembalikan versi sebelumnya" "$PREV"
    as_owner reset --hard "$PREV" >>"$LOG" 2>&1 || true
    if install_requirements --skip-deps >>"$LOG" 2>&1; then
      systemctl restart nexus.service >>"$LOG" 2>&1 || true
      write_status failed 100 rollback "$msg. Versi sebelumnya sudah dikembalikan." "$PREV"
    else
      write_status failed 100 rollback "$msg. Versi sebelumnya tidak bisa dipasang ulang: lihat $LOG" "$PREV"
    fi
  else
    write_status failed 100 preflight "$msg" "$PREV"
  fi
  exit 1
}

install_requirements() {  # installs requirements, migrates the database and refreshes the service unit
  bash "$NEXUS_DIR/scripts/install.sh" --yes --no-start "$@"
}

# ---------------------------------------------------------------- 1. preflight
[[ -z "$(as_owner status --porcelain)" ]] || fail "Ada perubahan lokal di folder NEXUS; pembaruan dibatalkan agar tidak menimpa"
[[ -x "$NEXUS_DIR/.venv/bin/python" ]] || fail "Lingkungan Python (.venv) belum ada; jalankan pemasangan ulang"
bash "$NEXUS_DIR/scripts/install_dependencies.sh" >>"$LOG" 2>&1 \
  || fail "Paket sistem yang dibutuhkan belum lengkap; pasang dengan scripts/install_dependencies.sh --install"

# ---------------------------------------------------------------- 2. database backup (verified)
write_status running 10 backup "Membuat cadangan database"
runuser -u "$NEXUS_SVC_USER" -- bash -c "cd '$NEXUS_DIR' && .venv/bin/python -m database.manage backup" >>"$LOG" 2>&1 \
  || fail "Cadangan database gagal; pembaruan dibatalkan"

# ---------------------------------------------------------------- 3. download
write_status running 25 download "Mengunduh versi terbaru"
as_owner pull --ff-only >>"$LOG" 2>&1 || fail "Gagal mengunduh versi terbaru dari GitHub (periksa internet atau riwayat repositori)"
DOWNLOADED=1
NEW=$(as_owner rev-parse HEAD)
if [[ "$NEW" == "$PREV" ]]; then
  write_status done 100 done "Sudah versi terbaru" "$PREV" "$NEW"
  exit 0
fi

# ---------------------------------------------------------------- 4. install
write_status running 45 install "Memasang dependensi dan memperbarui database"
install_requirements --skip-deps >>"$LOG" 2>&1 || fail "Pemasangan dependensi gagal; lihat $LOG"

# ---------------------------------------------------------------- 5. restart
write_status running 70 restart "Menjalankan ulang NEXUS"
systemctl restart nexus.service >>"$LOG" 2>&1 || fail "NEXUS gagal dijalankan ulang"

# ---------------------------------------------------------------- 6. verify
write_status running 90 verify "Memeriksa NEXUS setelah pembaruan"
if ! "$NEXUS_DIR/scripts/health_check.sh" --wait 60 >>"$LOG" 2>&1; then
  fail "NEXUS tidak sehat setelah pembaruan"
fi

write_status done 100 done "Pembaruan selesai" "$PREV" "$NEW"
log "updated $PREV -> $NEW"
