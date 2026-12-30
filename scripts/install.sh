#!/usr/bin/env bash
# NEXUS installer for Ubuntu (26.04 LTS). Installs NEXUS in place (this directory) as a systemd service.
#
#   sudo scripts/install.sh [options]
#     --user NAME        service account (default: nexus; created as a system user if missing)
#     --admin NAME       username of the first administrator if none exists (default: admin)
#     --yes              do not ask for confirmation (packages are still only the listed Ubuntu packages)
#     --no-start         install and enable the service but do not start it
#     --skip-deps        do not check/install system packages
#     --force-os         continue on a Ubuntu release other than 26.04
#     --dry-run          show every change without making it (no root needed)
#
# What it does NOT do (needs a separate, explicit administrator decision): install VPN software, change the
# firewall (UFW/nftables), enable IP forwarding, change routes, open ports on the router.
set -euo pipefail
umask 022

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SVC_USER="nexus"; ADMIN="admin"; YES=0; NO_START=0; SKIP_DEPS=0; FORCE_OS=0; DRY=0
UNIT=/etc/systemd/system/nexus.service
while [[ $# -gt 0 ]]; do
  case "$1" in
    --user) SVC_USER="${2:?}"; shift 2 ;;
    --admin) ADMIN="${2:?}"; shift 2 ;;
    --yes|-y) YES=1; shift ;;
    --no-start) NO_START=1; shift ;;
    --skip-deps) SKIP_DEPS=1; shift ;;
    --force-os) FORCE_OS=1; shift ;;
    --dry-run) DRY=1; shift ;;
    -h|--help) sed -n '2,15p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
[[ "$SVC_USER" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || { echo "invalid --user name" >&2; exit 2; }
[[ "$ADMIN" =~ ^[A-Za-z0-9_.-]{3,64}$ ]] || { echo "invalid --admin name" >&2; exit 2; }

step=0
section() { step=$((step + 1)); printf '\n[%d] %s\n' "$step" "$*"; }
info() { printf '    %s\n' "$*"; }
warn() { printf '    WARNING: %s\n' "$*"; }
die() { printf '\nERROR: %s\n' "$*" >&2; exit 1; }
run() {            # every change goes through here
  if [[ $DRY -eq 1 ]]; then printf '    would run: %s\n' "$*"; else "$@"; fi
}
confirm() {
  [[ $YES -eq 1 || $DRY -eq 1 ]] && return 0
  local ans; read -r -p "    $1 [y/N] " ans; [[ "$ans" =~ ^[Yy]$ ]]
}
as_user() {        # run a command as the service account (root -> runuser)
  local u=$1; shift
  if [[ $(id -un) == "$u" ]]; then "$@"; else runuser -u "$u" -- "$@"; fi
}

[[ $DRY -eq 1 || $EUID -eq 0 ]] || die "run as root: sudo $0 (or --dry-run to preview)"
CODE_OWNER=$(stat -c %U "$DIR")
echo "NEXUS installer — install directory: $DIR (code owner: $CODE_OWNER, service user: $SVC_USER)"
[[ $DRY -eq 1 ]] && echo "DRY RUN: nothing is changed."

# ------------------------------------------------------------------ 1. OS
section "Ubuntu version"
. /etc/os-release
info "${PRETTY_NAME:-unknown}"
if [[ "${ID:-}" != ubuntu || "${VERSION_ID:-}" != "26.04" ]]; then
  [[ $FORCE_OS -eq 1 ]] || die "NEXUS is built and tested for Ubuntu 26.04 LTS; use --force-os to continue anyway"
  warn "not Ubuntu 26.04 — continuing because of --force-os"
fi
case "$DIR" in /home/*|/root/*) die "install directory is under /home or /root; the service sandbox (ProtectHome) hides it. Move NEXUS to /opt." ;; esac

# ------------------------------------------------------------------ 2/3/4. Python & packages
section "Python and system packages"
if [[ $SKIP_DEPS -eq 0 ]]; then
  if ! "$DIR/scripts/install_dependencies.sh"; then
    if [[ $DRY -eq 1 ]]; then info "would install the missing required packages (install_dependencies.sh --install)"
    elif confirm "Install the missing packages listed above from the Ubuntu archive?"; then
      "$DIR/scripts/install_dependencies.sh" --install --yes
    else die "required packages missing"; fi
  fi
else info "skipped (--skip-deps)"; fi
command -v python3 >/dev/null || die "python3 not found"
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)' || die "Python >= 3.12 required"
command -v systemctl >/dev/null || die "systemd is required"

# ------------------------------------------------------------------ service account
section "Service account '$SVC_USER'"
if id "$SVC_USER" >/dev/null 2>&1; then
  info "exists (uid $(id -u "$SVC_USER"))"
else
  info "will be created: system account, no login shell, no home directory"
  confirm "Create system user '$SVC_USER'?" || die "aborted"
  run useradd --system --user-group --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin "$SVC_USER"
fi
SVC_GROUP=$( (id -gn "$SVC_USER" 2>/dev/null) || echo "$SVC_USER")
if [[ $DRY -eq 0 ]]; then
  as_user "$SVC_USER" test -r "$DIR/app.py" -a -x "$DIR" || die "$SVC_USER cannot read $DIR (check directory permissions)"
  if as_user "$SVC_USER" test -w "$DIR/app.py"; then warn "$SVC_USER can modify the NEXUS code; it should be read-only for the service"; fi
fi

# ------------------------------------------------------------------ 5/6. virtualenv
section "Python virtual environment"
if [[ -x "$DIR/.venv/bin/python" ]] && "$DIR/.venv/bin/python" -c 'import sys' 2>/dev/null; then
  info "existing .venv ($("$DIR/.venv/bin/python" -c 'import platform; print(platform.python_version())'))"
else
  run as_user "$CODE_OWNER" python3 -m venv "$DIR/.venv"
fi
info "installing Python packages from requirements.txt (as $CODE_OWNER, not root)"
run as_user "$CODE_OWNER" "$DIR/.venv/bin/pip" install --quiet --disable-pip-version-check -r "$DIR/requirements.txt"
if [[ ! -f "$DIR/models/yolox_tiny.onnx" ]]; then
  info "downloading the person detection model (YOLOX-tiny, Apache-2.0, ~20 MB, checksum verified)"
  run as_user "$CODE_OWNER" bash -c "cd '$DIR' && .venv/bin/python -m cameras.person_detector --download" \
    || warn "model download failed: person detection stays unavailable until 'python -m cameras.person_detector --download' succeeds"
fi

# ------------------------------------------------------------------ data, logs, port
section "Configuration, data and log directories"
[[ -f "$DIR/config/nexus.yaml" ]] || die "config/nexus.yaml missing"
if [[ $DRY -eq 1 && ! -x "$DIR/.venv/bin/python" ]]; then      # first install: nothing can read the configuration yet
  DATA_DIR="$DIR/data"; LOG_DIR="$DIR/logs"; HOST=127.0.0.1; PORT=8000
  info "showing the default values; config/nexus.yaml is read once .venv exists"
else
  read -r DATA_DIR LOG_DIR HOST PORT < <(cd "$DIR" && "$DIR/.venv/bin/python" -c \
    'from config import load_settings; s = load_settings(); print(s.data_dir, s.log_dir, s.host, s.port)') \
    || die "config/nexus.yaml is invalid"
fi
info "data: $DATA_DIR  logs: $LOG_DIR  listen: $HOST:$PORT"
case "$DATA_DIR$LOG_DIR" in *" "*) die "paths with spaces are not supported" ;; esac
for d in "$DATA_DIR" "$LOG_DIR"; do
  if [[ -d "$d" ]]; then
    owner=$(stat -c %U "$d")
    if [[ "$owner" != "$SVC_USER" ]]; then
      info "$d belongs to $owner; it must belong to $SVC_USER"
      if [[ "$d" == "$DATA_DIR" && -f "$DATA_DIR/nexus.db" ]]; then
        backup="/var/backups/nexus-data-$(date +%Y%m%d-%H%M%S).tar.gz"
        info "existing data is backed up first: $backup (0600)"
        confirm "Back up and hand over $d to $SVC_USER?" || die "aborted"
        run tar -C "$DATA_DIR" --exclude=./run -czf "$backup" .
        run chmod 600 "$backup"
      else
        confirm "Hand over $d to $SVC_USER?" || die "aborted"
      fi
      run chown -R "$SVC_USER:$SVC_GROUP" "$d"
    fi
  else
    run install -d -o "$SVC_USER" -g "$SVC_GROUP" -m 700 "$d"
  fi
  run chmod 700 "$d"
done
if ss -Hltn "sport = :$PORT" 2>/dev/null | grep -q . && ! systemctl is-active --quiet nexus.service; then
  msg="port $PORT is already in use by another process (a NEXUS started by hand?). Stop it, then re-run."
  if [[ $DRY -eq 1 ]]; then warn "$msg"; else die "$msg"; fi
fi

# ------------------------------------------------------------------ 7. database & secrets
section "Database and encryption key"
if [[ $DRY -eq 1 ]]; then
  info "would run as $SVC_USER: database.manage migrate, database.manage init-secrets, database.manage check"
else
  (cd "$DIR" && as_user "$SVC_USER" "$DIR/.venv/bin/python" -m database.manage migrate)
  (cd "$DIR" && as_user "$SVC_USER" "$DIR/.venv/bin/python" -m database.manage init-secrets)
  (cd "$DIR" && as_user "$SVC_USER" "$DIR/.venv/bin/python" -m database.manage check)
fi

# ------------------------------------------------------------------ 9. first administrator
section "Administrator account"
if [[ $DRY -eq 1 ]]; then
  info "would create '$ADMIN' interactively if no administrator exists"
else
  users=$(cd "$DIR" && as_user "$SVC_USER" "$DIR/.venv/bin/python" -m security.manage list-users)
  if grep -Eq '^\S+\s+admin(\s|$)' <<<"$users"; then
    info "an administrator already exists — not creating another"
  elif [[ -t 0 ]]; then
    info "create the first administrator '$ADMIN' (password is typed, never shown or logged; min. 12 characters)"
    (cd "$DIR" && as_user "$SVC_USER" "$DIR/.venv/bin/python" -m security.manage create-admin --username "$ADMIN")
  else
    warn "no administrator and no terminal: create one later with"
    info "sudo -u $SVC_USER $DIR/.venv/bin/python -m security.manage create-admin   (run in $DIR)"
  fi
fi

# ------------------------------------------------------------------ 10/11. systemd
section "systemd service (logging: journalctl -u nexus and $LOG_DIR/nexus.log)"
tmp=$(mktemp); trap 'rm -f "$tmp"' EXIT
sed -e "s|@INSTALL_DIR@|$DIR|g" -e "s|@USER@|$SVC_USER|g" -e "s|@GROUP@|$SVC_GROUP|g" \
    -e "s|@DATA_DIR@|$DATA_DIR|g" -e "s|@LOG_DIR@|$LOG_DIR|g" "$DIR/scripts/systemd/nexus.service.in" > "$tmp"
if command -v systemd-analyze >/dev/null; then
  vdir=$(mktemp -d); cp "$tmp" "$vdir/nexus.service"
  if out=$(systemd-analyze verify "$vdir/nexus.service" 2>&1) && [[ -z "$out" ]]; then info "systemd-analyze verify: OK"
  else printf '%s\n' "$out" | sed 's/^/    verify: /'; fi
  rm -rf "$vdir"
fi
if [[ -f "$UNIT" ]] && cmp -s "$tmp" "$UNIT"; then
  info "$UNIT is up to date"
else
  [[ -f "$UNIT" ]] && { info "changes to $UNIT:"; diff -u "$UNIT" "$tmp" | sed 's/^/    /' || true; }
  confirm "Install $UNIT and enable it at boot?" || die "aborted"
  run install -m 644 "$tmp" "$UNIT"
fi
run systemctl daemon-reload
run systemctl enable nexus.service
if [[ $NO_START -eq 0 ]]; then
  if systemctl is-active --quiet nexus.service; then run systemctl restart nexus.service
  else run systemctl start nexus.service; fi
fi

# ------------------------------------------------------------------ 11b. one-click updates (root worker)
# The dashboard's update button only creates a trigger file in UPDATE_DIR; systemd (as root) runs the worker.
# The worker is copied to /usr/local/libexec, so the service account can never change what runs as root.
section "One-click updates (dashboard button, root worker started by systemd)"
UPDATE_DIR=/var/lib/nexus-update
WORKER=/usr/local/libexec/nexus-update.sh
if [[ $DRY -eq 0 ]] && as_user "$SVC_USER" test -w "$DIR/scripts/update/nexus-update.sh" 2>/dev/null; then
  warn "$SVC_USER can modify the NEXUS folder. The root worker is copied to $WORKER (safe), but install.sh itself runs from this folder as root: make the folder read-only for $SVC_USER"
fi
if [[ -d "$UPDATE_DIR" ]]; then
  run chown root:"$SVC_GROUP" "$UPDATE_DIR"; run chmod 0770 "$UPDATE_DIR"
else
  run install -d -o root -g "$SVC_GROUP" -m 0770 "$UPDATE_DIR"
fi
run install -m 0755 -o root -g root "$DIR/scripts/update/nexus-update.sh" "$WORKER.new"
run mv -f "$WORKER.new" "$WORKER"
info "worker: $WORKER"
for unit_name in nexus-updater.service nexus-updater.path; do
  utmp=$(mktemp)
  sed -e "s|@INSTALL_DIR@|$DIR|g" -e "s|@USER@|$SVC_USER|g" -e "s|@UPDATE_DIR@|$UPDATE_DIR|g" \
      "$DIR/scripts/systemd/$unit_name.in" > "$utmp"
  ufile="/etc/systemd/system/$unit_name"
  if [[ -f "$ufile" ]] && cmp -s "$utmp" "$ufile"; then info "$ufile is up to date"
  else
    run install -m 644 "$utmp" "$ufile"
    if [[ $DRY -eq 1 ]]; then info "would install $ufile"; else info "installed $ufile"; fi
  fi
  rm -f "$utmp"
done
run systemctl daemon-reload
run systemctl enable nexus-updater.path
if [[ $NO_START -eq 0 ]]; then run systemctl start nexus-updater.path; fi

# ------------------------------------------------------------------ 12. health check
section "Health check"
if [[ $DRY -eq 1 || $NO_START -eq 1 ]]; then info "skipped (service not started)"
else
  "$DIR/scripts/health_check.sh" --wait 60 || { journalctl -u nexus -n 30 --no-pager; die "NEXUS did not become healthy"; }
fi

# ------------------------------------------------------------------ 13. addresses
section "Dashboard"
case "$HOST" in
  127.*|localhost|::1) info "http://$HOST:$PORT/  (this computer only)" ;;
  0.0.0.0|"") info "http://<IP of this server>:$PORT/  (all interfaces — keep UFW rules in mind)" ;;
  *) info "http://$HOST:$PORT/" ;;
esac
ts_sock="$DATA_DIR/tailscale-user/tailscaled.sock"
if [[ -S "$ts_sock" ]] && command -v tailscale >/dev/null; then
  url=$(tailscale --socket="$ts_sock" serve status 2>/dev/null | grep -Eo 'https://[^ ]+' | head -1 || true)
  [[ -n "$url" ]] && info "$url  (Tailscale, NEXUS instance)"
fi
info "remote access setup: docs/TAILSCALE.md and docs/REMOTE_ACCESS.md; status: scripts/check_tailscale.sh"
echo; echo "Done. Manage with: systemctl status|restart|stop nexus · journalctl -u nexus -f"
