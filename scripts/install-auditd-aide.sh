#!/usr/bin/env bash
# auditd + AIDE for NEXUS Keamanan Server (intrusion detection). Nothing is changed without --apply and a typed "YA".
#
#   scripts/install-auditd-aide.sh --plan         show exactly what would change (default; no root needed)
#   sudo scripts/install-auditd-aide.sh --apply   backup, ask for confirmation, install and configure
#   sudo scripts/install-auditd-aide.sh --status  show what is installed / last AIDE result
#   sudo scripts/install-auditd-aide.sh --uninstall [--purge-packages]   undo (rollback)
#
# Never touched: sshd, UFW, Fail2ban, nftables, network, users. The audit rules only WATCH (no "-e 2" immutable mode,
# so they can always be removed again). Packages are installed with --no-install-recommends (no mail server).
set -euo pipefail
umask 022
MODE=plan; YES=0; PURGE=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --plan) MODE=plan ;; --apply) MODE=apply ;; --status) MODE=status ;; --uninstall|--rollback) MODE=uninstall ;;
    --yes) YES=1 ;; --purge-packages) PURGE=1 ;;
    -h|--help) sed -n '2,11p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done

RULES=/etc/audit/rules.d/90-nexus.rules
CHECK=/usr/local/sbin/nexus-aide-check
UNIT=/etc/systemd/system/nexus-aide-check.service
TIMER=/etc/systemd/system/nexus-aide-check.timer
REPORT_DIR=/var/log/nexus-aide
STATE_DIR=/var/lib/nexus-auditd-aide
BACKUP_ROOT=/var/backups/nexus-auditd-aide
PKGS=(auditd aide aide-common)

home_keys() {   # authorized_keys of every home that has one (watched for changes)
  local f
  for f in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; do [[ -e "$f" ]] && echo "$f"; done
  return 0
}

watch() {   # watch rule only when the target (a directory) or its parent directory (a file) exists
  local path=$1 perm=$2 key=$3
  if [[ "$path" == */ ]]; then [[ -d "$path" ]] || return 0; else [[ -d "$(dirname "$path")" ]] || return 0; fi
  echo "-w $path -p $perm -k $key"
}

render_rules() {
  echo "## NEXUS Keamanan Server — audit rules (watch only). Installed by scripts/install-auditd-aide.sh; remove with --uninstall."
  echo "## Keys are read by NEXUS (ausearch -k <key>): nexus-ssh nexus-identity nexus-sudo nexus-firewall nexus-cron"
  echo "## nexus-sensitive nexus-systemd nexus-modules"
  watch /etc/ssh/sshd_config wa nexus-ssh
  watch /etc/ssh/sshd_config.d/ wa nexus-ssh
  local f
  for f in /etc/passwd /etc/group /etc/shadow /etc/gshadow; do watch "$f" wa nexus-identity; done
  watch /etc/sudoers wa nexus-sudo
  watch /etc/sudoers.d/ wa nexus-sudo
  watch /usr/bin/sudo x nexus-sudo
  watch /etc/ufw/ wa nexus-firewall
  watch /etc/fail2ban/ wa nexus-firewall
  watch /etc/nftables.conf wa nexus-firewall
  watch /etc/crontab wa nexus-cron
  watch /etc/cron.d/ wa nexus-cron
  watch /var/spool/cron/ wa nexus-cron
  watch /etc/systemd/system/ wa nexus-systemd
  watch /etc/hosts wa nexus-sensitive
  watch /etc/ld.so.preload wa nexus-sensitive
  watch /etc/pam.d/ wa nexus-sensitive
  echo "-a always,exit -F arch=b64 -S init_module,finit_module,delete_module -k nexus-modules"
  while read -r f; do [[ -n "$f" ]] && watch "$f" wa nexus-ssh; done < <(home_keys)
  return 0
}

render_check() {
  cat <<'EOF'
#!/bin/sh
# NEXUS AIDE check (installed by scripts/install-auditd-aide.sh). First run builds the database; later runs compare.
# The report goes to /var/log/nexus-aide/latest.log (root 0600), which the nexus-sec helper summarises for NEXUS.
set -u
CONF=/etc/aide/aide.conf
OUT=/var/log/nexus-aide/latest.log
DB=$(sed -n 's/^database_in=file://p' "$CONF" 2>/dev/null | head -n1)
[ -n "$DB" ] || DB=/var/lib/aide/aide.db
NEW=$(sed -n 's/^database_out=file://p' "$CONF" 2>/dev/null | head -n1)
[ -n "$NEW" ] || NEW=/var/lib/aide/aide.db.new
umask 077
mkdir -p /var/log/nexus-aide
if [ ! -s "$DB" ]; then
  aide --config "$CONF" --init > "$OUT.tmp" 2>&1 && mv -f "$NEW" "$DB"
  echo "NEXUS: AIDE database initialised $(date -Is); the next run compares against it." >> "$OUT.tmp"
else
  aide --config "$CONF" --check > "$OUT.tmp" 2>&1
  rc=$?
  # aide exit codes 1-7 = differences found (not an error); >= 14 = real error
  [ "$rc" -ge 14 ] && echo "NEXUS: aide --check failed with exit code $rc" >> "$OUT.tmp"
fi
mv -f "$OUT.tmp" "$OUT"
exit 0
EOF
}

render_unit() {
  cat <<'EOF'
[Unit]
Description=NEXUS AIDE file integrity check (read-only scan; writes /var/log/nexus-aide/latest.log)
After=local-fs.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/nexus-aide-check
Nice=19
IOSchedulingClass=idle
CPUQuota=50%
ProtectHome=read-only
PrivateTmp=yes
NoNewPrivileges=yes
EOF
}

render_timer() {
  cat <<'EOF'
[Unit]
Description=Daily NEXUS AIDE check

[Timer]
OnCalendar=*-*-* 04:15:00
RandomizedDelaySec=15m
Persistent=true

[Install]
WantedBy=timers.target
EOF
}

plan() {
  echo "== Rencana auditd + AIDE untuk NEXUS (belum ada yang diubah) =="
  echo
  echo "Paket (apt-get install --no-install-recommends):"
  local p
  for p in "${PKGS[@]}"; do
    if dpkg-query -W -f='${Status}' "$p" 2>/dev/null | grep -q "install ok installed"; then echo "  - $p (sudah terpasang)"; else echo "  - $p (BARU)"; fi
  done
  echo
  echo "File baru:"
  echo "  $RULES   (aturan audit, hanya mengamati; tanpa mode immutable)"
  echo "  $CHECK   (skrip pemeriksaan AIDE)"
  echo "  $UNIT + nexus-aide-check.timer   (cek harian 04:15, nice 19, IO idle)"
  echo "  $REPORT_DIR/latest.log   (laporan AIDE, root 0600)"
  echo
  echo "Perubahan lain:"
  echo "  - auditd.service di-enable dan dijalankan; aturan dimuat dengan augenrules --load"
  echo "  - dailyaidecheck.timer bawaan paket (bila ada) dimatikan agar disk tidak dipindai dua kali; dipulihkan saat --uninstall"
  echo "  - database AIDE pertama dibuat di latar belakang (beberapa menit, CPU/IO rendah)"
  echo
  echo "Backup sebelum mengubah: $BACKUP_ROOT/<waktu>/ (isi /etc/audit dan /etc/aide yang ada, daftar paket)"
  echo "Tidak disentuh: sshd, UFW, Fail2ban, nftables, jaringan, user. Koneksi SSH yang aktif tidak terpengaruh."
  echo "Rollback: sudo $0 --uninstall   (tambahkan --purge-packages untuk menghapus paket yang dipasang skrip ini)"
  echo
  echo "Aturan audit yang akan dipasang:"
  render_rules | sed 's/^/  | /'
}

need_root() { [[ $EUID -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }; }

apply() {
  need_root
  plan
  echo
  if [[ $YES -ne 1 ]]; then
    read -r -p "Lanjutkan dan terapkan rencana di atas? Ketik YA: " ans
    [[ "$ans" == "YA" ]] || { echo "Dibatalkan. Tidak ada yang diubah."; exit 1; }
  fi
  local ts backup p
  ts=$(date +%Y%m%d-%H%M%S); backup="$BACKUP_ROOT/$ts"
  echo "[1] backup -> $backup"
  install -d -m 0700 "$backup" "$STATE_DIR"
  [[ -d /etc/audit ]] && cp -a /etc/audit "$backup/audit"
  [[ -d /etc/aide ]] && cp -a /etc/aide "$backup/aide"
  : > "$STATE_DIR/installed-packages"
  for p in "${PKGS[@]}"; do
    dpkg-query -W -f='${Status}' "$p" 2>/dev/null | grep -q "install ok installed" || echo "$p" >> "$STATE_DIR/installed-packages"
  done
  echo "$backup" > "$STATE_DIR/last-backup"

  echo "[2] paket"
  DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${PKGS[@]}"

  echo "[3] aturan audit -> $RULES"
  local tmp; tmp=$(mktemp); render_rules > "$tmp"
  install -o root -g root -m 0640 "$tmp" "$RULES"; rm -f "$tmp"
  systemctl enable --now auditd.service
  augenrules --load
  echo "    $(auditctl -l | grep -c 'nexus-' || true) aturan NEXUS aktif"

  echo "[4] AIDE"
  tmp=$(mktemp); render_check > "$tmp"; install -o root -g root -m 0755 "$tmp" "$CHECK"; rm -f "$tmp"
  tmp=$(mktemp); render_unit > "$tmp"; install -o root -g root -m 0644 "$tmp" "$UNIT"; rm -f "$tmp"
  tmp=$(mktemp); render_timer > "$tmp"; install -o root -g root -m 0644 "$tmp" "$TIMER"; rm -f "$tmp"
  install -d -o root -g root -m 0700 "$REPORT_DIR"
  if systemctl is-enabled dailyaidecheck.timer >/dev/null 2>&1; then
    systemctl disable --now dailyaidecheck.timer && echo dailyaidecheck.timer > "$STATE_DIR/disabled-units"
  fi
  systemctl daemon-reload
  systemctl enable --now nexus-aide-check.timer
  systemctl start --no-block nexus-aide-check.service
  echo
  echo "OK. auditd aktif; database AIDE sedang dibuat di latar belakang (lihat: systemctl status nexus-aide-check)."
  echo "NEXUS menampilkan hasilnya di Keamanan Server → Integritas (butuh helper nexus-sec)."
  echo "Rollback: sudo $0 --uninstall"
}

status() {
  echo "auditd:  $(systemctl is-active auditd 2>/dev/null || true)  aturan NEXUS: $(auditctl -l 2>/dev/null | grep -c 'nexus-' || true)"
  echo "AIDE:    timer $(systemctl is-active nexus-aide-check.timer 2>/dev/null || true); laporan: $(stat -c '%y' "$REPORT_DIR/latest.log" 2>/dev/null || echo belum ada)"
  [[ -r "$REPORT_DIR/latest.log" ]] && grep -E 'AIDE found|entries:|NEXUS:' "$REPORT_DIR/latest.log" | head -8
  return 0
}

uninstall() {
  need_root
  echo "Rollback auditd/AIDE NEXUS"
  systemctl disable --now nexus-aide-check.timer 2>/dev/null || true
  systemctl stop nexus-aide-check.service 2>/dev/null || true
  rm -f "$TIMER" "$UNIT" "$CHECK"
  if [[ -f "$RULES" ]]; then rm -f "$RULES"; command -v augenrules >/dev/null && augenrules --load || true; fi
  if [[ -f "$STATE_DIR/disabled-units" ]]; then
    while read -r u; do [[ -n "$u" ]] && systemctl enable --now "$u" || true; done < "$STATE_DIR/disabled-units"
  fi
  systemctl daemon-reload
  if [[ $PURGE -eq 1 && -s "$STATE_DIR/installed-packages" ]]; then
    mapfile -t pk < "$STATE_DIR/installed-packages"
    echo "menghapus paket yang dipasang skrip ini: ${pk[*]}"
    DEBIAN_FRONTEND=noninteractive apt-get purge -y "${pk[@]}"
  fi
  echo "Selesai. Laporan lama tetap di $REPORT_DIR, backup di $(cat "$STATE_DIR/last-backup" 2>/dev/null || echo "$BACKUP_ROOT")."
}

case "$MODE" in
  plan) plan ;; apply) apply ;; status) status ;; uninstall) uninstall ;;
esac
