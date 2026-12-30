#!/usr/bin/env bash
# NEXUS: pemasangan otomatis siap pakai untuk Ubuntu 26.04 LTS (satu perintah).
#
#   sudo bash setup.sh [opsi]
#     --admin NAMA    username administrator pertama (bawaan: admin)
#     --target DIR    folder pemasangan (bawaan: /opt/nexus-network/nexus)
#     --yes           tanpa pertanyaan konfirmasi (password admin tetap diketik sendiri)
#     --force-os      lanjutkan di Ubuntu selain 26.04
#     --dry-run       hanya memeriksa dan menampilkan rencana; tidak mengubah apa pun, tanpa sudo
#
# Memeriksa server, menyalin NEXUS ke folder pemasangan, lalu menjalankan scripts/install.sh (paket Ubuntu, .venv,
# database, akun admin, service otomatis) dan memastikan dashboard menjawab. Aman dijalankan ulang.
# Tidak mengubah firewall, router, VPN, atau pemasangan NEXUS lain, dan tidak menghapus data.
set -euo pipefail
umask 022

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
TARGET=/opt/nexus-network/nexus; ADMIN=admin; YES=0; FORCE_OS=0; DRY=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --admin) ADMIN="${2:?--admin butuh nama}"; shift 2 ;;
    --target) TARGET="${2:?--target butuh folder}"; shift 2 ;;
    --yes|-y) YES=1; shift ;;
    --force-os) FORCE_OS=1; shift ;;
    --dry-run) DRY=1; shift ;;
    -h|--help) sed -n '2,13p' "$0"; exit 0 ;;
    *) echo "opsi tidak dikenal: $1" >&2; exit 2 ;;
  esac
done
[[ "$ADMIN" =~ ^[A-Za-z0-9_.-]{3,64}$ ]] || { echo "nama --admin tidak valid (3-64 huruf/angka/_.-)" >&2; exit 2; }
[[ "$TARGET" =~ ^/[A-Za-z0-9._/-]+$ && "$TARGET" != *..* ]] || { echo "--target harus path lengkap tanpa spasi" >&2; exit 2; }
TARGET=$(realpath -m "$TARGET")
case "$TARGET" in
  /home/*|/root/*|/tmp/*|/var/tmp/*) echo "--target tidak boleh di /home, /root, atau /tmp: service NEXUS tidak bisa membacanya" >&2; exit 2 ;;
  /*/*) ;;
  *) echo "--target terlalu dekat ke akar sistem; contoh: /opt/nexus-network/nexus" >&2; exit 2 ;;
esac

die() { printf '\nGAGAL: %s\n' "$*" >&2; exit 1; }
ok() { printf '  OK     %s\n' "$*"; }
note() { printf '  INFO   %s\n' "$*"; }
head1() { printf '\n== %s ==\n' "$*"; }

[[ $DRY -eq 1 || $EUID -eq 0 ]] || die "jalankan dengan sudo:  sudo bash setup.sh   (atau --dry-run untuk melihat rencananya dulu)"
[[ -f "$SRC/app.py" && -f "$SRC/scripts/install.sh" && -f "$SRC/requirements.txt" ]] \
  || die "file NEXUS tidak lengkap di $SRC; unduh ulang seluruh folder NEXUS, bukan setup.sh saja"

# ------------------------------------------------------------------ 1. server
head1 "1/4 Memeriksa server"
. /etc/os-release
if [[ "${ID:-}" == ubuntu && "${VERSION_ID:-}" == 26.04 ]]; then ok "${PRETTY_NAME}"
elif [[ $FORCE_OS -eq 1 ]]; then note "${PRETTY_NAME:-sistem tidak dikenal}: belum diuji, dilanjutkan karena --force-os"
else die "NEXUS diuji untuk Ubuntu 26.04 LTS, sistem ini ${PRETTY_NAME:-tidak dikenal}. Tetap lanjut: tambahkan --force-os"; fi
[[ -d /run/systemd/system ]] || die "systemd tidak berjalan (container?); NEXUS butuh systemd untuk menyala otomatis"
ok "systemd berjalan"
parent=$TARGET; while [[ ! -d "$parent" ]]; do parent=$(dirname "$parent"); done
free_mb=$(df -Pm "$parent" | awk 'NR==2 {print $4}')
(( free_mb >= 2048 )) || die "ruang disk di $parent hanya ${free_mb} MB; butuh minimal 2048 MB"
ok "ruang disk ${free_mb} MB"
ram_mb=$(awk '/^MemTotal/ {print int($2/1024)}' /proc/meminfo)
if (( ram_mb >= 1800 )); then ok "RAM ${ram_mb} MB"; else note "RAM ${ram_mb} MB, di bawah anjuran 2 GB: matikan deteksi orang bila berat"; fi
if timeout 8 bash -c 'exec 3<>/dev/tcp/pypi.org/443' 2>/dev/null; then ok "internet tersambung"
else die "tidak bisa menghubungi pypi.org; internet dibutuhkan untuk mengunduh paket saat pemasangan"; fi

unit=/etc/systemd/system/nexus.service
if [[ -f "$unit" ]]; then
  current=$(sed -n 's/^WorkingDirectory=//p' "$unit" | head -1)
  [[ -z "$current" || "$(realpath -m "$current")" == "$TARGET" ]] \
    || die "NEXUS sudah terpasang di $current. Tidak ada yang diubah. Untuk memperbaikinya: sudo bash $current/setup.sh --target $current"
fi
if [[ "$SRC" == "$TARGET" ]]; then MODE=inplace; ok "NEXUS sudah berada di $TARGET"
elif [[ -e "$TARGET" && -n "$(ls -A "$TARGET" 2>/dev/null || echo tidak-terbaca)" ]]; then
  die "$TARGET sudah berisi file; tidak ditimpa. Bila itu NEXUS, jalankan: sudo bash $TARGET/setup.sh"
else MODE=copy; ok "$TARGET kosong, siap dipakai"; fi

# ------------------------------------------------------------------ 2. plan
head1 "2/4 Rencana"
if [[ $MODE == copy ]]; then echo "  - menyalin NEXUS dari $SRC ke $TARGET"; fi
echo "  - memasang paket Ubuntu yang belum ada (python3-venv, ffmpeg, dan lainnya)"
echo "  - membuat akun sistem 'nexus', .venv, database, dan kunci enkripsi"
echo "  - membuat administrator '$ADMIN' bila belum ada (Anda mengetik password-nya sendiri)"
echo "  - memasang nexus.service: menyala sekarang dan setiap server dihidupkan"
echo "  - memasang pembaruan satu klik (tombol Perbarui di dashboard, dijalankan layanan root terpisah)"
if [[ $DRY -eq 1 ]]; then
  if [[ $MODE == inplace ]]; then
    args=(--dry-run --admin "$ADMIN"); if [[ $FORCE_OS -eq 1 ]]; then args+=(--force-os); fi
    bash "$SRC/scripts/install.sh" "${args[@]}"
  fi
  printf '\nPratinjau selesai, tidak ada yang diubah. Pasang dengan:  sudo bash setup.sh\n'; exit 0
fi
if [[ $YES -ne 1 ]]; then
  [[ -t 0 ]] || die "tidak ada terminal untuk konfirmasi; jalankan langsung di terminal atau tambahkan --yes"
  read -r -p "Lanjutkan? [y/N] " ans; [[ "$ans" =~ ^[Yy]$ ]] || { echo "Dibatalkan, tidak ada yang diubah."; exit 1; }
fi

# ------------------------------------------------------------------ 3. install
head1 "3/4 Memasang"
if [[ $MODE == copy ]]; then
  owner=${SUDO_USER:-root}; id "$owner" >/dev/null 2>&1 || owner=root
  group=$(id -gn "$owner")
  mkdir -p "$(dirname "$TARGET")"
  part="$TARGET.setup-$$"; mkdir -m 755 "$part"; trap 'rm -rf "$part"' EXIT   # an interrupted copy leaves nothing behind
  # never copied: another machine's data, logs, local settings and virtual environment
  tar -C "$SRC" --exclude=./data --exclude=./logs --exclude=./.venv --exclude=./.env --exclude=__pycache__ \
      --exclude=.pytest_cache -cf - . | tar -C "$part" --no-same-owner -xf -
  chown -R "$owner:$group" "$part"
  chmod -R u+rwX,go+rX,go-w "$part"
  chmod 755 "$part/setup.sh" "$part"/scripts/*.sh           # ZIP/USB copies can lose the executable bit
  if [[ -d "$TARGET" ]]; then rmdir "$TARGET"; fi
  mv -T "$part" "$TARGET"; trap - EXIT
  ok "disalin ke $TARGET (pemilik: $owner)"
  if [[ -e "$SRC/data/nexus.db" ]]; then note "data lama di $SRC/data tidak ikut disalin; pemulihan: docs/BACKUP_RECOVERY.md"; fi
fi
# install.sh is satisfied with the required packages; a ready-to-use NEXUS also needs ffmpeg (CCTV), iw, arp-scan
bash "$TARGET/scripts/install_dependencies.sh" --install --yes || die "paket Ubuntu gagal dipasang; periksa internet, lalu ulangi: sudo bash $TARGET/setup.sh"
args=(--yes --admin "$ADMIN"); if [[ $FORCE_OS -eq 1 ]]; then args+=(--force-os); fi
cd "$TARGET"
bash "$TARGET/scripts/install.sh" "${args[@]}" \
  || die "pemasangan berhenti di langkah di atas. Perbaiki penyebabnya, lalu ulangi: sudo bash $TARGET/setup.sh"

# ------------------------------------------------------------------ 4. verify
head1 "4/4 Memastikan NEXUS berjalan"
"$TARGET/scripts/health_check.sh" --wait 30 || die "dashboard tidak menjawab; lihat: journalctl -u nexus -n 50"
systemctl is-active --quiet nexus.service || die "nexus.service tidak aktif; lihat: journalctl -u nexus -n 50"
systemctl is-enabled --quiet nexus.service || die "nexus.service tidak menyala otomatis saat boot"
ok "service aktif dan menyala otomatis saat boot"
read -r HOST PORT < <("$TARGET/.venv/bin/python" -c 'from config import load_settings; s = load_settings(); print(s.host, s.port)')
lan=$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -1)
users=$(runuser -u "$(stat -c %U "$TARGET/data")" -- "$TARGET/.venv/bin/python" -m security.manage list-users)
echo
echo "NEXUS SIAP DIPAKAI"
echo "  Buka di server ini     : http://127.0.0.1:$PORT/"
case "$HOST" in 127.*|localhost|::1)
  echo "  Buka dari laptop       : ssh -L $PORT:127.0.0.1:$PORT ${SUDO_USER:-user}@${lan:-IP-SERVER}   lalu http://127.0.0.1:$PORT/"
  echo "  Buka dari HP           : sudo $TARGET/scripts/install_tailscale.sh --userspace" ;;
esac
if grep -Eq '^\S+\s+admin(\s|$)' <<<"$users"; then echo "  Login                  : akun administrator yang sudah dibuat"
else
  echo "  BELUM ADA ADMINISTRATOR: buat dengan"
  echo "    cd $TARGET && sudo -u nexus .venv/bin/python -m security.manage create-admin --username $ADMIN"
fi
echo "  Status / log           : systemctl status nexus   |   journalctl -u nexus -f"
