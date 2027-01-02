#!/usr/bin/env bash
# NEXUS: pemasangan otomatis lengkap (NEXUS + Tailscale + bot Telegram) untuk Ubuntu 26.04 LTS.
#
#   sudo bash autoinstallfull/install.sh [opsi]
#     --admin NAMA        username administrator pertama (bawaan: admin)
#     --hostname NAMA     nama server di Tailscale (bawaan: nexus-server)
#     --force-os          lanjutkan di Ubuntu selain 26.04
#     --skip-tailscale    lewati langkah Tailscale (misalnya hanya ingin mengatur bot)
#     --dry-run           hanya memeriksa dan menampilkan rencana; tidak mengubah apa pun, tanpa sudo
#
# Urutan: 1) pasang NEXUS lewat setup.sh  2) Tailscale: dicek tiap 10 detik sampai terhubung
#         3) bot Telegram: pakai atau tidak  4) pemeriksaan akhir.
# Aman dijalankan ulang: langkah yang sudah selesai dilewati. Hanya memakai Tailscale milik NEXUS (nexus-tailscaled);
# Tailscale sistem di server ini tidak dibaca dan tidak diubah. Tidak mengubah firewall atau router.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
SRC="$(dirname "$HERE")"
UNIT=/etc/systemd/system/nexus.service
TARGET=/opt/nexus-network/nexus; SVC_USER=nexus
ADMIN=admin; TS_HOSTNAME=nexus-server; FORCE_OS=0; SKIP_TS=0; DRY=0
LOOP_SECONDS=10
PROXY_URL=http://127.77.0.1:8000
TS_SOCK=""; UP_PID=""; UP_LOG=""; TS_URL=""; TG_RESULT="tidak dipakai"

if [[ -t 1 ]]; then B=$'\e[1m'; R=$'\e[31m'; G=$'\e[32m'; Y=$'\e[33m'; C=$'\e[36m'; N=$'\e[0m'; else B=; R=; G=; Y=; C=; N=; fi
head1() { printf '\n%s== %s ==%s\n' "$B" "$*" "$N"; }
ok() { printf '  %sOK%s     %s\n' "$G" "$N" "$*"; }
note() { printf '  INFO   %s\n' "$*"; }
warn() { printf '  %sPERINGATAN%s  %s\n' "$Y" "$N" "$*"; }
die() { printf '\n%sGAGAL:%s %s\n' "$R" "$N" "$*" >&2; exit 1; }

ask_yn() {          # teks -> 0 = ya, 1 = tidak; hanya menerima jawaban yang jelas
  local a
  while :; do
    read -r -p "  $1 [y/n] " a || die "input terputus"
    case "$a" in [Yy]|[Yy]a) return 0 ;; [Nn]|[Tt]|[Tt]idak) return 1 ;; *) echo "  Ketik y (ya) atau n (tidak)." ;; esac
  done
}
as_svc() { if [[ $(id -un) == "$SVC_USER" ]]; then "$@"; else runuser -u "$SVC_USER" -- "$@"; fi; }

stop_login() {
  if [[ -n "$UP_PID" ]]; then kill "$UP_PID" 2>/dev/null || true; wait "$UP_PID" 2>/dev/null || true; UP_PID=""; fi
  if [[ -n "$UP_LOG" ]]; then rm -f "$UP_LOG"; UP_LOG=""; fi
}
on_interrupt() {
  printf '\n\nDihentikan. Yang sudah terpasang tetap ada. Untuk melanjutkan, jalankan lagi script ini.\n'; exit 130
}

# ------------------------------------------------------------------ 1. NEXUS
step_nexus() {
  head1 "1/4 Memasang NEXUS"
  local current args=(--yes --admin "$ADMIN")
  if [[ $FORCE_OS -eq 1 ]]; then args+=(--force-os); fi
  if [[ -f "$UNIT" ]]; then
    current=$(sed -n 's/^WorkingDirectory=//p' "$UNIT" | head -1)
    SVC_USER=$(sed -n 's/^User=//p' "$UNIT" | head -1); SVC_USER=${SVC_USER:-nexus}
    [[ -n "$current" && -d "$current" ]] || die "nexus.service ada, tetapi foldernya tidak ditemukan; periksa $UNIT"
    TARGET=$current
    if systemctl is-active --quiet nexus.service && "$TARGET/scripts/health_check.sh" --quiet; then
      ok "NEXUS sudah terpasang dan berjalan di $TARGET, tidak dipasang ulang"; return 0
    fi
    note "NEXUS ada di $TARGET tetapi tidak berjalan; pemasangan diperbaiki"
    bash "$TARGET/setup.sh" --target "$TARGET" "${args[@]}" || die "NEXUS gagal dipasang, lihat pesan di atas"
  elif [[ -f "$TARGET/setup.sh" ]]; then
    note "melanjutkan pemasangan yang terhenti di $TARGET"
    bash "$TARGET/setup.sh" --target "$TARGET" "${args[@]}" || die "NEXUS gagal dipasang, lihat pesan di atas"
  else
    bash "$SRC/setup.sh" --target "$TARGET" "${args[@]}" || die "NEXUS gagal dipasang, lihat pesan di atas"
  fi
}

# ------------------------------------------------------------------ 2. Tailscale
ts() { as_svc tailscale --socket="$TS_SOCK" "$@"; }

ts_info() {         # -> "STATUS|ALAMAT|URL_LOGIN"
  { timeout 10 tailscale --socket="$TS_SOCK" status --json 2>/dev/null || true; } | python3 -c '
import json, sys
try: d = json.load(sys.stdin)
except ValueError: print("TidakMenjawab||"); sys.exit()
s = d.get("Self") or {}
print("|".join([d.get("BackendState") or "?", (s.get("DNSName") or "").rstrip("."), d.get("AuthURL") or ""]))'
}

start_login() {     # "tailscale up" menunggu login di belakang layar; dijalankan lagi bila berhenti sendiri
  if [[ -n "$UP_PID" ]] && kill -0 "$UP_PID" 2>/dev/null; then return 0; fi
  stop_login
  UP_LOG=$(mktemp)
  if [[ $1 == Stopped ]]; then ts up >"$UP_LOG" 2>&1 </dev/null &
  else ts up --hostname="$TS_HOSTNAME" >"$UP_LOG" 2>&1 </dev/null & fi
  UP_PID=$!
}

WARNINGS=(
  "Tailscale BELUM terhubung. Tanpa Tailscale, dashboard tidak bisa dibuka dari HP atau dari luar rumah."
  "Masih belum terhubung. Buka link login di atas, lalu masuk dengan akun Tailscale ANDA SENDIRI."
  "Pemasangan BERHENTI di langkah ini sampai Tailscale terhubung. Selesaikan login di browser."
  "Belum punya akun? Buat gratis di https://login.tailscale.com/start (Google, Microsoft, GitHub, atau Apple)."
  "Jangan bagikan link login itu kepada orang lain: server ini bisa masuk ke akun mereka, bukan akun Anda."
)

wait_tailscale() {
  local n=0 state dns url shown=""
  while :; do
    IFS='|' read -r state dns url <<<"$(ts_info)"
    if [[ "$state" == Running ]]; then stop_login; printf '\n'; ok "Tailscale TERHUBUNG: $dns"; return 0; fi
    if [[ "$state" != NeedsMachineAuth ]]; then start_login "$state"; fi
    if [[ -n "$url" && "$url" != "$shown" ]]; then
      shown=$url
      printf '\n  %sBuka link ini di browser HP atau laptop, lalu login dan tekan Connect:%s\n\n      %s%s%s\n\n' "$B" "$N" "$C" "$url" "$N"
    fi
    printf '  [%s] ' "$(date +%H:%M:%S)"
    case "$state" in
      NeedsMachineAuth) warn "Login berhasil, tetapi server belum disetujui. Setujui di https://login.tailscale.com/admin/machines" ;;
      TidakMenjawab) warn "Layanan nexus-tailscaled belum menjawab. Lihat: journalctl -u nexus-tailscaled -n 30" ;;
      *) warn "${WARNINGS[n % ${#WARNINGS[@]}]}"
         if [[ -z "$shown" && $n -ge 2 && -s "$UP_LOG" ]]; then tail -n 3 "$UP_LOG" | sed 's/^/         /'; fi ;;
    esac
    printf '             Dicek lagi dalam %s detik (Ctrl+C untuk berhenti).\n' "$LOOP_SECONDS"
    n=$((n + 1)); sleep "$LOOP_SECONDS"
  done
}

serve_ready() { ts serve status 2>/dev/null | grep -qF "proxy $PROXY_URL"; }

wait_serve() {      # alamat https://... untuk HP; butuh HTTPS yang diaktifkan pemilik akun, jadi boleh dilewati
  local out link shown="" key
  while :; do
    if serve_ready; then
      TS_URL=$(ts serve status 2>/dev/null | grep -Eo 'https://[^ ]+' | head -1 || true)
      ok "Alamat dashboard: ${TS_URL:-lihat scripts/check_tailscale.sh}"; return 0
    fi
    out=$(timeout 15 runuser -u "$SVC_USER" -- tailscale --socket="$TS_SOCK" serve --bg --https=443 "$PROXY_URL" 2>&1 </dev/null || true)
    if serve_ready; then continue; fi
    link=$(grep -Eo 'https://login\.tailscale\.com/[^ ]+' <<<"$out" | head -1 || true)
    if [[ -n "$link" && "$link" != "$shown" ]]; then
      shown=$link; printf '\n  %sAktifkan HTTPS untuk akun Anda di link ini:%s\n\n      %s%s%s\n\n' "$B" "$N" "$C" "$link" "$N"
    elif [[ -z "$link" && -n "$out" ]]; then tail -n 3 <<<"$out" | sed 's/^/         /'; fi
    warn "HTTPS Tailscale belum aktif. Aktifkan MagicDNS dan HTTPS Certificates di https://login.tailscale.com/admin/dns"
    printf '             Dicek lagi dalam %s detik. Ketik l lalu Enter untuk melewati.\n' "$LOOP_SECONDS"
    key=""; read -r -t "$LOOP_SECONDS" key || key=""   # waktu habis: ketikan yang belum di-Enter tidak dipakai
    if [[ "$key" == [Ll] ]]; then note "dilewati; jalankan lagi script ini untuk mengaktifkannya nanti"; return 0; fi
  done
}

step_tailscale() {
  head1 "2/4 Tailscale (akses dari HP dan luar rumah)"
  if [[ $SKIP_TS -eq 1 ]]; then note "dilewati (--skip-tailscale)"; return 0; fi
  local data_dir
  data_dir=$(cd "$TARGET" && .venv/bin/python -c 'from config import load_settings; print(load_settings().data_dir)') \
    || die "konfigurasi NEXUS tidak terbaca"
  TS_SOCK="$data_dir/tailscale-user/tailscaled.sock"
  if [[ -S "$TS_SOCK" && "$(ts_info)" == Running\|* ]]; then ok "Tailscale NEXUS sudah terhubung"
  else
    if ! ask_yn "Sudah punya akun Tailscale?"; then
      printf '\n  %sBuat akun Tailscale dulu (gratis):%s\n' "$B" "$N"
      printf '    1. Buka  %shttps://login.tailscale.com/start%s  di HP atau laptop\n' "$C" "$N"
      printf '    2. Masuk dengan Google, Microsoft, GitHub, atau Apple\n'
      printf '    3. Kembali ke sini; link untuk menghubungkan server ini muncul di bawah\n\n'
    fi
    note "menyiapkan Tailscale khusus NEXUS (perintah login yang ditampilkan di bawah dijalankan otomatis)"
    bash "$TARGET/scripts/install_tailscale.sh" --userspace --yes --user "$SVC_USER" --hostname "$TS_HOSTNAME" \
      || die "Tailscale gagal disiapkan, lihat pesan di atas"
    wait_tailscale
  fi
  wait_serve
  note "pasang aplikasi Tailscale di HP dan login dengan akun yang sama"
  note "batasi perangkat lain di akun itu ke port 443 saja: docs/TAILSCALE.md, bagian Keamanan"
}

# ------------------------------------------------------------------ 3. Telegram
# Kode helper dikirim lewat argumen (akun nexus tidak bisa membaca folder /home); token hanya lewat stdin.
tg() { (cd "$TARGET" && as_svc .venv/bin/python -c "$(<"$HERE/telegram_setup.py")" "$@"); }

ask_token() {       # mengisi TOKEN; 1 = pengguna membatalkan
  local rc bot
  while :; do
    read -rs -p "  Tempel token bot (tidak tampil; kosongkan untuk melewati): " TOKEN || die "input terputus"; echo
    TOKEN=${TOKEN//[[:space:]]/}
    [[ -n "$TOKEN" ]] || return 1
    rc=0; bot=$(tg verify <<<"$TOKEN") || rc=$?
    case $rc in
      0) BOT=$bot; ok "token diterima: @$BOT"; return 0 ;;
      *) warn "token tidak dapat dipakai (alasan di atas). Salin ulang dari @BotFather, lalu coba lagi." ;;
    esac
  done
}

ask_chat() {        # mengisi CHAT; 1 = pengguna membatalkan
  local found id name key
  printf '\n  %sKirim pesan apa saja ke bot Anda:%s  %shttps://t.me/%s%s  lalu tekan Start.\n' "$B" "$N" "$C" "$BOT" "$N"
  echo "  Chat dicari otomatis. Anda juga bisa mengetik chat id sendiri, atau l untuk melewati."
  while :; do
    found=$(tg chats <<<"$TOKEN" || true)
    if [[ -n "$found" ]]; then
      IFS=$'\t' read -r id name <<<"$found"
      if ask_yn "Ditemukan: $name (chat id $id). Ini chat Anda?"; then CHAT=$id; return 0; fi
      echo "  Kirim pesan lagi dari akun Anda, atau ketik chat id-nya."
    else warn "Belum ada pesan yang masuk ke @$BOT. Dicek lagi dalam $LOOP_SECONDS detik."; fi
    key=""; read -r -t "$LOOP_SECONDS" key || key=""   # waktu habis: ketikan yang belum di-Enter tidak dipakai
    case "$key" in
      "") ;;
      [Ll]) return 1 ;;
      *) if [[ "$key" =~ ^(-?[0-9]{1,20}|@[A-Za-z][A-Za-z0-9_]{4,31})$ ]]; then CHAT=$key; return 0
         else echo "  Chat id berupa angka (contoh 123456789) atau @namachannel."; fi ;;
    esac
  done
}

step_telegram() {
  head1 "3/4 Bot Telegram (notifikasi dan perintah dari HP)"
  TOKEN=""; BOT=""; CHAT=""
  if tg configured; then
    ok "bot Telegram sudah diatur"; TG_RESULT="aktif"
    ask_yn "Ganti dengan bot atau chat lain?" || return 0
  fi
  if ! ask_yn "Mau memakai bot Telegram?"; then
    note "dilewati; bisa diatur nanti di dashboard: Notifikasi > Aturan & kanal"; return 0
  fi
  printf '\n  Cara membuat bot:\n'
  printf '    1. Buka  %shttps://t.me/BotFather%s  lalu kirim  /newbot\n' "$C" "$N"
  printf '    2. Isi nama bot, lalu username yang berakhiran "bot" (contoh: nexus_rumah_bot)\n'
  printf '    3. Salin token yang diberikan (contoh bentuknya: 123456789:AAE...)\n\n'
  ask_token || { note "bot dilewati"; return 0; }
  while :; do
    ask_chat || { note "bot dilewati, token tidak disimpan"; break; }
    local commands=0
    if [[ "$CHAT" != @* ]] && ask_yn "Aktifkan juga perintah dari Telegram (/status, /kamera, /alarm, /restart, ...)?"; then commands=1; fi
    if tg save "$CHAT" "$commands" <<<"$TOKEN"; then
      ok "pesan tes terkirim dan bot disimpan (token dienkripsi)"; TG_RESULT="aktif (@$BOT)"; break
    fi
    warn "pesan tes gagal, tidak ada yang disimpan. Pastikan chat id benar dan Anda sudah menekan Start."
  done
  TOKEN=""
}

# ------------------------------------------------------------------ 4. selesai
step_finish() {
  head1 "4/4 Pemeriksaan akhir"
  "$TARGET/scripts/health_check.sh" --wait 30 || die "dashboard tidak menjawab; lihat: journalctl -u nexus -n 50"
  local port
  port=$(cd "$TARGET" && .venv/bin/python -c 'from config import load_settings; print(load_settings().port)')
  printf '\n%sSEMUA SELESAI%s\n' "$B$G" "$N"
  echo "  Dashboard di server ini : http://127.0.0.1:$port/"
  if [[ -n "$TS_URL" ]]; then echo "  Dashboard dari HP       : $TS_URL  (aplikasi Tailscale harus aktif)"; fi
  echo "  Bot Telegram            : $TG_RESULT"
  echo "  Status / log            : systemctl status nexus   |   journalctl -u nexus -f"
}

main() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --admin) ADMIN="${2:?--admin butuh nama}"; shift 2 ;;
      --hostname) TS_HOSTNAME="${2:?--hostname butuh nama}"; shift 2 ;;
      --force-os) FORCE_OS=1; shift ;;
      --skip-tailscale) SKIP_TS=1; shift ;;
      --dry-run) DRY=1; shift ;;
      -h|--help) sed -n '2,15p' "${BASH_SOURCE[0]}"; exit 0 ;;
      *) echo "opsi tidak dikenal: $1" >&2; exit 2 ;;
    esac
  done
  [[ "$ADMIN" =~ ^[A-Za-z0-9_.-]{3,64}$ ]] || { echo "nama --admin tidak valid (3-64 huruf/angka/_.-)" >&2; exit 2; }
  [[ "$TS_HOSTNAME" =~ ^[a-z0-9][a-z0-9-]{0,62}$ ]] || { echo "--hostname hanya huruf kecil, angka, dan -" >&2; exit 2; }
  [[ -f "$SRC/setup.sh" && -f "$HERE/telegram_setup.py" ]] \
    || die "file tidak lengkap; unduh seluruh folder NEXUS, bukan folder autoinstallfull saja"
  if [[ $DRY -eq 1 ]]; then
    echo "Rencana: 1) NEXUS lewat setup.sh  2) Tailscale khusus NEXUS, ditunggu sampai terhubung"
    echo "         3) bot Telegram bila Anda mau  4) pemeriksaan akhir"
    if [[ -f "$UNIT" ]]; then note "NEXUS sudah terpasang: $(sed -n 's/^WorkingDirectory=//p' "$UNIT" | head -1)"
    else
      local args=(--dry-run --admin "$ADMIN"); if [[ $FORCE_OS -eq 1 ]]; then args+=(--force-os); fi
      bash "$SRC/setup.sh" "${args[@]}"
    fi
    echo "Pratinjau selesai, tidak ada yang diubah."; exit 0
  fi
  [[ $EUID -eq 0 ]] || die "jalankan dengan sudo:  sudo bash autoinstallfull/install.sh"
  [[ -t 0 ]] || die "jalankan langsung di terminal; script ini perlu jawaban Anda"
  trap stop_login EXIT; trap on_interrupt INT TERM
  step_nexus
  step_tailscale
  step_telegram
  step_finish
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then main "$@"; fi
