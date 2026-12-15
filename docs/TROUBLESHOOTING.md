# NEXUS — Troubleshooting

Mulai selalu dari:
```bash
systemctl status nexus nexus-tailscaled
journalctl -u nexus -n 100 --no-pager            # log (user admin di grup adm bisa membaca)
scripts/health_check.sh
sudo scripts/check_tailscale.sh
```

| Gejala | Penyebab umum | Tindakan |
|---|---|---|
| `health_check.sh`: "no answer" | service berhenti/crash | `journalctl -u nexus -n 200`; error konfigurasi tampil sebagai `ConfigError`; perbaiki `config/nexus.yaml`, `sudo systemctl restart nexus` |
| "answers but not as NEXUS" | program lain memakai port 8000 | `ss -ltnp 'sport = :8000'`; ubah `port` di config atau hentikan program itu |
| `start-limit-hit` | gagal start 5× dalam 10 menit | perbaiki penyebab dari journal, `sudo systemctl reset-failed nexus`, start lagi |
| Restart dengan "watchdog" di journal | event loop macet > 120 dtk (beban sangat tinggi, disk penuh) | cek `uptime`, `df -h`; halaman System Health → loop lag |
| Login: "too many attempts" (429) | lockout setelah 5 gagal (15 menit) atau rate limit IP | tunggu, atau `sudo -u nexus .venv/bin/python -m security.manage unlock <user>` |
| Lupa password admin | — | `sudo -u nexus .venv/bin/python -m security.manage reset-password admin` |
| Dashboard remote tidak terjangkau dari HP | Tailscale HP mati / bukan tailnet yang sama / ACL | aplikasi Tailscale di HP: Connected, akun tailnet `<tailnet-anda>.ts.net`; `sudo scripts/check_tailscale.sh` |
| Remote: Tailscale DISCONNECTED | `nexus-tailscaled` berhenti, internet putus | `sudo systemctl restart nexus-tailscaled`; NEXUS uji ulang otomatis dan mengirim notifikasi "tersambung kembali" |
| Remote: NOT CONFIGURED "not logged in" | state Tailscale hilang | `sudo -u nexus tailscale --socket=…/tailscaled.sock up` lalu `serve` (lihat TAILSCALE.md) |
| Kamera "degraded" | RTSP menjawab tapi butuh login, atau ONVIF saja | simpan user/password kamera di halaman CCTV (terenkripsi) |
| Live CCTV gagal | kredensial salah, FFmpeg tidak ada, batas stream | halaman CCTV → Detail → error terakhir; `which ffmpeg`; maks. 4 stream / 5 viewer |
| Wi-Fi "NOT AVAILABLE" | tidak ada adapter wireless | normal pada server tanpa Wi-Fi |
| Traffic per perangkat "tidak tersedia" | server bukan gateway LAN | perilaku benar: traffic perangkat lain tidak melewati server |
| Perangkat tidak muncul | perangkat di subnet lain / tidak menjawab ARP, ICMP maupun TCP | NEXUS hanya memindai subnet yang terhubung langsung ke interface server |
| Banyak notifikasi "Perangkat tidak dikenal" | perangkat sendiri belum ditandai | otomatis hilang setelah perangkat online 3 hari tanpa putus (`network.known_after_days`); atau halaman Devices → "Tandai halaman ini dikenal" |
| Notifikasi Telegram/webhook tidak terkirim | token/URL salah, rate limit | halaman Notifikasi → Log pengiriman (error per percobaan) → "Kirim tes" |
| Database rusak | disk penuh / mati listrik | `sudo -u nexus .venv/bin/python -m database.manage check`; restore (BACKUP_RECOVERY.md) |
| Beban CPU tinggi di notifikasi | proses lain (mis. bettercap, agent) | `top`; NEXUS sendiri biasanya < 5 % CPU |

## Kamera "Login ditolak" (RTSP authentication failed)

Kamera CCTV (Tiandy, Hikvision, Dahua, dll.) mengunci akunnya setelah beberapa kali login salah. Agar NEXUS tidak
ikut mengunci akun kamera — atau akun yang sama dipakai perekam lain — berlaku perlindungan berikut:

- **Jeda login otomatis.** Begitu kamera menolak password tersimpan, pemeriksaan rutin (tiap 60 detik) berhenti
  mengirim password. Kamera tetap dipantau tanpa login (OPTIONS/DESCRIBE anonim), statusnya `degraded`, dan kartu
  kamera memberi badge **Login ditolak**. Login dicoba lagi otomatis setelah 30 menit, lalu 1 j, 2 j, 4 j, maks. 6 j.
  Video Wall, deteksi orang, dan Alarm Orang juga tidak login selama jeda. Jeda dicabut seketika bila password
  kamera diganti, saat "Uji ulang login sekarang" ditekan, atau saat uji password tersimpan berhasil. Setelah
  restart NEXUS, kamera dengan login ditolak mulai lagi dengan jeda 30 menit.
- **Uji password tanpa menyimpan** (CCTV → Detail → *Uji password*): satu kali login RTSP; hasil *berhasil*,
  *ditolak*, atau *akun kemungkinan terkunci* (kamera menjawab 403/423/503 setelah ditantang login). Dibatasi
  1× per 20 detik dan 5× per 10 menit per kamera. Password tidak pernah dicatat; audit `camera.credentials.test`
  hanya menyimpan hasilnya. API: `POST /api/cameras/{id}/credentials/test` `{username, password?}`
  (tanpa password = uji password tersimpan), izin `cameras.manage`, 429 + `Retry-After` bila terlalu sering.
- **Kredensial massal → "Hanya kamera yang login-nya ditolak" + "Uji dulu"**: setiap kamera sasaran dicoba sekali;
  password hanya disimpan di kamera yang menerimanya, sisanya tetap memakai password lama dan tampil di tabel
  "tidak disimpan". Punya beberapa kemungkinan password? Ulangi dengan password berikutnya sampai semua hijau.
- Pesan "akun kemungkinan terkunci": tunggu (biasanya 5–30 menit, tergantung kamera) atau reboot kamera, lalu uji
  password yang benar satu kali.
