# NEXUS — Notification Engine & Auto Recovery (Tahap 12)

## Notification engine (`notifications/`)
Notifikasi dibuat **hanya dari kejadian nyata** yang diterbitkan modul NEXUS (tidak ada data simulasi).

| Kategori | Sumber kejadian | Tingkat |
|---|---|---|
| `device.new` — Perangkat baru terdeteksi | scan jaringan (`device.new`) | peringatan |
| `device.unknown` — Perangkat tidak dikenal aktif | perangkat yang belum ditandai *dikenal* kembali online (jeda 24 jam per perangkat) | peringatan |
| `camera.offline` — CCTV offline / degraded | pemeriksaan RTSP/ONVIF | kritis / peringatan |
| `camera.online` — CCTV online kembali | hanya bila sebelumnya offline/degraded | info |
| `camera.auth` — kredensial kamera ditolak | RTSP 401 | peringatan |
| `network.router` — Router tidak terjangkau / kembali | ping gateway gagal beberapa kali berturut-turut | kritis / info |
| `network.target` — target ping tambahan | `network.ping_targets` | peringatan / info |
| `remote.tailscale/zerotier/wireguard/cloudflare/https` | perubahan status hasil uji koneksi; transisi dari NOT CONFIGURED tidak dinotifikasi | kritis / peringatan / info |
| `remote.device` — perangkat remote baru | tailnet / anggota VPN | info |
| `server.health` — disk / memori / load | data `/proc`; level berubah setelah 3 sampel berturut-turut | peringatan / kritis, info saat normal |
| `server.recovery` — gangguan & pemulihan | modul auto recovery (di bawah) | kritis / peringatan / info |
| `security.login` — login mencurigakan | ≥5 login gagal dari satu IP dalam 10 menit, akun dikunci, login dari IP baru (bukan login pertama) | peringatan / kritis |

- **Penggabungan:** kejadian dengan `dedup_key` yang sama dalam masa jeda (default 900 detik) digabung:
  `repeat_count` bertambah, `last_ts` diperbarui, status kembali *belum dibaca*, tidak dikirim ulang ke luar.
- **Read/unread** global (satu status untuk semua admin), dicatat `read_at` dan `read_by`.
- **Visibilitas:** notifikasi `security.*` (berisi username/IP) hanya untuk peran dengan `audit.view`, juga di WebSocket.
- **Retensi:** notifikasi yang sudah dibaca dan log pengiriman dihapus setelah `retention_days`.

## Kanal eksternal (opsional, dikonfigurasi administrator)
| Kanal | Cara kerja |
|---|---|
| Telegram | Bot API `https://api.telegram.org/bot<token>/sendMessage`, teks biasa (tanpa parse_mode). Token diverifikasi dengan `getMe` sebelum disimpan. |
| Webhook | `POST` JSON (`text`, `notifications[]`). https:// wajib kecuali ke IP privat/loopback/100.64.0.0/10. Redirect tidak diikuti. Opsional `X-Nexus-Signature: sha256=HMAC(secret, "<X-Nexus-Timestamp>.<body>")`. |
| E-mail | SMTP dengan STARTTLS atau SSL/TLS (sertifikat diverifikasi); tanpa TLS hanya ke relay di IP privat. Pengirim, maks. 10 penerima. Password SMTP disimpan di SecretStore (`password_set`). |

- Token bot, URL webhook (sering berisi token) dan signing secret disimpan terenkripsi (SecretStore, AES-256-GCM);
  API hanya mengembalikan `token_set` / host URL. Pesan error dibersihkan dari token/URL sebelum dicatat.
- Antrean persisten (`notification_deliveries`): gagal sementara (timeout, 408/429/5xx) dicoba ulang 30 s, 60 s, 120 s …
  (maks. 1 jam, 6 percobaan, `Retry-After` dihormati); 4xx lain = gagal permanen. Maks. 20 pesan/menit per kanal;
  ≥3 notifikasi yang jatuh tempo bersamaan dikirim sebagai satu ringkasan.
- Filter per kanal: tingkat minimal dan daftar kategori.

## Auto Recovery (`core/recovery.py`, modul `recovery`)
| Fungsi | Perilaku |
|---|---|
| Daemon monitoring | watchdog tiap 30 detik |
| Restart dengan batas percobaan | modul yang gagal di-restart dengan jeda 30 s × 2ⁿ, maks. 5 kali, lalu berhenti + notifikasi kritis; restart manual dari System Health |
| Tugas berkala | loop tugas yang mati dihidupkan ulang; tugas yang gagal ≥3× berturut-turut dinotifikasi, dan saat pulih |
| Server health check | cek baca+tulis database, keterlambatan event loop (≥2 detik) |
| API health check | `GET /api/health` ke listener NEXUS sendiri; header `X-Nexus-Instance` memastikan yang menjawab adalah proses ini |
| Network recovery & sinkronisasi | saat router kembali terjangkau: scan jaringan, ping, Wi-Fi, CCTV, remote access langsung dijalankan |
| Reconnect remote | metode yang terputus diuji ulang setelah 15/30/60/120/300 detik; cloudflared yang dikelola NEXUS di-restart supervisor-nya |
| systemd | `READY=1` dan `WATCHDOG=1` lewat `$NOTIFY_SOCKET` (hanya bila database & API sehat) — `WatchdogSec=120`, `StartLimitBurst=5` di `nexus.service` |

NEXUS **tidak** me-restart daemon sistem (tailscaled, zerotier-one, wg-quick, NetworkManager): itu butuh root.
Semua tindakan tercatat di tabel `recovery_events` dan log.

## API
| Endpoint | Izin |
|---|---|
| `GET /api/notifications` (`unread`, `severity`, `category`, `before_id`, `limit`), `GET /api/notifications/summary` | view (+audit.view untuk security) |
| `POST /api/notifications/read` `{ids?, read}` | notifications.manage |
| `GET/PUT /api/notifications/settings` | system.manage |
| `PUT /api/notifications/channels/telegram/token`, `PUT /api/notifications/channels/webhook`, `PUT /api/notifications/channels/email/password`, `DELETE /api/notifications/channels/{ch}`, `POST …/{ch}/test`, `GET /api/notifications/deliveries` | system.manage |
| `GET /api/recovery`, `GET /api/recovery/history` | view |
| `POST /api/recovery/modules/{name}/restart`, `POST /api/recovery/resync` | system.manage |
| `POST /api/devices/mark-known` `{ids, known}`, `PATCH /api/devices/{id}` `{is_known}`, `GET /api/devices?known=`, `POST /api/devices/bulk-update` `{ids, is_known}` | devices.manage / view |

## Menyiapkan Telegram
1. Di Telegram buka @BotFather → `/newbot` → salin token.
2. Kirim satu pesan ke bot Anda (atau jadikan bot admin di channel).
3. NEXUS → Notification Center → *Aturan & kanal* → tempel token → **Verifikasi & simpan token**.
4. Isi chat id (angka; untuk channel: `@namachannel`), pilih tingkat, centang *Aktifkan*, **Simpan**, lalu **Kirim pesan tes**.

## Telegram Command Center (bot perintah)
Bot notifikasi yang sama dapat ditanya dari HP: **Notifikasi → Aturan & kanal → Telegram Command Center**.

- **Hanya membaca, kecuali `/alarm`.** Perintah: `/status`, `/kamera`, `/foto <nomor|nama>`, `/album`, `/alarm`, `/laporan`, `/restart`, `/perangkat`,
  `/baru`, `/internet`, `/server`, `/peringatan`, `/remote`, `/bantuan`. Satu-satunya perintah yang mengubah sesuatu adalah
  `/alarm on|off|24jam|jadwal`: hanya mengubah `enabled` dan `mode` Alarm Orang (jam, hari, kamera, kepekaan tetap),
  dicatat di audit log sebagai `alarm.settings` (pengguna `telegram:<chat id>`, nilai sebelum & sesudah). `/alarm` tanpa
  argumen hanya menampilkan status. Tidak ada perintah yang mengubah jaringan, kamera, atau pengaturan lain.
- **Hanya keluar.** NEXUS melakukan long polling `getUpdates` ke api.telegram.org; tidak perlu domain, webhook, atau port.
  Selama bot aktif, tombol *Cari chat id* memakai daftar chat yang dilihat bot (Telegram hanya mengizinkan satu
  pembaca `getUpdates`).
- **Otorisasi.** Hanya chat id notifikasi + `extra_chat_ids` (maks. 10, angka) yang dijawab. Chat lain tidak dibalas
  sama sekali dan dicatat di audit log (`telegram.denied`, maks. sekali per jam per chat). Setiap perintah dicatat
  (`telegram.command`, pengguna `telegram:<chat id>`).
- **Pengaman.** Perintah yang lebih tua dari 3 menit (antre saat NEXUS mati) tidak dijalankan; maks. 20 perintah dan
  6 foto per menit per chat; `/foto` bisa dimatikan (`photos: false`). Foto memakai gambar video wall yang masih segar
  (≤10 detik) agar tidak menambah beban kamera.
- **`/wifi`.** Status Wi-Fi server dari Wi-Fi Monitor (SSID, sinyal dBm/kualitas, kanal/band, keamanan, bitrate,
  access point) + ringkasan 24 jam (persen tersambung, sinyal rata-rata/terlemah). `/wifi sekitar` = daftar jaringan
  sekitar dari cache NetworkManager (maks. 15, tanpa rescan). Hanya membaca.
- **`/internet speedtest`** (juga `/speedtest`). Mengukur kecepatan internet **server NEXUS** ke speed.cloudflare.com
  (modul `monitoring/speedtest.py`, tanpa paket tambahan): ping/jitter (median 6 sampel), download dan upload 4 aliran
  paralel ±8 detik per arah. Pemakaian data dibatasi maks. 250 MB download + 60 MB upload per tes. Berjalan di latar
  belakang, satu tes sekaligus, maks. sekali per 2 menit. Hasil terakhir tampil di `/internet`. Selama ±20 detik
  jalur internet penuh, jadi video CCTV jarak jauh bisa tersendat sebentar.
- **`/restart`.** `/restart` meminta konfirmasi; `/restart ya` dalam 60 detik me-restart NEXUS: shutdown rapi lalu
  keluar dengan kode 75, dan systemd (`Restart=on-failure`, `RestartSec=5`) menyalakannya lagi — tanpa sudo/root dan
  tanpa mengubah konfigurasi sistem. Maks. sekali per 10 menit (disimpan, berlaku lintas restart) agar tidak
  menyentuh `StartLimitBurst=5/600 s`. Ditolak bila NEXUS tidak berjalan di bawah systemd. Diaudit `system.restart`.
  Setelah hidup lagi, bot mengirim "✅ NEXUS sudah berjalan lagi" ke chat peminta. Di journal systemd restart ini
  tampil sebagai `status=75` / `Failed with result 'exit-code'` — itu disengaja.
- **`/laporan`.** Laporan harian sebagai dokumen ke chat yang meminta: `/laporan` = kemarin (00:00–00:00),
  `/laporan hari ini` = hari ini sampai sekarang, tambahkan `excel` untuk format Excel (default: format & bagian
  dari pengaturan Laporan Terjadwal). Disusun di latar belakang; maks. 3 per 10 menit per chat; tercatat di riwayat
  Laporan Terjadwal sebagai "bot Telegram".
- **`/album`.** Foto + deteksi orang dari semua kamera yang dipantau Alarm Orang, dikirim hanya ke chat yang meminta
  sebagai album berurutan (maks. 10 foto per album, batas Telegram). Berjalan di latar belakang (±1 menit) sehingga
  perintah lain tetap dijawab; satu proses sekaligus, sekali per 2 menit per chat; ikut dimatikan oleh `photos: false`.
  Kode yang sama dipakai tombol *Uji & kirim ke Telegram (semua kamera)* di halaman Alarm Orang (`PersonAlarm.album`).
- **Laporan harian.** `daily_summary: "HH:MM"` mengirim ringkasan `/status` sekali sehari ke chat id notifikasi.
- API (`system.manage`): `GET /api/notifications/bot`, `PUT /api/notifications/bot`
  `{enabled, photos, extra_chat_ids, daily_summary}` (diaudit sebagai `notifications.bot`).

## Kategori Keamanan Server

`security.ssh`, `security.ports`, `security.firewall`, `security.integrity` dan `security.network` berasal dari menu
Keamanan Server (lihat [SERVER_SECURITY.md](SERVER_SECURITY.md)). Seperti kategori `security.*` lainnya, kategori
ini hanya terlihat oleh peran dengan hak `audit.view`. Alert SSH, Fail2ban dan perubahan sshd/UFW/sudoers yang
sudah dikirim sendiri oleh `/opt/nexus-security` hanya disimpan di Notification Center selama `status.json`-nya
segar, supaya tidak terkirim dua kali.
