# NEXUS Web Dashboard & Akses Android

## Alamat
| Dari mana | URL | Catatan |
|---|---|---|
| Server itu sendiri | `http://127.0.0.1:8000/` | lokal saja |
| HP / laptop di tailnet `<tailnet-anda>.ts.net` | `https://nexus-server.<tailnet-anda>.ts.net/` | HTTPS asli (sertifikat Let's Encrypt dari Tailscale); hanya TCP 443 diizinkan ACL |

NEXUS tidak dibuka ke LAN atau internet. Akses tailnet **tidak** memberi hak NEXUS: login NEXUS tetap wajib.

## Akun pertama
```
cd /opt/nexus-network/nexus
sudo -u nexus .venv/bin/python -m security.manage create-admin --username admin   # installer melakukannya otomatis
```
Password diketik secara interaktif (min. 12 karakter) dan tidak pernah dicatat di log.
Perintah lain: `reset-password`, `unlock`, `list-users`.

## Android (Samsung A24 atau lainnya)
1. Pasang aplikasi **Tailscale** resmi dari Play Store dan login ke tailnet `<tailnet-anda>.ts.net`.
   (NEXUS tidak mempunyai VPN sendiri; jaringan privat disediakan aplikasi Tailscale.)
2. Buka Chrome → `https://nexus-server.<tailnet-anda>.ts.net/` → login NEXUS.
3. Opsional: menu ⋮ → **Tambahkan ke layar utama** — dashboard terbuka seperti aplikasi (PWA, tanpa APK).
   Tidak ada kunci autentikasi yang tersimpan di HP selain cookie sesi NEXUS (HttpOnly, Secure, berakhir otomatis).
4. Bila Tailscale di HP mati, halaman tidak terjangkau — monitoring di server tetap berjalan.

## Halaman
| Halaman | Isi | Izin |
|---|---|---|
| Overview | kesehatan server, traffic realtime, status remote, ringkasan perangkat/CCTV/gateway/Wi-Fi, feed live | view |
| Network | status scan, scan manual, ping gateway/target + grafik RTT, interface, perangkat baru | view (scan: operator) |
| Devices | cari/filter/urut, detail + riwayat, edit nama/kategori/catatan, tandai *dikenal* (per perangkat / per halaman; otomatis setelah 3 hari online tanpa putus — label hijau, baru = kuning *belum dikenal*), hapus, ekspor CSV | view / operator |
| Wi-Fi | status koneksi, grafik sinyal & kualitas, jaringan sekitar | view |
| CCTV | status kamera, snapshot, live (substream), detail, edit & kredensial (write-only), ONVIF, discovery, impor | view / cameras.live / cameras.manage |
| Traffic | grafik per interface (realtime…30 hari), total harian/mingguan/bulanan, ekspor CSV | view |
| Remote Access Center | jalur aktif, uji Tailscale (PASS/FAIL/WARNING), perangkat tailnet, semua metode, riwayat | view; detail sensitif & pengaturan: admin |
| Security Center | ringkasan, pengguna, audit log (filter, halaman, CSV), riwayat login | admin |
| Settings & Akun | ganti password, sesi aktif, token API (ditampilkan sekali) | semua |
| Notification Center | riwayat, belum/sudah dibaca, filter tingkat & kategori, live; admin: aturan, batas server, Telegram, webhook, log pengiriman | view / notifications.manage / system.manage |
| Mode NOC / TV | layar penuh untuk TV/monitor kedua — lihat di bawah | view (gambar kamera: cameras.live) |
| System Health | CPU/memori/disk, **Auto Recovery** (watchdog, API & DB check, restart modul, sinkronisasi, riwayat), modul, job terjadwal, statistik database | view (aksi: admin) |

Ikon lonceng di bilah atas menampilkan jumlah notifikasi belum dibaca; notifikasi kritis juga muncul sebagai toast.

## Mode NOC / TV
Menu **Mode NOC / TV** (`#/noc`) menampilkan satu papan status tanpa menu, dirancang untuk TV di ruang kontrol/pos
satpam atau monitor kedua (1920×1080 dan 1366×768 pas satu layar tanpa scroll; di HP bisa di-scroll).
- **Status besar**: SEMUA SISTEM NORMAL (hijau) / PERLU PERHATIAN (kuning) / GANGGUAN (merah berkedip). Status
  dihitung dari kondisi yang **ditampilkan di daftar "Butuh perhatian"**, tidak ada yang tersembunyi:
  - merah: target ping DOWN, ≥50 % kamera offline, notifikasi kritis 30 menit terakhir, data NEXUS gagal dimuat;
  - kuning: kamera offline/degraded, ping loss ≥20 %, CPU/memori/disk ≥90 %, notifikasi peringatan 30 menit
    terakhir, koneksi live terputus.
- **7 angka utama**: gateway (latensi/loss), perangkat online, CCTV online, alert belum dibaca, traffic interface
  utama (download/upload + grafik 10 menit), server (CPU/memori/disk), remote access aktif.
- **Kamera**: gambar kamera online bergiliran per halaman (4/6/9 kamera, ganti tiap 10–60 dtk), diperbarui tiap
  5 dtk dari cache yang sama dengan Video Wall (tidak menambah beban kamera). Bisa disembunyikan. Butuh izin
  `cameras.live`. Pilihan disimpan di browser.
- **Kejadian terbaru**: 12 notifikasi terakhir, live.
- Tombol (muncul saat mouse digerakkan, hilang setelah 4 dtk bersama kursor): Layar penuh (atau tombol **F**),
  tampil/sembunyikan kamera, jumlah kamera, kecepatan ganti, Keluar.
- Layar dijaga tetap menyala (Screen Wake Lock) bila browser mendukung — hanya di HTTPS atau localhost; di alamat
  http LAN atur sleep/screensaver TV secara manual. Status ini tertulis di baris bawah.
- **Sesi**: papan memuat data tiap 60 dtk sehingga sesi tidak habis karena diam, tetapi batas mutlak sesi 12 jam
  tetap berlaku (kontrol keamanan, tidak dilonggarkan): setelah 12 jam TV menampilkan login, dan setelah login
  kembali langsung ke papan NOC. Pakai akun **viewer** khusus untuk TV.

## Batasan yang diketahui
- Bandwidth per perangkat tidak tersedia (server ini bukan gateway); halaman Traffic menyatakannya.
- Live CCTV memakai MJPEG substream yang ditranskode server (hemat bandwidth, frame rate dibatasi);
  jumlah stream bersamaan dibatasi `cameras.max_streams` di `config/nexus.yaml`.
- Grafik CPU di System Health hanya sejak halaman dibuka (riwayat kesehatan tidak disimpan).
- Belum ada aplikasi Android native; PWA lewat Chrome adalah antarmuka mobile.

## Sesi: jam, logout otomatis, sapaan & musik

- **Jam berjalan** di top bar (hari, tanggal, jam:menit:detik) dan **hitung mundur logout otomatis** (⏱ 29:59).
- **Logout otomatis** setelah tidak ada aktivitas (gerakan mouse, klik, scroll, tombol, sentuhan) selama waktu idle sesi
  server (`security.session_idle_minutes`, default 30 menit; dikirim di `GET /api/auth/status` sebagai
  `idle_logout_seconds`). Aktivitas di tab NEXUS mana pun di browser yang sama dihitung (localStorage). Satu menit
  sebelumnya muncul peringatan dengan tombol *Tetap masuk*. Di **Mode NOC / TV** dan **Video Wall** (layar dinding)
  timer dijeda. Logout memanggil `POST /api/auth/logout` (sesi server benar-benar ditutup); tab lain ikut keluar.
- **Setelah login**: popup "Siapa nama Anda?" lalu **SELAMAT DATANG KEMBALI <NAMA>** dengan musik energik.
  Nama hanya disimpan di browser (localStorage `nexus.name.<username>`), diisi otomatis pada login berikutnya.
- **Setelah logout** (tombol Keluar atau otomatis): **SAMPAI JUMPA KEMBALI <NAMA>** dengan musik sedih-atmosferik.
- **Musik** (`static/js/music.js`): dua komposisi orisinal yang disintesis langsung di browser dengan Web Audio API
  (synthwave/future bass 112 BPM untuk sapaan; piano + pad + reverb 64 BPM untuk perpisahan). Tidak ada file audio,
  tidak ada lisensi, tidak perlu internet. Aturan musik: **musik login berulang sampai 1 jam** dan hanya berhenti lebih cepat bila logout (tombol Keluar atau
  otomatis) — saat itu langsung berganti ke musik logout. **Musik logout juga berulang sampai 1 jam**, tetap berbunyi
  setelah *Login kembali* ditekan, dan baru berhenti saat login berhasil (username + password, juga 2FA) — lalu
  berganti ke musik login. Password salah tidak menghentikannya. Setelah 1 jam musik ditutup dengan akor penutup.
  Tab di latar belakang tetap bersuara (penjadwalan ±75 detik ke depan karena browser memperlambat timer).
  Tombol 🔊/🔇 ada di popup, di top bar, dan di halaman login; pilihannya disimpan di browser.  Browser hanya
  mengizinkan suara setelah ada klik/tombol di halaman; klik *Masuk* sudah memenuhi syarat itu.
- **Kredit**: popup sapaan (nama, SELAMAT DATANG KEMBALI, SAMPAI JUMPA KEMBALI) menampilkan "Code by Dani" di bagian bawah (`CREDIT` di `static/js/session_ux.js`).
