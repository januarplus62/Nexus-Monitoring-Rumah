# Keamanan Server (SSH, port, firewall, intrusion detection)

Menu **Keamanan Server** memantau keamanan server NEXUS sendiri: login SSH, brute-force, port yang terbuka,
port scan, UFW, Fail2ban, koneksi jaringan, proses berat, integritas file, user/sudo, auditd dan AIDE.

**Fitur ini hanya memantau.** NEXUS tidak pernah mengubah sshd, UFW, Fail2ban, user, atau konfigurasi sistem
lainnya, dan tidak memblokir IP. Perubahan tetap dilakukan administrator lewat skrip `/opt/nexus-security`.
Skrip itu membuat backup, memvalidasi konfigurasi, dan melakukan rollback otomatis. Dashboard hanya menampilkan
perintah yang perlu dijalankan.

## Arsitektur

```
NEXUS (user nexus, tanpa root)                          root
┌───────────────────────────────┐   unix socket   ┌──────────────────────────────────┐
│ server_security/monitor.py    │ ──────────────▶ │ nexus-sec.service (baca saja)    │
│  - deteksi & baseline         │ /run/nexus-sec/ │  ss -tunap · journalctl (sshd,   │
│  - tabel serversec_* (SQLite) │  nexus-sec.sock │  kernel UFW, sudo) · ufw status  │
│  - notifikasi (Telegram,      │                 │  fail2ban-client status · sshd -T│
│    webhook, e-mail)           │                 │  hash file sensitif · ausearch · │
│  - API /api/server-security/* │                 │  laporan AIDE                    │
└──────────────┬────────────────┘                 └──────────────────────────────────┘
               │ baca (0644)
               ▼
/opt/nexus-security/reports/status.json  (ditulis tiap menit oleh nexus-ssh-monitor.timer)
```

Sumber data, berurutan dari yang paling lengkap:

1. **Helper `nexus-sec`** (opsional, disarankan)
   - Proses root kecil, hanya memakai pustaka standar Python.
   - Hanya menjawab 12 pertanyaan tetap, tidak menerima perintah bebas, dan tidak bisa mengubah apa pun.
   - Hanya user `nexus` yang boleh bertanya (diperiksa dengan SO_PEERCRED).
2. **`status.json`** dari `/opt/nexus-security`
   - Berisi ringkasan login, status service, IP yang di-ban Fail2ban, dan Tailscale.
3. **Data yang bisa dibaca user `nexus` sendiri**
   - `ss` (tanpa nama proses), `/proc`, `/etc/passwd`, `/etc/group`, dan file konfigurasi yang world-readable.

Jika satu sumber gagal, hanya panel yang bergantung padanya yang kosong. Bagian NEXUS lainnya tetap berjalan.

## Instalasi

Semua langkah di bawah bersifat opsional. Tanpa langkah apa pun, halaman tetap berjalan dengan sumber 2 dan 3.

### 1. Helper baca-saja `nexus-sec` (disarankan)

```bash
cd /opt/nexus-network/nexus
sudo scripts/install-security-helper.sh            # --user NAMA bila akun service bukan "nexus"
```

Skrip ini melakukan hal berikut:
- Menyalin `server_security/nexus_sec.py` ke `/usr/local/lib/nexus-sec/` (milik root, sehingga akun `nexus` tidak bisa mengubah kode yang berjalan sebagai root).
- Memasang `nexus-sec.service` lalu menjalankannya.
- Menguji setiap operasi lewat socket dari dalam sandbox service.

sshd, UFW dan Fail2ban tidak disentuh.

Contoh hasil pemeriksaan:

```
  status        ok
  ports         ok
  ssh_journal   ok
  ...
  audit         n/a   auditd is not installed
```

Sandbox service:
- `ProtectSystem=strict`, `ProtectHome=read-only`, `IPAddressDeny=any`, `MemoryMax=256M`.
- Capability hanya `CAP_DAC_READ_SEARCH` (membaca file/log), `CAP_SYS_PTRACE` (`ss -p`: nama proses per port), `CAP_NET_ADMIN` (`ufw status` membaca firewall) dan `CAP_CHOWN` (grup socket).
- Satu-satunya file yang boleh ditulis adalah `/run/ufw.lock`, kunci yang dipakai `ufw status`.

Hapus: `sudo scripts/uninstall-security-helper.sh`. NEXUS akan kembali memakai sumber 2 dan 3.

### 2. auditd + AIDE (intrusion detection)

```bash
scripts/install-auditd-aide.sh --plan          # tampilkan SEMUA perubahan; tidak mengubah apa pun
sudo scripts/install-auditd-aide.sh --apply    # backup → ketik "YA" → pasang
sudo scripts/install-auditd-aide.sh --status
sudo scripts/install-auditd-aide.sh --uninstall [--purge-packages]   # rollback
```

**Yang dipasang:**
- Paket `auditd`, `aide` dan `aide-common`, dengan `--no-install-recommends` (tidak memasang mail server).

**Aturan audit** di `/etc/audit/rules.d/90-nexus.rules`. Aturan ini hanya mengamati dan tidak memakai mode immutable, sehingga selalu bisa dihapus lagi. Kunci yang dipakai:

| Kunci | Yang diamati |
|---|---|
| `nexus-ssh` | `sshd_config(.d)`, `authorized_keys` |
| `nexus-identity` | `passwd`, `group`, `shadow`, `gshadow` |
| `nexus-sudo` | `sudoers(.d)` dan eksekusi `sudo` |
| `nexus-firewall` | `/etc/ufw`, `/etc/fail2ban`, `nftables.conf` |
| `nexus-cron` | crontab |
| `nexus-systemd` | unit di `/etc/systemd/system` |
| `nexus-sensitive` | `hosts`, `ld.so.preload`, `pam.d` |
| `nexus-modules` | load/unload modul kernel |

**Pemeriksaan AIDE:**
- `nexus-aide-check.timer` berjalan setiap hari pukul 04:15 dengan nice 19 dan IO idle.
- Laporannya ditulis ke `/var/log/nexus-aide/latest.log` (root 0600). Helper merangkumnya untuk NEXUS.
- Database pertama dibuat di latar belakang dan butuh beberapa menit.
- `dailyaidecheck.timer` bawaan paket dimatikan agar disk tidak dipindai dua kali. Timer itu dipulihkan saat `--uninstall`.

**Backup:** `/var/backups/nexus-auditd-aide/<waktu>/` berisi `/etc/audit` dan `/etc/aide` sebelum perubahan, ditambah daftar paket yang dipasang oleh skrip.

### 3. Notifikasi e-mail

Buka **Notification Center → Aturan & kanal → E-mail (SMTP)** dan isi kolom berikut:
- Server SMTP, port, keamanan (STARTTLS atau SSL/TLS), username, pengirim dan penerima (maksimal 10).
- Tekan **Simpan**, lalu **Simpan password** (disimpan terenkripsi AES-256-GCM dan tidak pernah ditampilkan lagi).
- Uji dengan **Kirim tes**.

Catatan:
- Sertifikat TLS selalu diverifikasi.
- SMTP tanpa TLS hanya diizinkan ke relay di alamat IP privat.
- Untuk Gmail atau Workspace, gunakan *app password*.

## Konfigurasi (`config/nexus.yaml`)

```yaml
server_security:
  enabled: 1                                            # 0 = modul mati (halaman kosong)
  socket: /run/nexus-sec/nexus-sec.sock                 # helper baca-saja
  status_json: /opt/nexus-security/reports/status.json  # ringkasan dari /opt/nexus-security
```

Ambang deteksi diatur di API `PUT /api/server-security/settings` (hak `system.manage`) dan disimpan di database:

| Setting | Bawaan | Arti |
|---|---|---|
| `bruteforce_count` / `bruteforce_window_s` | 5 / 600 | percobaan gagal per IP dalam jendela → "Brute-force SSH" |
| `portscan_ports` / `portscan_window_s` | 10 / 60 | jumlah port berbeda yang diblokir UFW dari satu IP → "Port scan" |
| `conn_surge_factor` / `conn_surge_min` | 3.0 / 200 | koneksi aktif > max(min, faktor × median 1 jam), dua sampel berturut-turut |
| `heavy_cpu_percent` / `heavy_samples` | 90 / 6 | proses ≥ 90 % CPU selama 6 × 30 detik |
| `ignore_networks` | `[]` | CIDR yang tidak pernah dilaporkan sebagai brute-force/scan (mis. server monitoring) |
| `outbound_alerts` | `true` | peringatkan pola koneksi keluar baru (setelah 24 jam belajar) |
| `defer_covered_alerts` | `true` | lihat "Alert ganda" di bawah |

## Deteksi dan notifikasi

| Kejadian | Tingkat | Kategori notifikasi |
|---|---|---|
| Brute-force SSH (≥ N percobaan gagal per IP; satu koneksi dihitung sekali) | kritis | `security.ssh` |
| Login SSH sebagai root | kritis | `security.ssh` |
| Percobaan login root, login memakai password | peringatan | `security.ssh` |
| Login SSH dari IP yang belum pernah login (90 hari) | peringatan | `security.ssh` |
| Login SSH berhasil | info | `security.ssh` |
| Port baru mendengarkan (setelah baseline pertama) | info / peringatan / kritis (terbuka ke jaringan) | `security.ports` |
| Port scan (dari log UFW BLOCK; multicast/broadcast diabaikan) | peringatan | `security.ports` |
| UFW tidak aktif | kritis | `security.firewall` |
| Aturan UFW berubah, Fail2ban mati, IP baru di-ban | peringatan | `security.firewall` |
| File sensitif berubah/baru/hilang (sudoers, sshd, authorized_keys, pam, ld.so.preload → kritis) | peringatan / kritis | `security.integrity` |
| User baru (uid 0 → kritis), anggota baru grup sudo/admin (kritis) | info – kritis | `security.integrity` |
| sudo gagal, temuan auditd, temuan AIDE | peringatan | `security.integrity` |
| Lonjakan koneksi, koneksi keluar tidak biasa, proses berat | peringatan | `security.network` |

Semua kejadian disimpan di timeline (`serversec_events`) dan dikirim real-time ke halaman lewat WebSocket. Hanya
peran dengan hak `audit.view` (admin) yang menerimanya.

**Alert ganda.** `/opt/nexus-security` sudah mengirim sendiri alert Telegram untuk login SSH, brute-force, percobaan
root, ban Fail2ban, serta perubahan sshd/UFW/sudoers/authorized_keys. Selama `status.json`-nya segar (kurang dari 5
menit), alert sejenis dari NEXUS hanya disimpan di Notification Center dan tidak dikirim ulang ke
Telegram/webhook/e-mail. Untuk tetap mengirimnya, setel `defer_covered_alerts: false`. Alert yang hanya dimiliki
NEXUS (port, scan, koneksi, proses, user, auditd, AIDE) selalu dikirim sesuai aturan kanal.

**Baseline.** Pemeriksaan pertama menjadi kondisi normal, jadi tidak ada banjir alert saat pertama kali dipasang.
Setelah Anda sendiri mengubah sesuatu (port baru, aturan UFW, user, file), tekan **Terima sebagai baseline** di
halaman. Tombol ini hanya mengubah data NEXUS, bukan server.

## Halaman (tab)

- **Ringkasan**
  - Kartu status: keamanan, login SSH, port, UFW, Fail2ban, koneksi, integritas dan `/opt/nexus-security`.
  - IP mencurigakan dengan skor gabungan dari gagal SSH, port yang dicoba, scan, brute-force dan ban.
  - Kejadian terbaru.
- **SSH**: brute-force per IP dan riwayat login (waktu, hasil, user, IP, metode, fingerprint key). Bisa diekspor ke CSV.
- **Port & koneksi**
  - Port, protokol, alamat, layanan/proses dan status: TERBUKA / DIBLOKIR UFW / LOKAL SAJA / TERTUTUP.
  - Grafik koneksi 24 jam, IP dengan koneksi terbanyak, proses terberat (CPU/memori).
- **Firewall & Fail2ban**: aturan UFW bernomor, jail (gagal/diblokir, maxretry/findtime/bantime, whitelist `ignoreip`) dan riwayat ban/unban.
- **Integritas & admin**
  - Perubahan file sensitif, user/grup administrator, auditd, AIDE.
  - Aktivitas sudo. Hanya nama program yang disimpan; argumen tidak disimpan karena bisa berisi password.
- **Hardening**: 18 pemeriksaan dengan nilai sekarang dan perintah perbaikan `/opt/nexus-security`. Hanya ditampilkan, tidak dijalankan.
- **Log live**: kejadian real-time.

## API

Semua endpoint ada di `/api/server-security`:
- Endpoint baca membutuhkan `audit.view`.
- Endpoint ubah membutuhkan `system.manage` dan dicatat di audit log.

| Metode | Path | Isi |
|---|---|---|
| GET | `/overview` | ringkasan semua kartu |
| GET | `/ports` · `/connections?hours=` · `/processes` | port, koneksi + riwayat, proses |
| GET | `/ssh?kind=success\|failed\|probe&limit=` | riwayat SSH |
| GET | `/suspicious?hours=` · `/bans` · `/firewall` | IP mencurigakan, ban, UFW/Fail2ban |
| GET | `/events?kind=&severity=&before=` · `/integrity` · `/hardening` | timeline, integritas, checklist |
| GET | `/export/ssh\|events\|suspicious\|ports` | CSV (aman untuk spreadsheet) |
| GET/PUT | `/settings` | ambang deteksi |
| POST | `/baseline/ports\|files\|identity\|ufw\|all` | terima kondisi sekarang sebagai normal |
| POST | `/refresh` | jalankan semua pemeriksaan sekarang |

Tidak ada endpoint yang menjalankan perintah, mengubah firewall/SSH, atau memblokir IP.

## Hardening SSH yang aman (dijalankan administrator)

NEXUS tidak menerapkan konfigurasi. Langkah yang disarankan, memakai skrip yang sudah ada di server:

1. Jangan menutup sesi SSH yang sedang aktif.
2. `sudo /opt/nexus-security/scripts/apply_ssh.sh final`
   - Skrip ini membuat backup, memvalidasi dengan `sshd -t`, lalu memuat ulang.
   - Jika tidak dikonfirmasi, rollback berjalan otomatis.
   - Profil `final` menolak dijalankan bila belum ada login SSH key yang berhasil.
3. Dari terminal kedua, uji login baru dengan SSH key.
4. Jika berhasil: `sudo /opt/nexus-security/scripts/confirm.sh`. Jika gagal, tunggu rollback otomatis.
5. Untuk firewall: `sudo /opt/nexus-security/scripts/apply_firewall.sh final`, lalu `confirm.sh`. Rollback otomatis setelah 10 menit.
6. Jalur darurat: dari console fisik, jalankan `sudo /opt/nexus-security/scripts/rollback.sh`.

## Pengujian

```bash
.venv/bin/python -m pytest -q tests/test_server_security.py        # 51 tes, tanpa menyentuh sistem
```

Yang diuji:
- **Parser**: `ss`, pesan sshd, UFW, Fail2ban, ausearch, AIDE, passwd/group.
- **Helper**:
  - operasi tidak dikenal ditolak;
  - nilai cursor/limit/since divalidasi;
  - argv tetap tanpa shell;
  - argumen sudo dibuang;
  - isi file tidak pernah dikirim;
  - SO_PEERCRED lewat socket sungguhan.
- **Monitor**:
  - baseline dan port baru;
  - status TERBUKA/DIBLOKIR;
  - brute-force, root dan IP baru;
  - alert ganda;
  - port scan;
  - fallback tanpa helper;
  - integritas, user dan sudo;
  - Fail2ban dan UFW;
  - proses berat, lonjakan koneksi dan koneksi keluar.
- **Notifikasi**: alert lokal saja dan kanal e-mail (STARTTLS, password tidak pernah muncul di error).
- **API**: hak akses viewer/operator/admin, validasi input, audit log dan CSV.

Setelah helper terpasang, periksa langsung:

```bash
sudo /usr/bin/python3 -I /usr/local/lib/nexus-sec/nexus_sec.py --check
```

## Pemulihan

| Masalah | Tindakan |
|---|---|
| Halaman: "Helper … belum terpasang" | `sudo scripts/install-security-helper.sh` |
| Satu operasi FAIL di `--check` | `journalctl -u nexus-sec -n 50`. Panel lain tetap berjalan. |
| status.json "tidak segar" | `systemctl status nexus-ssh-monitor.timer` (milik `/opt/nexus-security`) |
| Banyak alert setelah perubahan yang disengaja | **Terima sebagai baseline** di tab terkait |
| Ingin mematikan modul | `server_security.enabled: 0` di `config/nexus.yaml`, lalu restart NEXUS |
| Hapus helper / auditd / AIDE | `sudo scripts/uninstall-security-helper.sh` · `sudo scripts/install-auditd-aide.sh --uninstall` |

## Keterbatasan

- **Tanpa helper**: log SSH hanya berasal dari `status.json` (50 login terakhir), sehingga brute-force dan scan tidak terdeteksi oleh NEXUS. `/opt/nexus-security` tetap mendeteksinya. Nama proses per port dan aturan UFW juga tidak terbaca.
- **Login lewat tailnet** NEXUS tercatat dari 127.0.0.1, karena SSH diteruskan ke loopback. "IP baru" untuk jalur ini tidak bermakna. Identitas perangkat terlihat di Remote Access Center.
- **Port scan** hanya terlihat untuk paket yang diblokir dan dicatat UFW (logging `low`). Scan ke port yang diizinkan tidak tercatat sebagai blokir.
- **Pemakaian bandwidth per proses** tidak diukur, hanya jumlah koneksi. Traffic per interface ada di Traffic Monitoring.
- **Integritas** bergantung pada hash yang dibaca oleh root. Penyerang yang sudah menjadi root dapat memalsukan data, jadi hasil AIDE paling kuat jika database-nya disalin keluar server.
- **Baseline koneksi keluar** belajar selama 24 jam pertama. Pola yang sudah ada saat itu dianggap normal.
