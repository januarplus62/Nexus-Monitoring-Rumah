# NEXUS — Pengujian (Tahap 14)

Tiga lapis pengujian, semuanya dijalankan nyata:

| Lapis | Perintah | Isi |
|---|---|---|
| Unit & integrasi | `.venv/bin/python -m pytest -q` | 295 tes: core, database, discovery, Wi-Fi, traffic, CCTV, security, remote adapters, notifikasi, recovery, installer, runner. Data uji di direktori sementara (tidak menyentuh data produksi). |
| Dashboard (browser) | script Firefox headless (WebDriver BiDi) terhadap instance terpisah | login, navigasi, semua halaman, notifikasi, recovery, mobile 390 px, 0 error console/CSP |
| **Acceptance test** (spesifikasi §23) | `python -m acceptance.runner` | bagian A–D pada host & jaringan nyata, hasil PASS / FAIL / WARNING / NOT CONFIGURED + bukti |

## Acceptance runner
```bash
cd /opt/nexus-network/nexus
# lengkap (termasuk Tailscale milik NEXUS) — dijalankan sebagai user service:
sudo -u nexus .venv/bin/python -m acceptance.runner --out /tmp/nexus-acceptance --record data/nexus.db
# tanpa sudo (Tailscale NEXUS tidak terbaca -> B1 WARNING):
.venv/bin/python -m acceptance.runner --out docs/acceptance
```
Cara kerja:
- Menjalankan **instance NEXUS terpisah** dari source ini (port acak di 127.0.0.1, data sementara, tanpa proxy
  listener) lalu mengujinya lewat API/WebSocket seperti dashboard: scan LAN nyata, Wi-Fi/traffic/ping nyata, probe
  RTSP/ONVIF ke kamera nyata, adapter remote nyata, login nyata. Akun uji memakai password acak yang tidak disimpan;
  instance dan datanya dihapus setelah selesai.
- **Service produksi** hanya diprobe dari luar tanpa kredensial (health, penolakan akses anonim di semua listener,
  konfigurasi restart/watchdog systemd, jalur `tailscale serve`). Tidak ada yang diubah.
- Skenario yang butuh orang & perangkat kedua (Android 4G, internet server diputus, Tailscale dimatikan) dilaporkan
  **WARNING — manual test required** sampai operator mengisi hasil uji manualnya (`--manual`, lihat
  `docs/acceptance/manual-results.example.yaml`; wajib `tested_at` + `evidence`, ditandai "(manual)" di laporan).
- Output: `acceptance-<waktu>.md` (tabel + detail: timestamp, deskripsi, expected, actual, error, evidence,
  recommendation) dan `.json`; `--record` menyimpan ke tabel `connection_tests`. Exit code 1 bila ada FAIL.

Opsi: `--camera-credentials` (meminta username/password kamera lewat prompt tersembunyi; dipakai hanya di
instance uji untuk RTSP/ONVIF/live view, tidak masuk laporan), `--sections ABCD`, `--manual FILE`, `--record DB`, `--out DIR`, `--keep` (simpan direktori instance),
`--tailscale-socket PATH`.
