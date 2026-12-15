# NEXUS — Backup & Recovery

## Apa yang perlu dibackup
| Data | Lokasi | Catatan |
|---|---|---|
| Database (perangkat, riwayat, kamera, user, audit, pengaturan) | `data/nexus.db` | SQLite WAL |
| **Kunci master** | `data/secrets/master.key` | tanpa kunci ini password kamera, token Telegram/Cloudflare/ZeroTier, kunci WireGuard **tidak bisa didekripsi** |
| Identitas Tailscale NEXUS + `tailscale serve` | `data/tailscale-user/` | hilang = node harus login ulang |
| Konfigurasi | `config/nexus.yaml` | tanpa secret |

## Backup otomatis
NEXUS membuat backup database **harian** (SQLite backup API, diverifikasi `PRAGMA integrity_check`, 0600) di
`data/backups/`, menyimpan `backup_keep` (default 7) terakhir. Riwayat lebih tua dari `retention_days` (90 hari;
audit minimal 365 hari) dihapus otomatis.

## Backup manual
```bash
cd /opt/nexus-network/nexus
sudo scripts/backup.sh                           # -> data/backups/nexus-<waktu>.db
sudo scripts/backup.sh --dest /media/usb/nexus --with-key   # + salinan master.key (simpan OFFLINE, terpisah)
sudo tar -C /opt/nexus-network/nexus -czf /root/nexus-full-$(date +%F).tar.gz data config   # semua (service boleh jalan)
```

## Restore database
```bash
sudo systemctl stop nexus
sudo -u nexus .venv/bin/python -m database.manage restore data/backups/nexus-20261214-080000.db
#   -> database saat ini disimpan dulu ke data/backups, backup diverifikasi, lalu dimigrasikan ke skema terbaru
sudo systemctl start nexus && scripts/health_check.sh
```
`restore` menolak berjalan bila NEXUS masih menjawab di port-nya.

## Pindah / pasang ulang server
1. Di server lama: `sudo systemctl stop nexus nexus-tailscaled`, salin `data/` dan `config/` (tar seperti di atas).
2. Di server baru: salin source ke `/opt/nexus-network/nexus`, ekstrak `data/` dan `config/`, lalu
   `sudo scripts/install.sh` (data yang ada dipakai: migrasi otomatis, kunci master dipertahankan, admin tidak dibuat
   ulang) dan `sudo scripts/install_tailscale.sh --userspace`.
3. Hanya satu server boleh memakai `data/tailscale-user/` yang sama pada satu waktu.

## Pemulihan otomatis (runtime)
- **systemd**: crash → restart 5 dtk (maks. 5× / 10 menit); macet → watchdog 120 dtk → restart.
- **Recovery manager** (`/api/recovery`, halaman System Health): restart modul yang gagal dengan backoff, hidupkan
  ulang job yang mati, cek database & API sendiri, sinkron ulang setelah router kembali, uji ulang remote setelah
  terputus (15 s … 300 s). Riwayat di `recovery_events`.
- Bila `systemctl status nexus` menunjukkan `start-limit-hit`: perbaiki penyebab (lihat TROUBLESHOOTING.md), lalu
  `sudo systemctl reset-failed nexus && sudo systemctl start nexus`.
