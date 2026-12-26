# NEXUS — Instalasi & Service systemd (Tahap 13)

## Pemasangan otomatis
`sudo bash setup.sh` dari folder mana saja: memeriksa server, menyalin kode ke `/opt/nexus-network/nexus` (tanpa `data/`,
`logs/`, `.venv`, `.env`), menjalankan `install.sh` di bawah ini, lalu memastikan service aktif. Tutorialnya ada di
[README](../README.md#tutorial-penginstalan--menjalankannya). Pemasangan sungguhan diuji di GitHub Actions (job `install`).

## Manual
```bash
cd /opt/nexus-network/nexus
scripts/install.sh --dry-run          # pratinjau: semua langkah, tanpa mengubah apa pun
sudo scripts/install.sh               # instalasi (bertanya sebelum setiap perubahan)
sudo scripts/install_tailscale.sh --userspace   # opsional: Tailscale khusus NEXUS sebagai service
sudo scripts/check_tailscale.sh       # status Tailscale (read-only)
```
Jalankan di **terminal sendiri** (bukan lewat `!` di Claude Code): installer menanyakan konfirmasi dan password
administrator lewat terminal.

## Langkah `install.sh`
| # | Langkah | Keterangan |
|---|---|---|
| 1 | Versi Ubuntu | 26.04 LTS; lainnya hanya dengan `--force-os` |
| 2–4 | Python ≥ 3.12 & paket sistem | `install_dependencies.sh`: cek; instal paket Ubuntu yang kurang **setelah** konfirmasi |
| – | Akun service | user sistem `nexus` (tanpa shell login, tanpa home); kode tetap milik admin dan read-only bagi service |
| 5–6 | Virtualenv & paket Python | `.venv`, `requirements.txt`, dijalankan sebagai pemilik kode (bukan root) |
| – | Data & log | `data/` dan `logs/` diserahkan ke `nexus` (0700); data lama **dibackup dulu** ke `/var/backups/nexus-data-*.tar.gz` (0600) |
| 7 | Database | `python -m database.manage migrate`, `init-secrets` (kunci master 0600), `check` |
| 9 | Administrator awal | dibuat interaktif bila belum ada admin; password diketik (tidak tampil, tidak tercatat) |
| 10–11 | systemd | `/etc/systemd/system/nexus.service` dari `scripts/systemd/nexus.service.in`, diverifikasi `systemd-analyze`, enable + start |
| 12 | Health check | `scripts/health_check.sh --wait 60` |
| 13 | Alamat dashboard | lokal + URL `tailscale serve` bila ada |

Opsi: `--user NAME`, `--admin NAME`, `--yes`, `--no-start`, `--skip-deps`, `--force-os`, `--dry-run`. Aman dijalankan
ulang (idempoten): langkah yang sudah sesuai dilewati, perubahan unit ditampilkan sebagai diff.

**Tidak dilakukan installer** (butuh keputusan administrator terpisah): instalasi VPN, perubahan UFW/nftables,
IP forwarding, route, port forwarding router.

## `nexus.service`
| Ketentuan | Implementasi |
|---|---|
| Automatic startup | `WantedBy=multi-user.target`, setelah `network-online.target` |
| Restart policy | `Restart=on-failure`, `RestartSec=5`, maks. 5 start dalam 10 menit (`StartLimitBurst`) |
| Service logging | journal (`journalctl -u nexus`) + `logs/nexus.log` (rotasi) |
| Process monitoring | `Type=notify` + `WatchdogSec=120`: NEXUS mengirim `WATCHDOG=1` tiap 30 dtk hanya bila database & API sehat; proses macet dibunuh dan di-restart |
| Graceful shutdown | `SIGTERM` → uvicorn berhenti menerima, engine menghentikan modul (FFmpeg, cloudflared, scan); `TimeoutStopSec=30` |
| Health check | `ExecStartPost=scripts/health_check.sh` (memastikan `/api/health` dijawab proses NEXUS — header `X-Nexus-Instance`) |
| Monitoring lokal tetap jalan | kegagalan remote access hanya menandai status metode; tidak menghentikan service |

Sandbox: user `nexus`, tanpa capability (`CapabilityBoundingSet=` kosong), `NoNewPrivileges`, `ProtectSystem=strict`
(tulis hanya `data/` dan `logs/`), `ProtectHome`, `PrivateTmp`, `PrivateDevices`, kernel/cgroup read-only,
`RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK`, `MemoryMax=1536M`. NEXUS tidak butuh root: tabel
neighbour, ICMP lewat socket tanpa hak khusus (`net.ipv4.ping_group_range`), probe TCP.

Perubahan lokal: `sudo systemctl edit nexus` (drop-in), jangan mengedit file unit hasil installer.
Contoh opsional — membaca handshake WireGuard (`wg show`) butuh CAP_NET_ADMIN, **tidak** diberikan default:
```
[Service]
AmbientCapabilities=CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_ADMIN
```

## Tailscale
- `install_tailscale.sh`: memasang paket Tailscale lewat installer resmi bila belum ada (setelah konfirmasi) dan
  melaporkan tailscaled sistem. tailscaled sistem yang sudah login ke tailnet lain **tidak pernah diubah**.
- `install_tailscale.sh --userspace`: instance kedua milik NEXUS (`nexus-tailscaled.service`, user `nexus`, userspace
  networking, tanpa root/TUN), state di `data/tailscale-user` (identitas node, login, dan konfigurasi `tailscale serve`
  dipertahankan).
- `check_tailscale.sh`: PASS/WARNING/FAIL untuk kedua instance, `tailscale serve`, dan target proxy NEXUS.

## Operasional
```bash
systemctl status nexus            # status
journalctl -u nexus -f            # log
sudo systemctl restart nexus
scripts/health_check.sh
sudo scripts/backup.sh --with-key # backup database terverifikasi (+ salinan kunci master: simpan OFFLINE)
sudo -u nexus .venv/bin/python -m security.manage create-admin|reset-password|unlock|list-users
```
Kunci master (`data/secrets/master.key`) wajib dibackup terpisah: tanpa kunci ini password kamera dan token tidak
dapat didekripsi.

## Uninstall
```bash
sudo systemctl disable --now nexus nexus-tailscaled 2>/dev/null
sudo rm /etc/systemd/system/nexus.service /etc/systemd/system/nexus-tailscaled.service && sudo systemctl daemon-reload
# data tetap di data/ (milik user nexus) — hapus manual bila benar-benar tidak diperlukan
```
