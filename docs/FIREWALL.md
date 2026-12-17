# Firewall Management

## Cakupan (penting)
Server NEXUS **bukan gateway**: perangkat keluar ke internet lewat router ZTE F670 (192.168.1.1). Firewall NEXUS
hanya mengatur lalu lintas **antara perangkat dan server NEXUS ini** (dashboard, SSH, layanan lain di server,
pemantauan). Internet perangkat **tidak** terputus; untuk itu gunakan MAC filter di halaman admin router.

## Arsitektur
| Bagian | Berjalan sebagai | Tugas |
|---|---|---|
| `firewall/firewall_manager.py`, `api/firewall_api.py`, halaman *Firewall Management* | `nexus` (tanpa hak root) | aturan draf di tabel `firewall_rules`, riwayat (audit `firewall.*`), status |
| `firewall/fw_daemon.py` → `/usr/local/lib/nexus-fw/fw_daemon.py`, `nexus-fw.service` | root, hanya `CAP_NET_ADMIN` + `CAP_CHOWN` | satu-satunya yang menyentuh nftables; hanya tabel `inet nexus_fw` |

Keduanya bicara lewat `/run/nexus-fw/nexus-fw.sock` (0660 root:nexus, identitas pemanggil dicek dengan SO_PEERCRED).
Helper tidak pernah menerima teks nftables: ia membangun ruleset sendiri dari alamat yang sudah divalidasi. Salinan kode
helper milik root, sehingga akun `nexus` tidak bisa mengubah kode yang berjalan sebagai root.

## Pengaman (ditegakkan di helper, tidak bisa dilewati dari web)
- UFW dan tabel nftables lain tidak pernah diubah; firewall tidak pernah dimatikan.
- Ditolak (seluruh perubahan batal): alamat/MAC server sendiri, gateway/router, loopback, alamat yang sedang
  tersambung SSH ke server, alamat administrator yang sedang mengubah aturan, jaringan lebih luas dari /16 (IPv4) atau /48 (IPv6).
- Setiap penerapan harus dikonfirmasi dalam 60 detik (`firewall.confirm_timeout`); tanpa konfirmasi — termasuk bila
  NEXUS mati — aturan sebelumnya dipulihkan otomatis. Tombol "Batalkan sekarang" melakukan rollback manual.
- Hanya aturan yang dikonfirmasi disimpan (`/var/lib/nexus-fw/active.json`) dan dipulihkan saat boot.

## Mode blokir
| Mode | Efek |
|---|---|
| **Akses ke server** (`in`) | koneksi yang dimulai perangkat ke server dibuang (`ct direction original`); balasan untuk pemantauan NEXUS (ping, RTSP, ONVIF) tetap lewat |
| **Putus total** (`both`) | semua lalu lintas perangkat ↔ server dibuang, termasuk pemantauan, live view dan rekaman kamera |
| **Izinkan** | pengecualian dari blokir NEXUS (mis. satu IP di dalam jaringan yang diblokir); tidak membuka apa pun di UFW |

Aturan berbasis MAC paling tahan perubahan IP (DHCP). Untuk mode *putus total* berbasis MAC, arah keluar memakai IP
perangkat yang diketahui NEXUS saat penerapan.

## Pemasangan (sekali, oleh administrator)
```bash
cd /opt/nexus-network/nexus
sudo scripts/install-firewall-helper.sh      # memasang & menjalankan nexus-fw.service; tidak ada aturan aktif
#   akun layanan selain 'nexus' (install.sh --user NAMA): sudo scripts/install-firewall-helper.sh --user NAMA
sudo scripts/uninstall-firewall-helper.sh    # mencabut helper dan menghapus tabel inet nexus_fw saja
```
Cek: `systemctl status nexus-fw`, `sudo nft list table inet nexus_fw`, `journalctl -u nexus-fw`.

## Pemakaian
1. Firewall Management → **Tambah aturan** (atau Device Management → perangkat → **Blokir akses ke server…**). Aturan = draf.
2. **Terapkan perubahan** → NEXUS memeriksa dulu (alamat terlindungi, kamera yang terkena) → konfirmasi.
3. Dalam 60 detik tekan **Konfirmasi — koneksi saya normal**, atau **Batalkan sekarang**.
4. Riwayat semua perubahan ada di bagian bawah halaman (juga di Security Center → audit).

## Pengujian
- `tests/test_firewall.py`: nftables **sungguhan** di namespace user+network pribadi (`unshare -rn`, tidak mengubah
  host) dengan dua "mesin" (veth) dan ping nyata: blokir MAC arah masuk (perangkat→server putus, ping server→perangkat
  tetap), putus total, rollback otomatis, pengecualian izin, pemulihan saat restart, penolakan gateway/server/IP admin,
  tabel lain (pengganti UFW) tetap utuh; validasi, perlindungan SSH/MAC, API lengkap + izin + riwayat, helper tidak terpasang.
