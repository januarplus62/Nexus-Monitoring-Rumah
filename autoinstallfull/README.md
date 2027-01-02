# Auto install lengkap

Memasang NEXUS, menghubungkan Tailscale, dan mengatur bot Telegram dalam satu perintah (Ubuntu 26.04 LTS).

```bash
sudo apt update && sudo apt install -y git
git clone https://github.com/januarplus62/Nexus-Monitoring-Rumah.git nexus
cd nexus
sudo bash autoinstallfull/install.sh
```

Lihat rencananya dulu tanpa mengubah apa pun: `bash autoinstallfull/install.sh --dry-run`

| Langkah | Yang terjadi | Yang Anda lakukan |
|---|---|---|
| 1. NEXUS | menjalankan `setup.sh`; dilewati bila NEXUS sudah berjalan | mengetik password admin (minimal 12 karakter) |
| 2. Tailscale | menampilkan link login, lalu mengecek dan memberi peringatan **setiap 10 detik sampai terhubung** | membuat akun bila belum punya, membuka link, login |
| | mengaktifkan alamat `https://...ts.net` untuk HP | mengaktifkan HTTPS di akun Tailscale bila diminta (`l` untuk melewati) |
| 3. Telegram | bertanya mau memakai bot atau tidak. **Tidak** = lanjut ke langkah 4 | bila **ya**: tempel token dari @BotFather, lalu kirim pesan ke bot |
| 4. Selesai | memeriksa dashboard dan menampilkan alamatnya | membuka dashboard |

| Opsi | Kegunaan |
|---|---|
| `--admin NAMA` | username administrator selain `admin` |
| `--hostname NAMA` | nama server di Tailscale (bawaan `nexus-server`) |
| `--skip-tailscale` | melewati Tailscale, misalnya hanya ingin mengatur bot |
| `--force-os` | lanjutkan di Ubuntu selain 26.04 (belum diuji) |

- Terhenti atau menekan Ctrl+C? Jalankan lagi perintah yang sama. Langkah yang sudah selesai dilewati.
- Yang dipakai hanya Tailscale khusus NEXUS (`nexus-tailscaled`). Tailscale lain di server itu tidak dibaca atau diubah.
- Token bot diuji dulu, lalu disimpan terenkripsi. Token tidak tampil di layar dan tidak masuk log.
- Setelah terhubung, batasi akses perangkat lain di akun Tailscale Anda: [docs/TAILSCALE.md](../docs/TAILSCALE.md), bagian Keamanan.
