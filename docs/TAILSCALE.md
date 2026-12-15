# NEXUS — Tailscale (Tahap 9)

## Arsitektur di server ini
Server ini menjalankan **dua instance Tailscale yang terpisah**:

| Instance | Tailnet | Mode | Peran di NEXUS |
|---|---|---|---|
| Sistem (`/run/tailscale/tailscaled.sock`, root, `tailscale0`) | server Headscale pihak lain | kernel | **Tidak disentuh sama sekali**: NEXUS tidak membaca, memanggil, atau mengubahnya |
| NEXUS (`data/tailscale-user/tailscaled.sock`, user `nexus`, `nexus-tailscaled.service`) | `<tailnet-anda>.ts.net` (tailscale.com, milik administrator) | userspace | **Jalur remote utama** |

```
HP Android (Tailscale app)
   │  WireGuard (tailnet <tailnet-anda>.ts.net), ACL: hanya tcp:443 ke tag:nexus
   ▼
tailscaled userspace (nexus-server, 100.77.9.26)
   │  tailscale serve: https://nexus-server.<tailnet-anda>.ts.net  (sertifikat Let's Encrypt via Tailscale)
   ▼  http://127.77.0.1:8000   ← listener proxy tepercaya NEXUS (header X-Forwarded-For / Tailscale-User-* dipercaya)
NEXUS (uvicorn)  — juga listen 127.0.0.1:8000 untuk akses lokal (header proxy dibuang)
```

## Keamanan
- **ACL tailnet** (dipasang administrator di admin console):
  ```json
  {
    "tagOwners": { "tag:nexus": ["autogroup:admin"] },
    "grants": [
      { "src": ["autogroup:member"], "dst": ["autogroup:self"], "ip": ["*"] },
      { "src": ["autogroup:member"], "dst": ["tag:nexus"], "ip": ["tcp:443"] }
    ]
  }
  ```
  Server diberi tag `tag:nexus`. Filter yang diterima server: hanya TCP 443 ke 100.77.9.26 / fd7a:115c:a1e0::fa2f:91b.
- Alasannya: tailscaled mode userspace meneruskan *setiap* koneksi tailnet ke 127.0.0.1:<port>, sehingga tanpa ACL
  layanan localhost (MySQL 3306, CUPS 631, 8081, NEXUS 8000) ikut terbuka. Shields-up menutupnya tetapi juga
  memblokir `tailscale serve`, jadi pembatasan dilakukan dengan ACL. Bila ACL dihapus, adapter NEXUS akan
  menampilkan `localhost_exposure` WARNING → nyalakan lagi `--shields-up=true`.
- Header proxy hanya dipercaya pada listener `proxy.tcp_listen` (127.77.0.1:8000). Alamat itu tidak dijangkau oleh
  penerusan userspace (yang selalu ke 127.0.0.1). Proses lokal di server masih bisa terhubung ke alamat itu; dampaknya
  hanya IP/identitas yang tercatat, bukan autentikasi.
- Unix socket (`proxy.unix_socket`) juga didukung, tetapi `tailscale serve` ke unix socket membutuhkan root.
- Identitas Tailscale (`Tailscale-User-Login`) hanya dicatat di audit; **login NEXUS tetap wajib**.
- Pengakses lewat tailnet diperlakukan sebagai remote (alamat 100.x bukan LAN) → CCTV otomatis substream.

## Perintah operasional
```bash
TS="sudo -u nexus tailscale --socket=/opt/nexus-network/nexus/data/tailscale-user/tailscaled.sock"
$TS status                    # status tailnet NEXUS
$TS serve status              # https://nexus-server.<tailnet-anda>.ts.net -> http://127.77.0.1:8000
$TS serve --https=443 off     # mematikan akses HTTPS remote
$TS set --shields-up=true     # menutup semua akses masuk (darurat)
systemctl status nexus-tailscaled            # service (user nexus, userspace, mulai otomatis saat boot)
sudo systemctl restart nexus-tailscaled
sudo scripts/check_tailscale.sh              # PASS/WARNING/FAIL kedua instance (read-only)
```
Status dan pengaturan (`serve`, prefs, login) tersimpan di `data/tailscale-user/` (milik `nexus`, 0700) dan
bertahan setelah restart/reboot. Unit dipasang oleh `sudo scripts/install_tailscale.sh --userspace`.

## Uji yang dijalankan NEXUS (adapter `tailscale`, mode userspace)
daemon, control_plane, derp_udp, peer_ping (ping nyata ke peer), localhost_exposure (shields-up/ACL),
serve_config, nexus_proxy (GET /api/health lewat listener tepercaya), remote_request_seen (bukti request nyata
dari tailnet dalam 24 jam). NEXUS hanya memakai socket instance-nya sendiri; tanpa socket itu adapter berstatus
NOT CONFIGURED dan **tidak pernah** jatuh ke `tailscaled` sistem (path `/run/tailscale/…` ditolak).

## Keterbatasan
- Tanpa root, `tailscale serve` tidak dapat ke unix socket; dipakai listener loopback khusus.
- Kunci node bertag tidak kedaluwarsa; mencabut akses dilakukan dari admin console (Machines → Remove).
