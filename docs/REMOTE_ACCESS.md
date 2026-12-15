# NEXUS — Multi Remote Access Engine (Tahap 8)

## Prinsip
- Setiap metode punya adapter sendiri (`nexus_remote/*_manager.py`) dan diperiksa terpisah. Adapter yang error/macet
  (batas `remote.adapter_timeout`, default 60 s) tidak memengaruhi metode lain maupun monitoring lokal.
- Lapisan ini **hanya mengamati**: tidak menginstal paket, tidak login/join/up/down VPN, tidak mengubah firewall,
  routing, atau IP forwarding. Aksi semacam itu akan ditambahkan per adapter sebagai operasi eksplisit yang
  memerlukan persetujuan administrator.
- Pemilihan koneksi bersifat **anjuran**: metode aktif = metode *enabled* dengan status CONNECTED (lalu DEGRADED)
  dan nomor prioritas terkecil. NEXUS tidak pernah memindahkan klien ke metode lain tanpa autentikasi metode itu,
  dan login NEXUS tetap wajib di setiap metode.

## Status
| Status | Arti |
|---|---|
| CONNECTED | Semua uji wajib lulus, **termasuk** NEXUS API dapat dijangkau lewat alamat metode tsb |
| DEGRADED | Sebagian uji wajib lulus (mis. tunnel hidup tetapi NEXUS belum listen di alamat tunnel) |
| DISCONNECTED | Terkonfigurasi tetapi tidak terhubung |
| NOT CONFIGURED | Tidak terinstal / belum disiapkan |
| ERROR | Status tidak dapat ditentukan (perintah gagal, timeout, bug adapter) |

Setiap uji mencatat PASS/FAIL/WARNING/NOT CONFIGURED, nilai yang diharapkan, hasil aktual, bukti, dan rekomendasi.
WARNING tidak pernah dihitung sebagai PASS.

## Uji per metode
| Metode | Uji wajib | Uji tambahan |
|---|---|---|
| Tailscale | daemon, control_plane (Self.Online), derp_udp (`tailscale netcheck`), nexus_api | peer_ping (`tailscale ping` ke peer online; wajib bila ada peer yang bisa di-ping) |
| ZeroTier | service, service_online, network_authorized, nexus_api | peer_paths |
| WireGuard | interface_up, handshake (< 180 s), nexus_api | — (data handshake butuh CAP_NET_ADMIN; tanpa itu WARNING, tidak diasumsikan OK) |
| Cloudflare Tunnel | process, edge_connections (`/ready` metrics), external_https (bila hostname diisi) | dns |
| Direct HTTPS | certificate (masa berlaku ≥ 14 hari), hostname, key_match, local_tls | public_url (gagal dari LAN = WARNING, bisa karena NAT hairpin) |

Plus uji konektivitas internet server (TCP 443 ke 1.1.1.1/8.8.8.8/9.9.9.9).

## Data yang disimpan
- `remote_connections`: status, last_check, last_success, last_error, latency_ms, enabled, priority, config_json
  (hanya setelan non-rahasia; tervalidasi — mis. `metrics_url` hanya boleh 127.0.0.1 untuk mencegah SSRF).
- `remote_events`: `status_changed`, `device_new`, `active_changed`.
- `remote_devices`: peer Tailscale (nama, OS, IP, online, `is_known` = disetujui admin NEXUS).
- Event: `remote.connected|degraded|disconnected|not_configured|device_new|active_changed`.

## API
| Method & path | Izin |
|---|---|
| GET `/api/remote`, `/api/remote/{method}` | view (daftar peer, kunci publik, URL control server hanya untuk `remote.manage`) |
| GET `/api/remote/active`, `/dependencies`, `/events`, `/{method}/guide` | view |
| POST `/api/remote/check`, `/api/remote/{method}/check` | network.scan |
| PATCH `/api/remote/{method}` (enabled, priority, config) | remote.manage (admin), diaudit |
| GET `/api/remote/devices`, PATCH `/api/remote/devices/{id}` (is_known) | remote.manage |

## Konfigurasi (`config/nexus.yaml`)
```yaml
remote:
  check_interval: 120   # 0 = hanya pengecekan manual
  adapter_timeout: 60
```

---

# Tahap 10 — ZeroTier, WireGuard, Cloudflare Tunnel

Semua aksi di bawah ini hanya untuk administrator (`remote.manage`), tercatat di audit log, dan tersedia di
dashboard: **Remote Access Center → Kelola**. NEXUS **tidak** menjalankan perintah root: instalasi paket,
mengaktifkan interface, membuka port UFW/router, dan IP forwarding dilakukan administrator (perintahnya
ditampilkan NEXUS).

## ZeroTier (`nexus_remote/zerotier_manager.py`, `zerotier_central.py`)
- Node lokal: `zerotier-cli -j info/listnetworks/peers` (status online, otorisasi, jalur ke anggota).
- ZeroTier Central API (diverifikasi dari docs.zerotier.com/api-central-examples, 2026-12-14):
  - Legacy Central: `https://api.zerotier.com/api/v1`, header `Authorization: token <token pribadi>`
  - New Central: `https://central.zerotier.com/api/v2`, header `Authorization: Bearer <service account>`
    (service account butuh paket berbayar menurut dokumentasi ZeroTier)
  - dipakai: `GET /network/{id}`, `GET /network/{id}/member`, `POST /network/{id}/member/{node}`
    (`{"config": {"authorized": true}}`, `name`).
- Token disimpan terenkripsi (SecretStore, AES-256-GCM); saat disimpan langsung diverifikasi ke Central bila
  network id sudah diisi. Token tidak pernah dikembalikan API atau ditulis ke log/audit.
- Aksi: simpan/hapus token, daftar anggota, otorisasi/cabut, ganti nama, `join`/`leave` jaringan
  (`zerotier-cli`, butuh akses ke authtoken zerotier-one).
- Anggota Central disinkronkan ke `remote_devices` (kolom `authorized`).

## WireGuard (`nexus_remote/wireguard_config.py`, `wireguard_setup.py`)
- Kunci X25519 via `cryptography`, format identik `wg genkey/pubkey/genpsk` (diuji dengan vektor RFC 7748).
  Setiap perangkat punya pasangan kunci dan preshared key sendiri; duplikat ditolak.
- Kunci privat server & preshared key terenkripsi di database (tabel `wireguard_peers`, migrasi 005).
  Kunci privat perangkat **tidak pernah disimpan**: dibuat di aplikasi WireGuard (disarankan, NEXUS hanya
  menerima kunci publik) atau dibuat NEXUS dan ditampilkan **sekali** dalam file konfigurasi perangkat.
- Validasi: subnet tunnel tidak bentrok dengan jaringan host (LAN, Tailscale), endpoint publik terisi,
  kunci & alamat unik, export sesuai pengaturan, wireguard-tools terpasang, interface aktif sesuai alamat,
  `ip_forward` bila akses LAN diaktifkan.
- Export menulis `data/wireguard/<if>.conf` (0600, direktori 0700). Aktivasi oleh administrator:
  `sudo install -m 600 -o root -g root <file> /etc/wireguard/wg0.conf`, `sudo ufw allow 51820/udp`,
  `sudo systemctl enable --now wg-quick@wg0`, port forwarding UDP di router.
- Syarat jaringan: WireGuard butuh port UDP yang dapat dijangkau dari internet (IP publik, bukan CGNAT),
  atau VPS sebagai perantara. NEXUS tidak bisa memastikan ini dari dalam LAN.

## Cloudflare Tunnel (`nexus_remote/cloudflare_tunnel.py`, `security/cf_access.py`)
- Hanya untuk dashboard/API — bukan VPN. Origin khusus: `proxy.cloudflare_listen` = `127.77.0.2:8000`
  (isi sebagai *service* public hostname di Cloudflare: `http://127.77.0.2:8000`).
- Konektor dikelola NEXUS (opsional, `managed`): `cloudflared tunnel run` sebagai user NEXUS, token lewat
  variabel lingkungan `TUNNEL_TOKEN` (tidak terlihat di `ps`), `--management-diagnostics=false`, metrics di
  `127.0.0.1:20241`, restart otomatis dengan backoff, berhenti bersama NEXUS.
- Aturan ingress yang dikirim Cloudflare dibaca dari log konektor: selain origin NEXUS (dan `http_status`)
  dianggap FAIL (mis. RTSP 554, SSH, database).
- **Cloudflare Access wajib secara default**: setiap request di origin tunnel harus membawa
  `Cf-Access-Jwt-Assertion` yang valid (RS256, `kid` dari `https://<tim>.cloudflareaccess.com/cdn-cgi/access/certs`,
  `iss`, `aud`, `exp`, `nbf`) — sesuai dokumentasi Cloudflare. Bila belum dikonfigurasi, semua request lewat
  tunnel ditolak 403 (fail closed). Login NEXUS tetap wajib sesudahnya.
- Header `Cf-*` dari listener lain dibuang (tidak bisa dipalsukan).
- Video live CCTV lewat tunnel ditolak (403) kecuali administrator mengizinkan secara eksplisit.
- Uji eksternal: request tanpa login ke `https://<hostname>/api/health` harus dihentikan Cloudflare Access
  (redirect ke `cloudflareaccess.com`).

## Akses NEXUS lewat alamat VPN
`proxy.vpn_listen: ["10.77.0.1:8000"]` membuka listener NEXUS pada alamat VPN (IP_FREEBIND: boleh sebelum
interface aktif). Alamat milik interface LAN/Wi-Fi ditolak saat start. Ini **HTTP biasa di dalam tunnel
terenkripsi WireGuard/ZeroTier** — tidak ada TLS dari NEXUS, sehingga cookie sesi tidak bertanda Secure di jalur
ini. Izinkan di UFW hanya untuk interface VPN: `sudo ufw allow in on wg0 to 10.77.0.1 port 8000 proto tcp`.

## Remote Access Cost Center
`GET /api/remote/costs`: fakta per metode (butuh domain / VPS / IP publik, pihak ketiga, link harga resmi) dan
biaya yang **diisi administrator** dari ketentuan terbaru penyedia. NEXUS tidak membeli layanan dan tidak
menjamin paket tetap gratis.

## API tambahan (semua `remote.manage`)
| Endpoint | Fungsi |
|---|---|
| `PUT/DELETE /api/remote/zerotier/token` | simpan (verifikasi) / hapus token Central |
| `GET /api/remote/zerotier/members`, `PATCH …/members/{node}` | anggota, otorisasi, nama |
| `POST /api/remote/zerotier/join`, `/leave` | `zerotier-cli join/leave` |
| `GET/PUT /api/remote/wireguard/server`, `POST …/server/rotate-key` | pengaturan server, ganti kunci |
| `POST /api/remote/wireguard/peers`, `PATCH/DELETE …/peers/{id}`, `POST …/peers/{id}/rotate` | perangkat (konfigurasi sekali tampil) |
| `POST /api/remote/wireguard/export`, `GET …/validate` | tulis file server, validasi |
| `PUT/DELETE /api/remote/cloudflare/token`, `GET …/connector`, `POST …/restart` | token tunnel, status konektor |
| `GET /api/remote/costs`, `PUT /api/remote/costs/{method}` | Cost Center |
