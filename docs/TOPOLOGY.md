# Topologi jaringan Cyber Flow + Hologram (Overview)

Topologi INTERNET → ROUTER → PERANGKAT di halaman Overview. Memakai monitoring yang sudah ada: tidak ada scanner kedua,
tidak ada migrasi database, tidak ada dependensi baru.

## Cara pakai
- **Klik / ketuk** ikon perangkat, router, atau Internet: panel informasi. Tutup dengan ✕, Esc, atau klik area kosong.
- **Tekan dan geser** ikon perangkat: ikon bergerak sementara dan kembali ke tempatnya saat dilepas. Geser tidak membuka panel.
- **Tampilkan N perangkat offline**: perangkat offline dikelompokkan; yang baru offline selama halaman terbuka tetap terlihat.
- **Animasi** Penuh / Ringan / Mati dan **Kecepatan**: tersimpan di browser. Bila perangkat terlalu lambat, mode Ringan aktif otomatis.
  Pengaturan sistem "kurangi gerakan" (prefers-reduced-motion) selalu mematikan gerakan.

## Arti tampilan
| Tampilan | Arti |
|---|---|
| Biru / cyan / hijau | Online; usia sejak `first_seen` 0–3 hari / lebih dari 3–7 hari / lebih dari 7 hari |
| Abu-abu, titik merah | Offline: tidak menjawab `network.offline_after` scan berturut-turut |
| Abu-abu kebiruan, titik abu-abu | Unknown: tidak dipantau, scan terakhir terlalu lama (> 5 menit), atau server tidak dapat dihubungi |
| NEW | Pertama terdeteksi kurang dari 10 menit lalu |
| Partikel dan petir | Hanya penanda **online**, bukan jumlah data |

Usia dihitung dengan jam server (`server_time` dari `/api/devices`), bukan jam HP.

## Sumber data
| Data | Sumber |
|---|---|
| Perangkat, first_seen, last_seen, status | `GET /api/devices`, detail `GET /api/devices/{id}` |
| Waktu scan terakhir | `GET /api/network/scan` |
| Router dan Internet | `GET /api/network/ping` (`role`: `gateway` / `target`) |
| Ketersediaan 24 jam | `GET /api/uptime/devices/{id}` |
| Traffic (hanya server ini) | event `traffic.realtime` |

Event `/ws` `device.*` dan `network.*` memicu pembacaan ulang (digabung 1,2 detik), cadangan setiap 60 detik.
Internet diukur dengan ping ke `network.ping_targets` di `config/nexus.yaml` (bawaan `1.1.1.1`, setiap `ping_interval`).
Dengan `[]` status Internet tampil NOT AVAILABLE.

## Keterbatasan
- `first_seen` dicatat per MAC sejak NEXUS dipasang. HP dengan MAC acak, atau perangkat yang dihapus lalu muncul lagi, dihitung baru.
- Offline terlihat setelah 2 scan gagal (sekitar 1,5–3 menit).
- OS adalah perkiraan dari TTL. Traffic per perangkat tidak tersedia karena server bukan gateway.
- Container/VM di server (`docker0`, `br-…`, `veth…`) tidak ditampilkan. Paling banyak 150 ikon sekaligus.

## Kode (`static/js/topology/`)
`model.js` klasifikasi status dan usia · `layout.js` posisi dan jalur · `scene.js` SVG diam · `flow.js` satu canvas untuk semua gerakan ·
`drag.js` Pointer Events, geser dan kembali · `info_panel.js` panel · `index.js` data dan siklus hidup. Gaya: `static/css/topology.css`.
Jangan memberi `box-shadow` blur pada induk canvas atau memindahkan ikon yang sedang ditekan di DOM (alasannya ada di komentar kode).

## Pengujian
```bash
.venv/bin/python -m pytest -q tests/test_topology.py
# browser sungguhan (Firefox), server terisolasi, tanpa menyentuh data produksi; perf dijalankan sendirian
.venv/bin/python tests/ui/run_topology.py interact     # lalu: live, responsive, perf
```
