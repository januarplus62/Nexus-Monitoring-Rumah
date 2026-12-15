# Reports (spesifikasi §19: Reports, Export PDF / CSV / Excel)

Menu **Reports**: pilih periode (24 jam, 7/30/90 hari, atau tanggal sendiri) dan bagian laporan, lihat pratinjau,
lalu **Export PDF**, **Export Excel** atau **Export CSV**.

## Sumber angka
Semua angka dihitung saat diminta dari tabel riwayat NEXUS — tidak ada estimasi atau data contoh. Periode tanpa data
ditulis "belum ada data", bukan nol.

| Bagian | Sumber | Isi |
|---|---|---|
| Ringkasan | semua tabel | jumlah perangkat/kamera, uptime CCTV, notifikasi, login, firewall, traffic |
| Perangkat jaringan | `devices`, `device_history` | daftar, perangkat baru, insiden & lama offline, ketersediaan (dari perubahan status online/offline hasil scan) |
| CCTV | `cameras`, `camera_history` | uptime (pemeriksaan online/degraded ÷ semua pemeriksaan), kejadian offline + penyebab, respons rata-rata |
| Traffic server | `traffic_history` (scope interface, tanpa `lo`) | pemakaian per hari & per interface, puncak. Server bukan gateway: pemakaian per perangkat tidak terukur |
| Wi-Fi server | `wifi_history` | persentase tersambung, jumlah putus, sinyal rata-rata/terlemah/terkuat adapter server |
| Notifikasi | `notifications` | jumlah per tingkat & kategori, daftar peringatan & kritis |
| Akses jarak jauh | `remote_events` | kejadian per metode, riwayat |
| Keamanan | `login_history`, `audit_logs` | login berhasil/gagal, login gagal per alamat, aksi audit, perubahan firewall |

## Izin & audit
- Membaca/ekspor: izin `view`. Bagian **Keamanan** juga butuh `audit.view` (viewer tidak bisa memilihnya).
- Setiap export tercatat di audit (`report.export`: format, bagian, periode, ukuran).
- Export dijalankan di thread terpisah, satu per satu, agar pemantauan tidak terganggu.

## Format
- **PDF** (A4 landscape, font DejaVu untuk semua karakter): ringkasan, grafik, tabel (maks. 400 baris per tabel).
- **Excel (.xlsx)**: sheet Ringkasan, satu sheet per tabel (angka asli, filter, header beku), sheet Grafik dengan grafik Excel.
- **CSV** (UTF-8 dengan BOM): satu tabel → `.csv`; beberapa tabel → `.zip` berisi satu CSV per tabel + ringkasan.
- Durasi di Excel/CSV dalam jam, persentase dalam angka 0–100, byte dalam byte.

## Keamanan isi
Nama perangkat, hostname dan pesan notifikasi berasal dari jaringan dan dianggap tidak tepercaya: di Excel ditulis
sebagai teks (tidak pernah formula), di CSV sel yang diawali `= + - @` diberi awalan `'` (mencegah CSV injection), di
PDF teks di-escape.

## Batasan
- Periode maksimal 92 hari; data lebih lama dari `retention_days` (bawaan 90) sudah dihapus oleh retensi.
- Maks. 2000 baris per tabel (Excel/CSV), 400 baris (PDF), 200 baris di pratinjau.
- Laporan terjadwal hanya dikirim ke Telegram (tidak ada email).

## Laporan otomatis ke Telegram
Panel **Laporan otomatis ke Telegram** di halaman Reports (hanya admin, izin `system.manage`).
- **Frekuensi**: harian (periode = hari kemarin 00:00–24:00), mingguan (7 hari sebelum hari kirim, pilih harinya),
  bulanan (bulan kalender sebelumnya, pilih tanggal kirim 1–28). Jam kirim bebas (HH:MM, waktu server).
- **Isi**: file PDF atau Excel sebagai dokumen Telegram + keterangan berisi angka ringkasan tiap bagian. Semua angka
  dihitung dari riwayat tersimpan saat jadwal tiba — sama persis dengan export manual untuk periode yang sama.
- **Tujuan**: bot dan chat yang sama dengan notifikasi (Notification Center → Saluran → Telegram). Token tidak pernah
  ditampilkan atau dicatat; pesan error dibersihkan dari token.
- **Andal**: jadwal yang tiba saat NEXUS mati tetap dikirim bila NEXUS hidup lagi dalam 6 jam; lebih dari itu dicatat
  "terlewat" (tidak dikirim terlambat berhari-hari). Gagal kirim dicoba ulang tiap 10 menit, maksimal 3 kali.
  Satu jadwal tidak pernah terkirim dua kali. Mengaktifkan/mengubah jadwal tidak mengirim jadwal yang sudah lewat.
- **Kirim sekarang**: mengirim periode lengkap terakhir (mis. harian: kemarin) dengan pengaturan tersimpan.
- **Riwayat**: 30 pengiriman terakhir (waktu, pemicu, periode, hasil, ukuran/alasan gagal).
- **Audit**: `report.schedule` (ubah jadwal), `report.schedule.send` (kirim manual oleh user, atau `(jadwal)` otomatis).
- Bawaan: **nonaktif**. Kode: `reports/report_schedule.py`, API `GET/PUT /api/reports/schedule`,
  `POST /api/reports/schedule/send`. Uji: `tests/test_report_schedule.py`.

## Dependensi
`reportlab` (PDF; membawa `pillow`, `charset-normalizer`) dan `xlsxwriter` (Excel) — lihat requirements.txt.

## Pengujian
`tests/test_reports.py`: angka dari riwayat (ketersediaan perangkat 2 jam offline, uptime kamera 50 %, insiden,
traffic harian tanpa `lo`, Wi-Fi putus/sinyal, login), periode kosong jujur, validasi periode, PDF/Excel/CSV valid,
formula berbahaya dinetralkan, API + izin viewer + audit.
