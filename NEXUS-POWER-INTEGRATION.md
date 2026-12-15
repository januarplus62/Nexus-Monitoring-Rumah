MASTER PROMPT — NEXUS-MONITORING

INTEGRATED PLN ELECTRICITY MONITORING MODULE

Bertindaklah sebagai Senior Software Engineer, System Architect, IoT Engineer, Network Engineer, dan Cybersecurity Engineer.

Saya ingin mengembangkan sistem yang sudah ada bernama NEXUS-MONITORING dengan menambahkan modul baru bernama PLN ELECTRICITY MONITORING SYSTEM.

PENTING:

Modul monitoring PLN BUKAN aplikasi terpisah dan BUKAN dashboard baru.

Modul PLN harus diintegrasikan langsung ke dalam NEXUS-MONITORING sehingga seluruh fitur monitoring berada dalam SATU APLIKASI, SATU DASHBOARD, SATU SISTEM LOGIN, dan SATU DATABASE TERINTEGRASI apabila sesuai dengan arsitektur yang sudah ada.

Jangan membangun ulang NEXUS-MONITORING dari awal.

Pertahankan seluruh fitur, konfigurasi, database, autentikasi, desain, dan fungsi yang sudah berjalan.

Lakukan analisis repository terlebih dahulu sebelum mengubah kode.

---

1. TUJUAN PENGEMBANGAN

Tambahkan kemampuan monitoring listrik PLN prabayar ke dalam NEXUS-MONITORING.

Sistem harus dapat:

1. Memantau sisa token listrik dalam satuan kWh.
2. Mencatat riwayat pembelian token PLN.
3. Membaca konsumsi listrik secara berkala.
4. Menampilkan grafik penggunaan listrik.
5. Menganalisis estimasi waktu habisnya token.
6. Mengirim notifikasi Telegram ketika token hampir habis.
7. Memantau beberapa meteran listrik.
8. Mengintegrasikan perangkat pembaca meteran berbasis ESP32 apabila diperlukan.
9. Mengakses seluruh informasi melalui dashboard NEXUS-MONITORING yang sudah ada.

---

2. SATU DASHBOARD TERPADU

Tambahkan menu baru pada sidebar atau navigasi utama NEXUS-MONITORING dengan nama:

POWER MONITORING

Jangan membuat dashboard terpisah.

Dashboard utama NEXUS-MONITORING harus memiliki navigasi terpadu yang mempertahankan seluruh menu lama.

Contoh struktur navigasi:

- OVERVIEW
- NETWORK MONITORING
- DEVICE MANAGEMENT
- WIFI MONITORING
- CCTV MONITORING
- LAN MONITORING
- POWER MONITORING
- SYSTEM LOGS
- ALERT CENTER
- SETTINGS

Sesuaikan dengan menu aktual yang sudah tersedia di repository. Jangan menghapus menu lama hanya untuk mengikuti contoh ini.

---

3. POWER MONITORING DASHBOARD

Buat halaman POWER MONITORING dengan tampilan modern, profesional, responsive, dan mengikuti desain visual NEXUS-MONITORING.

Tampilkan informasi:

- Sisa listrik aktual (kWh).
- Persentase perkiraan sisa listrik jika kapasitas awal diketahui.
- Daya listrik saat ini (Watt), jika tersedia.
- Tegangan listrik (Volt), jika tersedia.
- Arus listrik (Ampere), jika tersedia.
- Konsumsi listrik hari ini.
- Konsumsi listrik minggu ini.
- Konsumsi listrik bulan ini.
- Riwayat pembelian token.
- Estimasi waktu listrik akan habis.
- Status komunikasi meteran.
- Status perangkat ESP32.
- Waktu pembaruan data terakhir.

Berikan indikator status:

- ONLINE
- OFFLINE
- WARNING
- CRITICAL
- ERROR
- DATA STALE
- MANUAL INPUT

Jangan menampilkan data simulasi sebagai data aktual.

Setiap data harus memiliki sumber, status validitas, dan timestamp.

---

4. INTEGRASI AKUN PLN

Buat modul integrasi akun PLN Mobile dengan pendekatan API-first.

Lakukan investigasi apakah tersedia API resmi PLN yang memberikan akses ke:

- Informasi pelanggan.
- Riwayat pembelian token.
- Detail transaksi token.
- Informasi meteran.
- Sisa kWh aktual.

Ketentuan:

1. Gunakan API resmi dan akses yang diizinkan.
2. Jangan mengarang endpoint API PLN.
3. Jangan melakukan bypass autentikasi.
4. Jangan menyimpan password atau OTP PLN Mobile.
5. Jangan melakukan scraping yang melanggar ketentuan layanan.
6. Jika API resmi tidak tersedia, berikan status NOT AVAILABLE dan sediakan pencatatan transaksi manual.
7. Pisahkan adapter PLN dari modul monitoring utama agar dapat dikembangkan kemudian.

---

5. PEMBACAAN METERAN LISTRIK

Implementasikan arsitektur pembacaan kWh aktual menggunakan perangkat yang kompatibel.

Dukung adapter untuk:

- ESP32.
- Optical meter reader.
- RS485 jika didukung meteran.
- Modbus jika didukung meteran.
- MQTT.
- HTTP REST API.
- Manual meter reading.

Sebelum implementasi, identifikasi merek dan model meteran.

Jangan mengasumsikan semua meteran PLN mempunyai protokol yang sama.

Utamakan metode pembacaan pasif dan tidak mengubah konfigurasi meteran.

Jika pembacaan aktual belum tersedia, tampilkan status DATA NOT CONNECTED dan jangan membuat nilai kWh palsu.

---

6. ELECTRICITY ANALYTICS

Tambahkan sistem analisis konsumsi listrik.

Fitur:

- Grafik pemakaian harian.
- Grafik pemakaian mingguan.
- Grafik pemakaian bulanan.
- Rata-rata konsumsi listrik.
- Perbandingan konsumsi antarperiode.
- Estimasi sisa masa penggunaan token.
- Analisis kenaikan konsumsi listrik.
- Histori pembelian token.
- Histori pembacaan meteran.

Gunakan perhitungan:

Estimasi Hari Tersisa = Sisa kWh / Rata-rata Konsumsi Harian.

Jika data belum cukup, tampilkan DATA INSUFFICIENT.

Jangan menganggap nominal pembelian token sama dengan kWh yang diterima. Gunakan jumlah kWh aktual yang tercantum pada transaksi atau pembacaan meteran.

---

7. TELEGRAM ALERT INTEGRATION

Integrasikan notifikasi PLN dengan ALERT CENTER yang sudah ada pada NEXUS-MONITORING.

Jangan membuat sistem notifikasi terpisah jika NEXUS-MONITORING sudah mempunyai notification engine.

Buat notifikasi:

- Token di bawah 30%.
- Token di bawah 20%.
- Token di bawah 10%.
- Token dalam kondisi kritis.
- Meteran tidak dapat dibaca.
- ESP32 offline.
- Pembacaan data tidak diperbarui.
- Konsumsi listrik tidak normal.
- Pembelian token baru tercatat.

Ambang batas harus dapat diatur melalui dashboard.

Gunakan Telegram Bot yang sudah dikonfigurasi dalam sistem jika tersedia.

Jangan menuliskan token bot secara langsung dalam source code.

---

8. MULTI-METER MANAGEMENT

Sediakan kemampuan mengelola beberapa meteran listrik.

Contoh:

- METER-001: Rumah.
- METER-002: Kantor.
- METER-003: Dapur.
- METER-004: Lokasi lainnya.

Setiap meteran mempunyai:

- ID internal.
- Nomor meter.
- Nama lokasi.
- Merek dan model.
- Golongan listrik jika diketahui.
- Status integrasi.
- Sisa kWh.
- Riwayat konsumsi.
- Riwayat pembelian token.
- Perangkat pembaca meteran terkait.

Lindungi nomor meter dan informasi pelanggan dengan masking.

---

9. INTEGRASI DATABASE

Periksa database NEXUS-MONITORING yang sudah ada.

Jangan membuat database kedua tanpa alasan teknis yang kuat.

Jika database yang ada mendukung kebutuhan modul baru, gunakan database tersebut.

Tambahkan tabel yang diperlukan secara aman, misalnya:

- electricity_meters
- meter_readings
- electricity_usage
- token_transactions
- power_device_registry
- power_notification_settings
- power_integration_logs

Gunakan migration agar perubahan dapat dilacak dan dipulihkan.

Jangan menghapus atau merusak data lama.

---

10. SECURITY DAN ACCESS CONTROL

Gunakan sistem autentikasi NEXUS-MONITORING yang sudah ada.

Jangan membuat sistem login baru.

Terapkan:

- Role-based access control.
- Permission untuk melihat data listrik.
- Permission untuk mengubah konfigurasi.
- API authentication.
- Input validation.
- Audit logging.
- CSRF protection.
- Rate limiting.
- Secure session.
- Environment variable.
- Proteksi database.
- Backup otomatis.

Akses remote tetap menggunakan arsitektur Tailscale yang sudah diterapkan pada NEXUS NETWORK.

Jangan membuka port dashboard ke internet publik tanpa persetujuan.

---

11. INTEGRASI DENGAN OVERVIEW DASHBOARD

Tambahkan widget POWER STATUS pada halaman utama OVERVIEW NEXUS-MONITORING.

Widget menampilkan:

- Sisa listrik.
- Status meteran.
- Konsumsi hari ini.
- Estimasi hari tersisa.
- Peringatan token.
- Waktu pembaruan terakhir.

Pengguna dapat mengklik widget untuk masuk ke halaman POWER MONITORING.

Gabungkan status listrik dengan status monitoring sistem lainnya tanpa mengubah fungsi widget yang sudah ada.

---

12. ARSITEKTUR TEKNIS

Ikuti teknologi yang sudah digunakan oleh NEXUS-MONITORING.

Jangan mengganti framework, database, atau arsitektur yang sudah berjalan tanpa alasan teknis yang kuat.

Jika proyek menggunakan Python Flask, lanjutkan menggunakan Flask.

Jika menggunakan FastAPI, pertahankan FastAPI.

Pisahkan modul PLN secara modular agar tidak mengganggu layanan:

- Network Monitoring.
- CCTV Monitoring.
- Wi-Fi Monitoring.
- LAN Device Monitoring.
- System Monitoring.
- Alert Center.

Pastikan integrasi tidak menyebabkan konflik dependency atau port.

---

13. TAHAP IMPLEMENTASI

Kerjakan secara bertahap.

PHASE 1 — REPOSITORY AUDIT

- Periksa seluruh struktur NEXUS-MONITORING.
- Identifikasi framework.
- Identifikasi database.
- Identifikasi sistem login.
- Identifikasi sistem dashboard.
- Identifikasi API yang tersedia.
- Identifikasi notification engine.
- Identifikasi deployment service.
- Buat laporan perubahan yang diperlukan.

PHASE 2 — ARCHITECTURE DESIGN

Rancang modul POWER MONITORING agar terintegrasi dengan struktur proyek.

PHASE 3 — DATABASE INTEGRATION

Tambahkan tabel dan migration tanpa merusak data yang sudah ada.

PHASE 4 — BACKEND DEVELOPMENT

Implementasikan API dan service pembacaan data listrik.

PHASE 5 — DASHBOARD INTEGRATION

Tambahkan halaman POWER MONITORING dan widget pada OVERVIEW.

PHASE 6 — PLN INTEGRATION

Implementasikan adapter integrasi PLN resmi apabila tersedia.

PHASE 7 — IOT INTEGRATION

Implementasikan ESP32 dan pembacaan meteran sesuai kompatibilitas perangkat.

PHASE 8 — ALERT INTEGRATION

Hubungkan notifikasi listrik ke ALERT CENTER NEXUS-MONITORING.

PHASE 9 — SECURITY AND TESTING

Uji semua fungsi dan lakukan audit keamanan.

PHASE 10 — DEPLOYMENT

Jalankan perubahan pada server Ubuntu dan pastikan seluruh modul lama tetap berfungsi.

---

14. ATURAN WAJIB

1. Jangan membangun aplikasi baru yang berdiri sendiri.
2. Jangan membuat dashboard kedua.
3. Jangan membuat sistem login kedua.
4. Jangan mengganti desain utama tanpa alasan.
5. Jangan menghapus fitur lama.
6. Jangan merusak database yang sudah ada.
7. Jangan membuat API PLN fiktif.
8. Jangan menampilkan data simulasi sebagai data aktual.
9. Jangan mengklaim integrasi berhasil sebelum pengujian.
10. Jangan mengubah konfigurasi sistem tanpa persetujuan.
11. Jangan berhenti hanya pada rancangan atau mockup.
12. Implementasikan source code nyata dan lakukan pengujian.

Jika terdapat keterbatasan API PLN atau kompatibilitas meteran, jelaskan secara teknis dan sediakan alternatif yang aman.

---

15. TARGET AKHIR

Hasil akhir harus berupa satu aplikasi NEXUS-MONITORING dengan seluruh modul lama tetap berfungsi dan tambahan kemampuan POWER MONITORING PLN.

Contoh tampilan menu:

NEXUS-MONITORING
│
├── OVERVIEW
├── NETWORK MONITORING
├── DEVICE MANAGEMENT
├── WIFI MONITORING
├── CCTV MONITORING
├── LAN MONITORING
├── POWER MONITORING (NEW)
│   ├── Electricity Overview
│   ├── Meter Management
│   ├── Token History
│   ├── Electricity Usage
│   ├── Consumption Analytics
│   └── Power Alerts
├── ALERT CENTER
├── SYSTEM LOGS
└── SETTINGS

Semua fitur harus berjalan melalui satu dashboard, satu autentikasi, dan satu sistem manajemen aplikasi.

Mulai dengan audit repository NEXUS-MONITORING. Setelah audit, buat rencana implementasi, kemudian lanjutkan pengerjaan secara bertahap sampai modul POWER MONITORING benar-benar terintegrasi dan siap digunakan.

Prioritas utama adalah STABILITAS, KEAMANAN, KOMPATIBILITAS, DAN TIDAK MERUSAK FITUR YANG SUDAH ADA.
