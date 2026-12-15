# NEXUS Live Location & Weather

Modul **Lokasi & Cuaca** (menu *Lokasi & Cuaca*) menampilkan lokasi, cuaca real-time, prakiraan dan peringatan dini
BMKG. Modul ini terintegrasi dengan Overview, Berita Indonesia, News Ticker dan Notification Center. Tidak ada
aplikasi terpisah: modul ini memakai login, hak akses, database, scheduler, log dan tema NEXUS.

## Dua jenis lokasi

| | **Lokasi NEXUS** | **Lokasi saya (browser ini)** |
|---|---|---|
| Asal | Disimpan administrator dengan tombol **Jadikan lokasi NEXUS** (dengan konfirmasi) | **Detect My Location** (izin browser) atau **Manual Location** |
| Disimpan di | server (`system_settings` `weather.site`), tercatat di audit log tanpa koordinat | tidak disimpan di server; hanya di browser bila pengguna mencentang **Ingat lokasi ini di browser ini** |
| Dipakai untuk | Environment Status di Overview dan Berita, cuaca di ticker, peringatan BMKG dan notifikasi | tampilan pengguna itu saja |
| Pembaruan | otomatis oleh server | saat halaman dibuka, Refresh, dan tiap 10 menit selama halaman terbuka |

**Privasi:**
- Lokasi browser hanya diminta setelah pengguna menekan Detect dan menyetujui penjelasan NEXUS, lalu menyetujui izin
  browser.
- Pengambilannya sekali (`getCurrentPosition`). Tidak pernah memakai `watchPosition`, jadi tidak ada pelacakan di
  latar belakang.
- Koordinat dikirim di body POST, bukan URL, sehingga tidak masuk log akses.
- Untuk permintaan cuaca, koordinat dibulatkan ke 0,01° (±1 km) dan hanya di-cache di memori.
- Path tile peta disamarkan di log.
- Header `Permissions-Policy` diubah dari `geolocation=()` menjadi `geolocation=(self)`: hanya halaman NEXUS sendiri
  yang boleh meminta lokasi, dan browser tetap meminta izin pengguna.
- Geolokasi browser hanya bekerja lewat HTTPS (mis. alamat Tailscale `https://…`) atau localhost. Lewat HTTP biasa,
  NEXUS langsung menawarkan Manual Location.

## Tampilan

1. **Location Card**:
   - nama lokasi, desa/kelurahan, kecamatan, kota/kabupaten, provinsi, negara, latitude/longitude, akurasi GPS;
   - wilayah BMKG (kode desa/kelurahan), yang bisa diganti lewat pencarian atau pilihan bertingkat.
2. **Current Weather Card**:
   - isi: suhu besar, ikon, kondisi, suhu terasa, kelembapan, kecepatan dan arah angin, tekanan, tutupan awan, curah
     hujan, indeks UV, jarak pandang, matahari terbit/terbenam, peluang hujan;
   - sumbernya **Open-Meteo**, berupa analisis model, bukan pengamatan stasiun. Hal ini dinyatakan di kartu.
3. **Hourly Forecast**: 24 jam (suhu, ikon, peluang hujan, angin), dengan grafik suhu dan grafik peluang hujan.
4. **Weekly Forecast**: 7 hari, berisi kondisi langit, suhu min/maks, peluang hujan, angin maksimum dan arahnya.
5. **Prakiraan BMKG**:
   - prakiraan resmi per desa/kelurahan (tiap 3 jam, 3 hari) dengan atribusi BMKG;
   - jarak titik prakiraan BMKG ke lokasi dan waktu analisis ditampilkan;
   - selalu disebut *prakiraan*, bukan pengamatan.
6. **Weather Alert**:
   - peringatan dini cuaca BMKG (nowcast CAP), misalnya hujan lebat, petir, angin kencang dan cuaca ekstrem;
   - urutannya: yang poligonnya mencakup lokasi, lalu provinsi yang sama, lalu wilayah lain;
   - teks BMKG ditampilkan apa adanya, dengan tautan infografis dan dokumen CAP.
7. **Interactive Map**:
   - Leaflet 1.9.4 (disimpan di `static/vendor/leaflet`, checksum npm terverifikasi) dengan tile OpenStreetMap
     lewat proxy NEXUS;
   - penanda lokasi dan lingkaran akurasi;
   - klik peta untuk memilih lokasi manual.
8. **Status Koneksi API**: status ONLINE/OFFLINE, waktu berhasil terakhir, waktu respon dan error untuk Open-Meteo,
   BMKG prakiraan, BMKG peringatan, Nominatim dan peta OSM.

Tombol: **Detect My Location**, **Refresh Location**, **Open Google Maps** (membuka koordinat di tab baru),
**Manual Location** (cari nama tempat via OpenStreetMap atau isi koordinat). Bila izin lokasi ditolak, dialog Manual
Location terbuka otomatis.

## Integrasi

- **Overview → NEXUS Environment Status**:
  - menampilkan Current Location, Current Temperature, Weather Condition, Rain Probability (sekarang dan hari ini) dan
    Last Updated;
  - ada label **STALE DATA** bila data tidak segar, dan baris merah bila ada peringatan BMKG di lokasi NEXUS.
- **Berita Indonesia**: Environment Status ringkas di atas halaman.
- **News Ticker**:
  - menampilkan suhu dan ikon lokasi NEXUS (STALE bila basi);
  - peringatan dini BMKG yang berlaku di lokasi NEXUS tampil paling depan dengan label **BMKG**.
- **Notification Center / Telegram**:
  - kategori baru `weather.alert` ("Peringatan dini cuaca BMKG di lokasi NEXUS");
  - satu notifikasi per peringatan, dikirim ke channel sesuai pengaturan notifikasi.

## Pembaruan otomatis, cache dan STALE DATA

| Data | Interval (bawaan) | Cache |
|---|---|---|
| Open-Meteo, lokasi NEXUS | 10 menit (`interval_minutes` 10–15) | tabel `weather_cache`; bertahan saat restart |
| BMKG prakiraan desa | 60 menit (`bmkg_minutes` 30–720; BMKG memperbarui 2× sehari) | `weather_cache` |
| BMKG peringatan dini | 10 menit (`alerts_minutes` 5–60) | memori; dokumen CAP hanya diambil sekali |
| Lokasi browser | saat diminta | memori: 10 menit (Open-Meteo), 60 menit (BMKG) |
| Alamat (Nominatim) | saat diminta | memori 7 hari; maks. 1 permintaan per detik |
| Tile peta | saat dilihat | disk `data/tiles`, 7 hari, maks. 6000 file |

- **STALE DATA**: data diberi label ini bila pembaruan terakhir gagal, atau umurnya lebih dari 2× interval
  pembaruannya. Data terakhir tetap ditampilkan dengan label tersebut dan pesan error-nya, tidak pernah sebagai data
  real-time.
- **Tanpa data**: bila belum pernah ada data, yang tampil hanya pesan error. NEXUS tidak mengarang angka.
- **Batas permintaan per menit dari NEXUS**:
  - Open-Meteo 30;
  - BMKG prakiraan 20;
  - BMKG peringatan 30 (BMKG mengizinkan 60/menit/IP);
  - Nominatim 40 (dengan jeda 1,1 detik);
  - tile peta 240.

## Sumber data dan ketentuan

| Sumber | Endpoint | Ketentuan |
|---|---|---|
| Open-Meteo | `https://api.open-meteo.com/v1/forecast` | gratis, tanpa API key |
| BMKG prakiraan | `https://www.bmkg.go.id/publik/cuaca/{kode_wilayah_tingkat_iv}` (dokumentasi: https://www.bmkg.go.id/data/prakiraan-cuaca) | **wajib mencantumkan BMKG sebagai sumber**; maks. 60 permintaan/menit/IP |
| BMKG peringatan dini | `https://www.bmkg.go.id/alerts/nowcast/id` (RSS) dan dokumen CAP per peringatan | atribusi BMKG |
| Kode wilayah | `weather/data/wilayah.tsv.gz` dari https://github.com/cahyadsn/wilayah (MIT, Kepmendagri 2025, 91.599 kode) | lihat `weather/data/README.md` |
| Nominatim | `https://nominatim.openstreetmap.org` | maks. 1 permintaan/detik, cache, User-Agent aplikasi |
| Peta | `https://tile.openstreetmap.org` lewat `/api/weather/tile/...` | atribusi © OpenStreetMap contributors; cache |
| Leaflet | `static/vendor/leaflet` (BSD-2-Clause) | |

**Kode desa BMKG.** BMKG tidak menyediakan pencarian kode desa, jadi NEXUS mencocokkan nama hasil reverse geocoding
(OpenStreetMap) dengan kode wilayah Kemendagri. Hasilnya selalu ditampilkan lengkap, misalnya "Gunung Sahari
Selatan, Kemayoran, Kota Administrasi Jakarta Pusat, Daerah Khusus Ibukota Jakarta (31.71.03.1005)", beserta jarak titik prakiraan BMKG ke lokasi. Bila tebakan
salah, wilayahnya bisa diganti lewat **Ganti**.

Semua akses ke luar memakai HTTPS ke host tetap (tidak ada URL dari pengguna), dengan timeout 15 detik dan batas
ukuran. Respons divalidasi dan dinormalisasi: nilai yang tidak masuk akal dibuang, bukan ditampilkan. XML dengan
deklarasi ENTITY ditolak.

## Hak akses dan API

| Metode | Path | Hak |
|---|---|---|
| GET | `/api/weather/summary`, `/site`, `/alerts`, `/wilayah?parent=&q=`, `/tile/{z}/{x}/{y}.png` | view |
| POST | `/api/weather/point` `{lat, lon, adm4?}`, `/geocode/reverse` `{lat, lon}`, `/geocode/search` `{q}` | view |
| PUT / DELETE | `/api/weather/site` | system.manage (audit `weather.site`, `weather.site.clear`) |
| POST | `/api/weather/refresh` | system.manage (audit `weather.refresh`) |

## Instalasi dan konfigurasi

Tidak ada paket Python baru. Leaflet dan data wilayah sudah ada di folder proyek, tanpa CDN.

1. `sudo systemctl restart nexus`. Migrasi 016 membuat tabel `wilayah` dan `weather_cache`. Kode wilayah dimuat sekali
   (±1 detik).
2. **Ctrl+F5** di browser.
3. Buka **Lokasi & Cuaca**, tekan **Detect My Location** (lewat HTTPS) atau **Manual Location**, periksa wilayah BMKG,
   lalu sebagai admin tekan **Jadikan lokasi NEXUS**.

```yaml
weather:
  enabled: 1            # 1 = pembaruan otomatis, 0 = mati (halaman tetap bisa dipakai sesuai permintaan)
  interval_minutes: 10  # Open-Meteo untuk lokasi NEXUS (10-15)
  bmkg_minutes: 60      # prakiraan BMKG (30-720)
  alerts_minutes: 10    # peringatan dini BMKG (5-60)
```

## Pengujian

- `tests/test_weather.py` (11 tes, tanpa internet; memakai respons asli Open-Meteo, BMKG, CAP dan Nominatim di
  `tests/fixtures/weather`):
  - validasi data dan penolakan nilai tidak masuk akal;
  - CAP, poligon, XML ENTITY dan koordinat;
  - pencocokan dan pencarian kode wilayah;
  - jadwal pembaruan, STALE saat gagal maupun saat basi, dan pemulihan;
  - lokasi browser tidak tertulis ke database;
  - peringatan di lokasi menghasilkan notifikasi sekali, peringatan di tempat lain tidak;
  - cache geocoding dan tile, serta batas permintaan;
  - API, hak akses viewer, audit tanpa koordinat, header Permissions-Policy dan penyamaran path tile di log.
- Uji nyata 16-12-2026:
  - desa/kelurahan lokasi uji dikenali dari koordinat dan dicocokkan ke kode BMKG yang benar; titik prakiraan BMKG
    berjarak 0,8 km;
  - Open-Meteo 25,8 °C "Mendung";
  - BMKG mengembalikan 17 slot prakiraan;
  - 11–12 peringatan dini aktif di Indonesia, tidak ada yang mencakup lokasi ini;
  - tile peta dan Nominatim OK.
- Uji browser (Firefox headless): 23/23. Mencakup persetujuan sebelum geolokasi, izin ditolak lalu Manual Location,
  semua kartu, peta Leaflet dengan tile dan penanda, Google Maps, status API, simpan sebagai lokasi NEXUS, chip cuaca
  di ticker, Environment Status di Overview dan Berita, tampilan HP 390 px tanpa scroll horizontal, dan tanpa error
  konsol.

## Batasan

- Prakiraan BMKG hanya mencakup desa/kelurahan di Indonesia. Di luar Indonesia hanya Open-Meteo yang tampil.
- Pencocokan kode desa berbasis nama. Bila nama OpenStreetMap berbeda jauh dari nama Kemendagri, pilih wilayahnya
  secara manual.
- Peringatan dini dicocokkan dengan poligon CAP BMKG. Peringatan tanpa poligon hanya dicocokkan per provinsi.
