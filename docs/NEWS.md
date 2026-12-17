# NEXUS Indonesia News Aggregator

Modul **Berita Indonesia** mengumpulkan berita terbaru dari RSS resmi portal berita Indonesia secara otomatis dan
menampilkannya di dashboard NEXUS. Tidak ada dashboard terpisah: modul ini memakai login, hak akses, tema dan
database NEXUS yang sudah ada.

## Komponen

| Komponen | Letak | Isi |
|---|---|---|
| **Live News Ticker** | di bawah top bar, di semua halaman kecuali Mode NOC/TV | Label **BREAKING NEWS** merah. Judul berjalan dari kanan ke kiri tanpa henti (loop mulus). Nama portal tampil di setiap judul. Klik judul untuk membuka artikel asli di tab baru. Ticker berhenti saat kursor di atasnya. Tombol ✕ menyembunyikannya (per browser); tampilkan lagi dari halaman Berita. |
| **News Dashboard** | menu **Berita Indonesia → tab Berita** | Kartu berita berisi judul, ringkasan singkat, portal, waktu terbit, kategori dan tombol **Baca selengkapnya** ke artikel asli. Filter kategori (14 + Semua), filter sumber dan pencarian; tombol *Muat lebih banyak*. |
| **Source Monitoring** | menu **Berita Indonesia → tab Pemantauan Sumber** | Semua portal: status RSS ONLINE/OFFLINE, pengambilan terakhir, berhasil terakhir, jumlah berita (di feed / baru / tersimpan), waktu respon dan pesan error. Administrator dapat **Uji** dan **Ubah** (URL feed, aktif/nonaktif). |

Kartu ringkasan di atas halaman menampilkan jumlah berita tersimpan, jumlah Breaking News, sumber yang online dan
**waktu pembaruan terakhir**.

## Sumber berita (divalidasi 16-12-2026)

| Portal | URL feed bawaan | Kategori bawaan | Hasil uji |
|---|---|---|---|
| ANTARA News | https://www.antaranews.com/rss/terkini.xml | Nasional | ONLINE, 50 berita |
| CNN Indonesia | https://www.cnnindonesia.com/rss | Nasional | ONLINE, 60 (dibatasi 60 per feed) |
| Detikcom | https://news.detik.com/berita/rss | Nasional | ONLINE, 60 |
| CNBC Indonesia | https://www.cnbcindonesia.com/news/rss | Nasional | ONLINE, 60 |
| Tempo.co | https://rss.tempo.co/nasional | Nasional | ONLINE, 50 |
| Republika | https://republika.co.id/rss | Nasional | ONLINE, 15 |
| RRI | https://www.rri.co.id/rss | Nasional | ONLINE, 50 |
| VOI | https://www.voi.id/rss | Nasional | ONLINE, 9 |
| CNA Indonesia | https://www.cna.id/api/v1/rss-outbound-feed?_format=xml | Nasional | ONLINE, 20 |
| Mongabay | https://www.mongabay.co.id/feed | Lingkungan | ONLINE, 20 (tanggal berformat Indonesia, mis. "15 Des 2026") |
| Kontan | https://nasional.kontan.co.id/rss | Ekonomi | ONLINE, 25. `www.kontan.co.id/rss` mengembalikan halaman HTML, `rss.kontan.co.id` gagal TLS |
| Liputan6 | https://feed.liputan6.com/rss/news | Nasional | ONLINE, 50 (`/rss` = 404) |
| Kumparan | https://lapi.kumparan.com/v2.0/rss/ | Nasional | ONLINE, 25 |
| **Kompas.com** | *(kosong, nonaktif)* | Nasional | Tidak ada RSS publik yang aktif (semua alamat 404) |
| **Tribunnews** | https://www.tribunnews.com/rss | Nasional | **OFFLINE: HTTP 403**, situs menolak permintaan otomatis dari server ini |

Daftar sumber berasal dari daftar administrator ditambah sumber awal (migrasi 014 dan 015). **Kategori bawaan** dipakai
bila berita tidak cocok dengan aturan kategori mana pun. Contohnya, berita Mongabay jatuh ke Lingkungan, bukan Nasional.

NEXUS tidak mengakali blokir situs: tidak memalsukan browser dan tidak mengambil isi halaman (scraping). Kompas dan
Tribun tetap tercantum agar statusnya terlihat. Bila portal menyediakan feed yang berfungsi, isi URL-nya lewat
**Ubah**, lalu tekan **Uji**.

## Cara kerja

- **Pengambilan.** Modul `news` (`news/aggregator.py`) adalah modul engine NEXUS. Job `news_fetch` berjalan tiap
  menit dan mengambil sumber yang sudah jatuh tempo; setiap sumber dicek tiap `interval_minutes` (bawaan 10 menit).
  - Maksimal 3 feed diambil bersamaan, dengan timeout 15 detik.
  - Respons dibatasi 3 MB dan maksimal 3 redirect.
  - Memakai conditional GET (ETag / Last-Modified): feed yang tidak berubah hanya menghasilkan respons 304 kecil.
- **Gagal tidak menular.** Sumber yang error ditandai OFFLINE beserta pesannya, lalu dicoba lagi dengan jeda yang
  makin panjang (2×, 4×, maksimal 6× interval). Sumber lain tetap berjalan. Error dicatat di log NEXUS
  (`logs/nexus.log`, logger `nexus.news`), hanya saat status atau pesannya berubah.
- **Urutan dan duplikat.**
  - Berita diurutkan menurut waktu terbit, terbaru di atas.
  - Satu artikel disimpan sekali, berdasarkan URL yang dinormalisasi (tanpa `utm_*`/`#fragment`) atau judul yang sama
    dari portal yang sama.
  - Waktu terbit lebih dari 10 menit di masa depan diganti dengan waktu pengambilan.
- **Kategori.** Kategori yang tersedia: Breaking News, Nasional, Politik, Ekonomi, Bisnis, Teknologi, Kriminal, Hukum,
  Internasional, Olahraga, Hiburan, Kesehatan, Pendidikan, Lingkungan. Kategori ditentukan berurutan dari:
  1. tag `<category>` dari feed;
  2. rubrik situs, yaitu subdomain dan segmen pertama URL (mis. `sport.detik.com`, `/gaya-hidup/`);
  3. kata kunci di judul;
  4. selain itu masuk **kategori bawaan sumber** (biasanya Nasional).

  **Breaking News** adalah berita yang ditandai *breaking* oleh portal, atau yang terbit dalam `breaking_minutes`
  terakhir (bawaan 60 menit).
- **Retensi.** Berita lebih tua dari `retention_days` (bawaan 7 hari) dihapus otomatis, dan maksimal 6000 berita
  disimpan.
- **Pembaruan langsung.** Ada berita baru → event `news.updated` lewat WebSocket NEXUS → ticker dan halaman Berita
  memuat ulang sendiri. Ticker juga memuat ulang tiap 5 menit.

## Keamanan dan hak cipta

- Yang disimpan dan ditampilkan hanya judul, ringkasan singkat (maks. 280 karakter, HTML dibuang, teks tidak diubah),
  kategori, waktu dan **tautan ke artikel asli**, selalu dengan nama portalnya. Isi artikel lengkap tidak pernah
  diambil.
- Browser tidak mengambil RSS (tidak ada masalah CORS). Semua lewat server NEXUS, satu kali untuk semua penonton.
- URL feed harus `http(s)://`, tanpa username/password. Host yang mengarah ke alamat lokal/privat (LAN, localhost,
  link-local) ditolak, termasuk setelah redirect, sehingga feed tidak bisa dipakai untuk memindai jaringan lokal.
- XML yang berisi deklarasi `<!ENTITY>` ditolak sebelum diparse — diperiksa oleh expat dalam encoding dokumen itu sendiri (UTF-8, UTF-16, dst.), lihat `core/xml_safe.py`.
- Tautan artikel hanya ditampilkan bila `http(s)`. Tautan dibuka dengan `target=_blank rel="noopener noreferrer"`.
  Konten tidak pernah disisipkan sebagai HTML.
- **Hak akses:**
  - melihat berita dan status sumber: `view` (semua pengguna yang login);
  - mengubah sumber, **Uji** (maks. 1× per 20 detik per sumber) dan **Perbarui sekarang**: `system.manage` (admin).
  - Semua perubahan tercatat di audit log (`news.source`, `news.test`, `news.refresh`).

## Instalasi

Tidak ada paket tambahan. Parser RSS/Atom memakai pustaka standar Python (`xml.etree`, `html.parser`), dan HTTP memakai
`httpx` yang sudah dipakai NEXUS.

1. File baru: `news/__init__.py`, `news/feeds.py`, `news/aggregator.py`, `api/news_api.py`,
   `database/migrations/014_news_aggregator.sql`, `015_news_more_sources.sql`, `static/js/news_ticker.js`, `static/js/pages/news.js`,
   dan CSS di `static/css/nexus.css`.
2. Restart layanan: `sudo systemctl restart nexus`. Migrasi 014 membuat tabel `news_sources` dan `news_items`
   beserta 10 sumber bawaan. Pengambilan pertama berjalan dalam ±1 menit.
3. Di browser tekan **Ctrl+F5**.

Server butuh akses keluar HTTPS (port 443) ke portal berita.

## Konfigurasi (`config/nexus.yaml`)

```yaml
news:
  enabled: 1            # 1 = ambil RSS otomatis, 0 = mati (halaman hanya menampilkan berita tersimpan)
  interval_minutes: 10  # tiap sumber dicek tiap N menit (5-60)
  retention_days: 7     # berita lebih tua dihapus (1-30)
  breaking_minutes: 60  # berita lebih muda dari ini = Breaking News (15-360)
```

Perubahan file konfigurasi berlaku setelah restart NEXUS. URL feed dan status aktif/nonaktif setiap sumber diatur di
dashboard (**Berita Indonesia → Pemantauan Sumber → Ubah**), tanpa restart.

## API (internal, perlu login)

| Metode | Path | Hak | Keterangan |
|---|---|---|---|
| GET | `/api/news/items?category=&source=&q=&limit=&before=` | view | daftar berita, terbaru dulu; `before` = halaman berikutnya |
| GET | `/api/news/ticker?limit=30` | view | untuk ticker: breaking dulu, lalu terbaru |
| GET | `/api/news/status` | view | jumlah per kategori, sumber online/offline, pembaruan terakhir |
| GET | `/api/news/sources` | view | status setiap sumber |
| PUT | `/api/news/sources/{key}` | system.manage | `{"url": "...", "enabled": true}` |
| POST | `/api/news/sources/{key}/test` | system.manage | ambil satu sumber sekarang |
| POST | `/api/news/refresh` | system.manage | ambil semua sumber aktif sekarang |

## Pengujian

- `tests/test_news.py` (29 tes, tanpa internet; feed disajikan oleh `httpx.MockTransport`):
  - parsing RSS/Atom, ringkasan dan tautan;
  - penolakan ENTITY, HTML dan tautan berbahaya, serta host privat;
  - redirect, batas ukuran dan kategori;
  - de-duplikasi, sumber gagal tidak menghentikan yang lain, 304, backoff dan pemulihan;
  - filter, Breaking News, retensi, ubah/uji sumber;
  - API, hak akses viewer dan audit.
- Uji nyata 16-12-2026 terhadap ke-10 portal: 8 ONLINE (336 berita pada pengambilan pertama, 0 duplikat pada
  pengambilan kedua), Tribunnews OFFLINE (403), Kompas nonaktif (tidak ada RSS).
- Uji browser (Firefox headless, server uji): 26/26. Mencakup ticker bergerak kanan→kiri dengan loop mulus dan label
  merah, kartu berita, filter, muat lebih banyak, tabel sumber, Uji/Ubah, sembunyikan/tampilkan ticker, tanpa ticker
  di Mode NOC, tampilan HP 390 px tanpa scroll horizontal, dan tanpa error konsol.

## Batasan

- Kompas.com dan Tribunnews belum memberikan berita (lihat tabel sumber).
- Kategori ditentukan otomatis dari tag, rubrik URL dan kata kunci judul, jadi sebagian berita bisa masuk kategori
  yang kurang tepat. Yang tidak terdeteksi masuk **Nasional**.
- Beberapa feed (mis. Tempo `rss.tempo.co/nasional`) sesekali memuat berita berbahasa Inggris dari edisi
  internasionalnya; NEXUS menampilkannya apa adanya.
