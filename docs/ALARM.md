# Alarm Orang (deteksi orang → notifikasi + Telegram dengan foto)

Menu **Alarm Orang**. Selama jam aktif NEXUS memeriksa kamera pilihan bergiliran; bila orang terlihat, NEXUS membuat
notifikasi "Orang terdeteksi: <kamera>" (Notification Center) dan mengirim **foto bertanda kotak** ke Telegram.

## Cara kerja
1. Gambar: frame Video Wall bila masih baru (tidak menambah beban kamera), selain itu snapshot HTTP/RTSP.
2. Deteksi: model YOLOX-tiny yang sama dengan overlay live (lihat README, bagian deteksi orang).
3. Syarat orang: keyakinan ≥ kepekaan (Tinggi 50 % / Normal 60 % / Rendah 75 %) **dan** bergerak, atau keyakinan ≥ 75 %.
4. Konfirmasi (bawaan aktif): gambar kedua diambil ±1,5 dtk kemudian; alarm hanya bila orang masih terlihat.
5. Jeda per kamera (bawaan 5 menit): orang yang sama tidak memicu alarm berulang.
6. Pengiriman lewat antrean notifikasi (retry, batas 20 pesan/menit). Foto alarm tidak digabung ke ringkasan.
   Bila foto sudah terhapus, pesan teks tetap terkirim.

Jadwal yang melewati tengah malam (mis. 22:00–05:00) dihitung milik hari mulainya (Senin 22:00 → Selasa 05:00).

## Pengaturan yang disarankan
- Pilih kamera area yang **seharusnya kosong** pada jam aktif (parkiran, gerbang, gudang). Ruang produksi yang
  dipakai shift malam akan terus memicu alarm.
- Telegram: Notification Center → Telegram aktif; kategori "CCTV: orang terdeteksi (alarm)" (atau semua kategori).
- Uji: **Uji sekarang** memeriksa satu kamera yang dipilih (hanya tampil di layar). **Uji & kirim ke Telegram (semua kamera)** (`POST /api/alarm/test-telegram`) mengambil gambar + deteksi pada semua kamera yang dipantau alarm (urut nama, maks. 100, 4 kamera sekaligus, batas 25 dtk per kamera) dan mengirimnya sebagai album Telegram berurutan berisi maks. 10 foto (`sendMediaGroup`, album 1/n, 2/n, …; jeda 1,5 dtk, menunggu sekali bila Telegram membalas 429) ke Chat ID notifikasi dan setiap *chat id tambahan* Telegram Command Center. Kamera yang gagal dilewati dan dicantumkan di keterangan foto pertama. Tidak membuat alarm atau menyimpan foto; diaudit sebagai `alarm.test`.

## Izin & data
- Lihat status/riwayat: `view`; foto: `cameras.live`; ubah & uji: `cameras.manage`. Perubahan dan uji diaudit.
- Foto di `data/alarms/` (0640, milik `nexus`), disimpan 30 hari, maksimal 500 file.

## Batasan
- Bukan pengenalan wajah; orang kecil/jauh atau tertutup bisa terlewat; tidak merekam video.
- Waktu tanggap ≈ interval pemeriksaan × (jumlah kamera dipilih / jumlah kamera) + 1,5 dtk konfirmasi.
- Beban CPU: satu deteksi ±150 ms (1 thread). 19 kamera tiap 10 dtk ≈ 2 deteksi/dtk.
