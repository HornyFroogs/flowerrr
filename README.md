# Flowers

Halaman ucapan dengan animasi bunga CSS. Folder CSS juga memuat contoh Python HMAC terpisah dari website.

## Menjalankan lokal

Jalankan `python3 -m http.server 8000` di root repository, lalu buka `http://localhost:8000`. Atau buka `index.html` di browser. Tidak memerlukan proses build; resource CDN, jika digunakan, memerlukan koneksi internet.

## Struktur

- `flower.html` — halaman HTML.
- `index.html` — halaman HTML.
- `css/main.css` — stylesheet.
- `css/style.css` — stylesheet.
- `main.js` — script.
- `css/import hashlib.py` — contoh HMAC-SHA256; tidak dipakai oleh website.
- File aset — foto, ikon, atau media yang digunakan oleh halaman.

## Catatan pemeliharaan

Pertahankan nama dan lokasi aset agar tautan tetap berfungsi. Uji perubahan halaman di browser sebelum melakukan deploy.
