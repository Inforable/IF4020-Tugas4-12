# Toko Daring FHE CKKS (IF4020 Tugas 4 — Kelompok 12)

Aplikasi toko daring sederhana yang menjalankan perhitungan tagihan dan pembaruan saldo langsung di atas *ciphertext* menggunakan skema enkripsi homomorfik **Cheon-Kim-Kim-Song (CKKS)**. Perangkat klien membangkitkan kunci, mengenkripsi seluruh nilai finansial sebelum keluar dari peramban, lalu mendekripsi respons dari server; kunci rahasia (`secret.key`) tidak pernah meninggalkan klien. Server hanya menyimpan artefak publik (`params`, `public.key`, `relin.key`), katalog non-sensitif, serta saldo dan riwayat terenkripsi.

## Tech Stack

Proyek ini memakai **TypeScript** (`^5.9.3`, ESM, `strict: true`) di atas **Node.js `>= 22.5.0`** agar klien, server, benchmark, dan pengujian berjalan di satu bahasa tanpa perlu kompilasi C++/CMake lokal.

| Komponen | Pilihan | Keterangan |
|---|---|---|
| Pustaka CKKS | `node-seal` `7.0.0` | Pembungkus WebAssembly untuk **Microsoft SEAL `4.1.2`** (`https://github.com/s0l0ist/node-seal`), NTT bawaan aktif, validasi keamanan `SecLevelType.tc128`. |
| Server REST API | Node HTTP + `tsx` `^4.23.15` | Proses terpisah di port default `3001` (`server/`). |
| Basis Data | SQLite (`node:sqlite`) | Penyimpanan persisten per `user_id` dengan transaksi atomik saat pembaruan saldo dan riwayat. |
| GUI Klien | Vite `8.3.8` | Aplikasi web di port default `5173` (`client/`) yang memuat `node-seal` langsung di peramban. |
| Pengujian & Acuan | Vitest `^5.1.2`, `decimal.js` `^10.6.0` | Suite uji server dan perhitungan acuan presisi 50 digit untuk mengukur galat $e_{\text{abs}}$ dan $e_{\text{rel}}$. |

## Dependensi & Konfigurasi CKKS

Pasang seluruh dependensi dari root repositori:

```bash
npm install
```

Konfigurasi parameter dipisahkan dari logika aplikasi di [config/ckks-profiles.json](config/ckks-profiles.json), sedangkan katalog produk dan aturan diskon berada di [data/catalog.json](data/catalog.json). Kedua profil mengaktifkan keamanan RLWE 128-bit (`tc128`) dan cukup untuk dua perkalian *ciphertext* $\times$ *ciphertext* pada `Transact` tanpa *bootstrapping*:

| Parameter | `standard` (Default) | `high_precision` |
|---|---|---|
| Derajat polinomial ($N$) | `8192` (`4096` slot SIMD) | `16384` (`8192` slot SIMD) |
| Rantai modulus (`coeff_modulus_bits`) | `[60, 45, 45, 60]` (210 bit $\le$ 218) | `[60, 50, 50, 50, 60]` (270 bit $\le$ 438) |
| Faktor skala ($\Delta$, `scale_bits`) | $2^{45}$ | $2^{50}$ |
| Kedalaman perkalian maksimum | `2` | `3` |
| Toleransi galat uang | `0.5` IDR | `0.01` IDR |
| Toleransi pembulatan ID metadata | `0.25` | `0.10` |

### Serialisasi & Berkas Kunci

Objek Microsoft SEAL diserialisasi memakai kompresi `ComprModeType.zstd` lalu dikodekan sebagai Base64 standar RFC 4648 saat dikirim lewat JSON. Karena biner `EncryptionParameters` SEAL tidak menyimpan nilai skala, klien menyimpan `scale_bits` secara terpisah. Nama berkas ekspor/impor lokal per akun:

- `params.bin` (parameter CKKS biner `zstd`)
- `secret.key` (hanya lokal di klien; dilarang dikirim ke server atau di-commit ke repositori)
- `public.key` dan `relin.key` (kunci publik dan relinearization untuk server)
- `account.meta.json` (`user_id`, `profile_id`, `scale_bits`)

Memuat ulang akun lama memerlukan pustaka `node-seal@7.0.0` (format biner Microsoft SEAL `4.1.2` dengan kompresi `zstd`).

## Menjalankan Server & GUI Klien

Jalankan server dan klien di dua terminal terpisah karena keduanya harus berjalan sebagai proses berbeda.

```bash
# Terminal 1: Server REST API (default http://localhost:3001)
npm run server

# Terminal 2: GUI Web Klien (default http://localhost:5173)
npm run client
```

Konfigurasi alamat server di sisi klien dapat diatur melalui `client/.env` mengacu pada `client/.env.example` (`VITE_API_BASE_URL=http://localhost:3001`).

### Alur Penggunaan GUI

1. **Aktivasi Akun (`Activate`):** Pilih profil CKKS dan masukkan `user_id`. Klien membangkitkan `sk`, `pk`, dan `rk`, mengenkripsi saldo awal `0`, lalu mengirim artefak publiknya ke server.
2. **Ekspor & Impor Kunci:** Ekspor paket berkas kunci (`params.bin`, `secret.key`, `public.key`, `relin.key`, `account.meta.json`) agar sesi dan saldo tetap dapat didekripsi ulang setelah peramban atau server dijalankan ulang. Ganti akun melalui pemilih akun lokal tanpa menimpa kunci akun lain.
3. **Cek Saldo (`CheckBalance`) & Pengisian Saldo (`Topup`):** Klien mengenkripsi nominal topup sebelum dikirim ke server, kemudian menampilkan potongan Base64 *ciphertext* berdampingan dengan hasil dekripsinya.
4. **Pembelian (`Transact`) & Riwayat (`GetTransact`):** Pilih produk, kode diskon, dan kuantitas; klien mengenkripsi kuantitas serta vektor metadata `[product_numeric_id, quantity, discount_numeric_id]`. Server menghitung $t = (p \times q \times (1 - d)) - k$ melalui dua perkalian *ciphertext* $\times$ *ciphertext* (masing-masing diikuti `relinearizeInplace` dan `rescaleToNextInplace`) lalu mengurangi saldo secara atomik. Jika tagihan melebihi saldo, server tetap mengurangi saldo dan GUI menandai kondisi saldo negatif setelah dekripsi.

## Kontrak REST API

Semua request ber-body dan respons memakai `Content-Type: application/json; charset=utf-8` dengan batas body server minimal `32 MiB` (dibutuhkan untuk `relin.key` profil `N = 16384`). Detail skema JSON dan kode galat lengkap ada di [docs/kontrak.md](docs/kontrak.md).

| Layanan | Method & Path | Masukan Utama | Status Sukses |
|---|---|---|---|
| `Activate` | `POST /api/activate` | `user_id`, `scale_bits`, `ckks_params_b64`, `public_key_b64`, `relin_key_b64`, `initial_balance_ciphertext_b64` | `201 Created` |
| `CheckBalance` | `GET /api/check-balance?user_id=<id>` | Query `user_id` | `200 OK` |
| `Topup` | `POST /api/topup` | `user_id`, `amount_ciphertext_b64` | `200 OK` |
| `Transact` | `POST /api/transact` | `user_id`, `product_id`, `discount_code`, `quantity_ciphertext_b64`, `metadata_ciphertext_b64` | `201 Created` |
| `GetTransact` | `GET /api/get-transact?user_id=<id>` | Query `user_id` | `200 OK` |
| `Catalog` | `GET /api/catalog` | Tanpa parameter | `200 OK` |
| `Health` | `GET /api/health` | Tanpa parameter | `200 OK` |
| `SIMD Batch` (Bonus) | `POST /api/simd/transact-batch` | `user_id`, `items[]`, `quantities_ciphertext_b64` (1 *packed ciphertext*) | `200 OK` |

Permintaan dengan JSON rusak, tipe data salah, Base64 tidak valid, objek SEAL gagal dimuat, atau konteks tidak cocok ditolak dengan `400 Bad Request` tanpa mengubah database. Permintaan untuk akun yang belum diaktifkan mengembalikan `404 Not Found` (`ACCOUNT_NOT_FOUND`).

## Mengulang Pengujian & Benchmark

Pemeriksaan tipe TypeScript dan unit test server (validasi, atomisitas SQLite, isolasi akun, audit kerahasiaan, serta endpoint SIMD):

```bash
npm run typecheck
npm run typecheck:client
npm test
```

Untuk mengulang seluruh pengukuran performa (`5` warm-up + `30` run, timer monotonik `performance.now()`, median dan P95 *nearest-rank*), ukuran artefak biner vs Base64, uji akurasi 5 rangkaian transaksi, batas `U07`/`U09`, serta skenario API `U01`–`U06`, `U08`, `U10` dan latensi E2E:

```bash
npm run bench:perf      # Keygen, kriptografi klien, evaluasi server, & ukuran artefak (2 profil)
npm run bench:accuracy  # 5 rangkaian transaksi berurutan x 2 profil (acuan decimal.js)
npm run bench:limits    # Uji batas standalone U07 (kedalaman perkalian) & U09 (relin key lain)
npm run bench:e2e       # Skenario API U01-U06, U08, U10 + E2E latency Topup/Transact + sampel JSON
npm run bench:simd      # Uji kebenaran & benchmark perbandingan Bonus SIMD (2 & 8 tagihan vs sekuensial)
npm run bench:all       # Jalankan keempat skrip wajib di atas secara berurutan
```

Jumlah iterasi dapat diubah melalui environment variable `BENCH_WARMUP` dan `BENCH_RUNS` (contoh: `BENCH_RUNS=50 npm run bench:perf`). Seluruh data mentah CSV, ringkasan JSON, dan sampel payload tersimpan di folder [bench/results/](bench/results/):

- `perf-raw.csv`, `artifact-sizes.csv`, `perf-summary.json`
- `accuracy-raw.csv`, `accuracy-summary.json`
- `limits-u07.csv`, `limits-u09.csv`, `limits-summary.json`
- `e2e-scenarios.csv`, `e2e-scenarios.json`, `e2e-perf-raw.csv`, `e2e-perf-summary.json`, `sample-json-payloads.json`
- `simd-correctness.csv`, `simd-perf-raw.csv`, `simd-size-comparison.csv`, `simd-summary.json`
