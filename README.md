# Toko Daring FHE CKKS (IF4020 Tugas 4, Kelompok 12)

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

Alamat server di sisi klien diatur lewat `client/.env` dengan menyalin `client/.env.example` (`VITE_API_BASE_URL=http://localhost:3001`). Jika `client/.env` tidak ada, klien memakai `http://localhost:3001`. Lokasi database server diatur dengan env `DB_PATH` (default `server/storage/fhe.db`), port dengan `PORT` (default `3001`).

Buka `http://localhost:5173` di peramban modern (Chrome, Edge, atau Firefox). Seluruh pembangkitan kunci, enkripsi, dan dekripsi berjalan di peramban melalui `node-seal` (WebAssembly).

### Halaman GUI

| Halaman | Route | Fungsi |
|---|---|---|
| Activate | `#/activate` | Membuat akun: pilih profil CKKS, bangkitkan `sk`/`pk`/`rk`, enkripsi saldo awal `0`, kirim artefak publik ke server |
| CheckBalance | `#/saldo` | Mengambil ciphertext saldo lalu mendekripsinya di peramban |
| Topup | `#/topup` | Mengenkripsi nominal (bulat atau desimal) lalu meminta server menjumlahkannya ke saldo |
| Transact | `#/transact` | Memilih produk, diskon, dan kuantitas; mengenkripsi kuantitas dan metadata; menampilkan tagihan dan saldo baru |
| GetTransact | `#/riwayat` | Mengambil riwayat terenkripsi, mendekripsi metadata dan tagihan setiap transaksi |
| SIMD Batch (bonus) | `#/simd` | Mengemas kuantitas beberapa pesanan ke satu ciphertext dan mendekripsi tagihan per slot |
| Akun & Kunci | `#/akun` | Memilih akun aktif, ekspor/impor berkas kunci, hapus akun lokal, membuat kunci tanpa aktivasi |
| Status Sistem | `#/status` | Memeriksa koneksi server, versi pustaka, dan profil CKKS |

Setiap halaman layanan menampilkan potongan Base64 ciphertext yang dikirim/diterima (dengan ukuran dan tombol salin) berdampingan dengan hasil dekripsi di klien, nilai mentah sebelum pembulatan, rincian waktu tiap langkah, serta JSON request/response terakhir dengan ciphertext dipotong.

### Alur Penggunaan GUI

1. **Activate:** Masukkan `user_id` (1 sampai 64 karakter `A-Z a-z 0-9 _ -`) dan pilih profil `standard` atau `high_precision`. Klien membangkitkan kunci, mengirim `params`, `public.key`, `relin.key`, dan Enc(0) ke server, lalu menampilkan saldo awal ≈ 0. Kunci disimpan di IndexedDB peramban setelah server menerima aktivasi.
2. **Simpan kunci:** Buka **Akun & Kunci** lalu klik **Ekspor .zip** (atau ekspor kelima berkas terpisah). Simpan berkas ini; tanpa `secret.key` saldo dan riwayat tidak dapat didekripsi lagi.
3. **Topup:** Isi nominal (contoh `100000` atau `12500.75`) lalu klik **Enkripsi & topup**. Tabel riwayat topup sesi membandingkan saldo hasil dekripsi dengan jumlah acuan.
4. **Transact:** Pilih produk, kode diskon, dan kuantitas. Perkiraan tagihan dihitung lokal dari katalog publik. Tombol **Isi contoh acuan (22.000)** mengisi PROD-001 × 2 dengan DISC-COMBO10. Setelah membayar, GUI menampilkan tagihan dan saldo hasil dekripsi, tanda "sesuai acuan" terhadap rumus $t = (p \times q \times (1 - d)) - k$, serta peringatan merah bila saldo menjadi negatif (server tetap memproses transaksi karena tidak dapat membandingkan ciphertext).
5. **GetTransact:** Menampilkan jumlah transaksi, total tagihan, dan tabel riwayat (produk, kuantitas, diskon, tagihan). Klik baris untuk melihat ciphertext serta nilai mentah slot metadata `[product_numeric_id, quantity, discount_numeric_id]`. Baris yang ID-nya tidak dapat dipulihkan dalam toleransi (kunci salah atau ciphertext rusak) ditandai merah.
6. **SIMD Batch (bonus):** Gunakan **Contoh 2 item**, **Contoh 8 item**, editor hingga 16 item, atau batch acak hingga N/2 slot. GUI menampilkan slot yang terisi, tagihan setiap slot dibandingkan acuan, total, nilai slot padding, dan `server_eval_ms`. Endpoint ini tidak mengubah saldo maupun riwayat.
7. **Membuka akun lama (persistensi):** Setelah klien/server dijalankan ulang atau di peramban lain, buka **Akun & Kunci**, impor berkas `.zip` (atau kelima berkas), lalu buka CheckBalance/GetTransact. Klien memverifikasi pasangan kunci saat impor dan tidak membangkitkan kunci baru.
8. **Dua akun:** Aktifkan akun kedua dengan `user_id` lain; pilih akun aktif di **Akun & Kunci**. Setiap akun memakai pasangan kunci sendiri.

### Berkas Kunci yang Diekspor

Ekspor `.zip` bernama `<user_id>-keys.zip` berisi lima berkas berikut (bisa juga diekspor satu per satu):

| Berkas | Isi | Dikirim ke server? |
|---|---|---|
| `params.bin` | `EncryptionParameters` CKKS, biner SEAL terkompresi `zstd` | Ya, saat Activate (Base64) |
| `secret.key` | `SecretKey` | **Tidak pernah** |
| `public.key` | `PublicKey` | Ya, saat Activate (Base64) |
| `relin.key` | `RelinKeys` | Ya, saat Activate (Base64) |
| `account.meta.json` | `{ "user_id", "profile_id", "scale_bits" }` | Nilainya dikirim sebagai field `user_id`, `profile_id`, `scale_bits` saat Activate |

Impor menerima satu berkas `.zip` hasil ekspor atau kelima berkas di atas sekaligus. Jangan meng-commit berkas kunci ke repositori; `.gitignore` sudah mengecualikan `*.key`, `params.bin`, dan `account.meta.json`.

### Batas Rentang Nilai

CKKS hanya mampu mewakili nilai dalam rentang modulus yang tersisa. Setelah dua perkalian pada `Transact`, profil `standard` hanya menyisakan prima q₀ = 60 bit dengan $\Delta = 2^{45}$, sehingga tagihan, saldo, atau jumlah tagihan seluruh slot SIMD di atas ±67 juta akan terdekripsi salah tanpa pesan error (*modular wrap*). Profil `high_precision` menyisakan 110 bit sehingga tidak terkena batas ini untuk nominal yang wajar. GUI SIMD menahan batch yang melewati batas sebelum dikirim.

## Kontrak REST API

Semua request ber-body dan respons memakai `Content-Type: application/json; charset=utf-8` dengan batas body server minimal `32 MiB` (dibutuhkan untuk `relin.key` profil `N = 16384`). Detail skema JSON dan kode galat lengkap ada di [docs/kontrak.md](docs/kontrak.md). Dokumentasi API yang di-host (deskripsi, tipe masukan/keluaran, contoh `curl`, dan kode galat) tersedia di **https://inforable.github.io/IF4020-Tugas4-12/** (sumber: [docs/index.html](docs/index.html)). Halaman tersebut ditulis sebagai HTML statis tanpa generator dokumentasi dan di-host dengan GitHub Pages dari folder `docs/` pada branch `main`.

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

Untuk mengulang seluruh pengukuran performa (`5` warm-up + `30` run, timer monotonik `performance.now()`, median dan P95 *nearest-rank*), ukuran artefak biner vs Base64, uji akurasi 5 rangkaian transaksi, batas `U07`/`U09`, serta skenario API `U01` sampai `U06`, `U08`, `U10` dan latensi E2E:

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
