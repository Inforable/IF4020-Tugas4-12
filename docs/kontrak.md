# Kontrak Teknis Bersama — Tugas 4 IF4020 (Toko Daring FHE CKKS)

> **Status:** FROZEN (`v1.0.0`)
> Semua komponen (`client/`, `server/`, `bench/`, `tests/`) wajib mematuhi kontrak ini. Perubahan pada kontrak wajib disepakati bersama dan diperbarui di berkas ini.

---

## 1. Tech Stack & Versi Pustaka

| Komponen | Pilihan | Keterangan |
|---|---|---|
| Bahasa & Modul | **TypeScript `^5.7.0`** (`"type": "module"`, ESM, `strict: true`) | Satu bahasa di seluruh repo (`client/`, `server/`, `bench/`, `tests/`) |
| Runtime | **Node.js `>= 22.5.0` LTS** (mendukung Node 22/24/26) + Peramban Modern | Tanpa kompilasi C++/CMake di macOS (Intel/ARM), Windows, maupun Linux |
| Pustaka CKKS | **`node-seal` versi `7.0.0`** (`https://github.com/s0l0ist/node-seal`) | Pembungkus WebAssembly resmi untuk **Microsoft SEAL `4.1.2`** (NTT bawaan aktif) |
| Varian Impor SEAL | `import SEAL from 'node-seal'` (`node-seal/throws`) | Menolak *transparent ciphertext* dan mengaktifkan validasi RLWE `SecLevelType.tc128` |
| Penyimpanan Server | **SQLite** (`node:sqlite` bawaan Node `>= 22.5` atau `better-sqlite3`) | Persisten di disk per `user_id` + mendukung transaksi atomik |
| Presisi Acuan Uji | **`decimal.js`** (`^10.4.3`) | Perhitungan acuan presisi tinggi untuk pengukuran `e_abs` dan `e_rel` |
| Bundler GUI Klien | **Vite** (berjalan langsung di peramban pada port default `5173`) | `node-seal` berjalan langsung di peramban; `secret.key` tidak pernah keluar dari perangkat klien |

### Catatan Penting API `node-seal@7.0.0` (Embind Langsung)

Versi `7.0.0` mengekspos binding C++ Emscripten Microsoft SEAL 4.1.2 secara langsung:

| Operasi | Pemanggilan yang Wajib Dipakai di `node-seal@7.0.0` |
|---|---|
| Inisialisasi modul | `const seal = await SEAL()` |
| Parameter & konteks | `new seal.EncryptionParameters(seal.SchemeType.ckks)` lalu `new seal.SEALContext(parms, true, seal.SecLevelType.tc128)` |
| Pemeriksaan konteks & NTT | `context.parametersSet() === true` dan `context.firstContextData().qualifiers().usingNTT === true` |
| Pembangkitan kunci | `keygen.secretKey()`, `keygen.createPublicKeySerializable()` (atau `createPublicKey()`), `keygen.createRelinKeysSerializable()` (atau `createRelinKeys()`) |
| Encoding & decoding | `encoder.encode(Float64Array.from(values), scale, pt)` dan `encoder.decodeFloat64(pt)` |
| Serialisasi `EncryptionParameters` | `parms.saveToBase64(seal.ComprModeType.zstd)` / `parms.loadFromBase64(b64)` *(tanpa argumen `context`)* |
| Serialisasi kunci & ciphertext | `obj.saveToBase64(seal.ComprModeType.zstd)` / `obj.loadFromBase64(context, b64)` *(dengan argumen `context`)* |
| Ukuran biner vs Base64 | Biner: `obj.saveToArray(seal.ComprModeType.zstd).byteLength`; Base64: `Buffer.byteLength(b64, 'utf8')` |
| Perkalian `Ciphertext × Ciphertext` | `evaluator.multiply(c1, c2, dst)` -> `evaluator.relinearizeInplace(dst, rk)` -> `evaluator.rescaleToNextInplace(dst)` |
| Penyelarasan level (*mod switch*) | `evaluator.cipherModSwitchToInplace(ct, targetParmsId)` berdasarkan `context.getContextData(ct.parmsId()).chainIndex()` |
| Penyelarasan skala (*scale*) | Validasi `Math.abs(Math.log2(ct.scale()) - scaleBits) < 1.0`, lalu set `ct.setScale(2 ** scaleBits)` sebelum `add`/`sub` |
| Pembersihan memori WASM | Panggil `.delete()` pada objek WASM sementara (`Plaintext`, `Ciphertext`, `Evaluator`, dll.) di blok `finally` |

---

## 2. Struktur Repositori

```text
/
├── client/          # Aplikasi GUI Web & manajemen kunci lokal (Anggota A)
├── server/          # Layanan HTTP REST API, evaluator CKKS, & SQLite (Anggota B)
├── bench/           # Benchmark performa, akurasi rangkaian transaksi, U07, U09, & modul SIMD (Anggota C)
├── tests/           # Skrip pengujian end-to-end U01–U10 & fixture kontrak
│   └── fixtures/    # Contoh JSON request/response beku untuk mock server & dasar skrip uji
├── config/
│   └── ckks-profiles.json  # Dua profil parameter CKKS & vektor perhitungan acuan
├── data/
│   └── catalog.json        # Katalog produk, aturan diskon, & pemetaan ID numerik
└── docs/
    └── kontrak.md          # Dokumen kontrak ini
```

---

## 3. Profil Parameter CKKS & Batas Toleransi (`config/ckks-profiles.json`)

Kedua profil mengaktifkan keamanan standar RLWE **128-bit (`SecLevelType.tc128`)** dan mampu mengeksekusi seluruh operasi `Transact` (kedalaman perkalian 2) **tanpa bootstrapping**:

| Parameter | Profil `standard` (Default) | Profil `high_precision` |
|---|---|---|
| `poly_modulus_degree` ($N$) | `8192` | `16384` |
| Jumlah Slot SIMD ($N/2$) | `4096` | `8192` |
| `coeff_modulus_bits` | `[60, 45, 45, 60]` (total `210` <= batas `218` bit) | `[60, 50, 50, 50, 60]` (total `270` <= batas `438` bit) |
| `scale_bits` ($\log_2 \Delta$) | `45` ($\Delta = 2^{45}$) | `50` ($\Delta = 2^{50}$) |
| Kedalaman Perkalian Maksimum | `2` (`chainIndex`: `2 -> 1 -> 0`) | `3` (`chainIndex`: `3 -> 2 -> 1 -> 0`) |
| Toleransi Uang (`money_abs_tolerance`) | `0.5` IDR | `0.01` IDR |
| Toleransi Pembulatan ID (`id_round_tolerance`) | `0.25` | `0.10` |
| Ambang Deteksi Saldo Negatif | `decodedBalance < -0.5` | `decodedBalance < -0.01` |

- **Deteksi Saldo Negatif di Klien:** Klien menandai kondisi saldo negatif apabila nilai dekripsi `slot[0] < negative_balance_threshold` (misal `< -0.5` pada profil `standard`). Aturan ini mencegah derau aproksimasi di sekitar `0.0` (seperti `-1e-9` saat baru aktivasi) salah terdeteksi sebagai saldo negatif.
- **Pencatatan Pengujian:** Nilai dekripsi mentah (*sebelum* pembulatan tampilan mata uang) wajib dicatat saat pengujian galat `e_abs` dan `e_rel`.

---

## 4. Serialisasi Data & Format Berkas Kunci Lokal

### 4.1 Serialisasi Jaringan (JSON + Base64)
- Seluruh objek biner SEAL diserialisasi dengan mode kompresi `seal.ComprModeType.zstd` lalu dikodekan sebagai **string Base64 standar RFC 4648** (alfabet `A-Z`, `a-z`, `0-9`, `+`, `/`, dengan padding `=`).
- **Validasi Base64 Ketat di Server:** Sebelum deserialisasi SEAL, server wajib memvalidasi bahwa string:
  1. Bertipe `string`, tidak kosong, panjang habis dibagi 4 (`len % 4 === 0`).
  2. Cocok dengan ekspresi reguler `/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/` serta kanonik terhadap round-trip Base64.
  Jika gagal, server segera mengembalikan **`400 Bad Request`** (`error.code = "INVALID_BASE64"`).

### 4.2 Nama Berkas Ekspor/Impor Kunci Lokal di Klien
GUI klien mengekspor dan mengimpor berkas per akun dengan konvensi nama berikut:

| Nama Berkas | Isi | Boleh Dikirim ke Server? |
|---|---|---|
| `params.bin` | Biner hasil `parms.saveToArray(seal.ComprModeType.zstd)` | Ya (sebagai Base64 saat `Activate`) |
| `secret.key` | Biner hasil `secretKey.saveToArray(seal.ComprModeType.zstd)` | **TIDAK BOLEH** (hanya lokal di klien) |
| `public.key` | Biner hasil `publicKey.saveToArray(seal.ComprModeType.zstd)` | Ya (sebagai Base64 saat `Activate`) |
| `relin.key` | Biner hasil `relinKeys.saveToArray(seal.ComprModeType.zstd)` | Ya (sebagai Base64 saat `Activate`) |
| `account.meta.json` | `{ "user_id": "...", "profile_id": "standard", "scale_bits": 45 }` | Hanya `user_id`, `profile_id`, `scale_bits` yang relevan |

> Karena biner `EncryptionParameters` di Microsoft SEAL tidak menyimpan nilai `scale`, nilai `scale_bits` wajib disimpan di `account.meta.json` pada klien dan dikirim sebagai angka eksplisit pada endpoint `Activate`.

---

## 5. Katalog, Pemetaan ID Numerik, & Layout Vektor Ciphertext (`data/catalog.json`)

### 5.1 Konvensi Slot Ciphertext Skalar
Untuk nilai tunggal (`initial_balance`, `balance`, `amount` topup, `quantity`, dan `bill`):
- Nilai dikodekan pada **Slot `0`**: `Float64Array.from([nilai])`. Slot `1 .. (N/2 - 1)` bernilai `0.0`.
- Saat dekripsi di klien, nilai dibaca dari `decoded[0]`.

### 5.2 Layout Vektor `metadata_ciphertext_b64`
Pada layanan `Transact` dan `GetTransact`, klien mengenkripsi vektor 3 elemen pada slot awal:
```text
Slot 0: product_numeric_id   (bilangan bulat >= 1 sesuai data/catalog.json)
Slot 1: quantity             (bilangan riil positif > 0)
Slot 2: discount_numeric_id  (bilangan bulat >= 0 sesuai data/catalog.json; 0 = "NONE")
```

### 5.3 Pemetaan Katalog & Aturan Pembulatan Pemulihan ID
Pemetaan resmi tersimpan di `data/catalog.json`:
- **Produk (`product_id` <-> `numeric_id`):**
  - `"PROD-001"` <-> `1` (Rp12.500 — *produk contoh perhitungan acuan*)
  - `"PROD-002"` <-> `2` (Rp8.500)
  - `"PROD-003"` <-> `3` (Rp25.000)
  - `"PROD-004"` <-> `4` (Rp65.000)
  - `"PROD-005"` <-> `5` (Rp42.000)
- **Diskon (`discount_code` <-> `numeric_id`):**
  - `"NONE"` (atau string kosong `""` / `null` / tidak diisi) <-> `0` (`rate = 0.0`, `fixed_cut = 0`)
  - `"DISC-COMBO10"` <-> `1` (`rate = 0.1`, `fixed_cut = 500` — *diskon contoh perhitungan acuan*)
  - `"DISC-PCT15"` <-> `2` (`rate = 0.15`, `fixed_cut = 0`)
  - `"DISC-FIX2000"` <-> `3` (`rate = 0.0`, `fixed_cut = 2000`)
  - `"DISC-VIP20"` <-> `4` (`rate = 0.2`, `fixed_cut = 1500`)
- **Aturan Pemulihan ID di Klien:**
  1. Hitung `rounded = Math.round(slotValue)`.
  2. Pastikan `Math.abs(slotValue - rounded) <= id_round_tolerance` (misal `0.25`). Jika melebihi toleransi, tandai metadata rusak/kunci salah.
  3. Petakan `rounded` kembali ke `product_id` (untuk Slot `0`) dan `discount_code` (untuk Slot `2`) menggunakan `data/catalog.json`.

### 5.4 Contoh Perhitungan Acuan
- Saldo awal setelah `Topup`: `100000`
- Pembelian: `product_id = "PROD-001"` ($p = 12500$), `quantity` $q = 2$, `discount_code = "DISC-COMBO10"` ($d = 0.1$, $k = 500$)
- Tagihan acuan: $t = (12500 \times 2 \times (1 - 0.1)) - 500 = 22000$
- Saldo akhir acuan: $100000 - 22000 = 78000$
- Vektor metadata acuan: `[1, 2, 1]`

---

## 6. Spesifikasi Layanan HTTP REST API

### 6.1 Konvensi Umum Jaringan
- **Base URL Default Server:** `http://localhost:3001` (dapat diubah melalui env `PORT`, default `3001`).
- **Origin Default GUI Klien:** `http://localhost:5173` (`VITE_API_BASE_URL=http://localhost:3001`).
- **CORS:** Server wajib mengizinkan CORS (`GET, POST, OPTIONS`, header `Content-Type`).
- **Batas Ukuran Body HTTP:** Server wajib menerima muatan JSON minimal hingga **`32 MiB` (`33554432` byte)** agar pengiriman `relin.key` dan ciphertext pada profil `N = 16384` tidak ditolak HTTP 413.
- **Header:** Semua request dengan body dan semua response wajib memakai `Content-Type: application/json; charset=utf-8`.

### 6.2 Kode Status HTTP & Format Galat Standar

| Kondisi | HTTP Status | `error.code` |
|---|---|---|
| Operasi pembacaan / pembaruan berhasil (`CheckBalance`, `Topup`, `GetTransact`, `Catalog`, `SIMD`) | **`200 OK`** | — |
| Pembuatan sumber daya baru berhasil (`Activate`, `Transact`) | **`201 Created`** | — |
| JSON rusak, field hilang, atau tipe data salah | **`400 Bad Request`** | `"VALIDATION_ERROR"` |
| String bukan Base64 standar RFC 4648 yang valid | **`400 Bad Request`** | `"INVALID_BASE64"` |
| Deserialisasi objek SEAL gagal atau parameter melanggar `tc128` | **`400 Bad Request`** | `"INVALID_SEAL_OBJECT"` |
| `parmsId` tidak cocok dengan konteks akun, skala rusak, atau level ciphertext `< 2` pada `Transact` | **`400 Bad Request`** | `"CONTEXT_MISMATCH"` |
| `Activate` dipanggil ulang untuk `user_id` yang sudah terdaftar | **`400 Bad Request`** | `"ACCOUNT_ALREADY_ACTIVE"` |
| `product_id` tidak ditemukan di katalog | **`400 Bad Request`** | `"INVALID_PRODUCT"` |
| `discount_code` tidak ditemukan di katalog | **`400 Bad Request`** | `"INVALID_DISCOUNT"` |
| Jumlah elemen batch SIMD `<= 0` atau `> N / 2` | **`400 Bad Request`** | `"BATCH_CAPACITY_EXCEEDED"` |
| `user_id` belum pernah diaktifkan (`CheckBalance`, `Topup`, `Transact`, `GetTransact`, `SIMD`) | **`404 Not Found`** | `"ACCOUNT_NOT_FOUND"` |

Semua respons `400` dan `404` wajib memakai struktur JSON seragam dan **tidak boleh mengubah saldo maupun riwayat di database**:

```json
{
  "error": {
    "code": "VALIDATION_ERROR",
    "message": "Penjelasan singkat kesalahan tanpa membocorkan nilai sensitif."
  }
}
```

---

### 6.3 Detail Endpoint Wajib (5 Layanan Utama)

#### 1) `Activate` — `POST /api/activate`
Mendaftarkan akun baru beserta parameter publik CKKS, `pk`, `rk`, dan ciphertext saldo awal nol.

- **Request Body:**
```json
{
  "user_id": "alice",
  "profile_id": "standard",
  "scale_bits": 45,
  "ckks_params_b64": "<Base64 EncryptionParameters>",
  "public_key_b64": "<Base64 PublicKey>",
  "relin_key_b64": "<Base64 RelinKeys>",
  "initial_balance_ciphertext_b64": "<Base64 Ciphertext saldo 0>"
}
```
  - `user_id`: string non-kosong (`1..64` karakter, pola `^[A-Za-z0-9_-]+$`).
  - `profile_id`: opsional string (`"standard"`, `"high_precision"`, atau `"custom"`).
  - `scale_bits`: integer wajib dalam rentang `[20, 60]`; server memverifikasi `Math.abs(Math.log2(initialCt.scale()) - scale_bits) < 1.0` dan kedalaman konteks mendukung minimal 2 perkalian (`firstContextData().chainIndex() >= 2`).
- **Response `201 Created`:**
```json
{
  "status": "activated",
  "user_id": "alice",
  "profile_id": "standard",
  "scale_bits": 45,
  "balance_ciphertext_b64": "<Base64 Ciphertext saldo awal>",
  "activated_at": "2026-11-26T12:00:00.000Z"
}
```

#### 2) `CheckBalance` — `GET /api/check-balance?user_id=<id>`
Mengambil ciphertext saldo terkini milik `user_id` untuk didekripsi di klien.

- **Query Parameter:** `user_id` (wajib).
- **Response `200 OK`:**
```json
{
  "user_id": "alice",
  "scale_bits": 45,
  "balance_ciphertext_b64": "<Base64 Ciphertext saldo terkini>"
}
```

#### 3) `Topup` — `POST /api/topup`
Menambahkan ciphertext nominal pengisian ke ciphertext saldo secara homomorfik (`c_b' = c_b ⊕ c_topup`).

- **Request Body:**
```json
{
  "user_id": "alice",
  "amount_ciphertext_b64": "<Base64 Ciphertext nominal topup>"
}
```
- **Aturan Evaluasi Server:**
  1. Muat konteks akun dan periksa bahwa `amount_ciphertext` valid terhadap konteks akun serta skalanya sesuai `scale_bits`.
  2. Bandingkan `chainIndex` antara `c_balance` dan `c_amount`. Jika berbeda, turunkan level ciphertext yang lebih tinggi menggunakan `evaluator.cipherModSwitchToInplace(ctHigh, ctLow.parmsId())`.
  3. Setel skala kedua operand ke `2 ** scale_bits`, jalankan `evaluator.add`, simpan `c_balance` terbaru ke database.
- **Response `200 OK`:**
```json
{
  "user_id": "alice",
  "balance_ciphertext_b64": "<Base64 Ciphertext saldo setelah penjumlahan>",
  "server_eval_ms": 1.42
}
```

#### 4) `Transact` — `POST /api/transact`
Menghitung tagihan $t = (p \times q \times (1 - d)) - k$ melalui **dua tingkat perkalian ciphertext dengan ciphertext**, mengurangi saldo secara homomorfik, dan menyimpan pembaruan saldo beserta riwayat secara **atomik**.

- **Request Body:**
```json
{
  "user_id": "alice",
  "product_id": "PROD-001",
  "discount_code": "DISC-COMBO10",
  "quantity_ciphertext_b64": "<Base64 Ciphertext kuantitas>",
  "metadata_ciphertext_b64": "<Base64 Ciphertext vektor [id_produk, kuantitas, id_diskon]>"
}
```
  - Jika `discount_code` bernilai `""`, `null`, atau tidak disertakan, server menormalisasikannya menjadi `"NONE"` (`d = 0`, `k = 0`).
- **Aturan Evaluasi Server (Algoritma 1):**
  1. Validasi keberadaan akun (`404`), `product_id` (`400`), `discount_code` (`400`), serta validitas `quantity_ciphertext` dan `metadata_ciphertext` pada konteks akun (`400`). Pastikan `chainIndex(quantity_ciphertext) >= 2`.
  2. Enkripsi nilai katalog $p$, $(1 - d)$, dan $k$ menggunakan `PublicKey` milik akun pada skala $\Delta = 2^{\text{scale\_bits}}$ menjadi `c_p`, `c_one_minus_d`, dan `c_k`. *(Wajib berupa `Ciphertext`, agar kedua perkalian merupakan `Ciphertext × Ciphertext`).*
  3. Jika `chainIndex(c_p) > chainIndex(c_q)`, selaraskan dengan `cipherModSwitchToInplace`.
  4. **Perkalian 1:** `c1 = c_p ⊗ c_q` -> `multiply(c_p, c_q, c1)` -> `relinearizeInplace(c1, rk)` -> `rescaleToNextInplace(c1)`.
  5. **Perkalian 2:** `cipherModSwitchToInplace(c_one_minus_d, c1.parmsId())` -> `multiply(c1, c_one_minus_d, c2)` -> `relinearizeInplace(c2, rk)` -> `rescaleToNextInplace(c2)`.
  6. **Pengurangan Potongan Tetap:** `cipherModSwitchToInplace(c_k, c2.parmsId())`, set skala `c2` dan `c_k` ke $\Delta$, lalu `sub(c2, c_k, c_bill)`.
  7. **Pembaruan Saldo:** Selaraskan level `c_balance` dan `c_bill` ke `min(chainIndex(c_balance), chainIndex(c_bill))` dengan `cipherModSwitchToInplace`, set skala keduanya ke $\Delta$, lalu `sub(c_balance, c_bill, c_balance_new)`.
  8. **Penyimpanan Atomik:** Dalam satu transaksi database, perbarui `balance_ciphertext_b64` akun dan tambahkan baris riwayat baru (`tx_id`, `user_id`, `metadata_ciphertext_b64`, `bill_ciphertext_b64`, `created_at`).
- **Response `201 Created`:**
```json
{
  "tx_id": "tx_01JDP8K7G9Q2V4M6N8R0T2W4Y6",
  "user_id": "alice",
  "bill_ciphertext_b64": "<Base64 Ciphertext total tagihan>",
  "balance_ciphertext_b64": "<Base64 Ciphertext saldo terbaru>",
  "created_at": "2026-11-26T12:05:00.000Z",
  "server_eval_ms": 18.75
}
```

#### 5) `GetTransact` — `GET /api/get-transact?user_id=<id>`
Mengambil daftar riwayat transaksi terenkripsi milik `user_id` secara berurutan dari terlama ke terbaru (`ASC`).

- **Query Parameter:** `user_id` (wajib).
- **Response `200 OK`:**
```json
{
  "user_id": "alice",
  "transactions": [
    {
      "tx_id": "tx_01JDP8K7G9Q2V4M6N8R0T2W4Y6",
      "metadata_ciphertext_b64": "<Base64 Ciphertext metadata>",
      "bill_ciphertext_b64": "<Base64 Ciphertext total tagihan>",
      "created_at": "2026-11-26T12:05:00.000Z"
    }
  ]
}
```
> **Batas Kerahasiaan:** Respons dan tabel riwayat di server **tidak boleh** menyimpan atau mengembalikan nominal kuantitas, tagihan, maupun saldo dalam bentuk plaintext.

---

### 6.4 Endpoint Pendukung & Bonus SIMD

#### 6) `Catalog` — `GET /api/catalog`
Mengembalikan isi katalog publik non-sensitif dari `data/catalog.json` (`200 OK`) agar GUI klien dan skrip uji selalu membaca daftar produk, kode diskon, dan pemetaan ID numerik yang identik.

#### 7) `Health` — `GET /api/health`
Mengembalikan `200 OK` dengan `{ "status": "ok" }` untuk pemeriksaan kesiapan proses server pada skrip otomatis.

#### 8) Bonus SIMD Batching — `POST /api/simd/transact-batch`
Menghitung beberapa tagihan sekaligus dalam **satu `Ciphertext` terkemas (packed SIMD slots)** menggunakan kunci milik `user_id` tanpa memperbarui saldo maupun riwayat transaksi.

- **Request Body:**
```json
{
  "user_id": "alice",
  "items": [
    { "product_id": "PROD-001", "discount_code": "DISC-COMBO10" },
    { "product_id": "PROD-003", "discount_code": "DISC-PCT15" }
  ],
  "quantities_ciphertext_b64": "<Satu Base64 Ciphertext dengan slot i = kuantitas item ke-i>"
}
```
- **Aturan Slot, Padding, & Kapasitas:**
  - `batch_size = items.length` wajib memenuhi `1 <= batch_size <= N / 2`. Jika `batch_size === 0` atau `batch_size > N / 2`, kembalikan `400 Bad Request` (`"BATCH_CAPACITY_EXCEEDED"`).
  - Slot `0 .. batch_size - 1` berisi elemen batch sesuai urutan array `items`; slot `batch_size .. (N/2 - 1)` diisi `0.0` (*zero-padding*).
  - Server membentuk tiga vektor `[p_0..p_{m-1}]`, `[1-d_0..1-d_{m-1}]`, dan `[k_0..k_{m-1}]`, mengenkripsi ketiganya menjadi tiga packed `Ciphertext` dengan `PublicKey` akun, lalu mengeksekusi rumus yang sama melalui dua perkalian `Ciphertext × Ciphertext` + `relinearize` + `rescaleToNext` dan pengurangan `c_k`.
- **Response `200 OK`:**
```json
{
  "user_id": "alice",
  "batch_size": 2,
  "slot_capacity": 4096,
  "bills_ciphertext_b64": "<Satu Base64 Ciphertext dengan slot i = tagihan item ke-i>",
  "server_eval_ms": 19.1
}
```

---

## 7. Aturan Keamanan & Batas Kepercayaan Wajib

1. **Larangan Kunci Rahasia di Jaringan/Server:** `secret.key` hanya berada di perangkat klien. Server tidak boleh memiliki endpoint dekripsi atau menerima `secret.key`.
2. **Larangan Plaintext Sensitif di Server:** Nilai saldo, nominal topup, kuantitas pembelian, dan nilai tagihan tidak boleh muncul di kolom database, file log, pesan error, maupun respons HTTP.
3. **Isolasi Multi-Pengguna:** Server menyimpan konteks parameter, `public.key`, `relin.key`, saldo terenkripsi, dan riwayat terenkripsi secara terpisah untuk setiap `user_id`. Minimal dua akun dengan pasangan kunci berbeda dapat berjalan berdampingan.
