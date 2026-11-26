# Fixtures Kontrak REST API (`tests/fixtures/`)

Direktori ini berisi contoh muatan JSON request dan response beku sesuai `docs/kontrak.md`:

- **Anggota A (Client & GUI):** Gunakan berkas `*_response.json` untuk menjalankan *mock server* selama pengembangan antarmuka web. Untuk pengujian dekripsi penuh di peramban menggunakan mock, bangkitkan pasangan kunci lokal dengan `node-seal@7.0.0` sesuai profil di `config/ckks-profiles.json`.
- **Anggota B (Server & API) & Anggota C (Pengujian & Benchmark):** Gunakan berkas ini sebagai acuan skema kontrak, nama field, tipe data, kode status HTTP, dan struktur amplop error.

## Daftar Berkas

| Berkas | Endpoint & Metode | Kode HTTP | Keterangan Nilai Simulasi |
|---|---|---|---|
| `catalog_response.json` | `GET /api/catalog` | `200` | Salinan respons katalog produk & aturan diskon |
| `activate_request.json` | `POST /api/activate` | — | Aktivasi akun `alice` (profil `standard`, `ckks_params_b64` adalah biner SEAL asli `N=8192`) |
| `activate_response.json` | `POST /api/activate` | `201` | Respons aktivasi akun `alice` dengan saldo awal `0` |
| `check_balance_response.json` | `GET /api/check-balance?user_id=alice` | `200` | Respons pemeriksaan saldo terenkripsi `alice` |
| `topup_request.json` | `POST /api/topup` | — | Pengisian saldo `alice` sebesar `100000` |
| `topup_response.json` | `POST /api/topup` | `200` | Saldo baru `alice` setelah topup (`100000`) |
| `transact_request.json` | `POST /api/transact` | — | Pembelian acuan: `PROD-001`, kuantitas `2`, diskon `DISC-COMBO10`, metadata `[1, 2, 1]` |
| `transact_response.json` | `POST /api/transact` | `201` | Tagihan terenkripsi (`22000`) & saldo akhir terenkripsi (`78000`) |
| `get_transact_response.json` | `GET /api/get-transact?user_id=alice` | `200` | Daftar riwayat transaksi terenkripsi milik `alice` |
| `simd_transact_batch_request.json` | `POST /api/simd/transact-batch` | — | Evaluasi batch SIMD 2 item dalam satu ciphertext |
| `simd_transact_batch_response.json` | `POST /api/simd/transact-batch` | `200` | Hasil tagihan batch SIMD dalam satu ciphertext |
| `error_400_validation.json` | Semua endpoint | `400` | Contoh amplop error validasi / Base64 / SEAL invalid |
| `error_404_account_not_found.json` | Endpoint berparameter `user_id` | `404` | Contoh amplop error akun belum diaktifkan |
