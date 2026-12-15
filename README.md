# Mini PoC: Triase Forensik Artefak Session Cookie SQLite/WAL

Repositori ini berisi skrip simulasi dan triase forensik *read-only* untuk Mini Riset **Open Recruitment Study Group 2026/2027 — Forensics & Security Laboratory (FORESTY), Telkom University**.

## Ringkasan Eksperimen
Pengujian dilakukan secara luring di lingkungan lokal (Ubuntu 24.04.5 LTS pada WSL2, Python 3.12.3, SQLite 3.45.1) menggunakan 100 data cookie sintetis (dummy) yang meniru skema `moz_cookies` dengan atribut standar RFC 6265 (`portal.lab.local`). Sebanyak 50 cookie (`id` 1–50) dihapus menggunakan `DELETE`, lalu diuji tingkat pemulihannya (*recovery rate*) lintas skenario manajemen transaksi SQLite:

- **S1**: Mode `DELETE` standar, `secure_delete=OFF`
- **S2**: Mode `WAL` pasif (sesi aktif sebelum checkpoint), `secure_delete=OFF`
- **S3**: Mode `WAL` + `PRAGMA wal_checkpoint(TRUNCATE)`, `secure_delete=OFF`
- **S4a**: Mode `WAL` + `PRAGMA secure_delete=ON` (sebelum checkpoint)
- **S4b**: Mode `WAL` + `PRAGMA secure_delete=ON` (sesudah `wal_checkpoint(TRUNCATE)`)
- **S5**: Mode `WAL` + `VACUUM` (sanitasi penuh)

## Struktur File
- `simulasi_cookie.py`: Membuat 100 cookie sintetis, menjalankan `DELETE` pada 50 baris pertama di tiap skenario, mengamankan salinan bukti ke folder `evidence/`, dan mencatat hash SHA-256 awal di `evidence/manifest_sha256.json`.
- `triase_wal.py`: Memverifikasi hash SHA-256 awal, mengecek jumlah baris aktif lewat query SQL pada salinan kerja sementara (*temporary working copy*), melakukan pemindaian byte mentah (*pattern-based carving*) secara *read-only* pada `.db` dan `.db-wal`, lalu memverifikasi ulang hash SHA-256 bukti asli.

## Cara Menjalankan (Ubuntu WSL / Linux)
Tidak membutuhkan library eksternal (hanya standard library Python 3):

```bash
python3 simulasi_cookie.py
python3 triase_wal.py
```

## Kepatuhan Security Guidelines
- Seluruh pengujian berjalan lokal dan luring.
- Tidak mengakses profil browser asli, kredensial nyata, maupun server publik/jaringan kampus.
- 100% data uji bersifat sintetis (`SESS_LAB_XXX_...`).
