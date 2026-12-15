# Mini PoC: Triase Forensik Sisa Session Cookie SQLite/WAL (Terminal Manual WSL)

Repositori ini berisi file SQL data uji dummy (`init_cookies.sql`), panduan perintah terminal manual, dan log hasil pengujian (`hasil_uji_manual.txt`) untuk Mini Riset **Open Recruitment Study Group 2026/2027 — Forensics & Security Laboratory (FORESTY), Telkom University**.

## Ringkasan Eksperimen
Seluruh pengujian dijalankan secara offline di **Ubuntu 24.04.5 LTS (WSL2)** memakai perintah dasar terminal Linux (`python3 -m sqlite3`, `cp`, `strings`, `grep`, dan `sha256sum`) tanpa skrip Python rumit maupun library tambahan.

Dataset uji terdiri dari **10 baris cookie dummy** (`init_cookies.sql`) untuk domain tiruan `portal.lab.local` dengan token tetap `SESS_LAB_001_...` sampai `SESS_LAB_010_...`. Sebanyak 5 baris pertama (`id <= 5`) dihapus dengan perintah `DELETE`, lalu dibandingkan hasilnya pada 5 kelompok skenario SQLite:
- **S1**: Mode `DELETE` standar, `secure_delete=OFF`
- **S2**: Mode `WAL` pasif (sesi aktif sebelum checkpoint), `secure_delete=OFF`
- **S3**: Mode `WAL` + `PRAGMA wal_checkpoint(TRUNCATE)`, `secure_delete=OFF`
- **S4a**: Mode `WAL` + `PRAGMA secure_delete=ON` (sebelum checkpoint)
- **S4b**: Mode `WAL` + `PRAGMA secure_delete=ON` (sesudah `wal_checkpoint(TRUNCATE)`)
- **S5**: Mode `WAL` + `VACUUM` + `PRAGMA wal_checkpoint(TRUNCATE)`

## Isi Repositori
- `init_cookies.sql`: Perintah SQL sederhana untuk membuat tabel `moz_cookies` dan mengisi 10 cookie dummy.
- `hasil_uji_manual.txt`: Catatan output lengkap hasil pengujian S1–S5, sampel token terhapus yang ditemukan di S4a, dan verifikasi `sha256sum` pada S2.
- `README.md`: Panduan perintah manual untuk mengulang pengujian atau demo langsung di Ubuntu WSL.

## Cara Mengulang Demo Singkat di Terminal Ubuntu WSL (Contoh S2 / S4a)

**1. Di Terminal 1 (simulasi aplikasi/browser sedang terbuka):**
```bash
mkdir -p ~/demo_foresty/bukti && cd ~/demo_foresty
python3 -m sqlite3 cookies.db "CREATE TABLE moz_cookies (id INTEGER PRIMARY KEY, name TEXT, value TEXT, host TEXT, path TEXT, expiry INTEGER, isSecure INTEGER, isHttpOnly INTEGER, sameSite TEXT);"
python3 -m sqlite3 cookies.db
```
Di dalam prompt `sqlite>`, jalankan:
```sql
PRAGMA journal_mode=WAL;
PRAGMA wal_autocheckpoint=0;
PRAGMA secure_delete=ON;
-- Tempel 10 baris INSERT dari init_cookies.sql
DELETE FROM moz_cookies WHERE id <= 5;
SELECT id, value FROM moz_cookies;
```
*(Jangan ketik `.quit` dulu agar file `cookies.db-wal` tetap aktif seperti browser yang masih terbuka!)*

**2. Di Terminal 2 (triase forensik read-only):**
```bash
cd ~/demo_foresty
cp cookies.db* bukti/
cd bukti
sha256sum cookies.db* > hash_awal.sha256

# Cek jumlah baris aktif lewat salinan sementara (agar file bukti asli tidak disentuh SQLite)
mkdir -p /tmp/salinan_cek && cp cookies.db* /tmp/salinan_cek/
python3 -m sqlite3 /tmp/salinan_cek/cookies.db "SELECT COUNT(*) FROM moz_cookies WHERE id <= 5;"
rm -rf /tmp/salinan_cek

# Cari sisa token terhapus (id 1..5) secara read-only di file bukti asli
strings cookies.db-wal | grep -E "SESS_LAB_00[1-5]"

# Verifikasi ulang hash SHA-256 (harus muncul OK di semua file)
sha256sum -c hash_awal.sha256
```

## Kepatuhan Security Guidelines
- Seluruh pengujian berjalan lokal dan offline di Ubuntu WSL2.
- Tidak mengakses profil browser pribadi, kredensial nyata, maupun server publik/kampus.
- 100% data uji bersifat dummy (`portal.lab.local`, `SESS_LAB_001`–`SESS_LAB_010`).
