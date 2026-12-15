#!/usr/bin/env python3
"""
triase_wal.py
Alat triase forensik read-only untuk memeriksa persistensi artefak session cookie
sintetis yang sudah dihapus pada pasangan file SQLite (.db dan .db-wal).

Prinsip forensic soundness:
1. Hitung hash SHA-256 semua file bukti sebelum analisis dan cocokkan dengan manifest awal.
2. Cek jumlah baris aktif memakai query SQL standar pada salinan kerja sementara (temporary working copy)
   agar file bukti asli tidak termodifikasi oleh mekanisme WAL recovery SQLite.
3. Lakukan carving pola byte mentah secara read-only ('rb') terpisah pada file bukti asli .db dan .db-wal.
4. Hitung ulang hash SHA-256 pada file bukti asli setelah analisis untuk membuktikan integritas tetap identik.
"""

import hashlib
import json
import re
import shutil
import sqlite3
import tempfile
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
EVIDENCE_DIR = BASE_DIR / "evidence"
MANIFEST_PATH = EVIDENCE_DIR / "manifest_sha256.json"

# Mencocokkan pola token sintetis SESS_LAB_001_... sampai SESS_LAB_100_...
TOKEN_REGEX = re.compile(rb"SESS_LAB_(\d{3})_[0-9a-f]{16}")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def count_active_sql_rows(scenario_dir: Path):
    """
    Membaca jumlah baris aktif melalui query SQL standar pada salinan kerja sementara
    (temporary working copy) agar file bukti asli (.db, .db-wal, .db-shm) tidak pernah
    termodifikasi oleh mekanisme WAL recovery SQLite.
    """
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        for fname in ("cookies.db", "cookies.db-wal", "cookies.db-shm"):
            src = scenario_dir / fname
            if src.exists():
                shutil.copy2(src, tmp_path / fname)
        conn = sqlite3.connect(tmp_path / "cookies.db")
        try:
            total_active = conn.execute("SELECT COUNT(*) FROM moz_cookies;").fetchone()[0]
            deleted_visible = conn.execute("SELECT COUNT(*) FROM moz_cookies WHERE id <= 50;").fetchone()[0]
            return total_active, deleted_visible
        finally:
            conn.close()


def carve_deleted_tokens(file_path: Path, max_deleted_id: int = 50):
    """Memindai byte mentah file secara read-only dan mengumpulkan ID cookie terhapus (1..50)."""
    if not file_path.exists() or file_path.stat().st_size == 0:
        return set()
    raw = file_path.read_bytes()
    found_ids = set()
    for match in TOKEN_REGEX.finditer(raw):
        cookie_id = int(match.group(1))
        if 1 <= cookie_id <= max_deleted_id:
            found_ids.add(cookie_id)
    return found_ids


def verify_hashes(scenario_dir: Path, expected_files: dict):
    """Memverifikasi kecocokan SHA-256 seluruh file bukti pada satu skenario."""
    actual = {}
    all_match = True
    for fname, meta in expected_files.items():
        fpath = scenario_dir / fname
        if not fpath.exists():
            actual[fname] = "MISSING"
            all_match = False
            continue
        digest = sha256_file(fpath)
        actual[fname] = digest
        if digest != meta["sha256"]:
            all_match = False
    return all_match, actual


def main():
    if not MANIFEST_PATH.exists():
        raise FileNotFoundError("Manifest tidak ditemukan. Jalankan simulasi_cookie.py terlebih dahulu.")

    with open(MANIFEST_PATH, "r", encoding="utf-8") as f:
        manifest = json.load(f)

    results = []
    header = (
        f"{'Kode':<4} | {'Skenario':<45} | {'SQL Aktif':>9} | {'SQL Hapus':>9} | "
        f"{'.db':>6} | {'.db-wal':>7} | {'Total Recovery':>14} | {'SHA-256':>7}"
    )
    sep = "-" * len(header)

    print("=== HASIL TRIASE FORENSIK READ-ONLY SQLITE/WAL ===")
    print(f"Environment : {manifest['environment']['os']}")
    print(f"Python      : {manifest['environment']['python_version']} | SQLite: {manifest['environment']['sqlite_version']}")
    print(f"Dataset     : {manifest['dataset']['total_cookies']} cookie sintetis (50 dihapus: id 1..50, 50 aktif: id 51..100)\n")
    print(header)
    print(sep)

    for sc in manifest["scenarios"]:
        code = sc["code"]
        label = sc["label"]
        expected_files = sc["files"]
        s_dir = EVIDENCE_DIR / code
        db_path = s_dir / "cookies.db"
        wal_path = s_dir / "cookies.db-wal"

        # 1. Verifikasi hash sebelum triase
        pre_ok, _ = verify_hashes(s_dir, expected_files)

        # 2. Query SQL standar pada salinan kerja sementara (evidence asli tetap utuh)
        sql_active, sql_deleted_visible = count_active_sql_rows(s_dir)

        # 3. Carving byte mentah terpisah di .db dan .db-wal
        deleted_in_db = carve_deleted_tokens(db_path, sc["total_deleted"])
        deleted_in_wal = carve_deleted_tokens(wal_path, sc["total_deleted"])
        combined_deleted = deleted_in_db | deleted_in_wal

        recovery_rate = (len(combined_deleted) / sc["total_deleted"]) * 100.0
        db_rate = (len(deleted_in_db) / sc["total_deleted"]) * 100.0
        wal_rate = (len(deleted_in_wal) / sc["total_deleted"]) * 100.0

        # 4. Verifikasi hash sesudah triase
        post_ok, post_hashes = verify_hashes(s_dir, expected_files)
        integrity_ok = pre_ok and post_ok

        wal_display = f"{len(deleted_in_wal):>2}/50" if wal_path.exists() else "  N/A"
        status_sha = "MATCH" if integrity_ok else "FAIL"

        print(
            f"{code:<4} | {label:<45} | {sql_active:>9} | {sql_deleted_visible:>9} | "
            f"{len(deleted_in_db):>3}/50 | {wal_display:>7} | {len(combined_deleted):>2}/50 ({recovery_rate:>5.1f}%) | {status_sha:>7}"
        )

        # Tentukan lokasi artefak terhapus
        if deleted_in_db and deleted_in_wal:
            location = ".db dan .db-wal"
        elif deleted_in_db:
            location = ".db (unallocated)"
        elif deleted_in_wal:
            location = ".db-wal (historical frames)"
        else:
            location = "Tidak ditemukan"

        results.append(
            {
                "code": code,
                "label": label,
                "journal_mode": sc["journal_mode"],
                "secure_delete": sc["secure_delete"],
                "post_action": sc["post_action"],
                "db_size_bytes": expected_files.get("cookies.db", {}).get("size_bytes", 0),
                "wal_size_bytes": expected_files.get("cookies.db-wal", {}).get("size_bytes", 0) if "cookies.db-wal" in expected_files else None,
                "sql_active_rows": sql_active,
                "sql_deleted_visible": sql_deleted_visible,
                "recovered_db_count": len(deleted_in_db),
                "recovered_db_rate_pct": round(db_rate, 1),
                "recovered_wal_count": len(deleted_in_wal),
                "recovered_wal_rate_pct": round(wal_rate, 1),
                "recovered_total_count": len(combined_deleted),
                "recovery_rate_pct": round(recovery_rate, 1),
                "artifact_location": location,
                "sha256_integrity": status_sha,
                "sha256_db": post_hashes.get("cookies.db"),
                "sha256_wal": post_hashes.get("cookies.db-wal"),
            }
        )

    print(sep)
    # Tampilkan 3 contoh token terhapus yang berhasil di-carving dari S4a (cookies.db-wal)
    s4a_wal = EVIDENCE_DIR / "S4a" / "cookies.db-wal"
    if s4a_wal.exists():
        raw_s4a = s4a_wal.read_bytes()
        sample_tokens = []
        seen = set()
        for m in TOKEN_REGEX.finditer(raw_s4a):
            cid = int(m.group(1))
            tok = m.group(0).decode("ascii")
            if 1 <= cid <= 50 and tok not in seen:
                seen.add(tok)
                sample_tokens.append(tok)
            if len(sample_tokens) == 3:
                break
        print("\nContoh Token Terhapus yang Berhasil Dipulihkan dari S4a (cookies.db-wal):")
        for tok in sample_tokens:
            print(f"  - {tok}")

    print("\nDetail Integritas SHA-256 (Sampel S2 - WAL Pasif):")
    s2 = next(r for r in results if r["code"] == "S2")
    print(f"  cookies.db     : {s2['sha256_db']}")
    print(f"  cookies.db-wal : {s2['sha256_wal']}")
    print(f"  Status         : {s2['sha256_integrity']} (identik sebelum & sesudah triase)")

    out_json = BASE_DIR / "hasil_triase.json"
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)
    print(f"\nRingkasan JSON tersimpan di: {out_json}")


if __name__ == "__main__":
    main()
