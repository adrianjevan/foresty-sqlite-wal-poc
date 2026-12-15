#!/usr/bin/env python3
"""
simulasi_cookie.py
Membuat dataset sintetis 100 session cookie (meniru skema moz_cookies & atribut RFC 6265)
lalu menjalankan 5 kelompok skenario penghapusan SQLite (S1, S2, S3, S4a, S4b, S5)
dan mengamankan salinan bukti beserta hash SHA-256 awal.

100% data dummy lokal — tidak mengakses browser asli maupun jaringan publik.
"""

import hashlib
import json
import os
import platform
import shutil
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
WORK_DIR = BASE_DIR / "lab_runtime"
EVIDENCE_DIR = BASE_DIR / "evidence"

TOTAL_COOKIES = 100
DELETE_COUNT = 50  # id 1..50 akan dihapus; id 51..100 tetap aktif


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def make_dummy_cookies(total: int):
    """Menghasilkan daftar cookie sintetis deterministik dengan penanda unik SESS_LAB_XXX_."""
    rows = []
    base_expiry = 1798761600  # 2027-01-01T00:00:00Z (dummy expiry)
    for i in range(1, total + 1):
        # Token deterministik supaya eksperimen bisa direproduksi ulang persis sama
        suffix = hashlib.sha256(f"foresty-dummy-cookie-{i:03d}".encode("utf-8")).hexdigest()[:16]
        token = f"SESS_LAB_{i:03d}_{suffix}"
        rows.append(
            (
                i,
                "session_id",
                token,
                "portal.lab.local",
                "/",
                base_expiry + (i * 60),
                1,       # isSecure
                1,       # isHttpOnly
                "Lax",   # sameSite
            )
        )
    return rows


def init_schema(conn: sqlite3.Connection):
    conn.execute(
        """
        CREATE TABLE moz_cookies (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            value TEXT NOT NULL,
            host TEXT NOT NULL,
            path TEXT NOT NULL,
            expiry INTEGER NOT NULL,
            isSecure INTEGER NOT NULL,
            isHttpOnly INTEGER NOT NULL,
            sameSite TEXT NOT NULL
        )
        """
    )


def snapshot_evidence(src_dir: Path, dst_dir: Path) -> dict:
    """Menyalin file database aktif (.db, .db-wal, .db-shm) ke folder evidence dan menghitung SHA-256."""
    dst_dir.mkdir(parents=True, exist_ok=True)
    files_info = {}
    for fname in ("cookies.db", "cookies.db-wal", "cookies.db-shm"):
        src = src_dir / fname
        if src.exists():
            dst = dst_dir / fname
            shutil.copy2(src, dst)
            files_info[fname] = {
                "size_bytes": dst.stat().st_size,
                "sha256": sha256_file(dst),
            }
    return files_info


def run_scenario(code: str, label: str, journal_mode: str, secure_delete: str, post_action: str, live_snapshot: bool):
    """
    Menjalankan satu skenario uji terisolasi:
    1. Membuat database baru dan mengatur PRAGMA.
    2. INSERT 100 cookie sintetis lalu commit.
    3. DELETE 50 cookie pertama (id 1..50) lalu commit.
    4. Menjalankan aksi pemeliharaan (none / checkpoint / vacuum).
    5. Mengambil snapshot bukti (live saat koneksi masih terbuka untuk simulasi aplikasi aktif,
       atau setelah koneksi ditutup untuk kondisi pasca-pemeliharaan).
    """
    s_work = WORK_DIR / code
    s_ev = EVIDENCE_DIR / code
    s_work.mkdir(parents=True, exist_ok=True)
    db_path = s_work / "cookies.db"

    conn = sqlite3.connect(db_path)
    init_schema(conn)
    conn.commit()

    conn.execute(f"PRAGMA journal_mode={journal_mode};")
    conn.execute(f"PRAGMA secure_delete={secure_delete};")
    if journal_mode.upper() == "WAL":
        # Nonaktifkan autocheckpoint agar pengaruh checkpoint manual bisa diukur terpisah
        conn.execute("PRAGMA wal_autocheckpoint=0;")

    conn.executemany(
        """
        INSERT INTO moz_cookies (id, name, value, host, path, expiry, isSecure, isHttpOnly, sameSite)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        make_dummy_cookies(TOTAL_COOKIES),
    )
    conn.commit()

    # Hapus 50 cookie pertama (id 1..50)
    conn.execute("DELETE FROM moz_cookies WHERE id <= ?;", (DELETE_COUNT,))
    conn.commit()

    if post_action == "checkpoint_truncate":
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
    elif post_action == "vacuum":
        conn.execute("VACUUM;")
        if journal_mode.upper() == "WAL":
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")

    if live_snapshot:
        # Simulasi live triage saat aplikasi/browser masih terbuka (WAL belum auto-checkpoint saat close)
        files_info = snapshot_evidence(s_work, s_ev)
        conn.close()
    else:
        conn.close()
        files_info = snapshot_evidence(s_work, s_ev)

    return {
        "code": code,
        "label": label,
        "journal_mode": journal_mode,
        "secure_delete": secure_delete,
        "post_action": post_action,
        "live_snapshot": live_snapshot,
        "total_inserted": TOTAL_COOKIES,
        "total_deleted": DELETE_COUNT,
        "files": files_info,
    }


def main():
    if WORK_DIR.exists():
        shutil.rmtree(WORK_DIR)
    if EVIDENCE_DIR.exists():
        shutil.rmtree(EVIDENCE_DIR)
    WORK_DIR.mkdir(parents=True, exist_ok=True)
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)

    scenarios = [
        ("S1", "Baseline (DELETE, secure_delete=OFF)", "DELETE", "OFF", "none", False),
        ("S2", "WAL Pasif (Sesi Aktif, secure_delete=OFF)", "WAL", "OFF", "none", True),
        ("S3", "WAL + Checkpoint TRUNCATE (secure_delete=OFF)", "WAL", "OFF", "checkpoint_truncate", True),
        ("S4a", "WAL + secure_delete=ON (Sebelum Checkpoint)", "WAL", "ON", "none", True),
        ("S4b", "WAL + secure_delete=ON (Sesudah Checkpoint)", "WAL", "ON", "checkpoint_truncate", True),
        ("S5", "WAL + VACUUM (Sanitasi Penuh)", "WAL", "OFF", "vacuum", False),
    ]

    manifest = {
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "environment": {
            "os": platform.platform(),
            "python_version": platform.python_version(),
            "sqlite_version": sqlite3.sqlite_version,
        },
        "dataset": {
            "total_cookies": TOTAL_COOKIES,
            "deleted_ids": f"1..{DELETE_COUNT}",
            "active_ids": f"{DELETE_COUNT + 1}..{TOTAL_COOKIES}",
            "token_prefix": "SESS_LAB_",
            "host": "portal.lab.local",
        },
        "scenarios": [],
    }

    print("=== SIMULASI GENERATOR COOKIE SINTETIS SQLITE/WAL ===")
    print(f"Python {platform.python_version()} | SQLite {sqlite3.sqlite_version}\n")

    for code, label, jm, sd, action, live in scenarios:
        res = run_scenario(code, label, jm, sd, action, live)
        manifest["scenarios"].append(res)
        db_size = res["files"].get("cookies.db", {}).get("size_bytes", 0)
        wal_size = res["files"].get("cookies.db-wal", {}).get("size_bytes", 0)
        db_hash = res["files"].get("cookies.db", {}).get("sha256", "-")[:16]
        print(f"[{code:3}] {label}")
        print(f"      cookies.db: {db_size:>6} B (SHA-256: {db_hash}...) | cookies.db-wal: {wal_size:>6} B")

    manifest_path = EVIDENCE_DIR / "manifest_sha256.json"
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)

    print(f"\nManifest SHA-256 awal tersimpan di: {manifest_path}")


if __name__ == "__main__":
    main()
