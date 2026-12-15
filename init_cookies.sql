-- init_cookies.sql
-- Membuat tabel cookie dummy (meniru skema moz_cookies & atribut dasar RFC 6265 + sameSite)
-- 100% data palsu lokal untuk pengujian forensik SQLite/WAL FORESTY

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
);

INSERT INTO moz_cookies VALUES (1,  'session_id', 'SESS_LAB_001_a1f9c02e', 'portal.lab.local', '/', 1798761660, 1, 1, 'Lax');
INSERT INTO moz_cookies VALUES (2,  'session_id', 'SESS_LAB_002_b4e8d13f', 'portal.lab.local', '/', 1798761720, 1, 1, 'Lax');
INSERT INTO moz_cookies VALUES (3,  'session_id', 'SESS_LAB_003_c7d7e24a', 'portal.lab.local', '/', 1798761780, 1, 1, 'Lax');
INSERT INTO moz_cookies VALUES (4,  'session_id', 'SESS_LAB_004_d2c6f35b', 'portal.lab.local', '/', 1798761840, 1, 1, 'Lax');
INSERT INTO moz_cookies VALUES (5,  'session_id', 'SESS_LAB_005_e5b5a46c', 'portal.lab.local', '/', 1798761900, 1, 1, 'Lax');
INSERT INTO moz_cookies VALUES (6,  'session_id', 'SESS_LAB_006_f8a4b57d', 'portal.lab.local', '/', 1798761960, 1, 1, 'Lax');
INSERT INTO moz_cookies VALUES (7,  'session_id', 'SESS_LAB_007_19f3c68e', 'portal.lab.local', '/', 1798762020, 1, 1, 'Lax');
INSERT INTO moz_cookies VALUES (8,  'session_id', 'SESS_LAB_008_2ae2d79f', 'portal.lab.local', '/', 1798762080, 1, 1, 'Lax');
INSERT INTO moz_cookies VALUES (9,  'session_id', 'SESS_LAB_009_3bd1e8a0', 'portal.lab.local', '/', 1798762140, 1, 1, 'Lax');
INSERT INTO moz_cookies VALUES (10, 'session_id', 'SESS_LAB_010_4cc0f9b1', 'portal.lab.local', '/', 1798762200, 1, 1, 'Lax');
