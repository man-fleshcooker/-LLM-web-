"""SQLite 存储层：连接管理、建表与迁移。"""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from typing import Iterator

from .config import settings

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id              TEXT PRIMARY KEY,
    title           TEXT NOT NULL,
    input_type      TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'queued',
    language        TEXT NOT NULL DEFAULT 'auto',
    options_json    TEXT NOT NULL DEFAULT '{}',
    summary_json    TEXT NOT NULL DEFAULT '{}',
    error           TEXT,
    stage           TEXT NOT NULL DEFAULT '',
    progress        INTEGER NOT NULL DEFAULT 0,
    engine          TEXT NOT NULL DEFAULT '',
    model           TEXT NOT NULL DEFAULT '',
    duration_ms     INTEGER,
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scans_created ON scans(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_scans_status ON scans(status);

CREATE TABLE IF NOT EXISTS files (
    id                  TEXT PRIMARY KEY,
    scan_id             TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    path                TEXT NOT NULL,
    language            TEXT NOT NULL,
    size                INTEGER NOT NULL,
    sha256              TEXT NOT NULL,
    content             TEXT NOT NULL,
    patched_content     TEXT,
    patch_explanation   TEXT,
    patch_diff          TEXT,
    syntax_status       TEXT NOT NULL DEFAULT 'not_run',
    syntax_note         TEXT NOT NULL DEFAULT '',
    verify_status       TEXT NOT NULL DEFAULT 'not_run',
    verify_note         TEXT NOT NULL DEFAULT '',
    findings_count      INTEGER NOT NULL DEFAULT 0,
    is_patched          INTEGER NOT NULL DEFAULT 0,
    created_at          TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_files_scan ON files(scan_id);

CREATE TABLE IF NOT EXISTS findings (
    id          TEXT PRIMARY KEY,
    scan_id     TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    file_id     TEXT NOT NULL REFERENCES files(id) ON DELETE CASCADE,
    type        TEXT NOT NULL,
    cwe         TEXT NOT NULL,
    title       TEXT NOT NULL,
    severity    TEXT NOT NULL,
    score       REAL NOT NULL,
    confidence  REAL NOT NULL,
    source      TEXT NOT NULL,
    rule_id     TEXT NOT NULL DEFAULT '',
    line_start  INTEGER NOT NULL DEFAULT 1,
    line_end    INTEGER NOT NULL DEFAULT 1,
    evidence    TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    impact      TEXT NOT NULL DEFAULT '',
    remediation TEXT NOT NULL DEFAULT '',
    fix_snippet TEXT NOT NULL DEFAULT '',
    grounded    INTEGER NOT NULL DEFAULT 0,
    meta_json   TEXT NOT NULL DEFAULT '{}',
    created_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_file ON findings(file_id);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);

CREATE TABLE IF NOT EXISTS events (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    ts      TEXT NOT NULL,
    level   TEXT NOT NULL DEFAULT 'info',
    message TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_scan ON events(scan_id);
"""


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(str(settings.db_path), timeout=20, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA synchronous = NORMAL")
    return conn


@contextmanager
def get_db() -> Iterator[sqlite3.Connection]:
    conn = connect()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db() -> None:
    settings.ensure_dirs()
    with get_db() as conn:
        conn.executescript(SCHEMA)
