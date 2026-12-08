"""数据访问层（Repository）。

所有 SQL 集中在此模块，业务层不直接拼 SQL；列表查询只返回展示所需字段，
代码正文通过独立接口按需读取，避免大响应。
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable

from .db import get_db

SCAN_FIELDS = (
    "id", "title", "input_type", "status", "language", "options_json", "summary_json",
    "error", "stage", "progress", "engine", "model", "duration_ms", "created_at", "updated_at",
)
FILE_META_FIELDS = (
    "id", "scan_id", "path", "language", "size", "sha256", "syntax_status", "syntax_note",
    "verify_status", "verify_note", "findings_count", "is_patched", "created_at",
)
FINDING_FIELDS = (
    "id", "scan_id", "file_id", "type", "cwe", "title", "severity", "score", "confidence",
    "source", "rule_id", "line_start", "line_end", "evidence", "description", "impact",
    "remediation", "fix_snippet", "grounded", "meta_json", "created_at",
)


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def new_id() -> str:
    return uuid.uuid4().hex


def _loads(value: str | None, default: Any) -> Any:
    if not value:
        return default
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default


def _scan_row(row) -> dict:
    data = {k: row[k] for k in SCAN_FIELDS}
    data["options"] = _loads(data.pop("options_json"), {})
    data["summary"] = _loads(data.pop("summary_json"), {})
    return data


def _finding_row(row) -> dict:
    data = {k: row[k] for k in FINDING_FIELDS}
    data["grounded"] = bool(data["grounded"])
    data["meta"] = _loads(data.pop("meta_json"), {})
    return data


# ---------------------------------------------------------------------------
# Scans
# ---------------------------------------------------------------------------
def create_scan(scan_id: str, title: str, input_type: str, language: str, options: dict) -> None:
    ts = now_iso()
    with get_db() as conn:
        conn.execute(
            """INSERT INTO scans (id, title, input_type, status, language, options_json,
                                   summary_json, stage, progress, created_at, updated_at)
               VALUES (?, ?, ?, 'queued', ?, ?, '{}', '排队中', 0, ?, ?)""",
            (scan_id, title, input_type, language, json.dumps(options, ensure_ascii=False), ts, ts),
        )


def update_scan(scan_id: str, **fields: Any) -> None:
    allowed = {
        "title", "status", "stage", "progress", "summary_json", "error", "engine", "model",
        "duration_ms", "language",
    }
    updates = {k: v for k, v in fields.items() if k in allowed}
    if not updates:
        return
    updates["updated_at"] = now_iso()
    cols = ", ".join(f"{k} = ?" for k in updates)
    with get_db() as conn:
        conn.execute(f"UPDATE scans SET {cols} WHERE id = ?", (*updates.values(), scan_id))


def get_scan(scan_id: str) -> dict | None:
    with get_db() as conn:
        row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    return _scan_row(row) if row else None


def list_scans(limit: int = 20, offset: int = 0, status: str | None = None,
               query: str | None = None) -> tuple[list[dict], int]:
    where, params = [], []
    if status:
        where.append("status = ?")
        params.append(status)
    if query:
        where.append("(title LIKE ? OR id LIKE ?)")
        like = f"%{query}%"
        params.extend([like, like])
    clause = ("WHERE " + " AND ".join(where)) if where else ""
    with get_db() as conn:
        total = conn.execute(f"SELECT COUNT(*) FROM scans {clause}", params).fetchone()[0]
        rows = conn.execute(
            f"SELECT * FROM scans {clause} ORDER BY created_at DESC, rowid DESC LIMIT ? OFFSET ?",
            (*params, limit, offset),
        ).fetchall()
    return [_scan_row(r) for r in rows], total


def delete_scan(scan_id: str) -> bool:
    with get_db() as conn:
        cur = conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
    return cur.rowcount > 0


def delete_scans_older_than(days: int) -> int:
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(timespec="seconds")
    with get_db() as conn:
        cur = conn.execute("DELETE FROM scans WHERE created_at < ?", (cutoff,))
    return cur.rowcount


def mark_interrupted_scans() -> int:
    with get_db() as conn:
        cur = conn.execute(
            """UPDATE scans SET status = 'failed', stage = '已中断',
                                error = '服务重启导致任务中断，请重新提交',
                                updated_at = ?
               WHERE status IN ('queued', 'running')""",
            (now_iso(),),
        )
    return cur.rowcount


# ---------------------------------------------------------------------------
# Files
# ---------------------------------------------------------------------------
def add_file(file_id: str, scan_id: str, path: str, language: str, size: int,
             sha256: str, content: str) -> None:
    with get_db() as conn:
        conn.execute(
            """INSERT INTO files (id, scan_id, path, language, size, sha256, content, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (file_id, scan_id, path, language, size, sha256, content, now_iso()),
        )


def list_files(scan_id: str, include_content: bool = False) -> list[dict]:
    cols = "*" if include_content else ", ".join(FILE_META_FIELDS)
    with get_db() as conn:
        rows = conn.execute(
            f"SELECT {cols} FROM files WHERE scan_id = ? ORDER BY rowid", (scan_id,)
        ).fetchall()
    result = []
    for row in rows:
        item = dict(row)
        item["is_patched"] = bool(item.get("is_patched", 0))
        result.append(item)
    return result


def get_file(file_id: str, include_content: bool = True) -> dict | None:
    with get_db() as conn:
        row = conn.execute("SELECT * FROM files WHERE id = ?", (file_id,)).fetchone()
    if not row:
        return None
    data = dict(row)
    if not include_content:
        for key in ("content", "patched_content", "patch_diff", "patch_explanation"):
            data.pop(key, None)
    data["is_patched"] = bool(data["is_patched"])
    return data


def update_file(file_id: str, **fields: Any) -> None:
    allowed = {
        "patched_content", "patch_explanation", "patch_diff", "syntax_status", "syntax_note",
        "verify_status", "verify_note", "findings_count", "is_patched",
    }
    updates = {k: v for k, v in fields.items() if k in allowed}
    if not updates:
        return
    cols = ", ".join(f"{k} = ?" for k in updates)
    with get_db() as conn:
        conn.execute(f"UPDATE files SET {cols} WHERE id = ?", (*updates.values(), file_id))


# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------
def replace_file_findings(scan_id: str, file_id: str, findings: Iterable[dict]) -> None:
    findings = list(findings)
    with get_db() as conn:
        conn.execute("DELETE FROM findings WHERE file_id = ?", (file_id,))
        for f in findings:
            conn.execute(
                """INSERT INTO findings (id, scan_id, file_id, type, cwe, title, severity, score,
                        confidence, source, rule_id, line_start, line_end, evidence, description,
                        impact, remediation, fix_snippet, grounded, meta_json, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    f.get("id") or new_id(), scan_id, file_id, f["type"], f["cwe"], f["title"],
                    f["severity"], float(f["score"]), float(f["confidence"]), f["source"],
                    f.get("rule_id", ""), int(f["line_start"]), int(f["line_end"]),
                    f.get("evidence", ""), f.get("description", ""), f.get("impact", ""),
                    f.get("remediation", ""), f.get("fix_snippet", ""),
                    1 if f.get("grounded") else 0,
                    json.dumps(f.get("meta") or {}, ensure_ascii=False), now_iso(),
                ),
            )
        conn.execute("UPDATE files SET findings_count = ? WHERE id = ?", (len(findings), file_id))


def list_findings(scan_id: str, file_id: str | None = None) -> list[dict]:
    sql = "SELECT * FROM findings WHERE scan_id = ?"
    params: list[Any] = [scan_id]
    if file_id:
        sql += " AND file_id = ?"
        params.append(file_id)
    sql += " ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, score DESC, line_start"
    with get_db() as conn:
        rows = conn.execute(sql, params).fetchall()
    return [_finding_row(r) for r in rows]


def get_finding(finding_id: str) -> dict | None:
    with get_db() as conn:
        row = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
    return _finding_row(row) if row else None


# ---------------------------------------------------------------------------
# Events / stats
# ---------------------------------------------------------------------------
def add_event(scan_id: str, message: str, level: str = "info") -> None:
    with get_db() as conn:
        conn.execute(
            "INSERT INTO events (scan_id, ts, level, message) VALUES (?, ?, ?, ?)",
            (scan_id, now_iso(), level, message),
        )


def list_events(scan_id: str, limit: int = 100) -> list[dict]:
    with get_db() as conn:
        rows = conn.execute(
            "SELECT ts, level, message FROM events WHERE scan_id = ? ORDER BY id DESC LIMIT ?",
            (scan_id, limit),
        ).fetchall()
    return [dict(r) for r in rows]


def get_stats() -> dict:
    with get_db() as conn:
        total_scans = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        total_findings = conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
        by_severity = {
            row["severity"]: row["n"]
            for row in conn.execute("SELECT severity, COUNT(*) AS n FROM findings GROUP BY severity")
        }
        by_type = {
            row["type"]: row["n"]
            for row in conn.execute("SELECT type, COUNT(*) AS n FROM findings GROUP BY type ORDER BY n DESC")
        }
        patched = conn.execute("SELECT COUNT(*) FROM files WHERE is_patched = 1").fetchone()[0]
        files_total = conn.execute("SELECT COUNT(*) FROM files").fetchone()[0]
        avg_ms = conn.execute(
            "SELECT AVG(duration_ms) FROM scans WHERE duration_ms IS NOT NULL AND status IN ('succeeded','partial')"
        ).fetchone()[0]
        recent = conn.execute(
            "SELECT COUNT(*) FROM scans WHERE created_at >= ?",
            ((datetime.now(timezone.utc) - timedelta(days=7)).isoformat(timespec="seconds"),),
        ).fetchone()[0]
    return {
        "total_scans": total_scans,
        "total_findings": total_findings,
        "by_severity": {k: by_severity.get(k, 0) for k in ("critical", "high", "medium", "low", "info")},
        "by_type": by_type,
        "patched_files": patched,
        "files_total": files_total,
        "avg_duration_ms": int(avg_ms) if avg_ms else 0,
        "scans_last_7d": recent,
    }
