"""系统信息、统计与大模型连通性测试。"""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException, Request

from .. import repository as repo
from ..analyzers.types import SEVERITY_LABELS, VULN_TYPES
from ..config import settings
from ..db import get_db
from ..security import llm_test_limiter
from ..services.llm_client import LLMError
from ..services.scan_service import get_service

router = APIRouter(prefix="/api", tags=["system"])


@router.get("/health")
def health():
    db_ok = True
    try:
        with get_db() as conn:
            conn.execute("SELECT 1").fetchone()
    except Exception:  # noqa: BLE001
        db_ok = False
    return {
        "status": "ok" if db_ok else "degraded",
        "version": settings.VERSION,
        "db": "ok" if db_ok else "error",
        "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }


@router.get("/config")
def config():
    return {
        **settings.public_config(),
        "supported_languages": ["python", "javascript", "typescript", "php", "java",
                                "template", "html", "config", "xml", "sql", "text"],
        "severities": SEVERITY_LABELS,
        "types": [{"key": k, "cwe": v["cwe"], "name": v["name"]} for k, v in VULN_TYPES.items()],
        "limits": {
            **settings.public_config()["limits"],
            "max_total_code_chars": settings.max_total_code_chars,
            "max_findings_per_file": settings.max_findings_per_file,
            "llm_max_calls_per_scan": settings.llm_max_calls_per_scan,
        },
    }


@router.get("/stats")
def stats():
    return repo.get_stats()


@router.get("/knowledge/types")
def knowledge_types():
    return {
        "count": len(VULN_TYPES),
        "types": [
            {"key": key, "cwe": info["cwe"], "name": info["name"], "base_score": info["base_score"]}
            for key, info in VULN_TYPES.items()
        ],
    }


@router.post("/llm/test")
def test_llm(request: Request):
    client = request.client.host if request.client else "unknown"
    if not llm_test_limiter.allow(client):
        raise HTTPException(status_code=429, detail="测试过于频繁，请稍后再试")
    if not settings.llm_configured:
        raise HTTPException(
            status_code=400,
            detail="尚未配置大模型：请在 .env 中设置 LLM_API_KEY（本地模型需设置 LLM_BASE_URL）",
        )
    try:
        return get_service().llm.test_connection()
    except LLMError as exc:
        raise HTTPException(status_code=502, detail=f"大模型连接失败：{str(exc)[:300]}") from exc
