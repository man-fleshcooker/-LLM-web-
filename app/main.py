"""FastAPI 应用入口。"""

from __future__ import annotations

import logging
import uuid
from contextlib import asynccontextmanager
from logging.handlers import RotatingFileHandler

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from . import repository as repo
from .api import scans, system
from .config import settings
from .db import init_db
from .security import SECURITY_HEADERS
from .services.http_parser import HttpParseError
from .services.ingest import IngestError
from .services.scan_service import shutdown_service

logger = logging.getLogger("vulnlens")


def _setup_logging() -> None:
    settings.ensure_dirs()
    root = logging.getLogger()
    if getattr(root, "_vulnlens_configured", False):
        return
    root.setLevel(getattr(logging, settings.log_level, logging.INFO))
    formatter = logging.Formatter("%(asctime)s %(levelname)s %(name)s - %(message)s")
    file_handler = RotatingFileHandler(
        settings.log_path, maxBytes=2 * 1024 * 1024, backupCount=3, encoding="utf-8"
    )
    file_handler.setFormatter(formatter)
    stream_handler = logging.StreamHandler()
    stream_handler.setFormatter(formatter)
    root.addHandler(file_handler)
    root.addHandler(stream_handler)
    root._vulnlens_configured = True  # type: ignore[attr-defined]


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings.ensure_dirs()
    init_db()
    interrupted = repo.mark_interrupted_scans()
    removed = repo.delete_scans_older_than(settings.retention_days)
    logger.info("VulnLens started; interrupted=%s expired_removed=%s", interrupted, removed)
    yield
    shutdown_service()
    logger.info("VulnLens stopped")


_setup_logging()
settings.ensure_dirs()

_docs_url = "/api/docs" if settings.enable_api_docs else None
app = FastAPI(
    title="VulnLens API",
    description="基于 LLM 的 Web 代码漏洞智能检测与修复系统",
    version=settings.VERSION,
    lifespan=lifespan,
    docs_url=_docs_url,
    redoc_url=None,
    openapi_url="/api/openapi.json" if settings.enable_api_docs else None,
)

app.include_router(scans.router)
app.include_router(system.router)


@app.middleware("http")
async def security_and_limits(request: Request, call_next):
    request.state.request_id = uuid.uuid4().hex[:16]
    if request.method in {"POST", "PUT", "PATCH"} and request.url.path.startswith("/api/"):
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                size = int(content_length)
            except ValueError:
                size = 0
            if size > settings.max_request_bytes:
                return JSONResponse(
                    status_code=413,
                    content={"detail": f"请求体超过 {settings.max_request_bytes // (1024 * 1024)} MB 限制"},
                )
    response = await call_next(request)
    for key, value in SECURITY_HEADERS.items():
        response.headers.setdefault(key, value)
    if request.url.path.startswith("/api"):
        response.headers["Cache-Control"] = "no-store"
    elif request.url.path.startswith("/static"):
        response.headers.setdefault("Cache-Control", "public, max-age=3600")
    else:
        response.headers.setdefault("Cache-Control", "no-cache")
    response.headers["X-Request-ID"] = request.state.request_id
    return response


@app.exception_handler(RequestValidationError)
async def validation_error_handler(request: Request, exc: RequestValidationError):
    errors = []
    for item in exc.errors()[:5]:
        loc = ".".join(str(x) for x in item.get("loc", []) if x not in ("body", "query", "form"))
        errors.append(f"{loc}: {item.get('msg', '')}")
    return JSONResponse(status_code=400, content={"detail": "请求参数不合法", "errors": errors})


@app.exception_handler(IngestError)
async def ingest_error_handler(request: Request, exc: IngestError):
    return JSONResponse(status_code=400, content={"detail": str(exc)})


@app.exception_handler(HttpParseError)
async def http_parse_error_handler(request: Request, exc: HttpParseError):
    return JSONResponse(status_code=400, content={"detail": str(exc)})


@app.exception_handler(Exception)
async def unhandled_error_handler(request: Request, exc: Exception):
    logger.exception("unhandled error path=%s id=%s", request.url.path, getattr(request.state, "request_id", "-"))
    return JSONResponse(status_code=500, content={"detail": "服务器内部错误，请查看服务端日志"})


app.mount("/static", StaticFiles(directory=str(settings.web_dir)), name="static")


@app.get("/", include_in_schema=False)
def index():
    return FileResponse(settings.web_dir / "index.html", media_type="text/html; charset=utf-8")


@app.get("/favicon.ico", include_in_schema=False)
def favicon():
    return FileResponse(settings.web_dir / "favicon.svg", media_type="image/svg+xml")
