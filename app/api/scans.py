"""扫描任务的 REST API。"""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import quote

from fastapi import APIRouter, File, Form, HTTPException, Query, Request, Response, UploadFile
from pydantic import ValidationError

from .. import repository as repo
from ..config import settings
from ..models import ScanOptions
from ..security import scan_limiter
from ..services.http_parser import HttpParseError, parse_http_request
from ..services.ingest import (
    IngestError, collect_archive, collect_http, collect_pasted_code, collect_single_files,
    default_title,
)
from ..services.report import build_json, build_markdown, sarif_text
from ..services.scan_service import get_service

router = APIRouter(prefix="/api", tags=["scans"])


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _parse_options(raw: str) -> ScanOptions:
    try:
        data = json.loads(raw or "{}")
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=400, detail="options 不是合法 JSON") from exc
    if not isinstance(data, dict):
        raise HTTPException(status_code=400, detail="options 必须是 JSON 对象")
    try:
        return ScanOptions(**data)
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=f"扫描参数不合法：{exc.errors()[0].get('msg', '')}") from exc


@router.post("/scans", status_code=202)
async def create_scan(
    request: Request,
    response: Response,
    input_type: str = Form(...),
    files: list[UploadFile] | None = File(None),
    archive: UploadFile | None = File(None),
    code: str = Form(""),
    http_raw: str = Form(""),
    language: str = Form("auto"),
    title: str = Form(""),
    options: str = Form("{}"),
):
    input_type = input_type.strip().lower()
    if input_type not in {"files", "zip", "code", "http"}:
        raise HTTPException(status_code=400, detail="input_type 必须是 files/zip/code/http")
    opts = _parse_options(options)
    uploaded: list = []
    skipped: list[str] = []

    if input_type == "files":
        if not files:
            raise HTTPException(status_code=400, detail="请选择要上传的代码文件")
        pairs: list[tuple[str, bytes]] = []
        for f in files:
            data = await f.read(settings.max_file_bytes + 1)
            if len(data) > settings.max_file_bytes:
                raise HTTPException(status_code=413, detail=f"{f.filename} 超过单文件大小限制")
            pairs.append((f.filename or "upload.txt", data))
            await f.close()
        uploaded = collect_single_files(pairs)
    elif input_type == "zip":
        if archive is None:
            raise HTTPException(status_code=400, detail="请上传 ZIP 压缩包")
        data = await archive.read(settings.max_request_bytes + 1)
        await archive.close()
        if len(data) > settings.max_request_bytes:
            raise HTTPException(status_code=413, detail="压缩包超过上传大小限制")
        uploaded, skipped = collect_archive(archive.filename or "archive.zip", data)
    elif input_type == "code":
        uploaded = collect_pasted_code(code, language)
    else:
        if not http_raw.strip():
            raise HTTPException(status_code=400, detail="请粘贴 HTTP 请求包")
        try:
            parse_http_request(http_raw)
        except HttpParseError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        _, uploaded = collect_http(http_raw)

    if not uploaded:
        raise HTTPException(status_code=400, detail="没有可分析的文本代码文件")
    total_chars = sum(len(f.content) for f in uploaded)
    if total_chars > settings.max_total_code_chars:
        raise HTTPException(status_code=413, detail="代码总长度超过分析上限，请分批提交")

    if not scan_limiter.allow(_client_ip(request)):
        raise HTTPException(status_code=429, detail="提交过于频繁，请稍后再试")

    auto_title = default_title(input_type, uploaded, http_raw)
    title = (title.strip() or auto_title)[:120]
    title = "".join(ch for ch in title if ch.isprintable())

    scan_id = repo.new_id()
    repo.create_scan(scan_id, title, input_type, language if input_type == "code" else "auto", opts.model_dump())
    for f in uploaded:
        repo.add_file(repo.new_id(), scan_id, f.path, f.language, f.size, f.sha256, f.content)
    repo.add_event(scan_id, f"接收 {len(uploaded)} 个文件（{input_type}）", "info")
    if skipped:
        repo.add_event(scan_id, f"压缩包中 {len(skipped)} 个条目被跳过（非源码/大小限制）", "info")
    try:
        get_service().submit(scan_id)
    except Exception as exc:  # noqa: BLE001
        repo.update_scan(scan_id, status="failed", stage="失败", error=f"任务提交失败：{type(exc).__name__}")
        raise HTTPException(status_code=500, detail="任务提交失败") from exc

    response.headers["X-RateLimit-Remaining"] = str(scan_limiter.remaining(_client_ip(request)))
    return {"id": scan_id, "status": "queued", "title": title, "files": len(uploaded), "skipped": skipped[:10]}


@router.get("/scans")
def list_scans(
    limit: int = Query(20, ge=1, le=100),
    offset: int = Query(0, ge=0),
    status: str | None = Query(None),
    q: str | None = Query(None, max_length=100),
):
    items, total = repo.list_scans(limit=limit, offset=offset, status=status, query=q)
    return {"items": items, "total": total, "limit": limit, "offset": offset}


@router.get("/scans/{scan_id}")
def get_scan(scan_id: str):
    scan = repo.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="扫描任务不存在")
    files = repo.list_files(scan_id, include_content=False)
    findings = repo.list_findings(scan_id)
    events = repo.list_events(scan_id, limit=100)
    return {**scan, "files": files, "findings": findings, "events": events}


@router.get("/scans/{scan_id}/files/{file_id}")
def get_file(scan_id: str, file_id: str):
    scan = repo.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="扫描任务不存在")
    file = repo.get_file(file_id, include_content=True)
    if not file or file["scan_id"] != scan_id:
        raise HTTPException(status_code=404, detail="文件不存在")
    return file


@router.get("/scans/{scan_id}/files/{file_id}/download")
def download_file(scan_id: str, file_id: str, kind: str = Query("original", pattern="^(original|patched)$")):
    file = repo.get_file(file_id, include_content=True)
    if not file or file["scan_id"] != scan_id:
        raise HTTPException(status_code=404, detail="文件不存在")
    if kind == "patched":
        if not file.get("patched_content"):
            raise HTTPException(status_code=404, detail="该文件尚未生成修复补丁")
        content = file["patched_content"]
        name = f"fixed_{Path(file['path']).name}"
    else:
        content = file["content"]
        name = Path(file["path"]).name or "source.txt"
    headers = {
        "Content-Disposition": f"attachment; filename=\"{quote(name)}\"; filename*=UTF-8''{quote(name)}",
        "X-Content-Type-Options": "nosniff",
    }
    return Response(content=content, media_type="text/plain; charset=utf-8", headers=headers)


@router.delete("/scans/{scan_id}", status_code=204)
def delete_scan(scan_id: str):
    scan = repo.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="扫描任务不存在")
    if scan["status"] in {"queued", "running"}:
        raise HTTPException(status_code=409, detail="任务仍在执行，请完成后再删除")
    repo.delete_scan(scan_id)
    return Response(status_code=204)


@router.get("/scans/{scan_id}/report")
def export_report(scan_id: str, fmt: str = Query("md", alias="format", pattern="^(md|json|sarif)$")):
    if not repo.get_scan(scan_id):
        raise HTTPException(status_code=404, detail="扫描任务不存在")
    if fmt == "md":
        content, media, ext = build_markdown(scan_id), "text/markdown; charset=utf-8", "md"
    elif fmt == "sarif":
        content, media, ext = sarif_text(scan_id), "application/sarif+json", "sarif"
    else:
        content = json.dumps(build_json(scan_id), ensure_ascii=False, indent=2)
        media, ext = "application/json; charset=utf-8", "json"
    filename = f"vulnlens-{scan_id[:10]}.{ext}"
    return Response(
        content=content,
        media_type=media,
        headers={"Content-Disposition": f"attachment; filename=\"{filename}\""},
    )
