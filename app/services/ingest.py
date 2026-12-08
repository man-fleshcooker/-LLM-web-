"""输入采集与安全校验。

安全要点：
* 上传文件名只保留 basename，杜绝路径注入；
* zip 逐条目校验路径（zip slip）、符号链接、加密条目、压缩比（zip bomb）；
* 只接受文本代码/配置文件，拒绝二进制；
* 所有限制来自配置，超限立即拒绝并给出明确错误，而不是静默截断。
"""

from __future__ import annotations

import io
import re
import zipfile
from dataclasses import dataclass
from pathlib import Path

from ..analyzers.utils import (
    detect_language, is_binary, is_supported_path, normalize_newlines, sha256_text,
)
from ..config import settings


class IngestError(ValueError):
    pass


@dataclass
class InputFile:
    path: str
    language: str
    content: str
    size: int
    sha256: str


_SKIP_DIRS = {
    "__MACOSX", ".git", ".svn", ".hg", "node_modules", "__pycache__", ".venv", "venv",
    "dist", "build", "target", "vendor", ".idea", ".vscode", "coverage",
}
_EXT_BY_LANG = {
    "python": ".py", "javascript": ".js", "typescript": ".ts", "php": ".php",
    "java": ".java", "template": ".html", "go": ".go", "ruby": ".rb",
    "csharp": ".cs", "xml": ".xml", "config": ".yaml", "sql": ".sql",
    "shell": ".sh", "text": ".txt",
}


def _safe_name(raw: str) -> str:
    name = (raw or "upload").replace("\\", "/").split("/")[-1]
    name = re.sub(r"[\x00-\x1f\x7f]", "", name).strip().strip(".")
    return name[:180] or "upload.txt"


def _decode(data: bytes, label: str) -> str:
    if is_binary(data):
        raise IngestError(f"{label} 看起来是二进制文件，仅支持文本代码")
    for encoding in ("utf-8-sig", "utf-8", "gb18030"):
        try:
            return normalize_newlines(data.decode(encoding))
        except UnicodeDecodeError:
            continue
    return normalize_newlines(data.decode("latin-1", errors="replace"))


def _check_supported(path: str, content: str) -> None:
    if is_supported_path(path):
        return
    if detect_language(path, content) != "text":
        return
    raise IngestError(
        f"不支持的文件类型：{path}。支持常见源码/配置类型："
        ".py .js .ts .php .java .html .xml .yaml .json .env .sql 等"
    )


def _append(files: list[InputFile], path: str, content: str, language: str | None = None) -> None:
    if not content.strip():
        return
    if len(content) > settings.max_file_bytes:
        raise IngestError(f"{path} 超过单文件大小限制（{settings.max_file_bytes // 1024} KB）")
    if len(files) >= settings.max_files:
        raise IngestError(f"文件数量超过上限（{settings.max_files} 个）")
    lang = language or detect_language(path, content)
    _check_supported(path, content)
    files.append(InputFile(
        path=path[:240], language=lang, content=content,
        size=len(content.encode("utf-8")), sha256=sha256_text(content),
    ))


def _dedupe_name(files: list[InputFile], path: str) -> str:
    existing = {f.path for f in files}
    if path not in existing:
        return path
    p = Path(path)
    for i in range(2, 100):
        candidate = str(p.with_name(f"{p.stem}_{i}{p.suffix}")).replace("\\", "/")
        if candidate not in existing:
            return candidate
    return str(p.with_name(f"{p.stem}_{len(files)}{p.suffix}")).replace("\\", "/")


def collect_single_files(uploads: list[tuple[str, bytes]]) -> list[InputFile]:
    files: list[InputFile] = []
    for filename, data in uploads:
        if len(data) > settings.max_file_bytes:
            raise IngestError(f"{filename} 超过单文件大小限制（{settings.max_file_bytes // 1024} KB）")
        name = _safe_name(filename)
        content = _decode(data, name)
        _append(files, _dedupe_name(files, name), content)
    return files


def collect_archive(filename: str, data: bytes) -> tuple[list[InputFile], list[str]]:
    if len(data) > settings.max_request_bytes:
        raise IngestError("压缩包超过请求大小限制")
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise IngestError("无法解析压缩包，请上传标准 ZIP 文件") from exc

    infos = zf.infolist()
    if len(infos) > settings.max_zip_entries:
        raise IngestError(f"压缩包条目过多（上限 {settings.max_zip_entries}）")

    files: list[InputFile] = []
    skipped: list[str] = []
    total_uncompressed = 0
    for info in infos:
        name = info.filename.replace("\\", "/")
        parts = [p for p in name.split("/") if p not in ("", ".")]
        if not parts:
            continue
        if info.is_dir() or parts[-1].endswith("/"):
            continue
        if any(p == ".." for p in parts) or name.startswith("/") or re.match(r"^[A-Za-z]:", name):
            raise IngestError(f"压缩包包含非法路径：{name}")
        if any(p in _SKIP_DIRS for p in parts[:-1]):
            skipped.append(name)
            continue
        if info.flag_bits & 0x1:
            raise IngestError("不支持加密 ZIP 文件")
        mode = (info.external_attr >> 16) & 0o170000
        if mode == 0o120000:
            raise IngestError(f"压缩包包含符号链接：{name}")
        if info.file_size > settings.max_file_bytes:
            skipped.append(name)
            continue
        total_uncompressed += info.file_size
        if total_uncompressed > settings.max_zip_uncompressed:
            raise IngestError("压缩包解压后体积超过限制（疑似压缩炸弹）")
        if info.file_size > 256 * 1024 and info.compress_size > 0:
            if info.file_size / info.compress_size > settings.max_zip_ratio:
                raise IngestError(f"压缩比异常（{name}），疑似压缩炸弹")
        if not is_supported_path(name):
            skipped.append(name)
            continue
        try:
            content = _decode(zf.read(info), name)
        except (RuntimeError, zipfile.BadZipFile, IngestError):
            skipped.append(name)
            continue
        if not content.strip():
            continue
        _append(files, _dedupe_name(files, name), content)
        if len(files) >= settings.max_files:
            skipped.append("（其余文件因数量上限被跳过）")
            break
    if not files:
        raise IngestError("压缩包中没有可分析的文本代码文件")
    return files, skipped[:20]


def collect_pasted_code(code: str, language: str) -> list[InputFile]:
    if not code.strip():
        raise IngestError("粘贴的代码为空")
    if len(code) > settings.max_file_bytes:
        raise IngestError(f"代码超过单文件大小限制（{settings.max_file_bytes // 1024} KB）")
    content = normalize_newlines(code)
    lang = language if language and language != "auto" else detect_language("snippet.txt", content)
    if lang == "text" and "<?php" in content.lower()[:200]:
        lang = "php"
    path = "pasted_snippet" + _EXT_BY_LANG.get(lang, ".txt")
    files: list[InputFile] = []
    _append(files, path, content, language=None if lang == "text" else lang)
    return files


def collect_http(raw: str) -> tuple[str, list[InputFile]]:
    if not raw.strip():
        raise IngestError("HTTP 请求包为空")
    if len(raw.encode("utf-8")) > 500_000:
        raise IngestError("HTTP 请求包超过 500 KB")
    content = normalize_newlines(raw)
    files: list[InputFile] = []
    _append(files, "http_request.txt", content, language="text")
    return content, files


def default_title(input_type: str, files: list[InputFile], extra: str = "") -> str:
    if input_type == "http":
        first = next((line for line in extra.splitlines() if line.strip()), "HTTP 请求")
        return f"请求包：{first[:80]}"
    if not files:
        return "未命名扫描"
    if len(files) == 1:
        return files[0].path[:120]
    return f"{len(files)} 个文件的安全扫描"
