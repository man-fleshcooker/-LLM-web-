"""修复代码的语法校验。

Python 用 ast；JavaScript 用 node --check；PHP 用 php -l；Java 用 javac。
PHP 未安装时返回 unverified（不阻断流程）。Java 的编译错误若属于缺少依赖
（cannot find symbol / package does not exist），标记为 unverified 而非 failed，
因为片段级代码通常无法独立编译。
"""

from __future__ import annotations

import ast
import os
import re
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

from ..analyzers.utils import truncate
from ..config import settings
from .chunking import CodeChunk  # noqa: F401  (保持模块导入顺序清晰)


def _run(cmd: list[str], timeout: int = 20) -> tuple[int, str]:
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=timeout, cwd=str(settings.tmp_dir),
        )
        output = (proc.stderr or proc.stdout or "").strip()
        return proc.returncode, truncate(output, 800)
    except FileNotFoundError:
        return -1, "工具未安装"
    except subprocess.TimeoutExpired:
        return -2, "校验超时"
    except OSError as exc:
        return -3, f"校验进程启动失败：{type(exc).__name__}"


def _java_temp_name(code: str) -> str:
    match = re.search(r"public\s+(?:final\s+|abstract\s+)?class\s+(\w+)", code)
    return (match.group(1) if match else "Snippet") + ".java"


def validate_syntax(path: str, code: str, language: str) -> tuple[str, str]:
    if not code.strip():
        return "failed", "修复结果为空"
    suffix = Path(path).suffix or ".txt"

    if language == "python":
        try:
            ast.parse(code)
        except SyntaxError as exc:
            return "failed", f"Python 语法错误：第 {exc.lineno} 行 {exc.msg}"
        return "ok", "Python AST 解析通过"

    if language in {"javascript", "typescript"}:
        if language == "typescript":
            return "unverified", "TypeScript/TSX 需要 tsc 与项目配置，片段级跳过语法校验"
        node = shutil.which("node")
        if not node:
            return "unverified", "未安装 Node.js，跳过语法校验"
        fd, temp_path = tempfile.mkstemp(suffix=".js", dir=str(settings.tmp_dir))
        os.close(fd)
        tmp = Path(temp_path)
        try:
            tmp.write_text(code, encoding="utf-8")
            rc, out = _run([node, "--check", str(tmp)])
            if rc == 0:
                return "ok", "node --check 通过"
            return "failed", f"JavaScript 语法错误：{out}"
        finally:
            tmp.unlink(missing_ok=True)

    if language == "php":
        php = shutil.which("php")
        if not php:
            return "unverified", "未安装 PHP，跳过语法校验"
        fd, temp_path = tempfile.mkstemp(suffix=".php", dir=str(settings.tmp_dir))
        os.close(fd)
        tmp = Path(temp_path)
        try:
            tmp.write_text(code, encoding="utf-8")
            rc, out = _run([php, "-l", str(tmp)])
            if rc == 0:
                return "ok", "php -l 通过"
            return "failed", f"PHP 语法错误：{out}"
        finally:
            tmp.unlink(missing_ok=True)

    if language == "java":
        javac = shutil.which("javac")
        if not javac:
            return "unverified", "未安装 JDK，跳过语法校验"
        workdir = Path(tempfile.mkdtemp(dir=str(settings.tmp_dir)))
        try:
            source = workdir / _java_temp_name(code)
            source.write_text(code, encoding="utf-8")
            outdir = workdir / "out"
            outdir.mkdir()
            rc, out = _run([javac, "-proc:none", "-d", str(outdir), str(source)], timeout=30)
            if rc == 0:
                return "ok", "javac 编译通过"
            if re.search(r"cannot find symbol|package .* does not exist|does not exist", out):
                return "unverified", "Java 片段缺少外部依赖，跳过严格校验"
            return "failed", f"Java 语法错误：{out}"
        finally:
            shutil.rmtree(workdir, ignore_errors=True)

    if language == "xml":
        try:
            ET.fromstring(code)
        except ET.ParseError as exc:
            return "failed", f"XML 解析错误：{exc}"
        return "ok", "XML 解析通过"

    return "unverified", "该语言暂不支持自动语法校验"
