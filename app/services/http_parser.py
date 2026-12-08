"""HTTP 请求包解析与被动研判。

本模块只做离线解析，不向任何目标发送数据。请求包本身不能证明服务端存在漏洞，
因此结果分为两类：
  * 载荷命中：请求中明确出现了攻击特征（高度可疑，可能是攻击尝试）；
  * 可疑注入面：参数名/取值形态提示可能存在注入点（低置信度，需人工或授权验证）。
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, unquote, urlsplit

from ..analyzers.types import FindingDraft, type_info
from ..analyzers.utils import mask_secret, truncate


class HttpParseError(ValueError):
    pass


@dataclass
class InjectionPoint:
    location: str
    name: str
    value: str
    line: int
    masked: bool = False

    def to_dict(self) -> dict:
        return {
            "location": self.location,
            "name": self.name,
            "value": self.value if not self.masked else mask_secret(self.value),
            "line": self.line,
        }


@dataclass
class ParsedRequest:
    method: str
    target: str
    version: str
    headers: list[tuple[str, str]]
    body: str
    raw: str
    points: list[InjectionPoint] = field(default_factory=list)
    body_type: str = ""
    host: str = ""

    @property
    def display_target(self) -> str:
        return self.target if len(self.target) <= 160 else self.target[:157] + "..."

    def summary(self) -> dict:
        return {
            "method": self.method,
            "target": self.display_target,
            "version": self.version,
            "host": self.host,
            "body_type": self.body_type,
            "header_count": len(self.headers),
            "point_count": len(self.points),
        }


_SIGNATURES: list[dict] = [
    {
        "type": "xss",
        "label": "跨站脚本",
        "regex": re.compile(
            r"(?is)<\s*script\b|on(?:error|load|click|mouseover)\s*=|javascript\s*:|"
            r"<\s*(?:svg|img|iframe|body)[^>]*on\w+\s*=|document\.cookie"
        ),
        "confidence": 0.88,
    },
    {
        "type": "sqli",
        "label": "SQL 注入",
        "regex": re.compile(
            r"(?is)(?:['\"]\s*(?:or|and)\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+|"
            r"union\s+(?:all\s+)?select\b|sleep\s*\(\s*\d+\s*\)|benchmark\s*\(\s*\d+|"
            r"information_schema|'\s*(?:--|#|/\*)|;\s*(?:drop|delete|update)\s+)"
        ),
        "confidence": 0.86,
    },
    {
        "type": "rce",
        "label": "命令注入",
        "regex": re.compile(
            r"(?:;\s*(?:id|whoami|uname|cat|ls|echo|curl|wget)\b|"
            r"\|\s*(?:id|whoami|nc|bash|sh)\b|`[^`\n]{1,80}`|\$\([^)\n]{1,80}\)|"
            r"&&\s*(?:id|whoami|cat|ls)\b)",
            re.I,
        ),
        "confidence": 0.8,
    },
    {
        "type": "path_traversal",
        "label": "路径遍历",
        "regex": re.compile(
            r"(?:\.\./|\.\.\\|%2e%2e%2f|%2e%2e/|/etc/passwd|/etc/shadow|"
            r"win\.ini|boot\.ini|WEB-INF/web\.xml)",
            re.I,
        ),
        "confidence": 0.85,
    },
    {
        "type": "ssrf",
        "label": "SSRF",
        "regex": re.compile(
            r"(?i)(?:https?://(?:127\.0\.0\.1|localhost|169\.254\.169\.254|10\.\d+\.\d+\.\d+|"
            r"192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+)|file://|gopher://|dict://)"
        ),
        "confidence": 0.78,
    },
    {
        "type": "ssti",
        "label": "模板注入",
        "regex": re.compile(
            r"(?:\{\{\s*\d+\s*[*/+\-]\s*\d+\s*\}\}|\$\{\s*\d+\s*[*/+\-]\s*\d+\s*\}|"
            r"\{%\s*[^%]{1,60}%\}|<%=.*?%>)"
        ),
        "confidence": 0.82,
    },
    {
        "type": "deserialization",
        "label": "反序列化",
        "regex": re.compile(r"(?:O:\d+:\"|rO0AB[A-Za-z0-9+/=]{8,}|aced0005)", re.I),
        "confidence": 0.8,
    },
    {
        "type": "xxe",
        "label": "XXE",
        "regex": re.compile(r"(?is)<!ENTITY|<!DOCTYPE[^>]{0,200}SYSTEM|file:///"),
        "confidence": 0.8,
    },
]

_PARAM_HINTS: dict[str, tuple[str, str]] = {
    "url": ("ssrf", "参数名疑似承载 URL，可能被服务端用于发起请求"),
    "uri": ("ssrf", "参数名疑似承载 URI"),
    "link": ("ssrf", "参数名疑似承载外部链接"),
    "src": ("ssrf", "参数名疑似承载资源地址"),
    "target": ("ssrf", "参数名疑似承载请求目标"),
    "redirect": ("open_redirect", "参数名疑似控制跳转目标"),
    "next": ("open_redirect", "参数名疑似控制跳转目标"),
    "return": ("open_redirect", "参数名疑似控制跳转目标"),
    "callback": ("open_redirect", "参数名疑似控制回调地址"),
    "file": ("path_traversal", "参数名疑似承载文件路径"),
    "filename": ("path_traversal", "参数名疑似承载文件名"),
    "path": ("path_traversal", "参数名疑似承载文件路径"),
    "download": ("path_traversal", "参数名疑似触发文件下载"),
    "template": ("ssti", "参数名疑似承载模板内容"),
    "view": ("ssti", "参数名疑似指定模板"),
    "cmd": ("rce", "参数名疑似承载系统命令"),
    "command": ("rce", "参数名疑似承载系统命令"),
    "exec": ("rce", "参数名疑似承载待执行内容"),
    "shell": ("rce", "参数名疑似承载 shell 命令"),
    "xml": ("xxe", "参数名疑似承载 XML 文档"),
    "query": ("sqli", "参数名疑似用于数据库查询"),
    "sql": ("sqli", "参数名疑似用于 SQL 查询"),
    "id": ("sqli", "参数名常作为查询条件，需关注注入"),
    "name": ("xss", "参数名常被回显到页面，需关注 XSS"),
    "message": ("xss", "参数名常被回显到页面"),
    "content": ("xss", "参数名常被回显到页面"),
}

_MASK_NAME_RE = re.compile(r"(?i)(password|passwd|pwd|token|secret|session|auth|api[_-]?key|csrf)")
_HEADER_POINTS = {
    "user-agent", "referer", "x-forwarded-for", "x-real-ip", "origin",
    "x-forwarded-host", "x-original-url", "x-rewrite-url", "accept-language",
}


def _find_line(lines: list[str], needle: str, start: int = 0) -> int:
    needle = needle.strip()
    if not needle:
        return start + 1
    for i in range(max(0, start), len(lines)):
        if needle in lines[i]:
            return i + 1
    decoded = unquote(needle)
    if decoded != needle:
        for i in range(max(0, start), len(lines)):
            if decoded in lines[i]:
                return i + 1
    return 0


def _flatten_json(obj, prefix: str = "") -> list[tuple[str, str]]:
    items: list[tuple[str, str]] = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            name = f"{prefix}.{key}" if prefix else str(key)
            items.extend(_flatten_json(value, name))
    elif isinstance(obj, list):
        for idx, value in enumerate(obj):
            items.extend(_flatten_json(value, f"{prefix}[{idx}]"))
    else:
        items.append((prefix or "value", "" if obj is None else str(obj)))
    return items


def _parse_multipart(body: str, boundary: str) -> list[tuple[str, str]]:
    items: list[tuple[str, str]] = []
    delimiter = "--" + boundary
    for part in body.split(delimiter):
        if "Content-Disposition" not in part:
            continue
        head, _, content = part.partition("\r\n\r\n")
        if not content:
            head, _, content = part.partition("\n\n")
        name_match = re.search(r'name="([^"]+)"', head)
        if not name_match:
            continue
        name = name_match.group(1)
        filename = re.search(r'filename="([^"]*)"', head)
        value = content.rstrip("\r\n-")
        if filename and filename.group(1):
            items.append((f"{name}.filename", filename.group(1)))
        items.append((name, value))
    return items


def parse_http_request(raw: str) -> ParsedRequest:
    raw = raw.replace("\r\n", "\n").replace("\r", "\n")
    if not raw.strip():
        raise HttpParseError("请求包为空")
    if len(raw) > 500_000:
        raise HttpParseError("请求包过大（上限 500 KB）")
    lines = raw.split("\n")
    request_line = lines[0].strip()
    match = re.match(r"^([A-Z]{3,10})\s+(\S+)\s+(HTTP/\d(?:\.\d)?)$", request_line)
    if not match:
        raise HttpParseError("请求行格式不正确，示例：POST /login HTTP/1.1")
    method, target, version = match.group(1), match.group(2), match.group(3)

    header_end = len(lines)
    for i in range(1, len(lines)):
        if lines[i].strip() == "":
            header_end = i
            break
    headers: list[tuple[str, str]] = []
    current: tuple[str, str] | None = None
    for line in lines[1:header_end]:
        if line[:1] in (" ", "\t") and current is not None:
            headers[-1] = (current[0], current[1] + " " + line.strip())
            current = headers[-1]
            continue
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        current = (key.strip(), value.strip())
        headers.append(current)
    body = "\n".join(lines[header_end + 1:]) if header_end < len(lines) else ""
    header_map = {k.lower(): v for k, v in headers}
    host = header_map.get("host", "")

    points: list[InjectionPoint] = []
    point_seen: set[tuple[str, str, str]] = set()

    def add_point(location: str, name: str, value: str, needle: str, start: int = 0) -> None:
        if len(points) >= 100:
            return
        key = (location, name, value)
        if key in point_seen:
            return
        point_seen.add(key)
        line = _find_line(lines, needle or value, start)
        masked = bool(_MASK_NAME_RE.search(name)) or name.lower() == "authorization"
        points.append(InjectionPoint(location=location, name=name, value=value,
                                     line=line or 1, masked=masked))

    # 请求行 / 查询串
    split = urlsplit(target if "://" in target else "http://placeholder" + target)
    path = split.path or "/"
    add_point("path", "path", path, path, 0)
    for key, value in parse_qsl(split.query, keep_blank_values=True):
        add_point("query", key, value, f"{key}={value}", 0)
        encoded = f"{key}={value}"
        if encoded not in request_line and value:
            add_point("query", key, value, value, 0)

    # Cookie
    cookie = header_map.get("cookie", "")
    for item in cookie.split(";"):
        if "=" in item:
            key, value = item.split("=", 1)
            add_point("cookie", key.strip(), value.strip(), value.strip(), 1)

    # 关键请求头
    for key, value in headers:
        lower = key.lower()
        if lower in _HEADER_POINTS or lower.startswith("x-"):
            add_point("header", key, value, f"{key}: {value}", 1)

    # 请求体
    content_type = header_map.get("content-type", "").lower()
    body_type = "none"
    body_start = header_end + 1
    if body.strip():
        if "application/json" in content_type:
            body_type = "json"
            try:
                data = json.loads(body)
                for name, value in _flatten_json(data):
                    add_point("body", name, value, json.dumps(value, ensure_ascii=False)[:200] if isinstance(value, str) else value, body_start)
            except (ValueError, TypeError):
                add_point("body", "body", body.strip(), body.strip()[:120], body_start)
        elif "application/x-www-form-urlencoded" in content_type or (
            not content_type and "=" in body
        ):
            body_type = "form"
            for key, value in parse_qsl(body, keep_blank_values=True):
                add_point("body", key, value, f"{key}={value}", body_start)
        elif "multipart/form-data" in content_type:
            body_type = "multipart"
            boundary_match = re.search(r"boundary=([^;]+)", content_type)
            if boundary_match:
                for name, value in _parse_multipart(body, boundary_match.group(1).strip('"')):
                    add_point("body", name, value, value[:120], body_start)
            else:
                add_point("body", "body", body.strip(), body.strip()[:120], body_start)
        else:
            body_type = "text"
            add_point("body", "body", body.strip()[:5000], body.strip()[:120], body_start)

    return ParsedRequest(
        method=method, target=target, version=version, headers=headers, body=body,
        raw=raw, points=points, body_type=body_type, host=host,
    )


def analyze_http_request(raw: str, max_findings: int = 40) -> tuple[ParsedRequest, list[FindingDraft], list[dict]]:
    request = parse_http_request(raw)
    lines = request.raw.split("\n")
    findings: list[FindingDraft] = []
    surfaces: list[dict] = []
    seen: set[tuple[str, str, int]] = set()

    # 1) 显式攻击载荷
    for point in request.points:
        value = point.value
        if not value:
            continue
        for sig in _SIGNATURES:
            if not sig["regex"].search(value):
                continue
            key = (sig["type"], point.name, point.line)
            if key in seen:
                continue
            seen.add(key)
            info = type_info(sig["type"])
            evidence = lines[point.line - 1].strip() if 1 <= point.line <= len(lines) else truncate(value, 400)
            findings.append(FindingDraft(
                type=sig["type"],
                title=f"请求 {point.location} 参数 {point.name or 'body'} 包含疑似{info['name']}载荷",
                line_start=point.line,
                line_end=point.line,
                evidence=truncate(evidence, 400),
                confidence=sig["confidence"],
                description=(
                    f"在 HTTP 请求的 {point.location} 位置（参数 {point.name}）中检测到"
                    f"疑似{sig['label']}特征。该请求高度可疑，可能是攻击尝试；"
                    "请求包本身不能证明服务端存在漏洞，是否利用成功需结合响应内容与服务端日志确认。"
                ),
                source="rule",
                rule_id=f"HTTP-PAYLOAD-{sig['type'].upper()}",
                grounded=True,
                meta={
                    "parser": "http-signature",
                    "parameter": point.name,
                    "location": point.location,
                    "verification": "需回放响应或查看服务端日志确认",
                    "attack_attempt": True,
                },
            ))
            if len(findings) >= max_findings:
                break

    # 2) 可疑注入面（低置信度，仅作线索）
    for point in request.points:
        if point.location in {"path"}:
            continue
        name_lower = point.name.lower()
        hint = _PARAM_HINTS.get(name_lower)
        if not hint:
            continue
        vtype, reason = hint
        if not point.value and point.location in {"cookie", "header"}:
            continue
        info = type_info(vtype)
        surfaces.append({
            "location": point.location,
            "name": point.name,
            "value": point.value if not point.masked else mask_secret(point.value),
            "line": point.line,
            "suspected_type": vtype,
            "suspected_name": info["name"],
            "reason": reason,
        })
        if len(findings) < max_findings and not any(
            f.type == vtype and f.meta.get("parameter") == point.name for f in findings
        ):
            findings.append(FindingDraft(
                type=vtype,
                title=f"可疑注入面：{point.location} 参数 {point.name}（待验证）",
                line_start=point.line,
                line_end=point.line,
                evidence=truncate(lines[point.line - 1].strip() if 1 <= point.line <= len(lines) else point.value, 400),
                confidence=0.36,
                description=(
                    f"参数 {point.name} 的名称/位置与{info['name']}的典型触发点相关：{reason}。"
                    "仅凭请求包无法确认服务端存在缺陷，系统将其标记为待验证注入面，"
                    "建议在获得授权后回放请求并对比响应。"
                ),
                source="rule",
                rule_id="HTTP-SURFACE-HINT",
                grounded=True,
                meta={
                    "parser": "http-surface",
                    "parameter": point.name,
                    "location": point.location,
                    "verification": "待授权验证",
                    "attack_attempt": False,
                },
            ))

    findings.sort(key=lambda f: (-f.confidence, f.line_start))
    return request, findings[:max_findings], surfaces
