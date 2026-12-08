"""系统自身的安全工具：HTTP 响应头、请求包脱敏、限流。"""

from __future__ import annotations

import re
import threading
import time
from collections import defaultdict, deque

from .config import settings

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; connect-src 'self'; font-src 'self'; "
        "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    ),
}

_SENSITIVE_HEADER_RE = re.compile(r"(?im)^(authorization|proxy-authorization|cookie|set-cookie)\s*:\s*(.+)$")
_BODY_SECRET_RE = re.compile(
    r"(?i)((?:password|passwd|pwd|token|secret|api[_-]?key|access[_-]?key)\s*[=:]\s*)"
    r"([^&\s\"']{4,})"
)
_JSON_SECRET_RE = re.compile(
    r'(?i)("(?:password|passwd|pwd|token|secret|api[_-]?key|access[_-]?key)"\s*:\s*")([^"]*)(")'
)


def redact_http_request(raw: str) -> str:
    """在把请求包发送给外部模型前遮盖凭据；保持行数不变。"""
    def header_repl(match: re.Match) -> str:
        return f"{match.group(1)}: ***REDACTED***"

    def body_repl(match: re.Match) -> str:
        return f"{match.group(1)}***REDACTED***"

    def json_repl(match: re.Match) -> str:
        return f"{match.group(1)}***REDACTED***{match.group(3)}"

    text = _SENSITIVE_HEADER_RE.sub(header_repl, raw)
    text = _BODY_SECRET_RE.sub(body_repl, text)
    text = _JSON_SECRET_RE.sub(json_repl, text)
    return text


class RateLimiter:
    """进程内滑动窗口限流。单实例部署足够；多实例应换成 Redis。"""

    def __init__(self, limit: int, window_seconds: int = 3600) -> None:
        self.limit = limit
        self.window = window_seconds
        self._events: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            bucket = self._events[key]
            while bucket and now - bucket[0] > self.window:
                bucket.popleft()
            if len(bucket) >= self.limit:
                return False
            bucket.append(now)
            return True

    def remaining(self, key: str) -> int:
        now = time.monotonic()
        with self._lock:
            bucket = self._events[key]
            while bucket and now - bucket[0] > self.window:
                bucket.popleft()
            return max(0, self.limit - len(bucket))


scan_limiter = RateLimiter(settings.rate_limit_scans_per_hour, 3600)
llm_test_limiter = RateLimiter(10, 60)
