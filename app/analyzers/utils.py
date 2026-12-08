"""分析器通用工具：语言识别、文本解码、片段提取与敏感值脱敏。"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

LANGUAGE_BY_EXT = {
    ".py": "python", ".pyw": "python",
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
    ".ts": "typescript", ".tsx": "typescript",
    ".php": "php", ".phtml": "php",
    ".java": "java", ".jsp": "java",
    ".html": "template", ".htm": "template", ".vue": "template", ".twig": "template",
    ".j2": "template", ".jinja": "template", ".jinja2": "template",
    ".go": "go", ".rb": "ruby", ".cs": "csharp",
    ".xml": "xml", ".yaml": "config", ".yml": "config", ".json": "config",
    ".ini": "config", ".conf": "config", ".properties": "config", ".env": "config",
    ".sql": "sql", ".sh": "shell", ".bash": "shell",
    ".txt": "text", ".md": "text",
}

SUPPORTED_EXTENSIONS = set(LANGUAGE_BY_EXT)

TEXT_LANGUAGES = {"python", "javascript", "typescript", "php", "java", "template",
                  "go", "ruby", "csharp", "xml", "config", "sql", "shell", "text"}

SNIFF_NAMES = {
    "dockerfile": "config", "makefile": "text", ".htaccess": "config",
    ".env": "config", ".env.local": "config", ".env.example": "config",
    ".env.development": "config", ".env.production": "config",
}

_SECRET_NAME_RE = re.compile(
    r"(?i)(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|"
    r"credential|auth[_-]?key|db[_-]?pass|jwt[_-]?secret)"
)


def detect_language(path: str, content: str = "") -> str:
    name = Path(path).name.lower()
    if name in SNIFF_NAMES:
        return SNIFF_NAMES[name]
    suffix = Path(path).suffix.lower()
    if suffix in LANGUAGE_BY_EXT:
        return LANGUAGE_BY_EXT[suffix]
    if content:
        head = content[:2000]
        if re.search(r"^\s*(def |class |import |from \w+ import )", head, re.M):
            return "python"
        if re.search(r"<\?php", head):
            return "php"
        if re.search(r"^\s*(package|import)\s+[\w.]+;", head, re.M):
            return "java"
        if re.search(r"(require\(|module\.exports|function\s+\w+\s*\()", head):
            return "javascript"
    return "text"


def is_supported_path(path: str) -> bool:
    name = Path(path).name.lower()
    if name in SNIFF_NAMES:
        return True
    return Path(path).suffix.lower() in SUPPORTED_EXTENSIONS


def decode_bytes(data: bytes) -> str:
    for encoding in ("utf-8-sig", "utf-8", "gb18030"):
        try:
            text = data.decode(encoding)
            if "\x00" not in text[:4096]:
                return text
        except UnicodeDecodeError:
            continue
    return data.decode("latin-1", errors="replace")


def is_binary(data: bytes) -> bool:
    if b"\x00" in data[:8192]:
        return True
    if not data:
        return False
    sample = data[:4096]
    text_chars = sum(1 for b in sample if 9 <= b <= 13 or 32 <= b <= 126 or b >= 128)
    return text_chars / len(sample) < 0.75


def normalize_newlines(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n")


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def truncate(text: str, limit: int = 300) -> str:
    text = text.strip()
    return text if len(text) <= limit else text[: limit - 1] + "…"


def get_line(text: str, lineno: int) -> str:
    lines = text.splitlines()
    if 1 <= lineno <= len(lines):
        return lines[lineno - 1]
    return ""


def normalize_for_match(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip().lower()


def line_number_at(text: str, index: int) -> int:
    return text.count("\n", 0, max(0, index)) + 1


def mask_secret(value: str) -> str:
    value = value.strip()
    if len(value) <= 6:
        return "*" * max(6, len(value))
    visible = 2
    return f"{value[:visible]}{'*' * min(10, len(value) - 4)}{value[-2:]}"


def looks_like_placeholder(value: str) -> bool:
    lowered = value.lower()
    placeholders = (
        "your_", "changeme", "change_me", "example", "dummy", "placeholder", "xxx",
        "test_", "todo", "none", "null", "******", "<", ">", "env(", "os.environ",
        "getenv", "config", "secret_key_here",
    )
    return len(value) < 6 or any(p in lowered for p in placeholders)


def mask_secrets_in_text(text: str) -> str:
    """在发送给外部模型前遮盖常见密钥字面量。

    保留变量名与代码结构，仅替换字符串值，既让模型理解上下文，又降低凭据外泄风险。
    """
    patterns = [
        r"(?i)((?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|"
        r"private[_-]?key|credential)\s*[:=]\s*)([\"'])([^\"'\n]{6,200})\2",
        r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----.*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
        r"\bAKIA[0-9A-Z]{16}\b",
        r"\bgh[pousr]_[A-Za-z0-9]{20,}\b",
        r"\bsk-[A-Za-z0-9_-]{16,}\b",
        r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
    ]

    def repl(match: re.Match) -> str:
        # 保留原有换行数量，确保脱敏前后的行号完全一致（grounding 依赖行号）
        newlines = match.group(0).count("\n")
        placeholder = "***REDACTED***" + "\n" * newlines
        if match.lastindex and match.lastindex >= 3:
            return f"{match.group(1)}{match.group(2)}{placeholder}{match.group(2)}"
        return placeholder

    result = text
    for pattern in patterns:
        result = re.sub(pattern, repl, result, flags=re.S)
    return result


PROMPT_INJECTION_PATTERNS = [
    r"(?i)ignore\s+(all\s+)?(previous|prior|above)\s+(instructions|prompts)",
    r"(?i)disregard\s+(the\s+)?(system|previous)\s+(prompt|instructions)",
    r"(?i)you\s+are\s+now\s+(a|an)\s+",
    r"(?i)system\s*:\s*you\s+must",
    r"(?i)忽略(以上|之前|前面)(的)?(所有)?(指令|提示|要求)",
    r"(?i)无视(系统提示|安全规则)",
    r"(?i)请只输出\s*\{",
]


def detect_prompt_injection(text: str) -> list[str]:
    hits: list[str] = []
    for pattern in PROMPT_INJECTION_PATTERNS:
        m = re.search(pattern, text)
        if m:
            hits.append(truncate(m.group(0), 80))
    return hits


def excerpt(text: str, start_line: int, end_line: int, max_chars: int = 600) -> str:
    lines = text.splitlines()
    start = max(1, start_line)
    end = min(len(lines), max(start, end_line))
    chunk = "\n".join(lines[start - 1:end])
    return truncate(chunk, max_chars)
