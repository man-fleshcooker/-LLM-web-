"""跨语言轻量污点分析。

Python 使用 ast 精确分析；JavaScript/TypeScript、PHP、Java 采用逐行启发式：
识别污染源赋值与简单传播，在文件/网络/命令/数据库/模板等汇聚点报告。
它不是编译器级数据流分析，优点是零依赖、可解释、能覆盖片段级代码；
局限（跨函数、对象字段、分支合并）由 LLM 分析与人工复核补足。
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .types import FindingDraft
from .utils import truncate

# 每种语言的源、净化器、赋值语法、动态拼接特征与汇聚点
LANG_CONFIG: dict[str, dict] = {
    "javascript": {
        "sources": [
            r"\breq(?:uest)?\.(?:query|body|params|cookies|headers|url|path|files)\b",
            r"\bwindow\.location\b",
            r"\bdocument\.(?:URL|documentURI|referrer|cookie)\b",
            r"\bprocess\.argv\b",
            r"\blocation\.(?:search|hash|href)\b",
        ],
        "sanitizers": [
            r"\bescapeHtml\s*\(", r"\bDOMPurify\.sanitize\s*\(",
            r"\bsanitizeHtml\s*\(", r"\bparseInt\s*\(", r"\bparseFloat\s*\(",
            r"\bNumber\s*\(", r"\bencodeURIComponent\s*\(", r"\bvalidator\.escape\s*\(",
        ],
        "assignment": r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=",
        "dynamic": r"\$\{|\+\s*[A-Za-z_$]|[A-Za-z_$][\w$]*\s*\+|\.format\s*\(",
        "var_ref": r"(?<![\w$]){}\b",
        "sinks": [
            {"type": "xss", "regex": r"(?:\.innerHTML|\.outerHTML)\s*=|document\.write\s*\(|dangerouslySetInnerHTML|\.insertAdjacentHTML\s*\(|res\.(?:send|write|end)\s*\(",
             "title": "将不可信数据写入 HTML 上下文", "confidence": 0.82},
            {"type": "sqli", "regex": r"(?:\.query|\.execute|\.raw|\.prepare)\s*\(", "require_dynamic": True,
             "title": "SQL 查询由不可信数据拼接", "confidence": 0.86},
            {"type": "rce", "regex": r"(?:child_process\.(?:exec|execSync|spawn|spawnSync)|\.execSync?)\s*\(",
             "title": "子进程执行拼接命令", "confidence": 0.88},
            {"type": "path_traversal", "regex": r"(?:fs\.(?:readFile|readFileSync|writeFile|writeFileSync|createReadStream)|res\.(?:sendFile|download))\s*\(",
             "title": "文件系统路径由请求参数控制", "confidence": 0.82},
            {"type": "ssrf", "regex": r"(?:fetch|axios\.(?:get|post|put|delete|request)|http\.request|https\.request|got\.(?:get|post))\s*\(",
             "title": "服务端请求 URL 由请求参数控制", "confidence": 0.84},
            {"type": "open_redirect", "regex": r"\bres\.(?:redirect|location)\s*\(|\blocation\.(?:href|assign|replace)\s*=",
             "title": "重定向目标来自请求参数", "confidence": 0.8},
            {"type": "deserialization", "regex": r"\bunserialize\s*\(", "title": "反序列化不可信数据", "confidence": 0.85},
            {"type": "code_injection", "regex": r"\b(?:eval|Function)\s*\(", "title": "动态执行代码字符串", "confidence": 0.78},
        ],
    },
    "typescript": {
        "sources": [
            r"\breq(?:uest)?\.(?:query|body|params|cookies|headers|url|path|files)\b",
            r"\bprocess\.argv\b", r"\blocation\.(?:search|hash|href)\b",
        ],
        "sanitizers": [
            r"\bescapeHtml\s*\(", r"\bDOMPurify\.sanitize\s*\(", r"\bparseInt\s*\(",
            r"\bNumber\s*\(", r"\bencodeURIComponent\s*\(",
        ],
        "assignment": r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=",
        "dynamic": r"\$\{|\+\s*[A-Za-z_$]|[A-Za-z_$][\w$]*\s*\+|\.format\s*\(",
        "var_ref": r"(?<![\w$]){}\b",
        "sinks": [
            {"type": "xss", "regex": r"(?:\.innerHTML|\.outerHTML)\s*=|dangerouslySetInnerHTML|res\.(?:send|write|end)\s*\(", "title": "将不可信数据写入 HTML 上下文", "confidence": 0.82},
            {"type": "sqli", "regex": r"(?:\.query|\.execute|\.raw)\s*\(", "require_dynamic": True, "title": "SQL 查询由不可信数据拼接", "confidence": 0.86},
            {"type": "rce", "regex": r"child_process\.(?:exec|execSync|spawn|spawnSync)\s*\(", "title": "子进程执行拼接命令", "confidence": 0.86},
            {"type": "path_traversal", "regex": r"(?:fs\.(?:readFile|readFileSync|writeFile)|res\.(?:sendFile|download))\s*\(", "title": "文件系统路径由请求参数控制", "confidence": 0.8},
            {"type": "ssrf", "regex": r"(?:fetch|axios\.(?:get|post)|https?\.request)\s*\(", "title": "服务端请求 URL 由请求参数控制", "confidence": 0.82},
            {"type": "open_redirect", "regex": r"\bres\.redirect\s*\(", "title": "重定向目标来自请求参数", "confidence": 0.8},
        ],
    },
    "php": {
        "sources": [
            r"\$_GET\b", r"\$_POST\b", r"\$_REQUEST\b", r"\$_COOKIE\b", r"\$_FILES\b",
            r"\$_SERVER\[['\"]HTTP_", r"php://input",
        ],
        "sanitizers": [
            r"\bhtmlspecialchars\s*\(", r"\bhtmlentities\s*\(", r"\bintval\s*\(",
            r"\bfloatval\s*\(", r"\bbasename\s*\(", r"\bmysqli_real_escape_string\s*\(",
            r"\bPDO::quote\s*\(", r"\brealpath\s*\(",
        ],
        "assignment": r"\$([A-Za-z_]\w*)\s*=",
        "dynamic": r"\$[A-Za-z_]\w*|\.\s*['\"]",
        "var_ref": r"\${}\b",
        "sinks": [
            {"type": "xss", "regex": r"\b(?:echo|print|printf|print_r|var_dump)\b", "title": "将请求参数直接输出到页面", "confidence": 0.82},
            {"type": "sqli", "regex": r"\b(?:mysql_query|mysqli_query|mysqli_multi_query|pg_query|sqlite_query)\s*\(|\b(?:query|exec|execute)\s*\(", "require_dynamic": True, "title": "SQL 查询拼接请求参数", "confidence": 0.84},
            {"type": "rce", "regex": r"\b(?:system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)\s*\(", "title": "命令执行函数接收请求参数", "confidence": 0.9},
            {"type": "path_traversal", "regex": r"\b(?:include|require)(?:_once)?\s*\(?|\b(?:file_get_contents|fopen|readfile|unlink|copy|rename)\s*\(", "title": "文件路径来自请求参数", "confidence": 0.82},
            {"type": "ssrf", "regex": r"\b(?:curl_exec|file_get_contents|fopen|fsockopen)\s*\(", "title": "出站请求目标由请求参数控制", "confidence": 0.78},
            {"type": "open_redirect", "regex": r"(?i)\bheader\s*\(\s*['\"]Location:", "title": "重定向目标来自请求参数", "confidence": 0.8},
            {"type": "deserialization", "regex": r"\bunserialize\s*\(", "title": "unserialize 接收不可信数据", "confidence": 0.88},
            {"type": "file_upload", "regex": r"\bmove_uploaded_file\s*\(", "title": "上传文件使用原始文件名", "confidence": 0.8},
        ],
    },
    "java": {
        "sources": [
            r"\brequest\.(?:getParameter|getHeader|getCookies|getInputStream|getQueryString)\s*\(",
            r"\brequest\.getSession\(\)\.getAttribute\s*\(",
            r"@(?:RequestParam|PathVariable|RequestBody|RequestHeader|CookieValue)",
        ],
        "sanitizers": [
            r"\bInteger\.parseInt\s*\(", r"\bLong\.parseLong\s*\(",
            r"\bHtmlUtils\.htmlEscape\s*\(", r"\bESAPI\.encoder\s*\(",
            r"\bPreparedStatement\b",
        ],
        "assignment": r"(?:final\s+)?(?:String|int|long|short|byte|boolean|double|float|char|var|Object|List<[^>]+>|Map<[^>]+>|Set<[^>]+>)\s+(\w+)\s*=",
        "dynamic": r"\+\s*[A-Za-z_]|[A-Za-z_]\w*\s*\+|String\.format\s*\(",
        "var_ref": r"(?<![\w$]){}\b",
        "sinks": [
            {"type": "sqli", "regex": r"\.(?:executeQuery|executeUpdate|execute)\s*\(|\bjdbcTemplate\.(?:query|update|execute)\s*\(", "require_dynamic": True, "title": "SQL 语句拼接请求参数", "confidence": 0.86},
            {"type": "rce", "regex": r"Runtime\.getRuntime\(\)\.exec\s*\(|new\s+ProcessBuilder\s*\(", "title": "命令执行参数由请求控制", "confidence": 0.88},
            {"type": "path_traversal", "regex": r"new\s+File(?:InputStream|OutputStream|Reader|Writer)\s*\(|Paths\.get\s*\(|Files\.(?:read|write|copy|delete)", "title": "文件路径由请求参数控制", "confidence": 0.8},
            {"type": "ssrf", "regex": r"new\s+URL\s*\(|HttpClient\.newHttpClient|restTemplate\.(?:getForObject|postForObject)", "title": "出站请求 URL 由请求参数控制", "confidence": 0.8},
            {"type": "open_redirect", "regex": r"response\.sendRedirect\s*\(", "title": "重定向目标来自请求参数", "confidence": 0.82},
            {"type": "xss", "regex": r"response\.getWriter\(\)\.(?:print|write)\s*\(|\.getWriter\(\)\.println\s*\(", "title": "响应输出未编码的请求参数", "confidence": 0.78},
            {"type": "xxe", "regex": r"DocumentBuilder\.parse\s*\(|SAXParser\.parse\s*\(|XMLInputFactory\.createXMLStreamReader\s*\(", "title": "XML 解析器可能启用外部实体", "confidence": 0.7,
             "safe_context": r"disallow-doctype-decl|external-general-entities|ACCESS_EXTERNAL_DTD|setExpandEntityReferences"},
            {"type": "deserialization", "regex": r"new\s+ObjectInputStream\s*\(|\.readObject\s*\(", "title": "反序列化不可信数据", "confidence": 0.82},
        ],
    },
}

_JAVA_PARAM_RE = re.compile(
    r"@(?:RequestParam|PathVariable|RequestBody|RequestHeader|CookieValue)"
    r"(?:\s*\([^)]*\))?\s+(?:final\s+)?[\w<>\[\], ?]+\s+(\w+)"
)


@dataclass
class _Sink:
    type: str
    regex: re.Pattern
    title: str
    confidence: float
    require_dynamic: bool = False
    safe_context: re.Pattern | None = None


def _compile_sinks(lang: str) -> list[_Sink]:
    return [
        _Sink(
            type=s["type"],
            regex=re.compile(s["regex"]),
            title=s["title"],
            confidence=float(s.get("confidence", 0.8)),
            require_dynamic=bool(s.get("require_dynamic", False)),
            safe_context=re.compile(s["safe_context"], re.I) if s.get("safe_context") else None,
        )
        for s in LANG_CONFIG[lang]["sinks"]
    ]


def _is_comment(stripped: str, lang: str) -> bool:
    if lang == "php":
        return stripped.startswith(("//", "#", "*", "/*"))
    return stripped.startswith(("//", "*", "/*", "#!")) or stripped.startswith("#")


def _references(line: str, name: str, lang: str) -> bool:
    if lang == "php":
        return re.search(rf"\${re.escape(name)}\b", line) is not None
    return re.search(rf"(?<![\w$]){re.escape(name)}\b", line) is not None


def analyze_cross_language(path: str, code: str, language: str,
                           max_findings: int = 40) -> list[FindingDraft]:
    if language not in LANG_CONFIG:
        return []
    cfg = LANG_CONFIG[language]
    sinks = _compile_sinks(language)
    # Node 生态里 RegExp.prototype.exec 与 child_process.exec 同名；
    # 只有文件确实引入 child_process 时，才把裸 exec(...) 当作命令执行汇聚点。
    if language in {"javascript", "typescript"} and "child_process" in code:
        sinks.append(_Sink(
            type="rce",
            regex=re.compile(r"\b(?:exec|execSync|spawn|spawnSync)\s*\("),
            title="子进程执行拼接命令",
            confidence=0.84,
            require_dynamic=True,
        ))
    sources = [re.compile(p, re.I) for p in cfg["sources"]]
    sanitizers = [re.compile(p, re.I) for p in cfg["sanitizers"]]
    assignment_re = re.compile(cfg["assignment"])
    dynamic_re = re.compile(cfg["dynamic"])

    tainted: set[str] = set()
    dynamic_vars: set[str] = set()
    findings: list[FindingDraft] = []
    seen: set[tuple[str, int]] = set()
    lines = code.splitlines()

    # Spring 注解参数直接视为污染源
    if language == "java":
        for line in lines:
            for match in _JAVA_PARAM_RE.finditer(line):
                tainted.add(match.group(1))

    for idx, raw_line in enumerate(lines, start=1):
        line = raw_line.rstrip()
        stripped = line.strip()
        if not stripped or _is_comment(stripped, language):
            continue
        if len(findings) >= max_findings:
            break

        source_hit = any(p.search(line) for p in sources)
        sanitized = any(p.search(line) for p in sanitizers)

        assign_match = assignment_re.search(line)
        if assign_match:
            var = assign_match.group(1)
            rhs = line[assign_match.end():]
            rhs_tainted = source_hit or any(_references(rhs, name, language) for name in tainted)
            if sanitized:
                rhs_tainted = False
            if rhs_tainted:
                tainted.add(var)
                if dynamic_re.search(rhs):
                    dynamic_vars.add(var)
                else:
                    dynamic_vars.discard(var)
            else:
                tainted.discard(var)
                dynamic_vars.discard(var)

        tainted_refs = [name for name in tainted if _references(line, name, language)]
        if not (source_hit or tainted_refs):
            continue

        dynamic = bool(dynamic_re.search(line)) or any(v in dynamic_vars for v in tainted_refs)
        context_window = "\n".join(lines[max(0, idx - 4): min(len(lines), idx + 3)])

        for sink in sinks:
            match = sink.regex.search(line)
            if not match:
                continue
            if sink.require_dynamic and not dynamic:
                continue
            if sink.safe_context and sink.safe_context.search(context_window):
                continue
            # 已使用净化函数且同一行没有其它危险拼接时，跳过
            if sanitized and not dynamic:
                continue
            key = (sink.type, idx)
            if key in seen:
                continue
            seen.add(key)
            source_desc = "HTTP 请求参数" if source_hit else "已追踪的用户输入"
            findings.append(FindingDraft(
                type=sink.type,
                title=sink.title,
                line_start=idx,
                line_end=idx,
                evidence=truncate(stripped, 400),
                confidence=sink.confidence,
                description=(
                    f"在第 {idx} 行检测到 {sink.title}。污点来源为{source_desc}，"
                    f"经赋值/字符串拼接传播至 {match.group(0).strip()} 汇聚点，未经充分净化。"
                ),
                source="taint",
                rule_id=f"{language.upper()}-TAINT-{sink.type.upper()}",
                meta={"parser": f"{language}-line-taint", "sink": match.group(0).strip(),
                      "tainted_vars": tainted_refs[:5]},
            ))
    return findings
