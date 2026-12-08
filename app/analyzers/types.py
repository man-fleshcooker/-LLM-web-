"""漏洞类型注册表与统一的分析结果数据结构。"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

# 类型键 -> 展示信息。base_score 参考 CVSS v3.1 中同类漏洞的典型基础分，
# 最终分数由 risk.py 结合置信度与上下文修正，不声称是权威 CVSS 评分。
VULN_TYPES: dict[str, dict[str, Any]] = {
    "xss": {
        "cwe": "CWE-79", "name": "跨站脚本（XSS）", "base_score": 6.1,
        "impact": "攻击者可在受害者浏览器中执行任意脚本，窃取会话、篡改页面或发起进一步攻击。",
        "remediation": "对输出进行上下文相关的 HTML/属性/JavaScript 编码；使用自动转义模板；对富文本使用白名单净化（如 DOMPurify、bleach）。",
    },
    "sqli": {
        "cwe": "CWE-89", "name": "SQL 注入", "base_score": 8.8,
        "impact": "攻击者可读取、篡改或删除数据库数据，严重时可借助数据库功能执行系统命令。",
        "remediation": "使用参数化查询或预编译语句，禁止拼接 SQL；对表名、列名等无法参数化的部分使用严格白名单；最小化数据库账号权限。",
    },
    "rce": {
        "cwe": "CWE-78", "name": "操作系统命令注入", "base_score": 9.1,
        "impact": "攻击者可在服务器上执行任意系统命令，通常导致服务器完全失陷。",
        "remediation": "避免调用 shell；使用参数数组形式（如 subprocess.run([...], shell=False)）；对参数使用白名单校验，必要时使用 shlex.quote。",
    },
    "code_injection": {
        "cwe": "CWE-94", "name": "代码注入", "base_score": 8.8,
        "impact": "攻击者可注入并执行任意代码，导致数据泄露、权限提升或服务器失陷。",
        "remediation": "禁止对不可信数据使用 eval/exec/new Function；改用显式映射表或解析器；必须动态执行时使用受限沙箱。",
    },
    "path_traversal": {
        "cwe": "CWE-22", "name": "路径遍历", "base_score": 7.5,
        "impact": "攻击者可读取、覆盖或删除应用目录之外的文件，可能泄露密钥、配置或系统文件。",
        "remediation": "使用 secure_filename/basename 获取文件名，将路径规范化后校验其位于允许的根目录内；使用文件 ID 映射代替用户传入路径。",
    },
    "ssrf": {
        "cwe": "CWE-918", "name": "服务端请求伪造（SSRF）", "base_score": 7.7,
        "impact": "攻击者可借服务器访问内网服务、云元数据接口或本地端口，造成敏感信息泄露与横向移动。",
        "remediation": "对目标地址使用协议与域名白名单；解析后校验 IP 不属于内网/保留地址；禁止跟随重定向；网络层限制出站访问。",
    },
    "deserialization": {
        "cwe": "CWE-502", "name": "不安全反序列化", "base_score": 9.0,
        "impact": "攻击者可构造恶意序列化数据触发任意对象构造或代码执行，通常可直接控制服务器。",
        "remediation": "禁止反序列化不可信数据；改用 JSON 等数据格式；必须使用时启用类型白名单与签名校验（如 yaml.safe_load）。",
    },
    "hardcoded_secret": {
        "cwe": "CWE-798", "name": "硬编码凭据", "base_score": 7.5,
        "impact": "源码或镜像一旦泄露，攻击者可直接使用凭据访问数据库、云服务或第三方接口。",
        "remediation": "将凭据迁移至环境变量或密钥管理服务；立即轮换已泄露的凭据；在 CI 中启用密钥扫描。",
    },
    "weak_crypto": {
        "cwe": "CWE-327", "name": "弱加密算法", "base_score": 5.3,
        "impact": "MD5/SHA-1 等算法已不具备抗碰撞能力，用于口令或签名时可能导致凭据破解或伪造。",
        "remediation": "口令使用 bcrypt/scrypt/Argon2 等慢哈希；完整性校验使用 SHA-256 及以上；禁用 DES/RC4 等算法。",
    },
    "open_redirect": {
        "cwe": "CWE-601", "name": "开放重定向", "base_score": 5.4,
        "impact": "攻击者可构造指向可信域名的跳转链接用于钓鱼，并可能配合 OAuth 流程窃取令牌。",
        "remediation": "跳转目标使用白名单或站内相对路径；对目标 URL 做规范化与域名校验，禁止直接使用请求参数。",
    },
    "ssti": {
        "cwe": "CWE-1336", "name": "服务端模板注入（SSTI）", "base_score": 8.5,
        "impact": "攻击者可注入模板表达式，读取服务端变量，严重时可借模板引擎特性执行任意代码。",
        "remediation": "禁止将用户输入作为模板内容编译；模板使用固定文件，用户数据仅作为上下文变量传入并开启自动转义。",
    },
    "xxe": {
        "cwe": "CWE-611", "name": "XML 外部实体注入（XXE）", "base_score": 7.5,
        "impact": "攻击者可读取服务器本地文件、发起内网请求或造成拒绝服务。",
        "remediation": "禁用外部实体与 DTD 解析（resolve_entities=False、disallow-doctype-decl）；使用安全的 XML 解析器配置。",
    },
    "nosql_injection": {
        "cwe": "CWE-943", "name": "NoSQL 注入", "base_score": 7.0,
        "impact": "攻击者可绕过查询条件或注入操作符，导致越权访问、数据泄露。",
        "remediation": "校验参数类型并拒绝对象型输入；使用查询构造器与严格 schema；禁止把请求 JSON 直接拼入查询。",
    },
    "file_upload": {
        "cwe": "CWE-434", "name": "不安全文件上传", "base_score": 7.2,
        "impact": "攻击者可上传可执行脚本或覆盖关键文件，进而获取服务器权限。",
        "remediation": "使用扩展名与 MIME 双重白名单；重命名为随机文件名；上传目录禁止脚本执行；限制文件大小并隔离存储。",
    },
    "csrf": {
        "cwe": "CWE-352", "name": "跨站请求伪造（CSRF）", "base_score": 5.0,
        "impact": "攻击者可诱导已登录用户执行非预期操作，如修改密码、转账。",
        "remediation": "对状态变更请求校验 CSRF Token；使用 SameSite Cookie；校验 Origin/Referer。",
    },
    "security_misconfig": {
        "cwe": "CWE-16", "name": "安全配置缺陷", "base_score": 4.0,
        "impact": "调试模式、宽松 CORS 等配置会扩大攻击面并泄露内部信息。",
        "remediation": "生产环境关闭调试；限制 CORS 来源；设置安全响应头；最小化暴露的组件与端口。",
    },
    "info_disclosure": {
        "cwe": "CWE-200", "name": "敏感信息泄露", "base_score": 4.0,
        "impact": "错误堆栈、调试信息或敏感配置可能帮助攻击者了解系统结构并策划进一步攻击。",
        "remediation": "关闭生产环境详细错误输出；移除调试端点；对日志中的敏感字段脱敏。",
    },
}

SEVERITY_LABELS = {
    "critical": "严重",
    "high": "高危",
    "medium": "中危",
    "low": "低危",
    "info": "信息",
}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

_ALIASES = {
    "xss": "xss", "cross-site scripting": "xss", "cross site scripting": "xss", "跨站脚本": "xss",
    "sqli": "sqli", "sql injection": "sqli", "sql_injection": "sqli", "sql 注入": "sqli", "sql注入": "sqli",
    "rce": "rce", "command injection": "rce", "command_injection": "rce", "os command injection": "rce",
    "命令执行": "rce", "命令注入": "rce",
    "code_injection": "code_injection", "code injection": "code_injection", "代码注入": "code_injection",
    "eval injection": "code_injection",
    "path_traversal": "path_traversal", "path traversal": "path_traversal", "directory traversal": "path_traversal",
    "路径遍历": "path_traversal", "目录穿越": "path_traversal",
    "ssrf": "ssrf", "server-side request forgery": "ssrf", "服务端请求伪造": "ssrf",
    "deserialization": "deserialization", "insecure deserialization": "deserialization",
    "unsafe deserialization": "deserialization", "反序列化": "deserialization",
    "hardcoded_secret": "hardcoded_secret", "hardcoded credentials": "hardcoded_secret",
    "hardcoded password": "hardcoded_secret", "hardcoded_secrets": "hardcoded_secret", "硬编码凭据": "hardcoded_secret",
    "weak_crypto": "weak_crypto", "weak cryptography": "weak_crypto", "弱加密": "weak_crypto",
    "open_redirect": "open_redirect", "open redirect": "open_redirect", "开放重定向": "open_redirect",
    "ssti": "ssti", "template injection": "ssti", "server-side template injection": "ssti", "模板注入": "ssti",
    "xxe": "xxe", "xml external entity": "xxe", "xml外部实体": "xxe",
    "nosql_injection": "nosql_injection", "nosql injection": "nosql_injection", "nosql注入": "nosql_injection",
    "file_upload": "file_upload", "unrestricted file upload": "file_upload", "文件上传": "file_upload",
    "csrf": "csrf", "cross-site request forgery": "csrf", "跨站请求伪造": "csrf",
    "security_misconfig": "security_misconfig", "misconfiguration": "security_misconfig", "安全配置缺陷": "security_misconfig",
    "info_disclosure": "info_disclosure", "information disclosure": "info_disclosure", "敏感信息泄露": "info_disclosure",
}


def normalize_type(raw: str | None) -> str | None:
    if not raw:
        return None
    key = raw.strip().lower().replace("-", "_")
    if key in VULN_TYPES:
        return key
    return _ALIASES.get(key) or _ALIASES.get(key.replace("_", " "))


def type_info(key: str) -> dict[str, Any]:
    return VULN_TYPES.get(key, VULN_TYPES["security_misconfig"])


@dataclass
class FindingDraft:
    """分析器与 LLM 输出统一后的中间结果。"""

    type: str
    title: str
    line_start: int
    line_end: int
    evidence: str
    confidence: float = 0.7
    description: str = ""
    impact: str = ""
    remediation: str = ""
    source: str = "rule"
    rule_id: str = ""
    fix_snippet: str = ""
    grounded: bool = False
    severity: str = ""
    score: float = 0.0
    cwe: str = ""
    meta: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        info = type_info(self.type)
        if not self.cwe:
            self.cwe = info["cwe"]
        if not self.impact:
            self.impact = info["impact"]
        if not self.remediation:
            self.remediation = info["remediation"]
        if not self.title:
            self.title = info["name"]
        self.confidence = max(0.0, min(1.0, float(self.confidence)))
        self.line_start = max(1, int(self.line_start))
        self.line_end = max(self.line_start, int(self.line_end))

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": self.type,
            "cwe": self.cwe,
            "title": self.title,
            "severity": self.severity or "medium",
            "score": self.score or 5.0,
            "confidence": round(self.confidence, 3),
            "source": self.source,
            "rule_id": self.rule_id,
            "line_start": self.line_start,
            "line_end": self.line_end,
            "evidence": self.evidence,
            "description": self.description,
            "impact": self.impact,
            "remediation": self.remediation,
            "fix_snippet": self.fix_snippet,
            "grounded": self.grounded,
            "meta": self.meta,
        }
