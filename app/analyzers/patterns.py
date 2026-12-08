"""YAML 签名规则引擎。

用于补充 AST/污点分析难以覆盖的模式：硬编码密钥、调试配置、模板 safe、
PHP 超全局变量直入危险函数、Java 反序列化等。规则可通过 rules/patterns.yaml
扩展，不需要修改代码。
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

import yaml

from ..config import settings
from .taint import LANG_CONFIG
from .types import FindingDraft
from .utils import mask_secrets_in_text, truncate

_PLACEHOLDER_RE = re.compile(
    r"(?i)(os\.environ|getenv|process\.env|system\.getenv|your[_-]|changeme|change[_-]me|"
    r"example|placeholder|redacted|\*{6,}|x{6,}|<[^>]+>)"
)
_TEST_PATH_RE = re.compile(r"(?i)(?:^|/)(?:tests?|spec|specs|fixtures?|examples?|samples?)(?:/|$)")


@dataclass
class PatternRule:
    id: str
    languages: set[str]
    type: str
    title: str
    regex: re.Pattern
    confidence: float
    description: str
    require_source: bool = False
    skip_context: re.Pattern | None = None


@lru_cache(maxsize=1)
def load_rules() -> list[PatternRule]:
    path = settings.rules_dir / "patterns.yaml"
    if not path.exists():
        return []
    with path.open("r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    rules: list[PatternRule] = []
    for item in data.get("rules", []):
        try:
            rules.append(PatternRule(
                id=str(item["id"]),
                languages={str(x).lower() for x in item.get("languages", ["any"])},
                type=str(item["type"]),
                title=str(item["title"]),
                regex=re.compile(str(item["regex"])),
                confidence=float(item.get("confidence", 0.7)),
                description=str(item.get("description", "")),
                require_source=bool(item.get("require_source", False)),
                skip_context=re.compile(str(item["skip_context"]), re.I) if item.get("skip_context") else None,
            ))
        except (KeyError, re.error, TypeError, ValueError):
            # 单条规则配置错误不影响其它规则
            continue
    return rules


@lru_cache(maxsize=32)
def _source_patterns(language: str) -> tuple[re.Pattern, ...]:
    patterns: list[str] = []
    for lang, cfg in LANG_CONFIG.items():
        if lang == language or language in {"text", "config", "template", "html"}:
            patterns.extend(cfg.get("sources", []))
    patterns.extend([r"\breq(?:uest)?\.", r"\$_GET\b", r"\$_POST\b", r"\brequest\.getParameter\b"])
    compiled = []
    for p in dict.fromkeys(patterns):
        try:
            compiled.append(re.compile(p, re.I))
        except re.error:
            continue
    return tuple(compiled)


def _is_comment(stripped: str, language: str) -> bool:
    if language in {"template", "html"}:
        return stripped.startswith("{#")
    if language == "php":
        return stripped.startswith(("//", "#", "*", "/*"))
    if language in {"python", "config"}:
        return stripped.startswith("#")
    return stripped.startswith(("//", "*", "/*"))


def analyze_patterns(path: str, code: str, language: str,
                     max_findings: int = 40) -> list[FindingDraft]:
    rules = load_rules()
    if not rules:
        return []
    sources = _source_patterns(language)
    is_test = bool(_TEST_PATH_RE.search(path.replace("\\", "/")))
    findings: list[FindingDraft] = []
    seen: set[tuple[str, int]] = set()
    code_lines = code.splitlines()

    for idx, raw_line in enumerate(code_lines, start=1):
        stripped = raw_line.strip()
        if not stripped or _is_comment(stripped, language):
            continue
        if len(findings) >= max_findings:
            break
        context = "\n".join(code_lines[max(0, idx - 5): min(len(code_lines), idx + 4)])
        for rule in rules:
            if "any" not in rule.languages and language not in rule.languages:
                continue
            if rule.require_source and not any(p.search(stripped) for p in sources):
                continue
            if rule.skip_context and rule.skip_context.search(context):
                continue
            match = rule.regex.search(stripped)
            if not match:
                continue
            if rule.type == "hardcoded_secret" and _PLACEHOLDER_RE.search(stripped):
                continue
            key = (rule.type, idx)
            if key in seen:
                continue
            seen.add(key)
            evidence = mask_secrets_in_text(stripped) if rule.type == "hardcoded_secret" else stripped
            confidence = rule.confidence * (0.85 if is_test else 1.0)
            findings.append(FindingDraft(
                type=rule.type,
                title=rule.title,
                line_start=idx,
                line_end=idx,
                evidence=truncate(evidence, 400),
                confidence=confidence,
                description=rule.description,
                source="rule",
                rule_id=rule.id,
                meta={"parser": "pattern", "matched": truncate(match.group(0), 120),
                      "likely_test": is_test},
            ))
    return findings
