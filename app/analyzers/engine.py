"""静态分析编排器：按语言选择分析器并合并去重。"""

from __future__ import annotations

from dataclasses import dataclass, field

from .patterns import analyze_patterns
from .python_ast import analyze_python
from .taint import analyze_cross_language
from .types import FindingDraft
from .utils import detect_language, detect_prompt_injection

DEEP_LANGUAGES = {"python", "javascript", "typescript", "php", "java"}


@dataclass
class StaticResult:
    language: str
    findings: list[FindingDraft] = field(default_factory=list)
    syntax_error: str = ""
    prompt_injection: list[str] = field(default_factory=list)
    analyzers: list[str] = field(default_factory=list)

    @property
    def by_type(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for f in self.findings:
            counts[f.type] = counts.get(f.type, 0) + 1
        return counts


def _rank(f: FindingDraft) -> tuple[int, float]:
    source_rank = {"taint": 3, "rule": 2, "llm": 1, "hybrid": 4}
    return source_rank.get(f.source, 0), f.confidence


def _merge(findings: list[FindingDraft], limit: int) -> list[FindingDraft]:
    best: dict[tuple[str, int], FindingDraft] = {}
    for f in findings:
        key = (f.type, f.line_start)
        current = best.get(key)
        if current is None or _rank(f) > _rank(current):
            best[key] = f
    ordered = sorted(best.values(), key=lambda x: (x.line_start, x.type))
    return ordered[:limit]


def analyze_code(path: str, code: str, language: str | None = None,
                 max_findings: int = 40) -> StaticResult:
    lang = language if language and language != "auto" else detect_language(path, code)
    result = StaticResult(language=lang)
    drafts: list[FindingDraft] = []

    if lang == "python":
        py_findings, syntax_error = analyze_python(path, code, max_findings=max_findings)
        drafts.extend(py_findings)
        result.syntax_error = syntax_error
        result.analyzers.append("python-ast")
    elif lang in DEEP_LANGUAGES:
        drafts.extend(analyze_cross_language(path, code, lang, max_findings=max_findings))
        result.analyzers.append(f"{lang}-line-taint")

    drafts.extend(analyze_patterns(path, code, lang, max_findings=max_findings))
    result.analyzers.append("pattern-rules")

    result.findings = _merge(drafts, max_findings)
    result.prompt_injection = detect_prompt_injection(code)
    return result
