"""证据校验与多源结果融合。

LLM 最常见的问题是“幻觉行号/证据”。本模块要求 evidence 能在原文件中定位：
  * 逐字命中：直接采用定位到的真实行号；
  * 空白差异：归一化后模糊匹配（≥0.85）；
  * 无法定位：严格模式下丢弃，非严格模式保留但降置信度并标记 grounded=false。
静态分析结果与 LLM 结果按“类型 + 行邻近/证据相似”合并，避免同一漏洞重复展示。
"""

from __future__ import annotations

import re
from difflib import SequenceMatcher

from ..analyzers.types import FindingDraft, normalize_type, type_info
from ..analyzers.utils import normalize_for_match, truncate

_LINE_PREFIX_RE = re.compile(r"^\s*\d+\s*[|:]\s?", re.M)


def clean_evidence(text: str) -> str:
    if not text:
        return ""
    text = _LINE_PREFIX_RE.sub("", text.strip())
    return text.strip().strip("`").strip()


def _best_line_match(code_lines: list[str], evidence: str) -> tuple[int, float]:
    target = normalize_for_match(evidence)
    if not target:
        return 0, 0.0
    best_line, best_ratio = 0, 0.0
    target_short = target[:240]
    for idx, line in enumerate(code_lines, start=1):
        norm = normalize_for_match(line)
        if not norm:
            continue
        if target in norm or (len(norm) > 12 and norm in target):
            return idx, 1.0
        ratio = SequenceMatcher(None, target_short, norm[:240]).ratio()
        if ratio > best_ratio:
            best_line, best_ratio = idx, ratio
    return (best_line, best_ratio) if best_ratio >= 0.85 else (0, best_ratio)


def locate_evidence(code: str, evidence: str) -> tuple[int, int, float]:
    evidence = clean_evidence(evidence)
    if not evidence:
        return 0, 0, 0.0
    code_lines = code.splitlines()
    first_line = evidence.splitlines()[0].strip()
    # 精确逐字匹配
    pos = code.find(evidence)
    if pos != -1:
        start = code.count("\n", 0, pos) + 1
        return start, start + evidence.count("\n"), 1.0
    pos = code.find(first_line) if first_line else -1
    if pos != -1:
        start = code.count("\n", 0, pos) + 1
        return start, start + evidence.count("\n"), 0.95
    line, ratio = _best_line_match(code_lines, first_line or evidence)
    if line:
        return line, line + evidence.count("\n"), round(ratio, 2)
    return 0, 0, round(ratio, 2)


def _clip(value: str, limit: int) -> str:
    return truncate(str(value or ""), limit)


def drafts_from_llm(payload: dict, code: str, max_findings: int = 40) -> list[FindingDraft]:
    items = payload.get("findings")
    if not isinstance(items, list):
        return []
    drafts: list[FindingDraft] = []
    for item in items[:max_findings]:
        if not isinstance(item, dict):
            continue
        vtype = normalize_type(str(item.get("type", "")))
        if not vtype:
            continue
        try:
            line_start = int(item.get("line_start", 1))
            line_end = int(item.get("line_end", line_start))
        except (TypeError, ValueError):
            line_start, line_end = 1, 1
        try:
            confidence = float(item.get("confidence", 0.6))
        except (TypeError, ValueError):
            confidence = 0.6
        confidence = max(0.05, min(0.98, confidence))
        info = type_info(vtype)
        meta = {
            "parser": "llm",
            "model_severity": str(item.get("severity", ""))[:20],
            "model_cwe": str(item.get("cwe", ""))[:32],
        }
        for key in ("location", "parameter", "verification", "is_attack_attempt"):
            if key in item:
                meta[key] = item[key]
        drafts.append(FindingDraft(
            type=vtype,
            title=_clip(item.get("title") or info["name"], 80),
            line_start=max(1, line_start),
            line_end=max(1, line_end),
            evidence=_clip(clean_evidence(str(item.get("evidence", ""))), 600),
            confidence=confidence,
            description=_clip(item.get("description"), 1200),
            impact=_clip(item.get("impact"), 600) or info["impact"],
            remediation=_clip(item.get("remediation"), 1000) or info["remediation"],
            source="llm",
            rule_id="LLM-ANALYSIS",
            fix_snippet=_clip(item.get("fix_snippet"), 2000),
            meta=meta,
        ))
    return drafts


def ground_and_filter(drafts: list[FindingDraft], code: str, strict: bool = True,
                      max_findings: int = 40, redacted_code: str = "") -> list[FindingDraft]:
    code_lines = code.splitlines()
    grounded: list[FindingDraft] = []
    for draft in drafts:
        start, end, ratio = locate_evidence(code, draft.evidence)
        if not start and redacted_code:
            # 发送给外部模型前做过密钥遮盖时，证据可能含 ***REDACTED***，在遮盖文本中定位
            start, end, ratio = locate_evidence(redacted_code, draft.evidence)
            if start:
                draft.meta["grounded_on_redacted"] = True
        if start:
            draft.line_start = start
            draft.line_end = max(start, min(len(code_lines), end))
            draft.grounded = True
            draft.confidence = min(0.98, draft.confidence + 0.03)
        else:
            if not draft.evidence and 1 <= draft.line_start <= len(code_lines):
                draft.evidence = code_lines[draft.line_start - 1].strip()[:400]
            draft.grounded = False
            if strict:
                continue
            draft.confidence = max(0.05, draft.confidence - 0.18)
            draft.line_start = max(1, min(draft.line_start, max(1, len(code_lines))))
            draft.line_end = max(draft.line_start, min(draft.line_end, max(1, len(code_lines))))
        if draft.confidence < 0.3:
            continue
        draft.description = draft.description or (
            f"模型认为第 {draft.line_start} 行附近存在 {type_info(draft.type)['name']} 风险。"
        )
        grounded.append(draft)

    grounded.sort(key=lambda f: (-f.confidence, f.line_start))
    best: dict[tuple[str, int], FindingDraft] = {}
    for f in grounded:
        key = (f.type, f.line_start)
        if key not in best or f.confidence > best[key].confidence:
            best[key] = f
    return sorted(best.values(), key=lambda f: f.line_start)[:max_findings]


def _similar_evidence(a: str, b: str) -> float:
    na, nb = normalize_for_match(a), normalize_for_match(b)
    if not na or not nb:
        return 0.0
    if na == nb or na in nb or nb in na:
        return 1.0
    return SequenceMatcher(None, na[:240], nb[:240]).ratio()


def merge_findings(static: list[FindingDraft], llm: list[FindingDraft],
                   max_findings: int = 40) -> list[FindingDraft]:
    merged: list[FindingDraft] = []
    used: set[int] = set()
    for lf in llm:
        match_idx = None
        for idx, sf in enumerate(static):
            if idx in used or sf.type != lf.type:
                continue
            if abs(sf.line_start - lf.line_start) <= 4 or _similar_evidence(sf.evidence, lf.evidence) >= 0.72:
                match_idx = idx
                break
        if match_idx is None:
            merged.append(lf)
            continue
        sf = static[match_idx]
        used.add(match_idx)
        sf.source = "hybrid"
        sf.confidence = min(0.99, max(sf.confidence, lf.confidence) + 0.08)
        sf.grounded = True
        if len(lf.description) > len(sf.description):
            sf.description = lf.description
        if lf.remediation and len(lf.remediation) > len(sf.remediation) * 0.8:
            sf.remediation = lf.remediation
        if lf.fix_snippet:
            sf.fix_snippet = lf.fix_snippet
        if lf.title and len(lf.title) > len(sf.title):
            sf.title = lf.title
        sf.meta.update({k: v for k, v in lf.meta.items() if k not in sf.meta or v})
        sf.meta["matched_by"] = "static+llm"
        merged.append(sf)
    merged.extend(sf for idx, sf in enumerate(static) if idx not in used)

    final: dict[tuple[str, int], FindingDraft] = {}
    for f in merged:
        key = (f.type, f.line_start)
        if key not in final or f.confidence > final[key].confidence:
            final[key] = f
    ordered = sorted(final.values(), key=lambda f: (f.line_start, f.type))
    return ordered[:max_findings]
