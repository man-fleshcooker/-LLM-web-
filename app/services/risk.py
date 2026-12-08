"""风险评级。

采用“类型基础分 × 置信度系数 + 上下文修正”的可解释模型，参考 CVSS v3.1 的
基础评分区间，但明确不是官方 CVSS 向量计算。这样做的目的是避免直接采信
模型自报的 severity，同时让规则、污点、LLM 三类证据可用同一把尺子比较。
"""

from __future__ import annotations

from ..analyzers.types import FindingDraft, type_info


def severity_of(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score >= 2.0:
        return "low"
    return "info"


def assess(finding: FindingDraft, input_type: str = "code") -> FindingDraft:
    base = float(type_info(finding.type)["base_score"])
    confidence = max(0.05, min(1.0, finding.confidence))
    score = base * (0.72 + 0.28 * confidence)

    if finding.source in {"taint", "hybrid"} and finding.type in {
        "sqli", "rce", "code_injection", "path_traversal", "ssrf",
        "deserialization", "ssti", "xss", "open_redirect",
    }:
        score += 0.4
    if input_type == "http" and finding.meta.get("attack_attempt"):
        score += 0.3
    if finding.meta.get("likely_test"):
        score -= 0.6
    if confidence < 0.45:
        score -= 0.7
    if finding.meta.get("verification") == "待授权验证":
        score = min(score, 4.5)
    if finding.type == "hardcoded_secret":
        score += 0.2

    score = round(max(0.1, min(10.0, score)), 1)
    finding.score = score
    finding.severity = severity_of(score)
    return finding


def assess_all(findings: list[FindingDraft], input_type: str = "code") -> list[FindingDraft]:
    for finding in findings:
        assess(finding, input_type=input_type)
    return findings
