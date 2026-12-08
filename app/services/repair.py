"""修复结果的校验与回归验证。

修复不是“模型说修好了”就结束：
1. 检查是否为空、是否原样返回、体积是否异常；
2. 做语法校验；
3. 用静态引擎重新扫描修复后的代码，比较目标漏洞类型的数量变化；
4. 生成 unified diff 供人工审阅。
注意：自动验证只能证明“静态规则不再命中”，不等于形式化证明；报告与界面均标注
未覆盖的类型需要人工复核。
"""

from __future__ import annotations

import difflib
import re
from dataclasses import dataclass, field

from ..analyzers.engine import analyze_code
from ..analyzers.types import FindingDraft
from .verifier import validate_syntax


def clean_fixed_code(text: str) -> str:
    """去掉模型可能附带的 Markdown 围栏。"""
    text = (text or "").strip()
    match = re.match(r"^```[A-Za-z0-9_+-]*\s*\n(.*)\n```\s*$", text, re.S)
    return match.group(1) if match else text


@dataclass
class RepairResult:
    fixed_code: str = ""
    explanation: str = ""
    syntax_status: str = "not_run"
    syntax_note: str = ""
    verify_status: str = "not_run"
    verify_note: str = ""
    diff: str = ""
    changes: list[dict] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.verify_status in {"passed", "partial"}


def _make_diff(original: str, fixed: str, path: str) -> str:
    diff_lines = difflib.unified_diff(
        original.splitlines(), fixed.splitlines(),
        fromfile=f"a/{path}", tofile=f"b/{path}", lineterm="", n=3,
    )
    diff = "\n".join(diff_lines)
    return diff[:40_000] if len(diff) > 40_000 else diff


def verify_repair(original: str, fixed: str, path: str, language: str,
                  findings: list[FindingDraft], static_before: dict[str, int],
                  max_chars: int = 30_000) -> RepairResult:
    result = RepairResult(fixed_code=fixed)

    if len(original) > max_chars:
        result.verify_status = "skipped"
        result.verify_note = f"文件超过 {max_chars} 字符的自动修复上限，已跳过"
        return result
    if not fixed.strip():
        result.verify_status = "failed"
        result.verify_note = "模型返回的修复代码为空"
        return result
    if fixed.strip() == original.strip():
        result.verify_status = "failed"
        result.verify_note = "模型未对代码做出任何修改，自动修复不成立"
        return result
    if len(fixed) > max(len(original) * 2.5, len(original) + 8000):
        result.verify_status = "failed"
        result.verify_note = "修复后代码体积异常膨胀，可能是模型重写或重复内容"
        return result

    result.diff = _make_diff(original, fixed, path)

    status, note = validate_syntax(path, fixed, language)
    result.syntax_status, result.syntax_note = status, note
    if status == "failed":
        result.verify_status = "failed"
        result.verify_note = f"语法校验未通过：{note}"
        return result

    if language not in {"python", "javascript", "typescript", "php", "java"}:
        result.verify_status = "unverified"
        result.verify_note = "该语言没有可用的回归分析器，需人工复核"
        return result

    target_types = sorted({f.type for f in findings if static_before.get(f.type, 0) > 0})
    if not target_types:
        result.verify_status = "unverified"
        result.verify_note = "命中的漏洞类型未被静态引擎覆盖，无法自动回归验证"
        return result

    after = analyze_code(path, fixed, language, max_findings=200)
    after_counts: dict[str, int] = {}
    for f in after.findings:
        after_counts[f.type] = after_counts.get(f.type, 0) + 1

    resolved, partial, unresolved = [], [], []
    for vtype in target_types:
        before_n = static_before.get(vtype, 0)
        after_n = after_counts.get(vtype, 0)
        if after_n == 0:
            resolved.append(vtype)
        elif after_n < before_n:
            partial.append(vtype)
        else:
            unresolved.append(vtype)

    if not unresolved and not partial:
        result.verify_status = "passed"
        result.verify_note = f"静态回归通过：{', '.join(resolved)} 已不再命中"
    elif resolved or partial:
        result.verify_status = "partial"
        result.verify_note = (
            f"部分通过：已消除 {', '.join(resolved) or '无'}；"
            f"仍存在 {', '.join(partial + unresolved) or '无'}，需人工复核"
        )
    else:
        result.verify_status = "failed"
        result.verify_note = f"修复后仍命中原漏洞类型：{', '.join(unresolved)}"

    return result
