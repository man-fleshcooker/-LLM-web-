"""报告导出：Markdown、SARIF 2.1.0、JSON。

SARIF 便于接入 GitHub Code Scanning / IDE；Markdown 便于课程提交与人工阅读。
导出内容包含证据与修复建议，但不包含 API Key、请求头凭据（HTTP 请求的敏感头已打码）。
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone

from .. import repository as repo
from ..analyzers.types import SEVERITY_LABELS, type_info

_SEV_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def _scan_or_error(scan_id: str) -> dict:
    scan = repo.get_scan(scan_id)
    if not scan:
        raise KeyError(scan_id)
    return scan


def _fence(text: str) -> str:
    longest = max((len(m.group(0)) for m in re.finditer(r"`+", text)), default=0)
    marker = "`" * max(3, longest + 1)
    return f"{marker}\n{text}\n{marker}"


def _cell(value: str) -> str:
    return str(value or "").replace("|", "\\|").replace("\n", "<br>")[:600]


def _duration(ms: int | None) -> str:
    if not ms:
        return "-"
    return f"{ms / 1000:.1f} s" if ms >= 1000 else f"{ms} ms"


def build_markdown(scan_id: str) -> str:
    scan = _scan_or_error(scan_id)
    files = repo.list_files(scan_id, include_content=True)
    findings = repo.list_findings(scan_id)
    summary = scan.get("summary") or {}
    by_file: dict[str, list[dict]] = {}
    for f in findings:
        by_file.setdefault(f["file_id"], []).append(f)

    lines: list[str] = []
    lines.append("# VulnLens 安全扫描报告")
    lines.append("")
    lines.append(f"> 报告编号：`{scan_id}`　生成时间：{datetime.now(timezone.utc).astimezone().strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append("")
    lines.append("## 一、扫描概况")
    lines.append("")
    lines.append("| 项目 | 值 |")
    lines.append("| --- | --- |")
    lines.append(f"| 任务名称 | {_cell(scan['title'])} |")
    lines.append(f"| 输入类型 | {_cell(scan['input_type'])} |")
    lines.append(f"| 分析引擎 | {_cell(scan.get('engine') or summary.get('engine') or '-')} |")
    lines.append(f"| 模型 | {_cell(scan.get('model') or '-')} |")
    lines.append(f"| 文件数 | {summary.get('analyzed_files', len(files))} |")
    lines.append(f"| 漏洞/线索数 | {len(findings)} |")
    lines.append(f"| 已修复文件 | {summary.get('patched_files', 0)} |")
    lines.append(f"| 耗时 | {_duration(scan.get('duration_ms'))} |")
    lines.append(f"| LLM 调用/Token | {summary.get('llm_calls', 0)} 次 / {summary.get('prompt_tokens', 0) + summary.get('completion_tokens', 0)} |")
    lines.append("")
    lines.append("### 风险分布")
    lines.append("")
    lines.append("| 严重 | 高危 | 中危 | 低危 | 信息 |")
    lines.append("| --- | --- | --- | --- | --- |")
    sev = summary.get("by_severity") or {}
    lines.append("| " + " | ".join(str(sev.get(k, 0)) for k in ("critical", "high", "medium", "low", "info")) + " |")
    lines.append("")

    notes = summary.get("notes") or []
    if notes:
        lines.append("### 说明与限制")
        lines.append("")
        for note in notes:
            lines.append(f"- {note}")
        lines.append("")

    request = summary.get("request")
    if request:
        lines.append("## 二、HTTP 请求研判")
        lines.append("")
        lines.append(f"- 请求行：`{request.get('method')} {request.get('target')} {request.get('version')}`")
        lines.append(f"- Host：`{request.get('host') or '-'}`")
        lines.append(f"- 请求体类型：{request.get('body_type') or '-'}")
        lines.append("- 说明：仅做被动研判，未向目标发送任何数据。")
        lines.append("")
        points = summary.get("http_points") or []
        if points:
            lines.append("### 解析出的注入点")
            lines.append("")
            lines.append("| 位置 | 参数 | 值（已脱敏） | 行号 |")
            lines.append("| --- | --- | --- | --- |")
            for p in points[:30]:
                lines.append(f"| {_cell(p.get('location'))} | {_cell(p.get('name'))} | {_cell(str(p.get('value'))[:120])} | {p.get('line')} |")
            lines.append("")

    section = "三" if request else "二"
    lines.append(f"## {section}、漏洞详情")
    lines.append("")
    if not findings:
        lines.append("本次扫描未发现明确漏洞。")
        lines.append("")
    for file in files:
        file_findings = by_file.get(file["id"], [])
        lines.append(f"### 文件：`{file['path']}`")
        lines.append("")
        lines.append(f"- 语言：{file['language']}　行数：{len(file.get('content', '').splitlines())}　问题数：{len(file_findings)}")
        patch_status = file.get("verify_status") or "not_run"
        lines.append(f"- 自动修复状态：{patch_status}　{file.get('verify_note') or ''}")
        lines.append("")
        if not file_findings:
            lines.append("未发现明确漏洞。")
            lines.append("")
            continue
        for idx, f in enumerate(file_findings, start=1):
            sev_label = SEVERITY_LABELS.get(f["severity"], f["severity"])
            lines.append(f"#### {idx}. [{sev_label}] {f['title']}")
            lines.append("")
            lines.append(f"- 类型：{type_info(f['type'])['name']}（{f['cwe']}）")
            lines.append(f"- 位置：第 {f['line_start']}-{f['line_end']} 行")
            lines.append(f"- 风险分：{f['score']} / 10　置信度：{f['confidence']:.2f}　来源：{f['source']}")
            lines.append("")
            if f.get("evidence"):
                lines.append("证据：")
                lines.append("")
                lines.append(_fence(f["evidence"]))
                lines.append("")
            if f.get("description"):
                lines.append(f"**成因与可利用性**：{f['description']}")
                lines.append("")
            if f.get("impact"):
                lines.append(f"**影响**：{f['impact']}")
                lines.append("")
            if f.get("remediation"):
                lines.append(f"**修复建议**：{f['remediation']}")
                lines.append("")
            if f.get("fix_snippet"):
                lines.append("安全写法参考：")
                lines.append("")
                lines.append(_fence(f["fix_snippet"]))
                lines.append("")
        if file.get("patched_content"):
            lines.append("#### 自动修复补丁")
            lines.append("")
            lines.append(f"说明：{file.get('patch_explanation') or '-'}")
            lines.append("")
            if file.get("patch_diff"):
                lines.append(_fence(file["patch_diff"][:8000]))
                lines.append("")

    lines.append("---")
    lines.append("")
    lines.append("本报告由 VulnLens 自动生成。静态/LLM 分析均存在漏报与误报，结论不构成安全认证；"
                 "修复补丁需经人工审阅后再合并。")
    lines.append("")
    return "\n".join(lines)


def build_json(scan_id: str) -> dict:
    scan = _scan_or_error(scan_id)
    files = repo.list_files(scan_id, include_content=False)
    findings = repo.list_findings(scan_id)
    events = repo.list_events(scan_id, limit=200)
    return {
        "tool": {"name": "VulnLens", "version": "1.0.0"},
        "exported_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "scan": scan,
        "files": files,
        "findings": findings,
        "events": events,
    }


def build_sarif(scan_id: str) -> dict:
    scan = _scan_or_error(scan_id)
    files = {f["id"]: f for f in repo.list_files(scan_id)}
    findings = repo.list_findings(scan_id)
    rules: dict[str, dict] = {}
    results: list[dict] = []
    for f in findings:
        rule_id = f"VL-{f['type']}"
        if rule_id not in rules:
            info = type_info(f["type"])
            rules[rule_id] = {
                "id": rule_id,
                "name": info["name"],
                "shortDescription": {"text": info["name"]},
                "fullDescription": {"text": info["impact"]},
                "help": {"text": info["remediation"]},
                "properties": {"cwe": info["cwe"], "tags": ["security", info["cwe"]]},
            }
        file = files.get(f["file_id"])
        if not file:
            continue
        fingerprint = hashlib.sha256(
            f"{file['path']}:{f['type']}:{f['line_start']}:{f['evidence'][:200]}".encode("utf-8", errors="replace")
        ).hexdigest()[:32]
        result = {
            "ruleId": rule_id,
            "ruleIndex": list(rules).index(rule_id),
            "level": _SEV_LEVEL.get(f["severity"], "warning"),
            "message": {"text": f"{f['title']}（{f['cwe']}，风险分 {f['score']}）"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": file["path"]},
                    "region": {"startLine": max(1, f["line_start"]), "endLine": max(1, f["line_end"])},
                }
            }],
            "partialFingerprints": {"vulnlens/v1": fingerprint},
            "properties": {
                "severity": f["severity"],
                "score": f["score"],
                "confidence": f["confidence"],
                "source": f["source"],
            },
        }
        if f.get("evidence"):
            result["locations"][0]["physicalLocation"]["region"]["snippet"] = {"text": f["evidence"][:1000]}
        results.append(result)

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "VulnLens",
                    "informationUri": "https://example.invalid/vulnlens",
                    "version": "1.0.0",
                    "rules": list(rules.values()),
                }
            },
            "invocations": [{
                "executionSuccessful": True,
                "endTimeUtc": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
            }],
            "results": results,
            "properties": {"scanId": scan_id, "title": scan["title"]},
        }],
    }


def sarif_text(scan_id: str) -> str:
    return json.dumps(build_sarif(scan_id), ensure_ascii=False, indent=2)
