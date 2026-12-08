"""扫描任务编排。

一个扫描的生命周期：
  解析输入 → 逐文件静态分析（AST/污点/规则）→ 知识检索 → 分块调用 LLM
  → 证据校验与融合 → 风险评级 → 修复生成与回归验证 → 持久化 → 汇总。

设计取舍：
* 扫描在后台线程池执行，API 立即返回，前端轮询进度；
* 单次扫描设置 LLM 调用上限，超限降级为静态分析并在结果中明示；
* 任一文件/模型调用失败都不丢弃已完成的结果，整体标记为 partial。
"""

from __future__ import annotations

import json
import logging
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from typing import Any

from .. import repository as repo
from ..analyzers.engine import analyze_code
from ..analyzers.types import FindingDraft
from ..analyzers.utils import mask_secrets_in_text, truncate
from ..config import settings
from ..models import ScanOptions
from ..security import redact_http_request
from .chunking import split_code
from .grounding import drafts_from_llm, ground_and_filter, merge_findings
from .http_parser import analyze_http_request
from .knowledge import KnowledgeBase, get_knowledge_base
from .llm_client import LLMClient, LLMError, LLMUsage
from .prompt import ANALYSIS_SYSTEM, HTTP_SYSTEM, REPAIR_SYSTEM, build_analysis_prompt, build_http_prompt, build_repair_prompt
from .repair import clean_fixed_code, verify_repair
from .risk import assess_all

logger = logging.getLogger("vulnlens.scan")


@dataclass
class _State:
    scan_id: str
    options: ScanOptions
    started: float = field(default_factory=time.monotonic)
    usage: LLMUsage = field(default_factory=LLMUsage)
    calls: int = 0
    llm_used: bool = False
    llm_blocked: str = ""
    notes: list[str] = field(default_factory=list)
    partial: list[str] = field(default_factory=list)

    @property
    def duration_ms(self) -> int:
        return int((time.monotonic() - self.started) * 1000)


class ScanService:
    def __init__(self) -> None:
        self.executor = ThreadPoolExecutor(
            max_workers=settings.workers, thread_name_prefix="vulnlens-scan"
        )
        self.llm = LLMClient()

    # ------------------------------------------------------------------
    def submit(self, scan_id: str) -> None:
        self.executor.submit(self._guard, scan_id)

    def shutdown(self) -> None:
        self.executor.shutdown(wait=False, cancel_futures=True)
        self.llm.close()

    def _guard(self, scan_id: str) -> None:
        try:
            self.run(scan_id)
        except Exception as exc:  # noqa: BLE001 - 顶层任务必须兜底
            logger.exception("scan failed id=%s", scan_id)
            message = self._public_error(exc)
            repo.update_scan(
                scan_id, status="failed", stage="失败", progress=100,
                error=message, duration_ms=None,
            )
            repo.add_event(scan_id, f"任务失败：{message}", "error")

    @staticmethod
    def _public_error(exc: Exception) -> str:
        if isinstance(exc, ValueError):
            return truncate(str(exc), 300)
        return f"内部错误（{type(exc).__name__}），请查看服务端日志"

    # ------------------------------------------------------------------
    def run(self, scan_id: str) -> None:
        scan = repo.get_scan(scan_id)
        if not scan:
            return
        files = repo.list_files(scan_id, include_content=True)
        options = ScanOptions(**(scan.get("options") or {}))
        state = _State(scan_id=scan_id, options=options)
        repo.update_scan(scan_id, status="running", stage="准备分析", progress=2)
        repo.add_event(scan_id, "开始分析", "info")

        if not files:
            raise ValueError("扫描没有可分析的文件")
        if scan["input_type"] == "http":
            self._run_http(state, scan, files[0])
        else:
            self._run_code(state, scan, files)

    # ------------------------------------------------------------------
    def _llm_ready(self, state: _State) -> bool:
        return (
            self.llm.available
            and state.options.use_llm
            and not state.llm_blocked
            and state.calls < settings.llm_max_calls_per_scan
        )

    def _chat(self, state: _State, system: str, user: str, max_tokens: int | None = None):
        if state.calls >= settings.llm_max_calls_per_scan:
            raise LLMError("达到单次扫描的大模型调用上限")
        response = self.llm.chat_json(
            system, user, max_tokens=max_tokens, temperature=settings.llm_temperature
        )
        state.calls += 1
        state.usage.add(response.usage.prompt_tokens, response.usage.completion_tokens)
        state.llm_used = True
        return response

    def _block_llm(self, state: _State, reason: str) -> None:
        state.llm_blocked = truncate(reason, 200)
        state.partial.append("大模型分析失败，已降级为静态分析")
        repo.add_event(state.scan_id, f"大模型调用失败，后续降级：{truncate(reason, 160)}", "warning")

    @staticmethod
    def _fill_fix_snippets(findings: list[FindingDraft], kb: KnowledgeBase) -> None:
        for f in findings:
            if not f.fix_snippet:
                entry = kb.by_key.get(f.type)
                if entry and entry.secure_example:
                    f.fix_snippet = entry.secure_example.strip()[:1500]

    def _progress(self, state: _State, pct: int, stage: str) -> None:
        repo.update_scan(state.scan_id, progress=max(0, min(99, pct)), stage=stage)

    # ------------------------------------------------------------------
    def _run_code(self, state: _State, scan: dict, files: list[dict]) -> None:
        opts = state.options
        total = len(files)
        analyzed = 0
        kb = get_knowledge_base()
        if opts.use_llm and not self.llm.available:
            state.notes.append("未配置大模型 API，本次使用离线规则引擎；配置 .env 后可重新扫描获得 LLM 深度分析")
        if not opts.use_llm:
            state.notes.append("已按任务配置关闭大模型分析，仅使用静态引擎")
        if opts.repair and not self.llm.available:
            state.notes.append("离线模式不生成整文件补丁，仅提供知识库修复建议片段")

        for idx, file in enumerate(files):
            path = file["path"]
            content = file["content"]
            language = file["language"]
            try:
                static = analyze_code(path, content, language, max_findings=opts.max_findings_per_file)
                static_counts = dict(Counter(f.type for f in static.findings))
                if static.syntax_error:
                    state.notes.append(f"{path}：{static.syntax_error}，已降级为正则模式分析")
                if static.prompt_injection:
                    state.notes.append(
                        f"{path}：检测到 {len(static.prompt_injection)} 处疑似提示注入文本，已按普通代码数据处理"
                    )
                    repo.add_event(
                        state.scan_id,
                        f"{path} 含疑似提示注入文本，已启用数据隔离处理",
                        "warning",
                    )

                knowledge = kb.retrieve(content, list(static.by_type.keys()), top_k=3)
                llm_findings: list[FindingDraft] = []
                if self._llm_ready(state):
                    redacted = mask_secrets_in_text(content) if opts.redact_secrets else ""
                    chunks, truncated = split_code(
                        content, max_chars=settings.llm_max_input_chars,
                        max_chunks=settings.llm_max_chunks,
                    )
                    if truncated:
                        state.partial.append(f"{path} 代码过长，仅分析了前 {len(chunks)} 个片段")
                    for ci, chunk in enumerate(chunks):
                        if not self._llm_ready(state):
                            if state.calls >= settings.llm_max_calls_per_scan:
                                state.partial.append("达到 LLM 调用上限，剩余代码仅做静态分析")
                            break
                        chunk_text = mask_secrets_in_text(chunk.text) if opts.redact_secrets else chunk.text
                        user_prompt = build_analysis_prompt(
                            path, language, chunk_text, chunk.start_line, chunk.end_line,
                            len(content.splitlines()), static.findings, knowledge,
                        )
                        try:
                            response = self._chat(state, ANALYSIS_SYSTEM, user_prompt)
                        except LLMError as exc:
                            self._block_llm(state, str(exc))
                            break
                        drafts = drafts_from_llm(response.data, content, opts.max_findings_per_file)
                        llm_findings.extend(ground_and_filter(
                            drafts, content, strict=opts.strict_grounding,
                            max_findings=opts.max_findings_per_file, redacted_code=redacted,
                        ))
                        base = 30 + int(30 * (idx + (ci + 1) / max(1, len(chunks))) / total)
                        self._progress(state, base, f"大模型分析：{path}")

                findings = merge_findings(static.findings, llm_findings, opts.max_findings_per_file)
                self._fill_fix_snippets(findings, kb)
                assess_all(findings, "code")
                repo.replace_file_findings(
                    state.scan_id, file["id"], [f.to_dict() for f in findings]
                )
                analyzed += 1

                self._progress(state, 30 + int(45 * (idx + 0.6) / total), f"分析完成：{path}")

                if opts.repair and findings and self._llm_ready(state):
                    self._repair_file(state, file, findings, static_counts, kb, knowledge)
                elif opts.repair and findings:
                    repo.add_event(state.scan_id, f"{path} 未生成自动补丁（大模型不可用或已降级）", "info")

                repo.add_event(
                    state.scan_id,
                    f"完成 {path}：{len(findings)} 个问题",
                    "info",
                )
            except Exception as exc:  # noqa: BLE001 - 单文件失败不应中断整次扫描
                logger.exception("file analyze failed scan=%s file=%s", state.scan_id, path)
                repo.add_event(state.scan_id, f"文件分析失败：{path}（{type(exc).__name__}）", "error")
                state.partial.append(f"{path} 分析失败")
                continue

        if analyzed == 0:
            raise RuntimeError("所有文件均分析失败")

        self._progress(state, 96, "汇总结果")
        summary = self._build_summary(state, files, analyzed, input_type="code")
        status = "partial" if state.partial else "succeeded"
        error = "；".join(dict.fromkeys(state.partial)) if state.partial else None
        repo.update_scan(
            state.scan_id, status=status, stage="部分完成" if state.partial else "完成",
            progress=100, summary_json=json.dumps(summary, ensure_ascii=False),
            error=error, engine="hybrid" if state.llm_used else "static",
            model=settings.llm_model if state.llm_used else "", duration_ms=state.duration_ms,
        )
        repo.add_event(state.scan_id, "分析完成", "info")

    # ------------------------------------------------------------------
    def _repair_file(self, state: _State, file: dict, findings: list[FindingDraft],
                     static_counts: dict[str, int], kb: KnowledgeBase, knowledge) -> None:
        content = file["content"]
        path = file["path"]
        if len(content) > settings.repair_max_chars:
            state.notes.append(f"{path} 超过自动修复大小上限，未生成补丁")
            return
        prompt = build_repair_prompt(path, file["language"], content, findings, knowledge)
        max_tokens = max(4096, min(8192, len(content) // 2))
        try:
            response = self._chat(state, REPAIR_SYSTEM, prompt, max_tokens=max_tokens)
        except LLMError as exc:
            self._block_llm(state, f"修复调用失败：{exc}")
            return
        fixed = clean_fixed_code(str(response.data.get("fixed_code", "")))
        explanation = str(response.data.get("explanation", ""))[:2000]
        result = verify_repair(
            content, fixed, path, file["language"], findings, static_counts,
            max_chars=settings.repair_max_chars,
        )
        repo.add_event(
            state.scan_id,
            f"{path} 自动修复：{result.verify_status}（{result.verify_note}）",
            "info" if result.verify_status in {"passed", "partial"} else "warning",
        )
        if result.verify_status == "failed" or not fixed.strip():
            repo.update_file(
                file["id"], syntax_status=result.syntax_status, syntax_note=result.syntax_note,
                verify_status=result.verify_status, verify_note=result.verify_note,
            )
            return
        repo.update_file(
            file["id"],
            patched_content=fixed,
            patch_explanation=explanation,
            patch_diff=result.diff,
            syntax_status=result.syntax_status,
            syntax_note=result.syntax_note,
            verify_status=result.verify_status,
            verify_note=result.verify_note,
            is_patched=1 if result.verify_status == "passed" else 0,
        )

    # ------------------------------------------------------------------
    def _run_http(self, state: _State, scan: dict, file: dict) -> None:
        opts = state.options
        raw = file["content"]
        kb = get_knowledge_base()
        self._progress(state, 15, "解析 HTTP 请求包")
        request, static_findings, surfaces = analyze_http_request(raw, opts.max_findings_per_file)
        knowledge = kb.retrieve(raw, list({f.type for f in static_findings}), top_k=3)
        llm_findings: list[FindingDraft] = []

        if opts.use_llm and not self.llm.available:
            state.notes.append("未配置大模型 API，本次仅使用请求包签名与参数线索进行离线研判")
        if opts.use_llm and self.llm.available:
            redacted = redact_http_request(raw) if opts.redact_secrets else raw
            request_for_prompt = replace(request, raw=redacted)
            prompt = build_http_prompt(request_for_prompt, static_findings, surfaces, knowledge)
            try:
                response = self._chat(state, HTTP_SYSTEM, prompt)
                drafts = drafts_from_llm(response.data, raw, opts.max_findings_per_file)
                llm_findings = ground_and_filter(
                    drafts, raw, strict=opts.strict_grounding,
                    max_findings=opts.max_findings_per_file, redacted_code=redacted,
                )
                self._progress(state, 72, "融合研判结果")
            except LLMError as exc:
                self._block_llm(state, str(exc))

        findings = merge_findings(static_findings, llm_findings, opts.max_findings_per_file)
        self._fill_fix_snippets(findings, kb)
        assess_all(findings, "http")
        repo.replace_file_findings(state.scan_id, file["id"], [f.to_dict() for f in findings])
        repo.add_event(state.scan_id, f"请求包研判完成：{len(findings)} 个问题/线索", "info")

        summary = self._build_summary(state, [file], 1, input_type="http")
        summary["request"] = request.summary()
        summary["http_points"] = [p.to_dict() for p in request.points[:40]]
        summary["injection_surfaces"] = surfaces[:20]
        summary["notes"].append("HTTP 请求包为被动研判：未向目标发送任何请求，结论不能替代授权渗透测试")
        if any(f.meta.get("attack_attempt") for f in findings):
            summary["notes"].append("检测到疑似攻击载荷，建议结合服务端访问日志与响应记录确认是否成功")
        status = "partial" if state.partial else "succeeded"
        error = "；".join(dict.fromkeys(state.partial)) if state.partial else None
        repo.update_scan(
            state.scan_id, status=status, stage="部分完成" if state.partial else "完成",
            progress=100, summary_json=json.dumps(summary, ensure_ascii=False),
            error=error, engine="hybrid" if state.llm_used else "static",
            model=settings.llm_model if state.llm_used else "", duration_ms=state.duration_ms,
        )
        repo.add_event(state.scan_id, "请求包研判完成", "info")

    # ------------------------------------------------------------------
    def _build_summary(self, state: _State, files: list[dict], analyzed: int,
                       input_type: str) -> dict[str, Any]:
        all_findings = repo.list_findings(state.scan_id)
        file_rows = repo.list_files(state.scan_id)
        by_severity = {k: 0 for k in ("critical", "high", "medium", "low", "info")}
        by_type: Counter[str] = Counter()
        by_source: Counter[str] = Counter()
        for f in all_findings:
            by_severity[f["severity"]] = by_severity.get(f["severity"], 0) + 1
            by_type[f["type"]] += 1
            by_source[f["source"]] += 1
        patched = sum(1 for f in file_rows if f.get("is_patched"))
        notes = list(dict.fromkeys(state.notes))
        if not all_findings:
            notes.append("本次未发现明确漏洞；该结论受分析范围与规则覆盖限制，建议结合人工审计")
        summary = {
            "input_type": input_type,
            "files": len(files),
            "analyzed_files": analyzed,
            "findings": len(all_findings),
            "by_severity": by_severity,
            "by_type": dict(by_type),
            "by_source": dict(by_source),
            "patched_files": patched,
            "llm_used": state.llm_used,
            "llm_calls": state.calls,
            "prompt_tokens": state.usage.prompt_tokens,
            "completion_tokens": state.usage.completion_tokens,
            "model": settings.llm_model if state.llm_used else "",
            "engine": "hybrid" if state.llm_used else "static",
            "duration_ms": state.duration_ms,
            "notes": notes[:20],
        }
        if state.llm_used:
            summary["llm"] = {
                "provider": settings.llm_provider,
                "model": settings.llm_model,
                "calls": state.calls,
                "prompt_tokens": state.usage.prompt_tokens,
                "completion_tokens": state.usage.completion_tokens,
            }
        return summary


_service: ScanService | None = None


def get_service() -> ScanService:
    global _service
    if _service is None:
        _service = ScanService()
    return _service


def shutdown_service() -> None:
    global _service
    if _service is not None:
        _service.shutdown()
        _service = None
