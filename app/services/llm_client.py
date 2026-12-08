"""大模型客户端。

支持两类接口：
  * OpenAI 兼容 /chat/completions（DeepSeek、Qwen、Kimi、智谱、vLLM、Ollama……）
  * Anthropic 原生 /v1/messages

只负责传输、重试与 JSON 提取；提示词的构造与结果校验在 prompt.py / grounding.py。
密钥仅从环境变量读取，不写入数据库、不返回给前端、不打印到日志。
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from typing import Any

import httpx

from ..config import Settings, settings as default_settings


class LLMError(RuntimeError):
    """大模型调用失败（网络、鉴权、限流、响应格式）。"""


class LLMJSONError(LLMError):
    """模型返回内容无法解析为 JSON。"""


@dataclass
class LLMUsage:
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0

    def add(self, prompt: int, completion: int) -> None:
        self.prompt_tokens += prompt
        self.completion_tokens += completion
        self.total_tokens += prompt + completion


@dataclass
class LLMResponse:
    data: dict[str, Any]
    raw: str
    usage: LLMUsage = field(default_factory=LLMUsage)
    model: str = ""
    latency_ms: int = 0


_FENCE_RE = re.compile(r"^```(?:json)?\s*|\s*```$", re.I | re.S)


def extract_json(text: str) -> dict[str, Any]:
    """从模型输出中提取 JSON 对象，容忍 Markdown 代码围栏与前后说明。"""
    if not text or not text.strip():
        raise LLMJSONError("模型返回空内容")
    cleaned = _FENCE_RE.sub("", text.strip()).strip()
    candidates = [cleaned]
    start, end = cleaned.find("{"), cleaned.rfind("}")
    if start != -1 and end > start:
        candidates.append(cleaned[start:end + 1])
    for candidate in candidates:
        try:
            value = json.loads(candidate)
        except (json.JSONDecodeError, TypeError):
            continue
        if isinstance(value, dict):
            return value
    raise LLMJSONError(f"无法解析模型返回的 JSON（前 200 字符：{text[:200]!r}）")


class LLMClient:
    def __init__(self, cfg: Settings | None = None) -> None:
        self.cfg = cfg or default_settings
        self._client: httpx.Client | None = None

    # ------------------------------------------------------------------
    @property
    def available(self) -> bool:
        return self.cfg.llm_configured

    def close(self) -> None:
        if self._client is not None:
            self._client.close()
            self._client = None

    def _http(self) -> httpx.Client:
        if self._client is None:
            base = self.cfg.llm_base_url.lower()
            # 本地推理服务（Ollama/vLLM/Mock）必须绕过系统代理，否则 Windows
            # 注册表里的代理会把 127.0.0.1 也转发出去，导致 502。
            is_local = any(h in base for h in ("127.0.0.1", "localhost", "0.0.0.0"))
            self._client = httpx.Client(
                timeout=httpx.Timeout(self.cfg.llm_timeout, connect=20.0),
                trust_env=not is_local,
                proxy=None if is_local else (self.cfg.llm_proxy or None),
                limits=httpx.Limits(max_connections=8, max_keepalive_connections=4),
                follow_redirects=False,
            )
        return self._client

    # ------------------------------------------------------------------
    def chat_json(self, system: str, user: str, *, max_tokens: int | None = None,
                  temperature: float | None = None, json_retries: int = 1) -> LLMResponse:
        if not self.available:
            raise LLMError("未配置大模型 API（请设置 LLM_API_KEY / LLM_BASE_URL / LLM_MODEL）")
        messages = [{"role": "system", "content": system}, {"role": "user", "content": user}]
        last_error: LLMError | None = None
        for attempt in range(json_retries + 1):
            response = self._chat(messages, max_tokens=max_tokens, temperature=temperature)
            try:
                data = extract_json(response.raw)
                response.data = data
                return response
            except LLMJSONError as exc:
                last_error = exc
                if attempt >= json_retries:
                    break
                # 让模型只修复格式，不重新分析，减少额外成本
                messages = messages[:2] + [
                    {"role": "assistant", "content": response.raw[:4000]},
                    {"role": "user", "content": "你上一条输出不是合法 JSON。请只输出修正后的 JSON 对象，不要输出任何解释或 Markdown 围栏。"},
                ]
        raise LLMJSONError(str(last_error) if last_error else "模型 JSON 输出解析失败")

    # ------------------------------------------------------------------
    def _chat(self, messages: list[dict], *, max_tokens: int | None,
              temperature: float | None) -> LLMResponse:
        started = time.monotonic()
        if self.cfg.llm_provider == "anthropic":
            payload = self._anthropic_payload(messages, max_tokens, temperature)
            url, headers = self._anthropic_request()
        else:
            payload = self._openai_payload(messages, max_tokens, temperature)
            url, headers = self._openai_request()

        last_exc: Exception | None = None
        for attempt in range(self.cfg.llm_max_retries + 1):
            try:
                resp = self._http().post(url, headers=headers, json=payload)
                if resp.status_code == 400 and "response_format" in payload:
                    # 部分兼容服务不支持 json_object，去掉后重试一次
                    payload.pop("response_format", None)
                    resp = self._http().post(url, headers=headers, json=payload)
                if resp.status_code in (429, 500, 502, 503, 504) and attempt < self.cfg.llm_max_retries:
                    retry_after = resp.headers.get("retry-after")
                    delay = min(8.0, float(retry_after)) if retry_after and retry_after.isdigit() else 1.5 * (attempt + 1)
                    time.sleep(delay)
                    continue
                if resp.status_code >= 400:
                    detail = self._safe_error(resp)
                    raise LLMError(f"大模型接口返回 HTTP {resp.status_code}：{detail}")
                return self._parse_response(resp, int((time.monotonic() - started) * 1000))
            except (httpx.TimeoutException, httpx.NetworkError, httpx.RemoteProtocolError) as exc:
                last_exc = exc
                if attempt < self.cfg.llm_max_retries:
                    time.sleep(1.5 * (attempt + 1))
                    continue
                raise LLMError(f"无法连接大模型服务：{type(exc).__name__}") from exc
            except httpx.HTTPError as exc:
                raise LLMError(f"大模型请求失败：{type(exc).__name__}") from exc
        raise LLMError(f"大模型请求失败：{last_exc}")

    def _openai_request(self) -> tuple[str, dict[str, str]]:
        base = self.cfg.llm_base_url.rstrip("/")
        url = base if base.endswith("/chat/completions") else base + "/chat/completions"
        headers = {"Content-Type": "application/json", "User-Agent": "VulnLens/1.0"}
        if self.cfg.llm_api_key:
            headers["Authorization"] = f"Bearer {self.cfg.llm_api_key}"
        return url, headers

    def _openai_payload(self, messages: list[dict], max_tokens: int | None,
                        temperature: float | None) -> dict:
        payload: dict[str, Any] = {
            "model": self.cfg.llm_model,
            "messages": messages,
            "temperature": self.cfg.llm_temperature if temperature is None else temperature,
            "max_tokens": self.cfg.llm_max_output_tokens if max_tokens is None else max_tokens,
            "stream": False,
        }
        if self.cfg.llm_json_mode:
            payload["response_format"] = {"type": "json_object"}
        return payload

    def _anthropic_request(self) -> tuple[str, dict[str, str]]:
        base = self.cfg.llm_base_url.rstrip("/")
        url = base if base.endswith("/v1/messages") else base + "/v1/messages"
        headers = {
            "Content-Type": "application/json",
            "anthropic-version": "2023-06-01",
            "User-Agent": "VulnLens/1.0",
        }
        if self.cfg.llm_api_key:
            headers["x-api-key"] = self.cfg.llm_api_key
        return url, headers

    def _anthropic_payload(self, messages: list[dict], max_tokens: int | None,
                           temperature: float | None) -> dict:
        system = "\n".join(m["content"] for m in messages if m["role"] == "system")
        chat = [m for m in messages if m["role"] != "system"]
        return {
            "model": self.cfg.llm_model,
            "system": system,
            "messages": chat,
            "temperature": self.cfg.llm_temperature if temperature is None else temperature,
            "max_tokens": self.cfg.llm_max_output_tokens if max_tokens is None else max_tokens,
        }

    def _parse_response(self, resp: httpx.Response, latency_ms: int) -> LLMResponse:
        try:
            body = resp.json()
        except ValueError as exc:
            raise LLMError("大模型返回的不是 JSON 响应") from exc
        usage = LLMUsage()
        raw = ""
        model = self.cfg.llm_model
        if self.cfg.llm_provider == "anthropic":
            content = body.get("content") or []
            raw = "".join(part.get("text", "") for part in content if isinstance(part, dict))
            u = body.get("usage") or {}
            usage.add(int(u.get("input_tokens", 0)), int(u.get("output_tokens", 0)))
            model = body.get("model", model)
        else:
            choices = body.get("choices") or []
            if not choices:
                raise LLMError("大模型响应缺少 choices")
            message = choices[0].get("message") or {}
            content = message.get("content", "")
            if isinstance(content, list):
                raw = "".join(part.get("text", "") for part in content if isinstance(part, dict))
            else:
                raw = str(content or "")
            u = body.get("usage") or {}
            prompt_tokens = int(u.get("prompt_tokens", 0))
            completion_tokens = int(u.get("completion_tokens", 0))
            usage.add(prompt_tokens, completion_tokens)
            model = body.get("model", model)
        if not raw.strip():
            raise LLMError("大模型返回内容为空")
        return LLMResponse(data={}, raw=raw, usage=usage, model=model, latency_ms=latency_ms)

    @staticmethod
    def _safe_error(resp: httpx.Response) -> str:
        try:
            body = resp.json()
            message = body.get("error", {}).get("message") if isinstance(body.get("error"), dict) else body.get("message")
            text = str(message or body)
        except ValueError:
            text = resp.text
        text = re.sub(r"\s+", " ", text).strip()
        return text[:300]

    # ------------------------------------------------------------------
    def test_connection(self) -> dict:
        started = time.monotonic()
        response = self.chat_json(
            "你是一个连通性测试助手，只输出 JSON。",
            '严格输出 {"ok": true, "message": "pong"}。',
            max_tokens=64,
            temperature=0.0,
            json_retries=0,
        )
        return {
            "ok": True,
            "latency_ms": int((time.monotonic() - started) * 1000),
            "model": response.model,
            "usage": response.usage.total_tokens,
        }
