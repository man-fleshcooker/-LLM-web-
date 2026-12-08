"""集中式运行配置。

所有配置均来自环境变量（可写入项目根目录的 .env）。配置对象在进程启动时
构造一次，运行期间保持只读，避免请求之间出现不一致的行为。
"""

from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env", override=False)


def _str(name: str, default: str = "") -> str:
    value = os.getenv(name)
    return default if value is None else value.strip()


def _int(name: str, default: int, minimum: int | None = None, maximum: int | None = None) -> int:
    raw = os.getenv(name)
    try:
        value = int(raw) if raw not in (None, "") else default
    except ValueError:
        value = default
    if minimum is not None:
        value = max(minimum, value)
    if maximum is not None:
        value = min(maximum, value)
    return value


def _float(name: str, default: float, minimum: float | None = None) -> float:
    raw = os.getenv(name)
    try:
        value = float(raw) if raw not in (None, "") else default
    except ValueError:
        value = default
    if minimum is not None:
        value = max(minimum, value)
    return value


def _bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw in (None, ""):
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


class Settings:
    """进程级配置。"""

    APP_NAME = "VulnLens"
    VERSION = "1.0.0"

    def __init__(self) -> None:
        self.base_dir = BASE_DIR
        self.web_dir = BASE_DIR / "web"
        self.rules_dir = BASE_DIR / "rules"
        self.kb_dir = BASE_DIR / "kb"

        data_raw = _str("DATA_DIR", "data")
        data_path = Path(data_raw)
        self.data_dir = data_path if data_path.is_absolute() else BASE_DIR / data_path
        self.tmp_dir = self.data_dir / "tmp"
        self.db_path = self.data_dir / "vulnlens.db"
        self.log_path = self.data_dir / "vulnlens.log"

        # HTTP 服务
        self.host = _str("APP_HOST", "127.0.0.1")
        self.port = _int("APP_PORT", 8000, 1, 65535)
        self.reload = _bool("APP_RELOAD", False)
        self.log_level = _str("LOG_LEVEL", "INFO").upper()
        self.enable_api_docs = _bool("ENABLE_API_DOCS", False)

        # 上传限制
        self.max_request_bytes = _int("MAX_REQUEST_MB", 8, 1, 64) * 1024 * 1024
        self.max_files = _int("MAX_FILES", 20, 1, 100)
        self.max_file_bytes = _int("MAX_FILE_MB", 1, 1, 16) * 1024 * 1024
        self.max_total_code_chars = _int("MAX_TOTAL_CODE_CHARS", 400_000, 20_000, 5_000_000)
        self.max_zip_entries = _int("MAX_ZIP_ENTRIES", 50, 1, 500)
        self.max_zip_uncompressed = _int("MAX_ZIP_UNCOMPRESSED_MB", 10, 1, 200) * 1024 * 1024
        self.max_zip_ratio = _int("MAX_ZIP_RATIO", 100, 2, 1000)
        self.max_findings_per_file = _int("MAX_FINDINGS_PER_FILE", 40, 1, 200)

        # LLM
        self.llm_provider = _str("LLM_PROVIDER", "openai").lower()
        self.llm_base_url = _str("LLM_BASE_URL", "https://api.deepseek.com/v1").rstrip("/")
        self.llm_api_key = _str("LLM_API_KEY", "")
        self.llm_model = _str("LLM_MODEL", "deepseek-chat")
        self.llm_proxy = _str("LLM_PROXY", "")
        self.llm_timeout = _float("LLM_TIMEOUT", 120.0, 5.0)
        self.llm_max_retries = _int("LLM_MAX_RETRIES", 2, 0, 5)
        self.llm_json_mode = _bool("LLM_JSON_MODE", True)
        self.llm_max_input_chars = _int("LLM_MAX_INPUT_CHARS", 12_000, 2_000, 60_000)
        self.llm_max_chunks = _int("LLM_MAX_CHUNKS", 12, 1, 100)
        self.llm_max_calls_per_scan = _int("LLM_MAX_CALLS_PER_SCAN", 24, 1, 200)
        self.llm_temperature = _float("LLM_TEMPERATURE", 0.1, 0.0)
        self.llm_max_output_tokens = _int("LLM_MAX_OUTPUT_TOKENS", 4096, 512, 32_000)

        # 策略
        self.strict_grounding = _bool("STRICT_GROUNDING", True)
        self.redact_secrets = _bool("REDACT_SECRETS", True)
        self.repair_max_chars = _int("REPAIR_MAX_CHARS", 30_000, 2_000, 200_000)
        self.auto_verify_repair = _bool("AUTO_VERIFY_REPAIR", True)
        self.workers = _int("WORKERS", 3, 1, 8)

        # 安全与运维
        self.rate_limit_scans_per_hour = _int("RATE_LIMIT_SCANS_PER_HOUR", 60, 1, 1000)
        self.retention_days = _int("SCAN_RETENTION_DAYS", 30, 1, 3650)

    # ------------------------------------------------------------------
    def ensure_dirs(self) -> None:
        for path in (self.data_dir, self.tmp_dir, self.web_dir, self.rules_dir, self.kb_dir):
            path.mkdir(parents=True, exist_ok=True)

    @property
    def llm_configured(self) -> bool:
        """是否具备调用大模型的最低配置。"""
        if self.llm_provider == "anthropic":
            return bool(self.llm_api_key)
        if self.llm_provider == "openai":
            if self.llm_api_key:
                return True
            # 本地推理服务（Ollama / vLLM / LM Studio）通常不校验 API Key
            return any(h in self.llm_base_url for h in ("127.0.0.1", "localhost", "0.0.0.0"))
        return False

    def public_config(self) -> dict:
        """可安全返回给前端的配置（绝不包含密钥）。"""
        return {
            "app": self.APP_NAME,
            "version": self.VERSION,
            "llm": {
                "configured": self.llm_configured,
                "provider": self.llm_provider,
                "model": self.llm_model if self.llm_configured else "",
            },
            "limits": {
                "max_request_mb": self.max_request_bytes // (1024 * 1024),
                "max_files": self.max_files,
                "max_file_mb": self.max_file_bytes // (1024 * 1024),
                "max_zip_entries": self.max_zip_entries,
            },
            "features": {
                "offline_fallback": True,
                "repair": True,
                "http_request_analysis": True,
            },
        }


settings = Settings()
