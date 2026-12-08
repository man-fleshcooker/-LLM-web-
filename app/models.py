"""API 层数据模型。"""

from __future__ import annotations

from pydantic import BaseModel, Field, field_validator


class ScanOptions(BaseModel):
    use_llm: bool = True
    repair: bool = True
    strict_grounding: bool = True
    redact_secrets: bool = True
    max_findings_per_file: int = Field(default=40, ge=5, le=200)

    @field_validator("max_findings_per_file")
    @classmethod
    def _limit(cls, value: int) -> int:
        return min(200, max(5, value))


class ReanalyzeRequest(BaseModel):
    options: ScanOptions = Field(default_factory=ScanOptions)
