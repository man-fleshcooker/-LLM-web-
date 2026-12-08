"""代码分块。

LLM 上下文有限，按行窗口切分并尽量落在空行/函数边界；相邻块保留少量重叠，
防止跨块的污点链被截断。所有块都携带原始起始行号，模型输出可回填到文件。
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_BOUNDARY_RE = re.compile(
    r"^\s*(?:def |class |async def |function |export |public |private |protected |"
    r"@\w+|app\.(?:get|post|put|delete|route)|router\.(?:get|post|put|delete)|"
    r"func |package |import |from |use |namespace )"
)


@dataclass
class CodeChunk:
    start_line: int
    end_line: int
    text: str

    @property
    def size(self) -> int:
        return len(self.text)


def split_code(code: str, max_chars: int = 12_000, max_chunks: int = 12,
               overlap: int = 5) -> tuple[list[CodeChunk], bool]:
    lines = code.splitlines()
    if not lines:
        return [], False
    chunks: list[CodeChunk] = []
    start = 0
    truncated = False
    while start < len(lines):
        if len(chunks) >= max_chunks:
            truncated = True
            break
        end = start
        used = 0
        while end < len(lines) and used + len(lines[end]) + 1 <= max_chars:
            used += len(lines[end]) + 1
            end += 1
        if end == start:
            end = start + 1
        # 向前回退到更自然的分界，避免把函数/语句切成两半
        if end < len(lines) and end - start > 20:
            boundary = None
            for probe in range(end - 1, max(start + int((end - start) * 0.75), start + 10), -1):
                if not lines[probe].strip() or _BOUNDARY_RE.match(lines[probe]):
                    boundary = probe + 1
                    break
            if boundary and boundary > start:
                end = boundary
        text = "\n".join(lines[start:end])
        chunks.append(CodeChunk(start_line=start + 1, end_line=end, text=text))
        if end >= len(lines):
            break
        next_start = max(start + 1, end - overlap)
        if next_start <= start:
            next_start = end
        start = next_start
    return chunks, truncated
