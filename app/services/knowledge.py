"""漏洞知识库与轻量检索（RAG 的知识层）。

不依赖向量模型：对 CWE 条目构建 BM25 索引，以源码中的标识符/汇点名作为查询，
再叠加“静态分析已命中类型”的加权。这样做的原因是课程环境无法假定可下载
嵌入模型，同时 BM25 对代码标识符这种精确 token 的匹配效果稳定、可解释。
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass
from functools import lru_cache

import yaml

from ..config import settings

_TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_.]{1,}|[一-鿿]{2,}")


@dataclass
class KBEntry:
    key: str
    cwe: str
    name: str
    summary: str
    root_cause: str
    typical_sinks: list[str]
    detection_hints: list[str]
    remediation: list[str]
    secure_example: str

    @property
    def document(self) -> str:
        parts = [
            self.key, self.cwe, self.name, self.summary, self.root_cause,
            " ".join(self.typical_sinks), " ".join(self.detection_hints),
            " ".join(self.remediation), self.secure_example,
        ]
        return "\n".join(parts)


def tokenize(text: str) -> list[str]:
    return [t.lower() for t in _TOKEN_RE.findall(text)]


class KnowledgeBase:
    def __init__(self, entries: list[KBEntry]) -> None:
        self.entries = entries
        self.by_key = {e.key: e for e in entries}
        self.docs = [Counter(tokenize(e.document)) for e in entries]
        self.doc_len = [sum(d.values()) for d in self.docs]
        self.avgdl = (sum(self.doc_len) / len(self.doc_len)) if self.doc_len else 0.0
        df: Counter[str] = Counter()
        for doc in self.docs:
            df.update(doc.keys())
        n = len(entries)
        self.idf = {
            term: math.log(1 + (n - freq + 0.5) / (freq + 0.5))
            for term, freq in df.items()
        }

    def _bm25(self, index: int, query_terms: list[str]) -> float:
        doc = self.docs[index]
        dl = self.doc_len[index] or 1
        k1, b = 1.2, 0.75
        score = 0.0
        for term in query_terms:
            tf = doc.get(term, 0)
            if not tf:
                continue
            idf = self.idf.get(term, 0.0)
            score += idf * (tf * (k1 + 1)) / (tf + k1 * (1 - b + b * dl / self.avgdl))
        return score

    def retrieve(self, code: str, present_types: list[str] | None = None,
                 top_k: int = 3) -> list[KBEntry]:
        present = [t for t in (present_types or []) if t in self.by_key]
        query_terms = list(dict.fromkeys(tokenize(code[:6000])))[:400]
        scores: list[tuple[float, int]] = []
        lower_code = code.lower()
        for idx, entry in enumerate(self.entries):
            score = self._bm25(idx, query_terms)
            if entry.key in present:
                score += 4.0
            for sink in entry.typical_sinks:
                if sink.lower() in lower_code:
                    score += 1.5
            scores.append((score, idx))
        scores.sort(reverse=True)

        selected: list[KBEntry] = []
        for key in present[:2]:
            selected.append(self.by_key[key])
        for _, idx in scores:
            entry = self.entries[idx]
            if entry not in selected:
                selected.append(entry)
            if len(selected) >= top_k:
                break
        return selected[:top_k]


@lru_cache(maxsize=1)
def get_knowledge_base() -> KnowledgeBase:
    path = settings.kb_dir / "cwe_kb.yaml"
    if not path.exists():
        return KnowledgeBase([])
    with path.open("r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    entries = []
    for item in data.get("entries", []):
        try:
            entries.append(KBEntry(
                key=str(item["key"]),
                cwe=str(item["cwe"]),
                name=str(item["name"]),
                summary=str(item.get("summary", "")),
                root_cause=str(item.get("root_cause", "")),
                typical_sinks=[str(x) for x in item.get("typical_sinks", [])],
                detection_hints=[str(x) for x in item.get("detection_hints", [])],
                remediation=[str(x) for x in item.get("remediation", [])],
                secure_example=str(item.get("secure_example", "")),
            ))
        except (KeyError, TypeError, ValueError):
            continue
    return KnowledgeBase(entries)


def format_knowledge(entries: list[KBEntry], max_chars: int = 3200) -> str:
    blocks: list[str] = []
    used = 0
    for entry in entries:
        block = (
            f"[{entry.cwe}] {entry.name}\n"
            f"成因：{entry.root_cause}\n"
            f"典型汇聚点：{', '.join(entry.typical_sinks[:8])}\n"
            f"检测要点：{'；'.join(entry.detection_hints[:4])}\n"
            f"修复：{'；'.join(entry.remediation[:4])}\n"
        )
        if used + len(block) > max_chars:
            break
        blocks.append(block)
        used += len(block)
    return "\n".join(blocks)
