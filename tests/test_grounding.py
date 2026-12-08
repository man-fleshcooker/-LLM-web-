from app.analyzers.types import FindingDraft
from app.services.grounding import (
    drafts_from_llm, ground_and_filter, locate_evidence, merge_findings,
)

CODE = """from flask import Flask, request
app = Flask(__name__)

@app.route("/user")
def user():
    uid = request.args.get("id")
    cur.execute(f"SELECT * FROM users WHERE id = {uid}")
    return "ok"
"""


def test_locate_exact_evidence():
    line, _, score = locate_evidence(CODE, 'cur.execute(f"SELECT * FROM users WHERE id = {uid}")')
    assert line == 7
    assert score >= 0.95


def test_locate_fuzzy_whitespace():
    line, _, score = locate_evidence(CODE, "cur.execute(  f\"SELECT * FROM users WHERE id = {uid}\" )")
    assert line == 7
    assert score >= 0.85


def test_strict_grounding_drops_hallucination():
    draft = FindingDraft(
        type="sqli", title="test", line_start=7, line_end=7,
        evidence="this line does not exist in the file", confidence=0.9,
        source="llm",
    )
    assert ground_and_filter([draft], CODE, strict=True) == []


def test_lenient_grounding_keeps_with_lower_confidence():
    draft = FindingDraft(
        type="sqli", title="test", line_start=7, line_end=7,
        evidence="this line does not exist in the file", confidence=0.9,
        source="llm",
    )
    out = ground_and_filter([draft], CODE, strict=False)
    assert len(out) == 1
    assert out[0].grounded is False
    assert out[0].confidence < 0.9


def test_llm_payload_validation():
    payload = {"findings": [
        {"type": "SQL Injection", "cwe": "CWE-89", "title": "x", "confidence": 0.9,
         "line_start": 7, "line_end": 7, "evidence": 'cur.execute(f"SELECT * FROM users WHERE id = {uid}")'},
        {"type": "not-a-real-type", "title": "bad", "line_start": 1},
    ]}
    drafts = drafts_from_llm(payload, CODE)
    assert len(drafts) == 1
    assert drafts[0].type == "sqli"


def test_merge_static_and_llm():
    static = FindingDraft(
        type="sqli", title="static", line_start=7, line_end=7,
        evidence='cur.execute(f"SELECT * FROM users WHERE id = {uid}")',
        confidence=0.8, source="taint",
    )
    llm = FindingDraft(
        type="sqli", title="llm", line_start=7, line_end=7,
        evidence='cur.execute(f"SELECT * FROM users WHERE id = {uid}")',
        confidence=0.9, source="llm", grounded=True,
    )
    merged = merge_findings([static], [llm])
    assert len(merged) == 1
    assert merged[0].source == "hybrid"
    assert merged[0].confidence > 0.9
