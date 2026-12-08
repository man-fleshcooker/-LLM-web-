import pytest

from app.services.http_parser import HttpParseError, analyze_http_request, parse_http_request

RAW = """POST /api/login?next=https://evil.example.com HTTP/1.1
Host: demo.local
User-Agent: Mozilla/5.0
Cookie: session=abc123; theme=dark
Content-Type: application/json

{"username": "admin' OR 1=1--", "password": "demo-pass", "profile": {"avatar": "http://169.254.169.254/latest/meta-data/"}}
"""


def test_parse_request_points():
    req = parse_http_request(RAW)
    assert req.method == "POST"
    assert req.host == "demo.local"
    assert req.body_type == "json"
    names = {(p.location, p.name) for p in req.points}
    assert ("query", "next") in names
    assert ("body", "username") in names
    assert ("body", "profile.avatar") in names
    assert ("cookie", "session") in names


def test_sensitive_values_masked():
    req = parse_http_request(RAW)
    session = next(p for p in req.points if p.name == "session")
    password = next(p for p in req.points if p.name == "password")
    assert session.masked and password.masked
    assert "abc123" not in session.to_dict()["value"]
    assert "demo-pass" not in password.to_dict()["value"]


def test_signature_findings():
    req, findings, surfaces = analyze_http_request(RAW)
    types = {f.type for f in findings}
    assert "sqli" in types
    assert "ssrf" in types
    assert all(f.grounded for f in findings if f.rule_id != "HTTP-SURFACE-HINT")
    assert any(s["name"] == "next" for s in surfaces)


def test_malformed_request_rejected():
    with pytest.raises(HttpParseError):
        parse_http_request("GET /index.html\nHost: x")
