import time

from fastapi.testclient import TestClient

from app.main import app

CODE = '''from flask import Flask, request
app = Flask(__name__)

@app.route("/user")
def user():
    uid = request.args.get("id")
    cur.execute(f"SELECT * FROM users WHERE id = {uid}")
    return "ok"
'''


def wait_scan(client: TestClient, scan_id: str, timeout: float = 8.0) -> dict:
    deadline = time.time() + timeout
    while time.time() < deadline:
        data = client.get(f"/api/scans/{scan_id}").json()
        if data["status"] in {"succeeded", "partial", "failed"}:
            return data
        time.sleep(0.1)
    raise AssertionError("scan did not finish in time")


def test_health_and_config():
    with TestClient(app) as client:
        health = client.get("/api/health")
        assert health.status_code == 200
        assert health.json()["status"] == "ok"
        config = client.get("/api/config").json()
        assert config["llm"]["configured"] is False
        assert config["types"]


def test_code_scan_end_to_end():
    with TestClient(app) as client:
        response = client.post("/api/scans", data={
            "input_type": "code", "code": CODE, "language": "python",
            "title": "pytest 代码扫描", "options": "{}",
        })
        assert response.status_code == 202, response.text
        scan_id = response.json()["id"]
        data = wait_scan(client, scan_id)
        assert data["status"] == "succeeded"
        types = {f["type"] for f in data["findings"]}
        assert "sqli" in types
        assert data["summary"]["engine"] == "static"

        file_id = data["files"][0]["id"]
        content = client.get(f"/api/scans/{scan_id}/files/{file_id}")
        assert content.status_code == 200
        assert "cur.execute" in content.json()["content"]

        md = client.get(f"/api/scans/{scan_id}/report?format=md")
        assert md.status_code == 200
        assert "VulnLens 安全扫描报告" in md.text
        sarif = client.get(f"/api/scans/{scan_id}/report?format=sarif")
        assert sarif.status_code == 200
        assert sarif.json()["version"] == "2.1.0"

        deleted = client.delete(f"/api/scans/{scan_id}")
        assert deleted.status_code == 204
        assert client.get(f"/api/scans/{scan_id}").status_code == 404


def test_bad_http_packet_rejected():
    with TestClient(app) as client:
        response = client.post("/api/scans", data={
            "input_type": "http", "http_raw": "not a request",
        })
        assert response.status_code == 400


def test_empty_code_rejected():
    with TestClient(app) as client:
        response = client.post("/api/scans", data={"input_type": "code", "code": "   "})
        assert response.status_code == 400
