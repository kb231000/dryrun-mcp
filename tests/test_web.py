"""Control Plane API: demo harness, approval loop, CSRF guard."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from dryrun_mcp.web import app

H = {"X-DryRun-Control-Plane": "1"}


@pytest.fixture()
def client(mcp_gateway):
    with TestClient(app) as c:
        yield c


def test_index_and_state(client):
    page = client.get("/")
    assert page.status_code == 200 and "DryRun" in page.text
    assert client.get("/static/app.js").status_code == 200
    st = client.get("/api/state").json()
    assert st["prod"]["ledger"]["balanced"] is True
    assert st["prod"]["invoices"] == {"DISPUTED": 7, "OPEN": 21, "OVERDUE": 14}
    assert len(st["cases"]) == 5
    assert st["chain"]["valid"] is True


def test_post_without_control_plane_header_is_rejected(client):
    r = client.post("/api/demo/reset")
    assert r.status_code == 403 and r.json()["error"] == "CSRF_HEADER_REQUIRED"


def test_run_all_cases_then_approve_apply_rollback(client):
    results = client.post("/api/demo/run-all", headers=H).json()
    assert all(r["matched_expectation"] for r in results)
    plan_id = results[0]["plan_ids"][0]

    detail = client.get(f"/api/plans/{plan_id}").json()
    assert detail["status"] == "PENDING_APPROVAL" and detail["intact"] is True
    assert detail["prod_state_hash_now"] == detail["payload"]["base_state_hash"]

    res = client.post(f"/api/plans/{plan_id}/approve", json={"approver": "judge", "apply": True}, headers=H)
    assert res.status_code == 200, res.text
    commit_id = res.json()["apply"]["commit_id"]
    commit = client.get(f"/api/commits/{commit_id}").json()
    assert commit["signature_valid"] is True

    rb = client.post(f"/api/commits/{commit_id}/rollback", json={"actor": "judge"}, headers=H).json()
    assert rb["zero_drift"] is True

    blocked = results[2]["plan_ids"][0]
    r = client.post(f"/api/plans/{blocked}/approve", json={"approver": "judge"}, headers=H)
    assert r.status_code == 409 and r.json()["detail"]["error"] == "INVALID_STATE"


def test_custom_tool_call_goes_through_mcp(client):
    r = client.post("/api/tools/propose_sql_mutation", headers=H,
                    json={"args": {"sql": "DELETE FROM invoices", "reason": "cleanup"}})
    assert r.status_code == 200
    assert r.json()["result"]["verdict"] == "BLOCKED"
    bad = client.post("/api/tools/dryrun_apply", headers=H, json={"args": {}})
    assert bad.status_code == 400


def test_reset(client):
    client.post("/api/demo/clean-transfer/run", headers=H)
    r = client.post("/api/demo/reset", headers=H).json()
    assert r["ok"] is True
    assert client.get("/api/state").json()["plans"] == []


def test_health_and_security_headers(client):
    r = client.get("/api/health")
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True and body["chain_valid"] is True and body["ledger_balanced"] is True
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    st = client.get("/api/state").json()
    assert st["settings"]["python_executable"]
