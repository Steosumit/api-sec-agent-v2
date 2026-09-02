"""Tests for verifier batch emission and the /api/verifier HTTP routes."""

from __future__ import annotations

from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from src.api_sec_agent.verifier.batch_emit import (
    BatchStore,
    emit_batch,
    get_batch_store,
    reset_batch_store_for_tests,
)
from src.api_sec_agent.verifier.models import AgentFinding, AgentVerdictBatch


@pytest.fixture(autouse=True)
def _reset_store():
    reset_batch_store_for_tests()
    yield
    reset_batch_store_for_tests()


def _verified_finding_dict(**overrides):
    base = {
        "id": "af0001",
        "type": "broken_authentication",
        "severity": "high",
        "method": "POST",
        "url": "http://localhost:5000/users/v1/login",
        "description": "Login accepts unlimited requests",
        "evidence": "4000 reqs in 60s succeeded",
        "owasp_category": "API4:2023 - Unrestricted Resource Consumption",
        "verification": {
            "rationale": "Confirmed by tool loop",
            "confidence": 0.85,
            "probe_evidence": ["status=200", "429=missing"],
        },
    }
    base.update(overrides)
    return base


# --- models.py ----------------------------------------------------------- #


def test_agent_finding_defaults():
    f = AgentFinding(id="x1", type="x", severity="low", title="t")
    assert f.endpoint_path is None
    assert f.endpoint_url is None
    assert f.cvss == 0.0
    assert f.confidence == 0.5


def test_agent_batch_required_fields():
    batch = AgentVerdictBatch(scan_id="scan_abc", target="http://x")
    assert batch.source == "api-sec-agent"
    assert batch.findings == []
    assert batch.agent_version == "0.1.0"


# --- batch_emit.py ------------------------------------------------------- #


def test_emit_batch_stores_and_returns():
    state = {
        "target_url": "http://localhost:5000",
        "verified_findings": [_verified_finding_dict()],
        "discovered_endpoints": [],
        "workflow_sequence": [{"method": "POST", "url": "http://x"}],
    }
    batch = emit_batch(state)
    assert batch.scan_id.startswith("scan_")
    assert batch.target == "http://localhost:5000"
    assert len(batch.findings) == 1
    assert batch.findings[0].endpoint_method == "POST"
    assert batch.findings[0].endpoint_path == "/users/v1/login"
    assert batch.findings[0].rationale == "Confirmed by tool loop"

    latest = get_batch_store().latest()
    assert [b.scan_id for b in latest] == [batch.scan_id]


def test_emit_batch_handles_empty_verified_findings():
    batch = emit_batch({"target_url": "http://x", "verified_findings": []})
    assert batch.findings == []


def test_batch_store_latest_since_filters_by_ts():
    store = BatchStore(max_items=10)
    batch_old = AgentVerdictBatch(scan_id="scan_old", target="http://x", findings=[])
    batch_new = AgentVerdictBatch(scan_id="scan_new", target="http://x", findings=[])

    object.__setattr__(batch_old, "emitted_at", batch_old.emitted_at.fromtimestamp(1_700_000_000))
    object.__setattr__(batch_new, "emitted_at", batch_new.emitted_at.fromtimestamp(1_800_000_000))

    store.add(batch_old)
    store.add(batch_new)

    filtered = store.latest(since=1_750_000_000)
    assert [b.scan_id for b in filtered] == ["scan_new"]
    assert store.latest()[-1].scan_id == "scan_new"


def test_batch_store_evicts_when_over_capacity():
    store = BatchStore(max_items=2)
    for i in range(5):
        store.add(AgentVerdictBatch(scan_id=f"scan_{i}", target="http://x", findings=[]))
    assert len(store) == 2
    assert [b.scan_id for b in store.latest()] == ["scan_4"]


def test_batch_store_mirrors_to_disk(tmp_path):
    store = BatchStore(max_items=10, mirror_dir=tmp_path)
    batch = AgentVerdictBatch(scan_id="scan_disk", target="http://x", findings=[])
    store.add(batch)
    files = list(tmp_path.glob("*.json"))
    assert len(files) == 1
    assert files[0].name == "scan_disk.json"
    content = files[0].read_text(encoding="utf-8")
    assert "scan_disk" in content


# --- HTTP routes --------------------------------------------------------- #


def _test_client(monkeypatch, token: str | None = None) -> TestClient:
    if token is None:
        monkeypatch.delenv("API_SEC_AGENT_API_TOKEN", raising=False)
    else:
        monkeypatch.setenv("API_SEC_AGENT_API_TOKEN", token)

    from src.api_sec_agent.ui.server import app

    return TestClient(app)


def test_last_batch_returns_empty_when_store_empty(monkeypatch):
    client = _test_client(monkeypatch, token=None)
    resp = client.get("/api/verifier/last_batch")
    assert resp.status_code == 200
    assert resp.json() == {"batches": []}


def test_last_batch_returns_recent_batches(monkeypatch):
    reset_batch_store_for_tests()
    store = BatchStore(max_items=10)
    batch = AgentVerdictBatch(
        scan_id="scan_test",
        target="http://x",
        findings=[
            AgentFinding(
                id="af_1",
                type="broken_auth",
                severity="high",
                title="Missing rate limit",
                description="POST /v1/login no rate limit",
            )
        ],
    )
    store.add(batch)

    with patch("src.api_sec_agent.ui.server.get_batch_store", return_value=store):
        client = _test_client(monkeypatch, token="secret-token")
        resp = client.get(
            "/api/verifier/last_batch",
            headers={"Authorization": "Bearer secret-token"},
        )
    assert resp.status_code == 200
    body = resp.json()
    assert len(body["batches"]) == 1
    assert body["batches"][0]["scan_id"] == "scan_test"
    assert body["batches"][0]["findings"][0]["title"] == "Missing rate limit"


def test_last_batch_rejects_wrong_bearer(monkeypatch):
    client = _test_client(monkeypatch, token="correct-token")
    resp = client.get(
        "/api/verifier/last_batch",
        headers={"Authorization": "Bearer wrong-token"},
    )
    assert resp.status_code == 401


def test_post_batch_accepts_payload(monkeypatch):
    reset_batch_store_for_tests()
    store = BatchStore(max_items=10)
    payload = {
        "scan_id": "scan_post",
        "target": "http://x",
        "findings": [
            {
                "id": "af_9",
                "type": "injection",
                "severity": "critical",
                "title": "Reflected XSS",
                "description": "Query echoed into HTML",
            }
        ],
    }
    with patch("src.api_sec_agent.ui.server.get_batch_store", return_value=store):
        client = _test_client(monkeypatch, token="t1")
        resp = client.post(
            "/api/verifier/batch",
            headers={"Authorization": "Bearer t1"},
            json=payload,
        )
    assert resp.status_code == 200
    assert resp.json() == {"status": "accepted", "scan_id": "scan_post", "findings": 1}
    assert store.get("scan_post") is not None


def test_notify_endpoint_stores_batch(monkeypatch):
    reset_batch_store_for_tests()
    store = BatchStore(max_items=10)
    payload = {
        "scan_id": "scan_notify",
        "target": "http://y",
        "findings": [],
    }
    with patch("src.api_sec_agent.ui.server.get_batch_store", return_value=store):
        client = _test_client(monkeypatch, token="t1")
        resp = client.post(
            "/api/verifier/notify",
            headers={"Authorization": "Bearer t1"},
            json=payload,
        )
    assert resp.status_code == 200
    assert resp.json()["status"] == "received"
    assert store.get("scan_notify") is not None