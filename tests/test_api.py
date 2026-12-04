"""API tests proving the human approval gate and real containment lifecycle."""

from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from soar_lite.main import app
from soar_lite.service import Orchestrator


@pytest.fixture()
def client():
    app.state.orchestrator = Orchestrator(persistent=False)
    with TestClient(app) as test_client:
        yield test_client


@pytest.mark.parametrize(
    ("playbook", "target"),
    [
        ("host_isolation", "10.0.0.99"),
        ("session_revocation", "lab-user-01"),
        ("domain_block", "suspicious.example.test"),
    ],
)
def test_every_action_is_evaluated_and_pending_approval(client, playbook, target):
    response = client.post("/actions", json={"playbook": playbook, "target": target})

    assert response.status_code == 201
    action = response.json()
    assert action["status"] == "pending_human_approval"
    assert action["impact_simulation"]["requires_approval"] is True
    assert action["impact_simulation"]["affected_resources"] == [target]

    events = client.get("/audit", params={"action_id": action["action_id"]}).json()
    assert [event["event_type"] for event in events] == [
        "trigger_received",
        "impact_analysis_completed",
        "approval_requested",
    ]
    assert client.get("/actions", params={"pending_only": "true"}).json()[0]["action_id"] == action["action_id"]


def test_approval_is_explicit_then_real_execution_and_rollback(client):
    created = client.post("/actions", json={"playbook": "host_isolation", "target": "10.0.0.88"}).json()
    action_id = created["action_id"]

    with patch("subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(returncode=0, stdout="Ok.")
        approved = client.post(
            f"/actions/{action_id}/decision",
            json={"approve": True, "approver": "lab-reviewer", "reason": "Confirmed incident"},
        )
        assert approved.status_code == 200
        assert approved.json()["status"] == "executed_real"

        rollback = client.post(
            f"/actions/{action_id}/rollback", params={"requested_by": "lab-reviewer"}
        )
        assert rollback.status_code == 200
        assert rollback.json()["status"] == "rollback_completed"

    events = client.get("/audit", params={"action_id": action_id}).json()
    assert [event["event_type"] for event in events][-3:] == [
        "human_approval",
        "real_containment_execution",
        "real_rollback_executed",
    ]


def test_rejection_prevents_execution_and_cannot_be_redecided(client):
    action_id = client.post(
        "/actions", json={"playbook": "domain_block", "target": "blocked.example.test"}
    ).json()["action_id"]
    rejected = client.post(
        f"/actions/{action_id}/decision",
        json={"approve": False, "approver": "lab-reviewer", "reason": "False positive"},
    )
    assert rejected.status_code == 200
    assert rejected.json()["status"] == "rejected"

    repeated = client.post(
        f"/actions/{action_id}/decision",
        json={"approve": True, "approver": "another-reviewer"},
    )
    assert repeated.status_code == 409


def test_rollback_requires_prior_execution(client):
    action_id = client.post(
        "/actions", json={"playbook": "session_revocation", "target": "lab-user-02"}
    ).json()["action_id"]
    response = client.post(
        f"/actions/{action_id}/rollback", params={"requested_by": "lab-reviewer"}
    )
    assert response.status_code == 409


def test_unknown_action_returns_not_found(client):
    assert client.get("/actions/not-a-real-id").status_code == 404


def test_device_scan_and_queue_threat_api(client):
    scan_resp = client.post("/threats/device-scan", json={})
    assert scan_resp.status_code == 200
    scan_data = scan_resp.json()
    assert "security_score" in scan_data
    assert "findings" in scan_data

    queue_resp = client.post(
        "/threats/queue",
        json={
            "id": "THR-API-001",
            "title": "Unauthenticated Telnet Exposure",
            "category": "Network Exposure",
            "severity": "CRITICAL",
            "target": "10.0.0.77",
            "description": "Legacy insecure protocol listening on interface",
            "evidence": {"port": 23},
            "mitre_attack": "T1021.004",
            "recommended_playbook": "host_isolation",
            "rationale": "Isolate exposed service",
            "requested_by": "api-threat-sensor",
        },
    )
    assert queue_resp.status_code == 201
    queued_action = queue_resp.json()
    assert queued_action["status"] == "pending_human_approval"
    assert queued_action["target"] == "10.0.0.77"
    assert queued_action["requested_by"] == "api-threat-sensor"

    pending = client.get("/actions", params={"pending_only": True}).json()
    assert any(a["action_id"] == queued_action["action_id"] for a in pending)
