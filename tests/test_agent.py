"""Unit and integration tests for the SOAR-LITE Local Cloud Agent."""

from unittest.mock import MagicMock, patch
import pytest
from fastapi.testclient import TestClient

from soar_lite.agent import SOARAgent, get_local_ip, get_mac_address
from soar_lite.config import settings
from soar_lite.database import db_service
from soar_lite.main import app
from soar_lite.models import SecurityEventRecord, ThreatRecord, ThreatSeverity, ThreatStatus


def test_mac_and_ip_helper_functions():
    """Verify MAC address and IP resolution return valid non-empty strings."""
    mac = get_mac_address()
    assert isinstance(mac, str)
    assert len(mac.split(":")) == 6

    ip = get_local_ip()
    assert isinstance(ip, str)
    assert len(ip.split(".")) == 4


def test_agent_initialization_defaults():
    """Verify SOARAgent initializes with configured or deterministic device credentials."""
    agent = SOARAgent(device_id="test-endpoint-99", device_api_key="soar-dev-test-key-123", sync_interval=20)
    assert agent.device_id == "test-endpoint-99"
    assert agent.device_api_key == "soar-dev-test-key-123"
    assert agent.sync_interval == 20
    assert not agent._is_running


def test_agent_api_key_deterministic_fallback():
    """Verify agent generates a stable deterministic device API key if none configured."""
    key = settings.get_device_api_key()
    assert isinstance(key, str)
    assert key.startswith("soar-dev-")
    assert len(key) >= 16


def test_agent_collect_device_posture():
    """Verify collect_device_posture gathers real system state within valid bounds."""
    agent = SOARAgent(device_id="test-posture-dev")
    with patch("soar_lite.agent.vuln_scanner.run_full_scan", return_value=[]):
        posture = agent.collect_device_posture()

    assert "health_score" in posture
    assert 0 <= posture["health_score"] <= 100
    assert "risk_score" in posture
    assert 0 <= posture["risk_score"] <= 100
    assert posture["health_score"] + posture["risk_score"] == 100
    assert "antivirus" in posture
    assert "firewall" in posture
    assert "network" in posture


def test_agent_run_once_persists_to_database():
    """Verify run_once executes sync and persists DeviceRecord into the database."""
    agent = SOARAgent(device_id="test-agent-device-01", device_api_key="soar-dev-key-abc")
    with patch("soar_lite.agent.vuln_scanner.run_full_scan", return_value=[]):
        res = agent.run_once()

    assert res["device_id"] == "test-agent-device-01"
    assert 0 <= res["health_score"] <= 100
    assert "timestamp" in res

    # Verify device record is retrievable from db_service
    saved_dev = db_service.get_device("test-agent-device-01")
    assert saved_dev is not None
    assert saved_dev.device_id == "test-agent-device-01"
    assert saved_dev.metadata.get("api_key") == "soar-dev-key-abc"
    assert saved_dev.metadata.get("health_score") == res["health_score"]


def test_agent_sync_to_supabase_mocked():
    """Verify agent pushes upsert payload to Supabase when connected."""
    agent = SOARAgent(device_id="test-supabase-dev", device_api_key="soar-dev-cloud-key")

    mock_supabase = MagicMock()
    mock_table = MagicMock()
    mock_supabase.table.return_value = mock_table
    mock_table.upsert.return_value = mock_table
    mock_table.execute.return_value = MagicMock(data=[{"device_id": "test-supabase-dev"}])

    with patch.object(db_service, "using_supabase", True), \
         patch.object(db_service, "fleet_tables_ready", True), \
         patch.object(db_service, "supabase_client", mock_supabase), \
         patch("soar_lite.agent.vuln_scanner.run_full_scan", return_value=[]):
        res = agent.run_once()

        assert res["device_id"] == "test-supabase-dev"
        # Verify Supabase table upsert was called for soar_devices
        mock_supabase.table.assert_any_call("soar_devices")
        mock_table.upsert.assert_called()


def test_agent_event_and_threat_listeners():
    """Verify agent callback handles and persists incoming security events and threats."""
    agent = SOARAgent(device_id="test-listener-dev")

    # 1. Test event callback
    event = SecurityEventRecord(
        event_id="evt-agent-test-1",
        device_id="test-listener-dev",
        source="system",
        event_type="test_event",
        severity=ThreatSeverity.LOW,
        raw_payload={"msg": "telemetry forwarded"},
    )
    agent._on_event_received(event)
    events = db_service.list_events(device_id="test-listener-dev")
    assert any(e.event_id == "evt-agent-test-1" for e in events)

    # 2. Test threat callback
    threat = ThreatRecord(
        threat_id="thr-agent-test-1",
        device_id="test-listener-dev",
        title="Agent Test Threat",
        category="Test",
        severity=ThreatSeverity.HIGH,
        target="127.0.0.1",
        evidence={"detail": "test evidence"},
    )
    agent._on_threat_detected(threat)
    threats = db_service.list_threats(device_id="test-listener-dev")
    assert any(t.threat_id == "thr-agent-test-1" for t in threats)


def test_api_agent_endpoints():
    """Verify FastAPI /api/agent/status and /api/agent/sync endpoints."""
    client = TestClient(app)

    # 1. GET /api/agent/status
    resp_status = client.get("/api/agent/status")
    assert resp_status.status_code == 200
    data_status = resp_status.json()
    assert "device_id" in data_status
    assert "sync_interval" in data_status
    assert "collectors" in data_status

    # 2. POST /api/agent/sync
    with patch("soar_lite.agent.vuln_scanner.run_full_scan", return_value=[]):
        resp_sync = client.post("/api/agent/sync")
    assert resp_sync.status_code == 200
    data_sync = resp_sync.json()
    assert "device_id" in data_sync
    assert "health_score" in data_sync
    assert "threats_count" in data_sync
