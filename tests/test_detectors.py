"""Tests for Module 3: Threat Detectors & Rules Engine."""

import os
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from soar_lite.config import settings
from soar_lite.database import DatabaseService
from soar_lite.detectors import (
    HashLookupService,
    NetworkReputationService,
    RuleEngine,
    hash_lookup_service,
    reputation_service,
    rule_engine,
)
from soar_lite.models import (
    DeviceRecord,
    DeviceStatus,
    SecurityEventRecord,
    ThreatSeverity,
    ThreatStatus,
)


@pytest.fixture()
def isolated_db(tmp_path):
    test_db = tmp_path / "test_detectors.db"
    with patch.dict(os.environ, {"SUPABASE_URL": "", "SUPABASE_KEY": ""}), patch.object(settings, "SQLITE_DB_PATH", test_db):
        db = DatabaseService()
        # Seed a test device
        dev = DeviceRecord(
            device_id="dev-sec-test",
            hostname="TEST-ENDPOINT",
            ip_address="10.0.0.15",
            status=DeviceStatus.ONLINE,
            risk_score=0,
        )
        db.save_device(dev)
        yield db


def test_hash_lookup_service():
    """Test hash intelligence service with mocked live APIs, caching, and rate limiting."""
    service = HashLookupService()

    # 1. Clean unknown hash without API keys -> returns not_configured
    with patch.object(settings, "VIRUSTOTAL_API_KEY", ""):
        with patch.object(service, "_lookup_malwarebazaar", return_value={"found": False}):
            clean_res = service.lookup("a" * 64)
            assert clean_res["is_malicious"] is False
            assert clean_res["status"] == "not_configured"

    # 2. Malicious hash via MalwareBazaar
    sample_hash = "b" * 64
    mb_mock = {
        "found": True,
        "is_malicious": True,
        "positives": 10,
        "total": 10,
        "threat_family": "Trojan.Win32.Generic",
        "source": "MalwareBazaar",
        "status": "malicious_found",
    }
    with patch.object(service, "_lookup_malwarebazaar", return_value=mb_mock):
        res = service.lookup(sample_hash)
        assert res["is_malicious"] is True
        assert res["source"] == "MalwareBazaar"
        assert res["threat_family"] == "Trojan.Win32.Generic"

    # 3. Cache hit verification
    res_cached = service.lookup(sample_hash)
    assert res_cached["cached"] is True

    # 4. Standard EICAR signature recognition
    eicar_hash = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
    eicar_res = service.lookup(eicar_hash)
    assert eicar_res["is_malicious"] is True
    assert eicar_res["threat_family"] == "EICAR-Standard-AV-Test-File"


def test_network_reputation_service():
    """Test IP reputation service with private filtering, live API querying, and caching."""
    service = NetworkReputationService()

    # 1. Private / Loopback IPs should be ignored
    res_priv = service.check_ip("192.168.1.50")
    assert res_priv["is_malicious"] is False
    assert res_priv["status"] == "private_or_loopback"

    res_loop = service.check_ip("127.0.0.1")
    assert res_loop["is_malicious"] is False

    # 2. When keys missing for public IP, report not_configured
    with patch.object(settings, "ABUSEIPDB_API_KEY", ""), patch.object(settings, "OTX_API_KEY", ""):
        res_nokey = service.check_ip("93.184.216.34")
        assert res_nokey["status"] == "not_configured"

    # 3. Malicious IP when AbuseIPDB returns high score
    test_ip = "93.184.216.35"
    abuse_mock = {
        "checked": True,
        "is_malicious": True,
        "abuse_score": 95,
        "reports": 120,
        "country": "US",
        "isp": "Malicious Hosting",
        "source": "AbuseIPDB",
        "status": "malicious_found",
    }
    with patch.object(settings, "ABUSEIPDB_API_KEY", "test-key"):
        with patch.object(service, "_query_abuseipdb", return_value=abuse_mock):
            res_c2 = service.check_ip(test_ip)
            assert res_c2["is_malicious"] is True
            assert res_c2["abuse_score"] == 95

    # 4. Cache verification
    res_c2_cached = service.check_ip(test_ip)
    assert res_c2_cached["cached"] is True


def test_rule_engine_matching_and_threat_generation(isolated_db):
    """Test rule engine matches events, triggers threat records, and updates device risk."""
    engine = RuleEngine()
    assert len(engine.rules) >= 5

    # 1. Process Brute Force Surge event
    event = SecurityEventRecord(
        event_id="evt-brute-001",
        device_id="dev-sec-test",
        source="auth",
        event_type="brute_force_surge",
        severity=ThreatSeverity.CRITICAL,
        raw_payload={"failed_attempts": 6, "window_seconds": 60},
        timestamp=datetime.now(timezone.utc),
    )

    threats = engine.process_event(event)
    assert len(threats) >= 1
    threat = threats[0]
    assert threat.severity == ThreatSeverity.CRITICAL
    assert "Brute Force" in threat.title or "Surge" in threat.title

    # Check persistence in DB
    db_threats = isolated_db.list_threats(device_id="dev-sec-test")
    assert len(db_threats) >= 1

    # Check device risk elevated
    dev = isolated_db.get_device("dev-sec-test")
    assert dev.risk_score > 0
    assert dev.status == DeviceStatus.COMPROMISED


def test_rule_engine_fim_hash_integration(isolated_db):
    """Test rule engine intercepts FIM file events and runs hash intelligence lookup."""
    engine = RuleEngine()

    test_hash = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
    fim_event = SecurityEventRecord(
        event_id="evt-fim-002",
        device_id="dev-sec-test",
        source="fim",
        event_type="file_created",
        severity=ThreatSeverity.HIGH,
        raw_payload={
            "file_name": "malicious_payload.exe",
            "file_path": "C:\\monitored\\malicious_payload.exe",
            "sha256": test_hash,
            "is_executable": True,
        },
        timestamp=datetime.now(timezone.utc),
    )

    mock_hash_res = {
        "hash": test_hash,
        "is_malicious": True,
        "positives": 55,
        "total": 70,
        "threat_family": "Ransomware.LockBit",
        "source": "MalwareBazaar",
        "status": "malicious_found",
    }
    with patch("soar_lite.detectors.engine.hash_lookup_service.lookup", return_value=mock_hash_res):
        threats = engine.process_event(fim_event)
        assert len(threats) >= 1
        fim_threat = next((t for t in threats if "Malicious File" in t.title or t.category == "File Integrity"), None)
        assert fim_threat is not None
        assert fim_threat.severity == ThreatSeverity.CRITICAL
        assert fim_threat.evidence.get("recommended_playbook") == "quarantine_file"


def test_rule_engine_network_c2_integration(isolated_db):
    """Test rule engine intercepts active connection events to bad IPs and alerts."""
    engine = RuleEngine()

    test_c2_ip = "198.51.100.99"
    net_event = SecurityEventRecord(
        event_id="evt-net-003",
        device_id="dev-sec-test",
        source="network",
        event_type="connection_established",
        severity=ThreatSeverity.MEDIUM,
        raw_payload={
            "remote_ip": test_c2_ip,
            "remote_port": 443,
            "protocol": "TCP",
        },
        timestamp=datetime.now(timezone.utc),
    )

    mock_rep_res = {
        "ip": test_c2_ip,
        "is_malicious": True,
        "abuse_score": 90,
        "reports": 300,
        "country": "NL",
        "isp": "Bulletproof Hosting",
        "threat_type": "Command & Control (C2)",
        "source": "AbuseIPDB",
        "status": "malicious_found",
    }
    with patch("soar_lite.detectors.engine.reputation_service.check_ip", return_value=mock_rep_res):
        threats = engine.process_event(net_event)
        assert len(threats) >= 1
        c2_threat = next((t for t in threats if "C2" in t.title or t.category == "Network"), None)
        assert c2_threat is not None
        assert c2_threat.severity == ThreatSeverity.CRITICAL
        assert c2_threat.evidence.get("recommended_playbook") == "block_ip"
