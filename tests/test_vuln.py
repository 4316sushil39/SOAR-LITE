"""Tests for Module 4: Vulnerability Scanning & OS Patch Auditor."""

import os
from unittest.mock import MagicMock, patch

import pytest

from soar_lite.config import settings
from soar_lite.database import DatabaseService
from soar_lite.models import ThreatSeverity
from soar_lite.vuln import (
    SoftwareInventoryService,
    SystemPostureAuditor,
    VulnerabilityMatcher,
    VulnerabilityScanner,
    posture_auditor,
    software_inventory,
    vuln_matcher,
    vuln_scanner,
)
from soar_lite.vuln.nvd_matcher import is_version_vulnerable, parse_version_tuple


@pytest.fixture()
def isolated_db(tmp_path):
    test_db = tmp_path / "test_vuln.db"
    with patch.dict(os.environ, {"SUPABASE_URL": "", "SUPABASE_KEY": ""}), patch.object(settings, "SQLITE_DB_PATH", test_db):
        db = DatabaseService()
        yield db


def test_version_parsing_and_vulnerability_comparison():
    """Test semver and tuple version comparison edge cases."""
    assert parse_version_tuple("8.5.6") == (8, 5, 6)
    assert parse_version_tuple("23.01.0") == (23, 1, 0)
    assert parse_version_tuple("Unknown") == (0,)

    # Vulnerable cases (installed < fixed)
    assert is_version_vulnerable("8.5.6", "8.5.7") is True
    assert is_version_vulnerable("22.01", "23.01.0") is True
    assert is_version_vulnerable("7.88.1", "8.4.0") is True
    assert is_version_vulnerable("0.80", "0.81.0") is True

    # Patched cases (installed >= fixed)
    assert is_version_vulnerable("8.5.7", "8.5.7") is False
    assert is_version_vulnerable("8.6.0", "8.5.7") is False
    assert is_version_vulnerable("23.01.0", "23.01.0") is False
    assert is_version_vulnerable("8.4.0", "8.4.0") is False


def test_vulnerability_matcher_osv_api():
    """Test matching software against OSV vulnerability API with caching."""
    matcher = VulnerabilityMatcher()

    mock_osv_res = [
        {
            "vuln_id": "vuln-test-01",
            "device_id": "dev-test",
            "cve_id": "CVE-2023-38545",
            "title": "CVE-2023-38545: SOCKS5 Heap Buffer Overflow",
            "software_name": "curl",
            "installed_version": "7.88.1",
            "fixed_version": "8.4.0",
            "cvss_score": 9.8,
            "severity": "critical",
            "description": "Buffer overflow in curl",
            "status": "open",
            "detected_at": "2026-11-18T00:00:00+00:00",
        }
    ]

    with patch.object(matcher, "_query_osv_api", return_value=mock_osv_res):
        vulns = matcher.match_software("curl", "7.88.1", device_id="dev-test")
        assert len(vulns) >= 1
        assert vulns[0].cve_id == "CVE-2023-38545"
        assert vulns[0].cvss_score == 9.8
        assert vulns[0].severity == ThreatSeverity.CRITICAL

    # Test cache hit
    vulns_cached = matcher.match_software("curl", "7.88.1", device_id="dev-test")
    assert len(vulns_cached) == 1
    assert vulns_cached[0].cve_id == "CVE-2023-38545"


def test_system_posture_risky_ports():
    """Test detection of publicly exposed dangerous services (Telnet 23, SMB 445)."""
    auditor = SystemPostureAuditor()

    fake_netstat = (
        "  TCP    0.0.0.0:23             0.0.0.0:0              LISTENING       1234\n"
        "  TCP    0.0.0.0:445            0.0.0.0:0              LISTENING       4\n"
        "  TCP    127.0.0.1:8000         0.0.0.0:0              LISTENING       5678\n"
    )

    with patch("subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(returncode=0, stdout=fake_netstat)
        findings = auditor.check_risky_ports("dev-test")

    cves = [f.cve_id for f in findings]
    assert "MISCONFIG-TELNET-EXPOSED" in cves
    assert "MISCONFIG-SMB-EXPOSED" in cves

    telnet_finding = next(f for f in findings if f.cve_id == "MISCONFIG-TELNET-EXPOSED")
    assert telnet_finding.cvss_score == 9.8
    assert telnet_finding.severity == ThreatSeverity.CRITICAL


def test_system_posture_firewall_and_patches():
    """Test detection of disabled firewall profile and missing patches."""
    auditor = SystemPostureAuditor()
    auditor.is_windows = True

    # 1. Disabled firewall
    fake_netsh = "Domain Profile Settings:\nState                  OFF\n"
    with patch("subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(returncode=0, stdout=fake_netsh)
        findings = auditor.check_weak_configs("dev-test")

    assert any(f.cve_id == "MISCONFIG-FIREWALL-DISABLED" for f in findings)

    # 2. Patch audit
    with patch("subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(returncode=0, stdout="")
        patch_findings = auditor.check_os_patches("dev-test")
        # Empty stdout should handle cleanly without error
        assert isinstance(patch_findings, list)


def test_vulnerability_scanner_full_orchestration(isolated_db):
    """Test full scanner execution saving vulnerabilities to database."""
    from soar_lite.models import VulnerabilityRecord
    from datetime import datetime, timezone

    scanner = VulnerabilityScanner()

    mock_apps = [
        {"name": "WinRAR 6.11", "version": "6.11.0", "publisher": "win.rar GmbH"},
        {"name": "PuTTY release 0.78", "version": "0.78.0", "publisher": "Simon Tatham"},
    ]

    mock_vuln_records = [
        VulnerabilityRecord(
            vuln_id="vuln-wr-1",
            device_id="dev-test-scan",
            cve_id="CVE-2023-38831",
            title="WinRAR Code Execution",
            software_name="WinRAR",
            installed_version="6.11.0",
            fixed_version="6.23.0",
            cvss_score=7.8,
            severity=ThreatSeverity.HIGH,
            description="Vulnerability in WinRAR",
            status="open",
            detected_at=datetime.now(timezone.utc),
        ),
        VulnerabilityRecord(
            vuln_id="vuln-pt-1",
            device_id="dev-test-scan",
            cve_id="CVE-2024-31497",
            title="PuTTY ECDSA Recovery",
            software_name="PuTTY",
            installed_version="0.78.0",
            fixed_version="0.81.0",
            cvss_score=8.1,
            severity=ThreatSeverity.HIGH,
            description="Vulnerability in PuTTY",
            status="open",
            detected_at=datetime.now(timezone.utc),
        ),
    ]

    with patch.object(software_inventory, "get_installed_software", return_value=mock_apps), \
         patch.object(vuln_matcher, "match_software", side_effect=[[mock_vuln_records[0]], [mock_vuln_records[1]]]), \
         patch.object(posture_auditor, "audit_all", return_value=[]):
        vulns = scanner.run_full_scan("dev-test-scan")

    assert len(vulns) >= 2
    cves = [v.cve_id for v in vulns]
    assert "CVE-2023-38831" in cves  # WinRAR
    assert "CVE-2024-31497" in cves  # PuTTY

    # Verify persistence in database
    db_vulns = isolated_db.list_vulnerabilities(device_id="dev-test-scan")
    assert len(db_vulns) >= 2


def test_vulnerability_matcher_filters_linux_advisories_and_generic_mismatches():
    """Verify Windows CVE matching ignores Linux distro advisories and unrelated vendor hits."""
    from soar_lite.vuln.nvd_matcher import normalize_app_query

    matcher = VulnerabilityMatcher()
    matcher.is_windows = True

    # Generic MS redistributables / KB updates should be skipped safely
    q_skip, _, _, _ = normalize_app_query("Microsoft Visual C++ v14 Redistributable (x64)", "14.51.36247.0")
    assert q_skip is None

    # Oracle VirtualBox should map to oracle:virtualbox CPE, never bare 'oracle'
    q_vb, _, tokens_vb, cpe_vb = normalize_app_query("Oracle VirtualBox 7.2.4", "7.2.4")
    assert q_vb == "virtualbox"
    assert "virtualbox" in tokens_vb
    assert cpe_vb == ("oracle", "virtualbox")

    # Linux distro / npm advisories from OSV must be excluded on Windows
    for bad_vuln in (
        {"id": "ALSA-2025:16046", "summary": "Moderate: mysql:8.4", "affected": [{"package": {"name": "mysql", "ecosystem": "AlmaLinux:9"}}]},
        {"id": "CLSA-2026-177305", "summary": "mysql update", "affected": [{"package": {"name": "mysql", "ecosystem": "CloudLinux:9"}}]},
        {"id": "BELL-CVE-2024-52005", "summary": "git advisory", "affected": [{"package": {"name": "git", "ecosystem": "BellSoft"}}]},
        {"id": "RUSTSEC-2021-0034", "summary": "office crate unmaintained", "affected": [{"package": {"name": "office", "ecosystem": "crates.io"}}]},
        {"id": "MAL-2025-27668", "summary": "Malicious code in node.js (npm)", "affected": [{"package": {"name": "node.js", "ecosystem": "npm"}}]},
    ):
        assert matcher._is_osv_vuln_applicable(bad_vuln, "mysql", ["mysql"]) is False

    # WordPress plugin CVE must be skipped for Windows desktop Postman app
    wp_cve = {
        "id": "CVE-2017-18603",
        "descriptions": [{"value": "The postman-smtp plugin for WordPress has XSS."}],
        "configurations": [],
    }
    assert matcher._is_nvd_cve_applicable(wp_cve, "12.20.1", ["postman"]) is False

    # Unrelated Oracle NVD CVE must fail token check
    unrelated_cve = {
        "id": "CVE-2018-2570",
        "descriptions": [{"value": "Vulnerability in Oracle Communications Unified Inventory Management."}],
        "configurations": [],
    }
    assert matcher._is_nvd_cve_applicable(unrelated_cve, "7.2.4", ["virtualbox"]) is False
