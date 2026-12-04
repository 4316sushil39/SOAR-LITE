"""SOAR-LITE Local Endpoint Agent.

Monitors the local host machine, executes real collectors (Windows Defender /
ClamAV, Firewall, System processes and ports, Watchdog File Integrity,
Get-HotFix / UAC / Software CVE audits), and synchronizes live endpoint
telemetry to Supabase PostgreSQL using a per-device API key.
"""

from __future__ import annotations

import logging
import os
import platform
import socket
import threading
import time
import uuid
from datetime import datetime, timezone
from typing import Any

from .collectors import collector_manager
from .config import settings
from .database import db_service
from .detectors import rule_engine
from .models import DeviceRecord, DeviceStatus, SecurityEventRecord, ThreatRecord, VulnerabilityRecord
from .threat_collector import device_collector
from .vuln.scanner import vuln_scanner

logger = logging.getLogger("soar_lite.agent")


def get_mac_address() -> str:
    """Retrieve host physical MAC address formatted as colon-separated hex."""
    try:
        node = uuid.getnode()
        mac = ":".join(f"{(node >> i) & 0xFF:02x}" for i in range(0, 48, 8)[::-1])
        return mac
    except Exception:
        return "00:00:00:00:00:00"


def get_local_ip() -> str:
    """Retrieve primary local IPv4 address (avoiding APIPA 169.254.x.x virtual adapters)."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.5)
        # Does not send packets: connects to public DNS to determine default route
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        if ip and not ip.startswith("169.254."):
            return ip
    except Exception:
        pass
    try:
        _, _, ips = socket.gethostbyname_ex(socket.gethostname())
        preferred = [addr for addr in ips if not addr.startswith("169.254.") and not addr.startswith("127.")]
        if preferred:
            return preferred[0]
        return socket.gethostbyname(socket.gethostname())
    except Exception:
        return "127.0.0.1"


class SOARAgent:
    """Autonomous local agent running collectors and synchronizing telemetry to Supabase Cloud."""

    def __init__(
        self,
        device_id: str | None = None,
        device_api_key: str | None = None,
        sync_interval: int | None = None,
    ) -> None:
        self.device_id = device_id or settings.get_device_id()
        self.device_api_key = device_api_key or settings.get_device_api_key()
        self.sync_interval = sync_interval or settings.CLOUD_SYNC_INTERVAL or 15

        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._is_running = False
        self._last_sync_time: datetime | None = None
        self._last_sync_result: dict[str, Any] = {}
        self._last_vuln_scan_time: datetime | None = None
        self._cached_vulns: list[VulnerabilityRecord] = []

    def _on_event_received(self, event: SecurityEventRecord) -> None:
        """Forward real collector events directly to database and Supabase."""
        try:
            db_service.save_event(event)
        except Exception as exc:
            logger.debug("Failed forwarding event to database: %s", exc)

    def _on_threat_detected(self, threat: ThreatRecord) -> None:
        """Forward real rule-triggered threats directly to database and Supabase."""
        try:
            db_service.save_threat(threat)
            logger.warning("[AGENT] New threat detected and synced: %s (%s)", threat.title, threat.severity.value)
        except Exception as exc:
            logger.debug("Failed forwarding threat to database: %s", exc)

    def collect_device_posture(self, force_vuln_scan: bool = False) -> dict[str, Any]:
        """Collect current device telemetry, hardware metadata, and security status."""
        scan_result = device_collector.run_scan()

        av_status = scan_result.antivirus_status or {}
        fw_status = scan_result.firewall_status or {}
        net_status = scan_result.network_exposure or {}

        # Scan vulnerabilities (inventory + posture) or use cached/persisted records
        discovered_vulns: list[VulnerabilityRecord] = []
        now = datetime.now(timezone.utc)
        vuln_interval = int(settings.YAML_CONFIG.get("vuln", {}).get("check_interval_seconds", 3600))
        should_scan = (
            force_vuln_scan
            or (self._last_vuln_scan_time is None)
            or ((now - self._last_vuln_scan_time).total_seconds() > vuln_interval)
        )

        if should_scan and not bool(settings.is_supabase_configured() and os.getenv("PYTEST_CURRENT_TEST")):
            try:
                discovered_vulns = vuln_scanner.run_full_scan(device_id=self.device_id)
                self._cached_vulns = discovered_vulns
                self._last_vuln_scan_time = now
            except Exception as exc:
                logger.debug("Vulnerability scan during posture notice: %s", exc)
                discovered_vulns = self._cached_vulns or db_service.list_vulnerabilities(
                    device_id=self.device_id, status="open"
                )
        else:
            discovered_vulns = self._cached_vulns or db_service.list_vulnerabilities(
                device_id=self.device_id, status="open"
            )

        # Calculate composite health and risk score (respecting dismissed/contained findings)
        try:
            suppressed = db_service.list_suppressed_threat_pairs(self.device_id)
        except Exception:
            suppressed = set()

        active_findings = [f for f in scan_result.findings if (f.title, f.target) not in suppressed]
        suppressed_findings = [f for f in scan_result.findings if (f.title, f.target) in suppressed]

        suppressed_credit = 0
        for sf in suppressed_findings:
            sev = str(sf.severity or "").upper()
            if sev == "CRITICAL":
                suppressed_credit += 35 if "Antivirus Engine" in sf.title else 40 if "Malware" in sf.title else 25
            elif sev == "HIGH":
                suppressed_credit += 25 if ("Real-Time" in sf.title or "Firewall" in sf.title) else 15
            else:
                suppressed_credit += 10

        health_score = min(100, scan_result.security_score + suppressed_credit)  # 0 to 100
        # Deduct penalty for critical/high vulnerabilities if present
        vuln_penalty = min(35, len([v for v in discovered_vulns if v.severity.value in ("critical", "high")]) * 10)
        final_health = max(0, min(100, health_score - vuln_penalty))
        final_risk = 100 - final_health

        if not active_findings:
            risk_level = "Low"
        elif final_risk >= 70 or any(str(f.severity or "").upper() == "CRITICAL" for f in active_findings):
            risk_level = "Critical"
        elif final_risk >= 50:
            risk_level = "High"
        elif final_risk >= 25:
            risk_level = "Medium"
        else:
            risk_level = scan_result.risk_level

        return {
            "health_score": final_health,
            "risk_score": final_risk,
            "risk_level": risk_level,
            "antivirus": av_status,
            "firewall": fw_status,
            "network": net_status,
            "findings": active_findings,
            "vulnerabilities": discovered_vulns,
        }

    def run_once(self, force_vuln_scan: bool = False) -> dict[str, Any]:
        """Execute a single telemetry collection and push cycle to Supabase / local DB."""
        now = datetime.now(timezone.utc)
        posture = self.collect_device_posture(force_vuln_scan=force_vuln_scan)

        hostname = socket.gethostname()
        ip_addr = get_local_ip()
        mac_addr = get_mac_address()
        os_name = platform.system().lower()
        os_ver = f"{platform.system()} {platform.release()} ({platform.version()})"

        av_data = posture.get("antivirus", {})
        fw_data = posture.get("firewall", {})
        net_data = posture.get("network", {})

        active_profiles = fw_data.get("active_profiles")
        if active_profiles is None:
            active_profiles = [
                name for key, name in (
                    ("domain_profile", "Domain"),
                    ("private_profile", "Private"),
                    ("public_profile", "Public"),
                )
                if fw_data.get(key) == "ON"
            ]

        fw_status_str = fw_data.get("status")
        if not fw_status_str:
            fw_status_str = "Enabled" if fw_data.get("all_enabled") else ("Partial/Off" if active_profiles else "Unknown")

        high_risk_ports = [
            f"{p.get('port')}/{p.get('service')}"
            for p in net_data.get("high_risk_ports_found", [])
        ]

        metadata = {
            "api_key": self.device_api_key,
            "health_score": posture["health_score"],
            "risk_level": posture["risk_level"],
            "machine": platform.machine(),
            "python_version": platform.python_version(),
            "antivirus": {
                "engine": av_data.get("provider") or av_data.get("engine", "Unknown"),
                "status": "Enabled" if av_data.get("antivirus_enabled") else av_data.get("status", "Disabled"),
                "real_time_protection": bool(av_data.get("realtime_protection_enabled", av_data.get("real_time_protection", False))),
            },
            "firewall": {
                "status": fw_status_str,
                "active_profiles": active_profiles,
            },
            "listening_ports_count": net_data.get("listening_count", net_data.get("listening_ports_count", 0)),
            "high_risk_ports": high_risk_ports,
            "active_threats_count": len(posture["findings"]),
            "open_vulnerabilities_count": len(posture["vulnerabilities"]),
            "agent_version": "2.1.0",
            "last_sync": now.isoformat(),
        }

        has_critical = any((f.severity or "").lower() == "critical" for f in posture["findings"])
        dev_status = DeviceStatus.COMPROMISED if (has_critical or posture["risk_score"] >= 70) else DeviceStatus.ONLINE

        # 1. Upsert Device Telemetry Record
        device_record = DeviceRecord(
            device_id=self.device_id,
            hostname=hostname,
            ip_address=ip_addr,
            mac_address=mac_addr,
            os_type=os_name,
            os_version=os_ver,
            status=dev_status,
            risk_score=posture["risk_score"],
            last_seen=now,
            created_at=now,
            metadata=metadata,
        )
        db_service.save_device(device_record)

        # 2. Upsert Threat Findings & Resolve Cleared Posture Findings
        saved_threats = 0
        active_pairs: set[tuple[str, str]] = set()
        for f in posture["findings"]:
            from .models import ThreatSeverity, ThreatStatus
            sev_str = (f.severity or "medium").lower()
            sev_enum = ThreatSeverity.MEDIUM
            if sev_str == "critical":
                sev_enum = ThreatSeverity.CRITICAL
            elif sev_str == "high":
                sev_enum = ThreatSeverity.HIGH
            elif sev_str == "low":
                sev_enum = ThreatSeverity.LOW

            active_pairs.add((f.title, f.target))
            threat_rec = ThreatRecord(
                threat_id=f.id,
                device_id=self.device_id,
                title=f.title,
                category=f.category,
                severity=sev_enum,
                numeric_score=float(posture["risk_score"]),
                status=ThreatStatus.ACTIVE,
                mitre_technique=f.mitre_attack,
                target=f.target,
                evidence=f.evidence if isinstance(f.evidence, dict) else {"raw": str(f.evidence)},
                created_at=now,
            )
            db_service.save_threat(threat_rec)
            saved_threats += 1

        try:
            db_service.resolve_stale_agent_threats(self.device_id, active_pairs)
        except Exception as exc:
            logger.debug("Notice resolving stale threats: %s", exc)

        # 3. Discovered Vulnerabilities are already persisted by vuln_scanner
        saved_vulns = len(posture["vulnerabilities"])

        # 4. Harmonize final device risk/health score with DeviceRiskScorer so FastAPI and Streamlit match identically
        try:
            from .scoring import device_scorer
            unified = device_scorer.evaluate_device(self.device_id)
            unified_health = int(unified.get("health_score", posture["health_score"]))
            unified_risk = int(unified.get("risk_score", posture["risk_score"]))
            device_record.risk_score = unified_risk
            device_record.status = DeviceStatus(unified.get("status", dev_status.value))
            device_record.metadata["health_score"] = unified_health
            device_record.metadata["risk_level"] = unified.get("risk_level", posture["risk_level"])
            db_service.save_device(device_record)
            posture["health_score"] = unified_health
            posture["risk_score"] = unified_risk
        except Exception as exc:
            logger.debug("Notice syncing unified risk score: %s", exc)

        db_status = db_service.get_status()
        sync_result = {
            "timestamp": now.isoformat(),
            "device_id": self.device_id,
            "hostname": hostname,
            "ip_address": ip_addr,
            "api_key_masked": f"{self.device_api_key[:10]}..." if len(self.device_api_key) > 10 else "***",
            "health_score": posture["health_score"],
            "risk_score": posture["risk_score"],
            "threats_count": saved_threats,
            "vulnerabilities_count": saved_vulns,
            "cloud_engine": db_status.get("engine", "SQLite Local"),
            "cloud_connected": db_status.get("connected", False),
        }

        self._last_sync_time = now
        self._last_sync_result = sync_result
        return sync_result

    def _worker_loop(self) -> None:
        """Background thread executing periodic telemetry sync."""
        logger.info(
            "SOAR Agent sync loop started (device_id: %s, interval: %ds).",
            self.device_id,
            self.sync_interval,
        )
        while not self._stop_event.is_set():
            try:
                res = self.run_once()
                target_str = "Supabase Cloud" if res.get("cloud_connected") else "Local SQLite"
                logger.info(
                    "[SYNC] Device '%s' synced to %s | Health: %d/100 | Threats: %d | Vulns: %d",
                    self.device_id,
                    target_str,
                    res["health_score"],
                    res["threats_count"],
                    res["vulnerabilities_count"],
                )
            except Exception as exc:
                logger.error("[SYNC ERROR] Failed telemetry push: %s", exc)

            # Wait for next sync or stop signal
            if self._stop_event.wait(timeout=self.sync_interval):
                break

    def start(self, background: bool = True) -> None:
        """Start collectors and launch background telemetry sync thread."""
        if self._is_running:
            return

        # Wire collector manager callbacks to agent
        collector_manager.initialize()
        collector_manager.register_callback(self._on_event_received)
        rule_engine.register_threat_listener(self._on_threat_detected)
        collector_manager.start_all()

        self._stop_event.clear()
        self._is_running = True

        if background:
            self._thread = threading.Thread(
                target=self._worker_loop,
                name=f"soar-agent-{self.device_id}",
                daemon=True,
            )
            self._thread.start()
        else:
            self._worker_loop()

    def stop(self) -> None:
        """Stop agent sync worker and background collectors cleanly."""
        if not self._is_running:
            return

        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=3.0)

        self._is_running = False
        collector_manager.stop_all()
        logger.info("SOAR Agent stopped cleanly.")

    def get_status(self) -> dict[str, Any]:
        """Return live agent operational status and last sync metrics."""
        db_info = db_service.get_status()
        return {
            "device_id": self.device_id,
            "device_api_key_masked": f"{self.device_api_key[:10]}..." if len(self.device_api_key) > 10 else "***",
            "is_running": self._is_running,
            "sync_interval": self.sync_interval,
            "last_sync_time": self._last_sync_time.isoformat() if self._last_sync_time else None,
            "last_sync_result": self._last_sync_result,
            "cloud_engine": db_info.get("engine"),
            "cloud_connected": db_info.get("connected"),
            "collectors": collector_manager.get_status().get("collectors", {}),
        }


# Global singleton agent instance
soar_agent = SOARAgent()
