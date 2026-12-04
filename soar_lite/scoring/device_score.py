"""Composite device posture and risk scoring engine."""

import logging
from typing import Any

from ..database import db_service
from ..models import DeviceStatus, ThreatSeverity

logger = logging.getLogger(__name__)


class DeviceRiskScorer:
    """Calculates comprehensive endpoint risk scores (0–100) and health ratings."""

    @classmethod
    def evaluate_device(cls, device_id: str, persist: bool = True) -> dict[str, Any]:
        """Compute composite risk score combining active threats and open vulnerabilities."""
        threats = db_service.list_threats(device_id=device_id, status="active")
        vulns = db_service.list_vulnerabilities(device_id=device_id, status="open")

        threat_risk = 0
        has_critical_threat = False

        # 1. Active Threats Component
        threats_breakdown = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for t in threats:
            if t.severity == ThreatSeverity.CRITICAL:
                threat_risk += 35
                threats_breakdown["critical"] += 1
                has_critical_threat = True
            elif t.severity == ThreatSeverity.HIGH:
                threat_risk += 20
                threats_breakdown["high"] += 1
            elif t.severity == ThreatSeverity.MEDIUM:
                threat_risk += 10
                threats_breakdown["medium"] += 1
            else:
                threat_risk += 5
                threats_breakdown["low"] += 1

        # 2. Open Vulnerabilities Component (capped at 35 points so minor app CVEs don't mask clean runtime defense)
        raw_vuln_risk = 0
        vulns_breakdown = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for v in vulns:
            if v.cvss_score >= 9.0 or v.severity == ThreatSeverity.CRITICAL:
                raw_vuln_risk += 20
                vulns_breakdown["critical"] += 1
            elif v.cvss_score >= 7.0 or v.severity == ThreatSeverity.HIGH:
                raw_vuln_risk += 12
                vulns_breakdown["high"] += 1
            elif v.cvss_score >= 4.0 or v.severity == ThreatSeverity.MEDIUM:
                raw_vuln_risk += 6
                vulns_breakdown["medium"] += 1
            else:
                raw_vuln_risk += 2
                vulns_breakdown["low"] += 1

        risk_score = threat_risk + min(35, raw_vuln_risk)

        # Bounds checking [0, 100]
        final_risk = min(100, max(0, risk_score))
        health_score = 100 - final_risk

        if final_risk >= 70 or has_critical_threat:
            risk_level = "Critical"
        elif final_risk >= 50:
            risk_level = "High"
        elif final_risk >= 25:
            risk_level = "Medium"
        else:
            risk_level = "Low"

        # Determine target device status
        current_dev = db_service.get_device(device_id)
        if current_dev and current_dev.status == DeviceStatus.ISOLATED:
            new_status = DeviceStatus.ISOLATED
        elif has_critical_threat or final_risk >= 70:
            new_status = DeviceStatus.COMPROMISED
        else:
            new_status = DeviceStatus.ONLINE

        if persist:
            try:
                db_service.update_device_risk(device_id, risk_score=final_risk, status=new_status)
            except Exception as exc:
                logger.debug("Failed updating device risk in DB: %s", exc)

        return {
            "device_id": device_id,
            "risk_score": final_risk,
            "health_score": health_score,
            "risk_level": risk_level,
            "status": new_status.value,
            "threats_count": len(threats),
            "threats_breakdown": threats_breakdown,
            "vulns_count": len(vulns),
            "vulns_breakdown": vulns_breakdown,
        }


device_scorer = DeviceRiskScorer()
