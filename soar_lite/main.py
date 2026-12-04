"""FastAPI application for SOAR Lite with database, network containment, and live intelligence."""

import asyncio
import os
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query, Request, status
from fastapi.responses import FileResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from .agent import soar_agent
from .api import api_router, ws_manager
from .collectors import collector_manager
from .config import settings
from .database import db_service
from .detectors import rule_engine
from .models import (
    ActionRequest,
    ApprovalDecision,
    AuditEvent,
    ContainmentAction,
    DeviceThreatScanRequest,
    LiveThreatIntelRequest,
    PlaybookName,
    QueueThreatRequest,
)
from .service import ActionNotFoundError, InvalidTransitionError, Orchestrator
from .threat_collector import DeviceThreatFinding, device_collector
from .threat_intel import threat_intel

app = FastAPI(
    title="SOAR Lite: Safe Automated Containment Orchestrator",
    description=(
        "Production-ready SOAR platform with real-world network containment, "
        "Supabase persistent storage, human approval gates, live threat monitoring, and web dashboard."
    ),
    version="2.1.0",
)
app.state.orchestrator = Orchestrator()

# Include Live Monitoring & Webhook API Routes
app.include_router(api_router)

# Mount Dashboard Static Files
dashboard_dir = Path(__file__).resolve().parent / "dashboard"
if dashboard_dir.exists():
    app.mount("/dashboard", StaticFiles(directory=str(dashboard_dir), html=True), name="dashboard")


@app.get("/", include_in_schema=False)
def root_redirect():
    """Serve the SOC Live Dashboard at root."""
    index_file = dashboard_dir / "index.html"
    if index_file.exists():
        return FileResponse(str(index_file), headers={"Cache-Control": "no-cache"})
    return RedirectResponse(url="/docs")


@app.on_event("startup")
async def on_startup():
    """Initialize event loop and wire real-time WebSocket broadcast channels."""
    loop = asyncio.get_running_loop()
    ws_manager.set_event_loop(loop)

    # Wire telemetry events to live WebSocket stream
    collector_manager.register_callback(
        lambda evt: ws_manager.broadcast_threadsafe({"type": "new_event", "data": evt.model_dump(mode="json")})
    )

    # Wire detected threats to live WebSocket stream
    rule_engine.register_threat_listener(
        lambda thr: ws_manager.broadcast_threadsafe({"type": "new_threat", "data": thr.model_dump(mode="json")})
    )

    # Initialize collectors and local endpoint agent only when not running as a cloud viewer
    if not settings.CLOUD_VIEW_ONLY:
        collector_manager.initialize()
        if not os.getenv("PYTEST_CURRENT_TEST"):
            collector_manager.start_all()
            soar_agent.start(background=True)


@app.on_event("shutdown")
def on_shutdown():
    """Ensure clean shutdown of all background collector threads and observers."""
    if not settings.CLOUD_VIEW_ONLY:
        soar_agent.stop()
        collector_manager.stop_all()


@app.get("/health", tags=["system"])
def health() -> dict[str, Any]:
    """Readiness, database connectivity, and operational mode endpoint."""
    db_info = db_service.get_status()
    return {
        "status": "ok",
        "database": db_info.get("engine"),
        "database_connected": db_info.get("connected"),
        "cloud_view_only": settings.CLOUD_VIEW_ONLY,
        "network_containment": "cloud_queued" if settings.CLOUD_VIEW_ONLY else "active",
        "webhook_alerts": bool(settings.ALERT_WEBHOOK_URL),
    }


@app.get("/database/status", tags=["system"])
def database_status() -> dict[str, Any]:
    """Get active database connection status (Supabase / SQLite)."""
    return db_service.get_status()


@app.get("/playbooks", tags=["playbooks"])
def list_playbooks() -> list[dict[str, str]]:
    """List the three available response playbooks."""
    return [
        {
            "name": PlaybookName.HOST_ISOLATION.value,
            "description": "Network quarantine for a host/IP via OS firewall rules.",
        },
        {
            "name": PlaybookName.SESSION_REVOCATION.value,
            "description": "Revocation of active user sessions via Supabase Auth Admin API.",
        },
        {
            "name": PlaybookName.DOMAIN_BLOCK.value,
            "description": "Firewall deny rule and DNS sinkhole for a malicious domain/URL.",
        },
    ]


@app.post("/actions", response_model=ContainmentAction, status_code=status.HTTP_201_CREATED, tags=["actions"])
def create_action(payload: ActionRequest, request: Request) -> ContainmentAction:
    """Dry-run a playbook, calculate impact, and queue for explicit human approval."""
    return request.app.state.orchestrator.create_action(payload)


@app.get("/actions", response_model=list[ContainmentAction], tags=["actions"])
def list_actions(request: Request, pending_only: bool = False) -> list[ContainmentAction]:
    """List all actions or only those awaiting human approval."""
    return request.app.state.orchestrator.list_actions(pending_only=pending_only)


@app.get("/actions/{action_id}", response_model=ContainmentAction, tags=["actions"])
def get_action(action_id: str, request: Request) -> ContainmentAction:
    """Retrieve an action and its decision state."""
    try:
        return request.app.state.orchestrator.get_action(action_id)
    except ActionNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Action not found.") from exc


@app.post("/actions/{action_id}/decision", response_model=ContainmentAction, tags=["approval"])
def decide_action(action_id: str, decision: ApprovalDecision, request: Request) -> ContainmentAction:
    """Approve (execute real containment) or reject a pending action as a named human."""
    orchestrator = request.app.state.orchestrator
    try:
        return orchestrator.decide(action_id, decision)
    except ActionNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Action not found.") from exc
    except InvalidTransitionError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.post("/actions/{action_id}/rollback", response_model=ContainmentAction, tags=["rollback"])
def rollback_action(
    action_id: str,
    request: Request,
    requested_by: str = Query(min_length=1, max_length=100),
) -> ContainmentAction:
    """Rollback an executed action (reverses network firewall/hosts/auth changes in real mode)."""
    orchestrator = request.app.state.orchestrator
    try:
        return orchestrator.simulate_rollback(action_id, requested_by)
    except ActionNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Action not found.") from exc
    except InvalidTransitionError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.get("/audit", response_model=list[AuditEvent], tags=["audit"])
def list_audit_events(
    request: Request,
    action_id: str | None = None,
) -> list[AuditEvent]:
    """Return structured persistent audit events, optionally filtered by action ID."""
    return request.app.state.orchestrator.audit.list_events(action_id=action_id)


@app.post("/threat-intel/lookup", tags=["intelligence"])
def live_threat_intel_lookup(payload: LiveThreatIntelRequest) -> dict[str, Any]:
    """Perform live DNS, SSL cert inspection, HTTP probe, RDAP domain registration, and IP Geolocation."""
    return threat_intel.investigate(payload.target)


@app.post("/threats/device-scan", tags=["device-security"])
def run_device_scan(payload: DeviceThreatScanRequest) -> dict[str, Any]:
    """Analyze real threats, vulnerabilities, firewall posture, and antiviruses on the endpoint."""
    scan_result = device_collector.run_scan()
    return {
        "timestamp": scan_result.timestamp,
        "os_info": scan_result.os_info,
        "security_score": scan_result.security_score,
        "risk_level": scan_result.risk_level,
        "antivirus_status": scan_result.antivirus_status,
        "firewall_status": scan_result.firewall_status,
        "network_exposure": scan_result.network_exposure,
        "findings": [
            {
                "id": f.id,
                "title": f.title,
                "category": f.category,
                "severity": f.severity,
                "target": f.target,
                "description": f.description,
                "evidence": f.evidence,
                "mitre_attack": f.mitre_attack,
                "recommended_playbook": f.recommended_playbook.value,
                "rationale": f.rationale,
                "queued_action_id": f.queued_action_id,
            }
            for f in scan_result.findings
        ],
    }


@app.post("/threats/queue", response_model=ContainmentAction, status_code=status.HTTP_201_CREATED, tags=["device-security"])
def queue_threat_to_approval(payload: QueueThreatRequest, request: Request) -> ContainmentAction:
    """Bridge a detected device threat directly to the human Approval Queue."""
    orchestrator = request.app.state.orchestrator
    finding = DeviceThreatFinding(
        id=payload.id,
        title=payload.title,
        category=payload.category,
        severity=payload.severity,
        target=payload.target,
        description=payload.description,
        evidence=payload.evidence,
        mitre_attack=payload.mitre_attack,
        recommended_playbook=payload.recommended_playbook,
        rationale=payload.rationale,
    )
    return device_collector.queue_threat_to_soar(finding, orchestrator, requested_by=payload.requested_by)
