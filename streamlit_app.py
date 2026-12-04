"""Minimal Read-Only SOC Dashboard for Streamlit Cloud and Remote Fleets.

Connects to Supabase to display real live endpoint telemetry, health scores,
active threats, open vulnerabilities, and containment audit history gathered
by local SOAR-LITE endpoint agents using per-device API keys.
"""

from __future__ import annotations

import json
import os
from datetime import datetime
from typing import Any

import streamlit as st

# Configure page settings
st.set_page_config(
    page_title="SOAR-LITE | Security Orchestration Automated Response",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Custom SOC Dark Theme CSS
st.markdown(
    """
    <style>
    .stApp { background-color: #0b1020; color: #e2e8f0; }
    [data-testid="stHeader"] { background-color: rgba(11, 16, 32, 0.85); }
    [data-testid="stSidebar"] { background-color: #080c18; border-right: 1px solid #1e293b; }
    .metric-card {
        background: #111827;
        border: 1px solid #1f2937;
        border-radius: 8px;
        padding: 16px;
        text-align: center;
    }
    .status-badge {
        display: inline-block;
        padding: 3px 8px;
        border-radius: 4px;
        font-size: 12px;
        font-weight: 600;
    }
    .badge-critical { background: #7f1d1d; color: #fca5a5; }
    .badge-high { background: #7c2d12; color: #fdba74; }
    .badge-medium { background: #713f12; color: #fde047; }
    .badge-low { background: #14532d; color: #86efac; }
    .badge-key { background: #1e1b4b; color: #c7d2fe; border: 1px solid #4338ca; }
    .badge-sec { background: #1e293b; color: #cbd5e1; }
    </style>
    """,
    unsafe_allow_html=True,
)


@st.cache_resource
def get_supabase_connection() -> tuple[Any, str]:
    """Initialize Supabase client and check fleet table status ('connected', 'schema_missing', 'unreachable', 'unconfigured')."""
    if os.getenv("PYTEST_CURRENT_TEST"):
        return None, "unconfigured"

    try:
        from dotenv import load_dotenv
        load_dotenv()
    except Exception:
        pass

    url = None
    key = None
    try:
        url = st.secrets.get("SUPABASE_URL") or st.secrets.get("supabase", {}).get("url")
        key = st.secrets.get("SUPABASE_KEY") or st.secrets.get("supabase", {}).get("key")
    except Exception:
        pass

    if not url:
        url = os.getenv("SUPABASE_URL")
    if not key:
        key = os.getenv("SUPABASE_KEY")

    if url and key and "supabase.co" in url and key != "your-supabase-anon-or-service-key":
        try:
            from supabase import create_client
            client = create_client(url, key)
            try:
                client.table("soar_devices").select("device_id").limit(1).execute()
                return client, "connected"
            except Exception as exc:
                err_str = str(exc).lower()
                if "pgrst205" in err_str or "404" in err_str or "could not find" in err_str:
                    return client, "schema_missing"
                return client, "unreachable"
        except Exception as exc:
            st.warning(f"Notice connecting to Supabase: {exc}")
    return None, "unconfigured"


def fetch_table_data(table_name: str, limit: int = 200) -> list[dict[str, Any]]:
    """Fetch rows from Supabase (when fleet tables exist) or fallback to local SQLite db_service."""
    supabase, cloud_state = get_supabase_connection()
    if supabase and cloud_state == "connected":
        try:
            resp = supabase.table(table_name).select("*").order("created_at", desc=True).limit(limit).execute()
            if resp.data is not None:
                return resp.data
        except Exception:
            try:
                resp = supabase.table(table_name).select("*").limit(limit).execute()
                if resp.data is not None:
                    return resp.data
            except Exception:
                pass

    # Fallback to local SQLite db_service if available
    try:
        from soar_lite.database import db_service
        if table_name == "soar_devices":
            return [d.model_dump(mode="json") for d in db_service.list_devices()]
        elif table_name == "soar_threats":
            return [t.model_dump(mode="json") for t in db_service.list_threats(status=None, limit=limit)]
        elif table_name == "soar_vulnerabilities":
            return [v.model_dump(mode="json") for v in db_service.list_vulnerabilities(status=None, limit=limit)]
        elif table_name == "soar_playbook_runs":
            return [p.model_dump(mode="json") for p in db_service.list_playbook_runs(limit=limit)]
    except Exception:
        pass

    return []


def parse_device_meta(dev: dict[str, Any]) -> dict[str, Any]:
    """Extract dict metadata safely whether stored as dict or JSON string."""
    meta = dev.get("metadata") or {}
    if isinstance(meta, str):
        try:
            meta = json.loads(meta)
        except Exception:
            meta = {}
    return meta if isinstance(meta, dict) else {}


def compute_health_score(dev: dict[str, Any]) -> int:
    """Compute 0-100 device health score from dev direct fields or metadata."""
    if dev.get("health_score") is not None:
        try:
            return int(dev["health_score"])
        except Exception:
            pass
    meta = parse_device_meta(dev)
    if meta.get("health_score") is not None:
        try:
            return int(meta["health_score"])
        except Exception:
            pass
    risk = dev.get("risk_score", 0)
    try:
        return max(0, min(100, 100 - int(risk)))
    except Exception:
        return 100


# --- Fetch data ---
devices = fetch_table_data("soar_devices")
threats = fetch_table_data("soar_threats")
vulns = fetch_table_data("soar_vulnerabilities")
playbook_runs = fetch_table_data("soar_playbook_runs")


# --- Sidebar ---
st.sidebar.title("🛡️ SOAR-LITE")
st.sidebar.caption("Safe Automated Containment Orchestrator")
st.sidebar.markdown("---")

supabase_client, supabase_cloud_state = get_supabase_connection()
if supabase_cloud_state == "connected":
    st.sidebar.success("🟢 Supabase Cloud: Connected")
elif supabase_cloud_state == "schema_missing":
    st.sidebar.warning("🟡 Supabase: Run Section 8 Schema")
    st.sidebar.caption("Connected to Supabase, but `soar_devices` table is missing. Execute Section 8 of `supabase_schema.sql` in Supabase SQL Editor. Showing SQLite cache.")
elif supabase_cloud_state == "unreachable":
    st.sidebar.info("🟡 Source: Local SQLite Cache")
    st.sidebar.caption("Supabase host currently unreachable from this network; displaying local SQLite telemetry.")
else:
    st.sidebar.info("🟡 Source: Local SQLite Cache")
    st.sidebar.caption("To link Cloud Supabase, set `SUPABASE_URL` and `SUPABASE_KEY` in Streamlit App Secrets.")

if st.sidebar.button("🔄 Refresh Telemetry", use_container_width=True):
    st.rerun()

st.sidebar.markdown("---")

# Device filter
device_options = ["All Monitored Endpoints"] + [d.get("device_id", "Unknown") for d in devices]
selected_device = st.sidebar.selectbox("Filter by Endpoint", device_options)

st.sidebar.markdown("---")
st.sidebar.subheader("Cloud Connection")
st.sidebar.markdown(
    """
    **Local Agent Telemetry Sync**
    - Local endpoints push live telemetry to Supabase using a **per-device API key**.
    - Streamlit Cloud reads this data in real time with zero simulation.
    - Run the agent locally:
      `python scripts/run_agent.py`
    """
)

# Filter lists by selected device
filtered_threats = threats
filtered_vulns = vulns
if selected_device != "All Monitored Endpoints":
    filtered_threats = [t for t in threats if t.get("device_id") == selected_device]
    filtered_vulns = [v for v in vulns if v.get("device_id") == selected_device]

# --- Header ---
st.title("🛡️ Security Orchestration Automated Response")
st.caption("Live, real-time read-only endpoint telemetry synchronized from monitored host devices.")

# Metrics Summary Bar
active_threats = [t for t in filtered_threats if t.get("status") == "active"]
open_vulns = [v for v in filtered_vulns if v.get("status") == "open"]
avg_health = 100
if devices:
    scores = [compute_health_score(d) for d in devices]
    if scores:
        avg_health = int(sum(scores) / len(scores))

col1, col2, col3, col4 = st.columns(4)
with col1:
    st.metric("Fleet Health Score", f"{avg_health}/100")
with col2:
    st.metric("Monitored Devices", len(devices))
with col3:
    st.metric("Active Threats", len(active_threats))
with col4:
    st.metric("Open Vulnerabilities", len(open_vulns))

st.markdown("---")

# Main Content Tabs
tab_fleet, tab_threats, tab_vulns, tab_audit = st.tabs([
    "🖥️ Fleet & Devices",
    "🚨 Live Threats",
    "🛡️ Vulnerabilities & CVEs",
    "📜 Containment Audit History",
])

with tab_fleet:
    st.subheader("Monitored Host Devices")
    if devices:
        for dev in devices:
            d_id = dev.get("device_id", "Unknown")
            h_score = compute_health_score(dev)
            status = dev.get("status", "online")
            ip = dev.get("ip_address", "N/A")
            mac = dev.get("mac_address", "N/A")
            os_name = dev.get("os_type", "N/A")
            os_ver = dev.get("os_version", "")
            last_seen = dev.get("last_seen", "N/A")
            meta = parse_device_meta(dev)

            api_key = meta.get("api_key") or "Enrolled"
            masked_key = f"{api_key[:8]}...{api_key[-4:]}" if len(api_key) > 12 else api_key

            av_meta = meta.get("antivirus") if isinstance(meta.get("antivirus"), dict) else {}
            fw_meta = meta.get("firewall") if isinstance(meta.get("firewall"), dict) else {}
            av_engine = av_meta.get("engine") or "Pending Sync"
            av_rt = av_meta.get("real_time_protection")
            av_state = "Active" if av_rt is True else ("Disabled" if av_rt is False else "Pending")
            fw_profiles = fw_meta.get("active_profiles") or []
            fw_state = ", ".join(fw_profiles) if fw_profiles else (fw_meta.get("status") or "Unknown")
            open_ports_cnt = meta.get("listening_ports_count", "N/A")
            high_risk = meta.get("high_risk_ports", [])

            badge_class = "badge-low" if h_score >= 80 else "badge-medium" if h_score >= 60 else "badge-critical"

            with st.container():
                st.markdown(
                    f"""
                    <div style="background:#111827; border:1px solid #1f2937; border-radius:8px; padding:18px; margin-bottom:14px;">
                        <div style="display:flex; justify-content:space-between; align-items:center;">
                            <div>
                                <h3 style="margin:0; color:#38bdf8;">💻 {d_id}</h3>
                                <p style="margin:4px 0 0 0; color:#64748b; font-size:12px;">{os_ver}</p>
                            </div>
                            <div style="text-align:right;">
                                <span class="status-badge {badge_class}" style="font-size:14px; padding:4px 12px;">Health: {h_score}/100</span>
                                <div style="margin-top:6px;">
                                    <span class="status-badge badge-key">🔑 Key: {masked_key}</span>
                                </div>
                            </div>
                        </div>
                        <div style="margin-top:12px; display:flex; flex-wrap:wrap; gap:8px;">
                            <span class="status-badge badge-sec">🌐 IP: {ip}</span>
                            <span class="status-badge badge-sec">🔗 MAC: {mac}</span>
                            <span class="status-badge badge-sec">🛡️ AV: {av_engine} ({av_state})</span>
                            <span class="status-badge badge-sec">🔥 Firewall: {fw_state}</span>
                            <span class="status-badge badge-sec">🔌 Ports: {open_ports_cnt}</span>
                            <span class="status-badge badge-sec">⏱️ Last Seen: {last_seen}</span>
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
    else:
        st.info("No devices registered in fleet telemetry. Run `python scripts/run_agent.py` on your machine to sync live device data.")

with tab_threats:
    st.subheader(f"Active Security Threats ({len(active_threats)})")
    if active_threats:
        for t in active_threats:
            sev = (t.get("severity") or "medium").lower()
            badge_class = f"badge-{sev}" if sev in ("critical", "high", "medium", "low") else "badge-medium"
            title = t.get("title", "Unknown Threat")
            category = t.get("category", "General")
            target = t.get("target", "N/A")
            status = t.get("status", "active")
            det_at = t.get("created_at") or t.get("detected_at", "N/A")
            dev_target = t.get("device_id", "Unknown Device")
            mitre = t.get("mitre_technique", "")

            with st.container():
                st.markdown(
                    f"""
                    <div style="background:#111827; border:1px solid #1f2937; border-radius:8px; padding:16px; margin-bottom:12px;">
                        <div style="display:flex; justify-content:space-between; align-items:center;">
                            <h4 style="margin:0; color:#f87171;">⚠️ {title}</h4>
                            <span class="status-badge {badge_class}">{sev.upper()}</span>
                        </div>
                        <p style="margin:6px 0; color:#cbd5e1; font-size:14px;"><strong>Target:</strong> <code>{target}</code> | <strong>MITRE:</strong> {mitre}</p>
                        <p style="margin:0; color:#94a3b8; font-size:12px;">
                            <strong>Endpoint:</strong> {dev_target} &nbsp;|&nbsp;
                            <strong>Category:</strong> {category} &nbsp;|&nbsp;
                            <strong>Status:</strong> {status.upper()} &nbsp;|&nbsp;
                            <strong>Detected:</strong> {det_at}
                        </p>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
    else:
        st.success("No active security threats discovered on monitored endpoints.")

with tab_vulns:
    st.subheader(f"Open Vulnerabilities & CVEs ({len(open_vulns)})")
    if open_vulns:
        for v in open_vulns:
            cve = v.get("cve_id", "N/A")
            title = v.get("title", cve)
            sw = v.get("software_name", "Software")
            ver = v.get("installed_version", "N/A")
            fixed = v.get("fixed_version", "N/A")
            cvss = v.get("cvss_score", 0.0)
            sev = (v.get("severity") or "medium").lower()
            badge_class = f"badge-{sev}" if sev in ("critical", "high", "medium", "low") else "badge-medium"
            desc = v.get("description", "")
            dev_target = v.get("device_id", "Unknown Device")

            with st.container():
                st.markdown(
                    f"""
                    <div style="background:#111827; border:1px solid #1f2937; border-radius:8px; padding:16px; margin-bottom:12px;">
                        <div style="display:flex; justify-content:space-between; align-items:center;">
                            <h4 style="margin:0; color:#fbbf24;">🛡️ {cve}: {title}</h4>
                            <span class="status-badge {badge_class}">CVSS {cvss} ({sev.upper()})</span>
                        </div>
                        <p style="margin:6px 0; color:#cbd5e1; font-size:14px;">{desc}</p>
                        <p style="margin:0; color:#94a3b8; font-size:12px;">
                            <strong>Endpoint:</strong> {dev_target} &nbsp;|&nbsp;
                            <strong>Software:</strong> {sw} &nbsp;|&nbsp;
                            <strong>Installed:</strong> {ver} &nbsp;|&nbsp;
                            <strong>Fixed Version:</strong> {fixed}
                        </p>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
    else:
        st.success("No unpatched software vulnerabilities detected.")

with tab_audit:
    st.subheader("Containment Playbook Audit Log")
    if playbook_runs:
        for p in playbook_runs:
            pb_name = p.get("playbook_name", "unknown")
            target = p.get("target", "N/A")
            status = p.get("status", "pending")
            exec_by = p.get("executed_by", "system")
            created_at = p.get("created_at", "N/A")
            run_id = p.get("run_id", "N/A")

            status_color = "#34d399" if status in ("executed", "executed_real") else "#f59e0b"

            with st.container():
                st.markdown(
                    f"""
                    <div style="background:#111827; border:1px solid #1f2937; border-radius:8px; padding:14px; margin-bottom:10px;">
                        <div style="display:flex; justify-content:space-between; align-items:center;">
                            <h5 style="margin:0; color:#38bdf8;">Playbook: <code>{pb_name}</code></h5>
                            <span style="color:{status_color}; font-weight:600; font-size:12px;">{status.upper()}</span>
                        </div>
                        <p style="margin:4px 0 0 0; color:#94a3b8; font-size:12px;">
                            <strong>Run ID:</strong> {run_id} &nbsp;|&nbsp;
                            <strong>Target:</strong> <code>{target}</code> &nbsp;|&nbsp;
                            <strong>Authorized By:</strong> {exec_by} &nbsp;|&nbsp;
                            <strong>Time:</strong> {created_at}
                        </p>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
    else:
        st.info("No containment actions have been executed or queued yet.")
