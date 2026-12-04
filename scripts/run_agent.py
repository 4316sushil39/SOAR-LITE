#!/usr/bin/env python3
"""SOAR-LITE Local Endpoint Agent Launcher.

Runs background data collectors on the local machine and pushes live endpoint
security telemetry, health scores, active threats, and open vulnerabilities
to Supabase PostgreSQL using a per-device API key.
"""

from __future__ import annotations

import argparse
import logging
import os
import sys
import time
from pathlib import Path

# Add project root to sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from soar_lite.agent import SOARAgent
from soar_lite.config import settings

# Terminal styling
CYAN = "\033[96m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
RED = "\033[91m"
BOLD = "\033[1m"
RESET = "\033[0m"


def print_agent_banner(device_id: str, api_key: str, interval: int, cloud_status: dict) -> None:
    masked_key = f"{api_key[:10]}..." if len(api_key) > 10 else "***"
    connected = cloud_status.get("connected", False)
    engine = cloud_status.get("engine", "Local SQLite")
    status_str = f"{GREEN}CONNECTED (Cloud Persistent){RESET}" if connected else f"{YELLOW}OFFLINE FALLBACK ({engine}){RESET}"

    print(f"""
{CYAN}{BOLD}======================================================================
      SOAR-LITE: Local Endpoint Cloud Telemetry Agent
======================================================================{RESET}
  {GREEN}●{RESET} {BOLD}Device Identifier:{RESET}    {device_id}
  {GREEN}●{RESET} {BOLD}Device API Key:{RESET}       {masked_key}
  {GREEN}●{RESET} {BOLD}Cloud Database:{RESET}       {status_str}
  {GREEN}●{RESET} {BOLD}Telemetry Interval:{RESET}   Every {interval} seconds
  {GREEN}●{RESET} {BOLD}Active Collectors:{RESET}    Defender/ClamAV, Firewall, System, FIM, CVEs
----------------------------------------------------------------------
  {YELLOW}Press Ctrl+C to stop the agent safely.{RESET}
======================================================================
""")


def main() -> None:
    parser = argparse.ArgumentParser(description="SOAR-LITE Local Security Agent")
    parser.add_argument("--interval", type=int, default=None, help="Sync interval in seconds (default: from config/15)")
    parser.add_argument("--device-id", type=str, default=None, help="Custom device ID (default: hostname)")
    parser.add_argument("--api-key", type=str, default=None, help="Device API key (default: from config/auto)")
    parser.add_argument("--once", action="store_true", help="Execute a single sync pass and exit")
    parser.add_argument("--verbose", action="store_true", help="Enable verbose debug logging")
    args = parser.parse_args()

    log_level = logging.DEBUG if args.verbose else logging.INFO
    logging.basicConfig(
        level=log_level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )

    agent = SOARAgent(
        device_id=args.device_id,
        device_api_key=args.api_key,
        sync_interval=args.interval,
    )

    from soar_lite.database import db_service
    cloud_status = db_service.get_status()

    print_agent_banner(
        device_id=agent.device_id,
        api_key=agent.device_api_key,
        interval=agent.sync_interval,
        cloud_status=cloud_status,
    )

    if args.once:
        print(f"{CYAN}[*] Executing one-time telemetry sync...{RESET}")
        result = agent.run_once()
        print(f"{GREEN}[✓] Telemetry push complete:{RESET}")
        print(f"    - Device:          {result['device_id']} ({result['ip_address']})")
        print(f"    - Health Score:    {result['health_score']}/100 (Risk: {result['risk_score']})")
        print(f"    - Active Threats:  {result['threats_count']}")
        print(f"    - Vulnerabilities: {result['vulnerabilities_count']}")
        print(f"    - Destination:     {result['cloud_engine']}")
        return

    try:
        agent.start(background=False)
    except KeyboardInterrupt:
        print(f"\n{YELLOW}[*] Shutting down SOAR Agent safely...{RESET}")
        agent.stop()
        sys.exit(0)


if __name__ == "__main__":
    main()
