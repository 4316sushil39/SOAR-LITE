"""SOAR Lite: Safe Automated Containment Orchestrator.

A production-ready security orchestration, automation, and response platform
with real endpoint telemetry, live intelligence, safety gates, and cloud sync.
"""

from .agent import SOARAgent, soar_agent
from .config import settings
from .database import db_service

__all__ = [
    "SOARAgent",
    "soar_agent",
    "settings",
    "db_service",
]
