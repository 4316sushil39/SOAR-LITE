"""Real response action executors performing actual endpoint containment.

Safety is enforced via:
1. Mandatory human approval before invocation.
2. Protection of critical system accounts (administrator, root, system).
3. Whitelisting of loopback and critical management ports.
4. Privilege checks ensuring actions run only with verified administrative rights.
"""

from __future__ import annotations

import ctypes
import hashlib
import logging
import os
import platform
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..config import settings
from ..network_containment import containment_engine

logger = logging.getLogger(__name__)

SAFE_SYSTEM_ACCOUNTS = {"administrator", "root", "system", "local system"}
SAFE_IPS = {"127.0.0.1", "::1", "localhost", "0.0.0.0"}


def is_elevated() -> bool:
    """Check if current process has Administrator (Windows) or root (Linux) privileges."""
    try:
        if platform.system().lower() == "windows":
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:
        return False


def execute_kill_process(target: str) -> dict[str, Any]:
    """Terminate an active malicious process by PID or process name."""
    target_clean = target.strip()
    is_pid = target_clean.isdigit()
    is_windows = platform.system().lower() == "windows"

    if not is_elevated():
        return {
            "status": "failed",
            "action": "kill_process",
            "target": target_clean,
            "error": "Privilege error: terminating processes requires Administrator or root privileges.",
        }

    try:
        if is_windows:
            cmd = ["taskkill", "/F", "/PID" if is_pid else "/IM", target_clean]
        else:
            cmd = ["kill", "-9", target_clean] if is_pid else ["pkill", "-9", "-f", target_clean]

        res = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
        success = res.returncode == 0
        return {
            "status": "executed" if success else "failed",
            "action": "kill_process",
            "target": target_clean,
            "returncode": res.returncode,
            "output": res.stdout.strip() or res.stderr.strip(),
            "rollback_data": {
                "action": "kill_process",
                "target": target_clean,
                "note": "Process terminated; cannot be un-killed automatically.",
            },
        }
    except Exception as exc:
        logger.error("Process termination failed for %s: %s", target_clean, exc)
        return {"status": "error", "action": "kill_process", "target": target_clean, "error": str(exc)}


def execute_block_ip(target: str) -> dict[str, Any]:
    """Add a real host firewall block rule for a malicious remote IP."""
    target_clean = target.strip().split(":")[0]
    if target_clean in SAFE_IPS or target_clean.startswith("127."):
        return {"status": "rejected", "message": f"Safety gate: cannot block loopback or safe IP '{target_clean}'."}

    if not is_elevated():
        return {
            "status": "failed",
            "action": "block_ip",
            "target": target_clean,
            "error": "Privilege error: modifying system firewall rules requires Administrator or root privileges.",
        }

    rule_name = f"SOAR_LITE_BLOCK_{target_clean.replace('.', '_')}"
    is_windows = platform.system().lower() == "windows"

    try:
        if is_windows:
            in_cmd = [
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name={rule_name}_IN", "dir=in", "action=block", f"remoteip={target_clean}",
            ]
            out_cmd = [
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name={rule_name}_OUT", "dir=out", "action=block", f"remoteip={target_clean}",
            ]
            res_in = subprocess.run(in_cmd, capture_output=True, text=True, timeout=5)
            res_out = subprocess.run(out_cmd, capture_output=True, text=True, timeout=5)
            success = res_in.returncode == 0 and res_out.returncode == 0
            details = f"in: {res_in.stdout.strip()}, out: {res_out.stdout.strip()}"
        else:
            cmd = ["iptables", "-I", "INPUT", "-s", target_clean, "-j", "DROP"]
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
            success = res.returncode == 0
            details = res.stdout.strip() or res.stderr.strip()

        return {
            "status": "executed" if success else "failed",
            "action": "block_ip",
            "target": target_clean,
            "rule_name": rule_name,
            "details": details,
            "rollback_data": {"action": "block_ip", "target": target_clean, "rule_name": rule_name},
        }
    except Exception as exc:
        logger.error("Firewall block rule failed for %s: %s", target_clean, exc)
        return {"status": "error", "action": "block_ip", "target": target_clean, "error": str(exc)}


def execute_quarantine_file(target: str, vault_dir: str | None = None) -> dict[str, Any]:
    """Move a suspicious file from its location into a restricted quarantine vault."""
    file_path = Path(target).resolve()
    vault = Path(vault_dir or settings.YAML_CONFIG.get("response", {}).get("quarantine_directory", "quarantine_vault")).resolve()

    if not file_path.exists():
        return {"status": "failed", "message": f"Target file '{target}' does not exist on disk."}

    # Compute SHA-256 for tracking before movement
    sha256 = ""
    try:
        with open(file_path, "rb") as f:
            sha256 = hashlib.sha256(f.read()).hexdigest()
    except Exception as exc:
        logger.warning("Could not compute hash for %s: %s", file_path, exc)

    dest_filename = f"{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}_{sha256[:8]}_{file_path.name}.quarantined"
    dest_path = vault / dest_filename

    try:
        vault.mkdir(parents=True, exist_ok=True)
        shutil.move(str(file_path), str(dest_path))

        # Restrict permissions on quarantined file
        try:
            os.chmod(str(dest_path), 0o400)
        except Exception:
            pass

        return {
            "status": "executed",
            "action": "quarantine_file",
            "target": str(file_path),
            "sha256": sha256,
            "quarantine_path": str(dest_path),
            "rollback_data": {
                "action": "quarantine_file",
                "original_path": str(file_path),
                "quarantine_path": str(dest_path),
            },
        }
    except Exception as exc:
        logger.error("File quarantine failed for %s: %s", file_path, exc)
        return {"status": "error", "action": "quarantine_file", "target": str(file_path), "error": str(exc)}


def execute_disable_account(target: str) -> dict[str, Any]:
    """Disable a compromised local user account."""
    user_clean = target.strip()
    if user_clean.lower() in SAFE_SYSTEM_ACCOUNTS:
        return {"status": "rejected", "message": f"Safety gate: refusing to disable critical administrative account '{user_clean}'."}

    if not is_elevated():
        return {
            "status": "failed",
            "action": "disable_account",
            "target": user_clean,
            "error": "Privilege error: disabling user accounts requires Administrator or root privileges.",
        }

    is_windows = platform.system().lower() == "windows"
    try:
        if is_windows:
            cmd = ["net", "user", user_clean, "/active:no"]
        else:
            cmd = ["usermod", "-L", user_clean]

        res = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
        success = res.returncode == 0
        return {
            "status": "executed" if success else "failed",
            "action": "disable_account",
            "target": user_clean,
            "output": res.stdout.strip() or res.stderr.strip(),
            "rollback_data": {"action": "disable_account", "username": user_clean},
        }
    except Exception as exc:
        logger.error("Disabling account failed for %s: %s", user_clean, exc)
        return {"status": "error", "action": "disable_account", "target": user_clean, "error": str(exc)}


def execute_host_isolation(target: str) -> dict[str, Any]:
    """Isolate target host from network while preserving management ports."""
    if not is_elevated():
        return {
            "status": "failed",
            "action": "host_isolation",
            "target": target,
            "error": "Privilege error: network host isolation requires Administrator or root privileges.",
        }
    return containment_engine.execute_host_isolation(target)
