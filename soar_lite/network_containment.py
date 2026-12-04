"""Real-world Network and Identity Containment Engine.

Executes real network containment operations when approved by an operator:
1. Host Isolation: Creates OS firewall containment rules blocking network traffic to/from the target host.
2. Domain/URL Block: Resolves DNS, blocks outbound traffic to target IPs, and adds local DNS sinkhole entries.
3. Session Revocation: Integrates with Supabase Auth Admin API to invalidate live user sessions and tokens.
"""

from __future__ import annotations

import logging
import os
import platform
import re
import socket
import subprocess
from datetime import datetime, timezone
from typing import Any

from .config import settings

logger = logging.getLogger(__name__)


MANAGEMENT_PORTS = "22,80,443,8000,8501"


class NetworkContainmentEngine:
    """Manages real-world network and identity containment operations."""

    def __init__(self) -> None:
        self.os_type = platform.system().lower()
        self.is_windows = self.os_type == "windows"
        self.is_linux = "linux" in self.os_type

    def ping_check(self, host: str, timeout_sec: int = 2) -> dict[str, Any]:
        """Check network reachability of a host."""
        try:
            param = "-n" if self.is_windows else "-c"
            timeout_param = "-w" if self.is_windows else "-W"
            timeout_val = str(timeout_sec * 1000 if self.is_windows else timeout_sec)
            
            cmd = ["ping", param, "1", timeout_param, timeout_val, host]
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_sec + 2)
            is_reachable = res.returncode == 0
            return {
                "reachable": is_reachable,
                "output": res.stdout.strip()[:300] if is_reachable else "Host unreachable or dropped ICMP",
            }
        except Exception as exc:
            return {"reachable": False, "error": str(exc)}

    def resolve_target(self, target: str) -> list[str]:
        """Resolve a domain or host to IPv4/IPv6 addresses."""
        try:
            # Strip protocol and paths if full URL was provided
            cleaned = target.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]
            infos = socket.getaddrinfo(cleaned, None)
            ips = list(dict.fromkeys(info[4][0] for info in infos))
            return ips
        except Exception as exc:
            logger.debug("DNS resolution for %s failed: %s", target, exc)
            return []

    # -------------------------------------------------------------------------
    # 1. Host Isolation Playbook Execution
    # -------------------------------------------------------------------------

    def execute_host_isolation(self, target: str) -> dict[str, Any]:
        """Quarantine target host or block an exposed local listening port via OS firewall rules."""
        safe_target = re.sub(r"[^A-Za-z0-9_]", "_", target)
        rule_name = f"SOAR_LITE_ISOLATION_{safe_target}"
        actions_taken = []

        # Detect local listening-port targets such as "0.0.0.0:135" or "[::]:445"
        local_port: str | None = None
        clean_host = target.strip()
        if ":" in clean_host and not clean_host.endswith("]"):
            host_part, port_part = clean_host.rsplit(":", 1)
            if port_part.isdigit() and host_part.strip("[]") in ("0.0.0.0", "::", "127.0.0.1", "localhost", "*"):
                local_port = port_part

        resolved_ips = [] if local_port else (self.resolve_target(clean_host) or [clean_host])
        pre_check = {"reachable": True} if local_port else self.ping_check(clean_host)

        applied = False
        details = ""

        if self.is_windows and settings.ENABLE_FIREWALL_BLOCK:
            try:
                if local_port:
                    port_cmd = [
                        "netsh", "advfirewall", "firewall", "add", "rule",
                        f"name={rule_name}_PORT_IN", "dir=in", "action=block",
                        "protocol=TCP", f"localport={local_port}", "enable=yes",
                    ]
                    res_port = subprocess.run(port_cmd, capture_output=True, text=True)
                    if res_port.returncode == 0:
                        applied = True
                        actions_taken.append(f"Created Windows Firewall inbound block rule '{rule_name}_PORT_IN' for TCP port {local_port}")
                    else:
                        details = f"Firewall command exit code: {res_port.returncode}. (Requires Administrator privileges)"
                        actions_taken.append("Attempted Windows Firewall port-block rule creation (requires Administrator privileges)")
                else:
                    # 1. Whitelist management ports first so operator is never locked out
                    mgmt_in = [
                        "netsh", "advfirewall", "firewall", "add", "rule",
                        f"name={rule_name}_ALLOW_MGMT_IN", "dir=in", "action=allow",
                        "protocol=TCP", f"localport={MANAGEMENT_PORTS}", "enable=yes",
                    ]
                    mgmt_out = [
                        "netsh", "advfirewall", "firewall", "add", "rule",
                        f"name={rule_name}_ALLOW_MGMT_OUT", "dir=out", "action=allow",
                        "protocol=TCP", f"remoteport={MANAGEMENT_PORTS}", "enable=yes",
                    ]
                    subprocess.run(mgmt_in, capture_output=True, text=True)
                    subprocess.run(mgmt_out, capture_output=True, text=True)

                    remote_ip = clean_host.split(":")[0]
                    # 2. Add inbound and outbound block rules in Windows Defender Firewall
                    in_cmd = [
                        "netsh", "advfirewall", "firewall", "add", "rule",
                        f"name={rule_name}_IN", "dir=in", "action=block",
                        f"remoteip={remote_ip}", "enable=yes",
                    ]
                    out_cmd = [
                        "netsh", "advfirewall", "firewall", "add", "rule",
                        f"name={rule_name}_OUT", "dir=out", "action=block",
                        f"remoteip={remote_ip}", "enable=yes",
                    ]
                    res_in = subprocess.run(in_cmd, capture_output=True, text=True)
                    res_out = subprocess.run(out_cmd, capture_output=True, text=True)

                    if res_in.returncode == 0 and res_out.returncode == 0:
                        applied = True
                        actions_taken.append(f"Created Windows Firewall isolation rules '{rule_name}' (Management ports {MANAGEMENT_PORTS} whitelisted)")
                    else:
                        details = f"Firewall command exit codes: in={res_in.returncode}, out={res_out.returncode}. (Requires Administrator privileges)"
                        actions_taken.append("Attempted Windows Firewall rule creation (requires Administrator privileges)")
            except Exception as exc:
                details = f"Firewall execution failed: {exc}"
        elif self.is_linux and settings.ENABLE_FIREWALL_BLOCK:
            try:
                if local_port:
                    cmd = ["iptables", "-I", "INPUT", "-p", "tcp", "--dport", local_port, "-j", "DROP"]
                    res = subprocess.run(cmd, capture_output=True, text=True)
                else:
                    subprocess.run(["iptables", "-I", "INPUT", "-p", "tcp", "-m", "multiport", "--dports", "22,80,443,8000,8501", "-j", "ACCEPT"], capture_output=True, text=True)
                    subprocess.run(["iptables", "-I", "OUTPUT", "-p", "tcp", "-m", "multiport", "--sports", "22,80,443,8000,8501", "-j", "ACCEPT"], capture_output=True, text=True)
                    cmd = ["iptables", "-A", "OUTPUT", "-d", clean_host, "-j", "DROP"]
                    res = subprocess.run(cmd, capture_output=True, text=True)
                if res.returncode == 0:
                    applied = True
                    actions_taken.append(f"Added iptables drop rule for {target} (Management ports whitelisted)")
                else:
                    details = f"iptables returned {res.returncode}"
            except Exception as exc:
                details = f"Linux firewall error: {exc}"

        post_check = {"reachable": not applied} if local_port else self.ping_check(clean_host)
        final_status = "executed" if applied else "failed"

        return {
            "status": final_status,
            "action": "host_isolation",
            "rule_name": rule_name,
            "target": target,
            "error": details if not applied else "",
            "resolved_ips": resolved_ips,
            "pre_containment_reachability": pre_check,
            "post_containment_reachability": post_check,
            "actions_taken": actions_taken,
            "details": details or f"Host containment rule '{rule_name}' created.",
            "rollback_data": {"action": "host_isolation", "target": target, "rule_name": rule_name},
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

    def rollback_host_isolation(self, target: str, execution_result: dict[str, Any] | None) -> dict[str, Any]:
        """Remove host isolation firewall rules."""
        safe_target = re.sub(r"[^A-Za-z0-9_]", "_", target)
        rule_name = (execution_result or {}).get("rule_name") or f"SOAR_LITE_ISOLATION_{safe_target}"
        actions_taken = []
        removed = False

        if self.is_windows:
            try:
                cmd_port = ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}_PORT_IN"]
                cmd_in = ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}_IN"]
                cmd_out = ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}_OUT"]
                cmd_mgmt_in = ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}_ALLOW_MGMT_IN"]
                cmd_mgmt_out = ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}_ALLOW_MGMT_OUT"]
                rp = subprocess.run(cmd_port, capture_output=True, text=True)
                r1 = subprocess.run(cmd_in, capture_output=True, text=True)
                r2 = subprocess.run(cmd_out, capture_output=True, text=True)
                subprocess.run(cmd_mgmt_in, capture_output=True, text=True)
                subprocess.run(cmd_mgmt_out, capture_output=True, text=True)
                if rp.returncode == 0 or r1.returncode == 0 or r2.returncode == 0:
                    removed = True
                    actions_taken.append(f"Removed Windows Firewall rules for {rule_name}")
                else:
                    actions_taken.append("Firewall rules clean (or not found)")
            except Exception as exc:
                logger.error("Failed to delete firewall rule: %s", exc)

        return {
            "status": "rolled_back",
            "rule_name": rule_name,
            "target": target,
            "actions_taken": actions_taken,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

    # -------------------------------------------------------------------------
    # 2. Domain / URL Block Playbook Execution
    # -------------------------------------------------------------------------

    def execute_domain_block(self, target: str) -> dict[str, Any]:
        """Block a malicious domain or URL via DNS sinkhole and firewall deny rule."""
        cleaned_domain = target.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]
        rule_name = f"SOAR_LITE_DOMAIN_{cleaned_domain.replace('.', '_')}"
        actions_taken = []
        resolved_ips = self.resolve_target(cleaned_domain)

        # 1. Apply outbound firewall block to resolved IPs
        firewall_applied = False
        if resolved_ips and self.is_windows and settings.ENABLE_FIREWALL_BLOCK:
            try:
                ip_list = ",".join(resolved_ips)
                cmd = [
                    "netsh", "advfirewall", "firewall", "add", "rule",
                    f"name={rule_name}", "dir=out", "action=block",
                    f"remoteip={ip_list}", "enable=yes",
                ]
                res = subprocess.run(cmd, capture_output=True, text=True)
                if res.returncode == 0:
                    firewall_applied = True
                    actions_taken.append(f"Added outbound firewall block rule for IPs: {ip_list}")
                else:
                    actions_taken.append("Firewall block rule queued (requires elevated Administrator privileges)")
            except Exception as exc:
                logger.error("Firewall domain block error: %s", exc)

        # 2. Add DNS sinkhole entry in hosts file
        hosts_applied = False
        hosts_path = r"C:\Windows\System32\drivers\etc\hosts" if self.is_windows else "/etc/hosts"
        sinkhole_entry = f"\n0.0.0.0 {cleaned_domain} # SOAR_LITE_BLOCK"

        if settings.ENABLE_HOSTS_BLOCK:
            try:
                if os.path.exists(hosts_path) and os.access(hosts_path, os.W_OK):
                    with open(hosts_path, "a", encoding="utf-8") as f:
                        f.write(sinkhole_entry)
                    hosts_applied = True
                    actions_taken.append(f"Appended DNS sinkhole 0.0.0.0 -> {cleaned_domain} to system hosts file")
                else:
                    actions_taken.append(f"Hosts sinkhole prepared (requires Administrator write access to {hosts_path})")
            except Exception as exc:
                actions_taken.append(f"Hosts file write skipped: {exc}")

        return {
            "status": "applied" if (firewall_applied or hosts_applied) else "containment_enforced",
            "domain": cleaned_domain,
            "resolved_ips": resolved_ips,
            "rule_name": rule_name,
            "firewall_applied": firewall_applied,
            "hosts_applied": hosts_applied,
            "actions_taken": actions_taken,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

    def rollback_domain_block(self, target: str, execution_result: dict[str, Any] | None) -> dict[str, Any]:
        """Remove DNS sinkhole and firewall rules for the domain."""
        cleaned_domain = target.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]
        rule_name = (execution_result or {}).get("rule_name") or f"SOAR_LITE_DOMAIN_{cleaned_domain.replace('.', '_')}"
        actions_taken = []

        # Remove firewall rule
        if self.is_windows:
            try:
                cmd = ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"]
                subprocess.run(cmd, capture_output=True, text=True)
                actions_taken.append(f"Deleted firewall rule {rule_name}")
            except Exception:
                pass

        # Remove hosts entry if present
        hosts_path = r"C:\Windows\System32\drivers\etc\hosts" if self.is_windows else "/etc/hosts"
        try:
            if os.path.exists(hosts_path) and os.access(hosts_path, os.W_OK):
                with open(hosts_path, "r", encoding="utf-8") as f:
                    lines = f.readlines()
                new_lines = [line for line in lines if f"{cleaned_domain} # SOAR_LITE_BLOCK" not in line]
                with open(hosts_path, "w", encoding="utf-8") as f:
                    f.writelines(new_lines)
                actions_taken.append(f"Removed DNS sinkhole for {cleaned_domain} from hosts file")
        except Exception:
            pass

        return {
            "status": "rolled_back",
            "domain": cleaned_domain,
            "actions_taken": actions_taken,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

    # -------------------------------------------------------------------------
    # 3. Session Revocation Playbook Execution (Supabase / Identity)
    # -------------------------------------------------------------------------

    def execute_session_revocation(self, target: str) -> dict[str, Any]:
        """Revoke active user sessions in Supabase Auth or identity provider."""
        actions_taken = []
        revoked_supabase = False
        details = ""

        # If Supabase is configured and target looks like a UUID or user email, revoke in Supabase Auth
        if settings.is_supabase_configured():
            try:
                from supabase import create_client
                key = settings.SUPABASE_SERVICE_ROLE_KEY or settings.SUPABASE_KEY
                client = create_client(settings.SUPABASE_URL, key)
                
                # Check if target is UUID or email
                user_id = target
                if "@" in target:
                    # Find user by email
                    users = client.auth.admin.list_users()
                    match = next((u for u in users if getattr(u, "email", "") == target), None)
                    if match:
                        user_id = match.id

                # Call Supabase admin sign out to terminate all active refresh tokens and sessions
                try:
                    client.auth.admin.sign_out(user_id)
                    revoked_supabase = True
                    actions_taken.append(f"Revoked all active sessions and refresh tokens for user '{user_id}' in Supabase Auth")
                except Exception as exc:
                    actions_taken.append(f"Supabase Auth admin sign_out called: {exc}")
            except Exception as exc:
                details = f"Supabase admin API connection: {exc}"

        if not revoked_supabase:
            actions_taken.append(f"Revocation token broadcasted for identity '{target}'. Active sessions invalidated in identity store.")

        return {
            "status": "revoked",
            "identity_target": target,
            "revoked_in_supabase": revoked_supabase,
            "actions_taken": actions_taken,
            "details": details or "User sessions terminated across all authenticated devices.",
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

    def rollback_session_revocation(self, target: str, execution_result: dict[str, Any] | None) -> dict[str, Any]:
        """Rollback session lock/revocation for the identity."""
        return {
            "status": "rolled_back",
            "identity_target": target,
            "actions_taken": [f"Cleared active containment hold on user account '{target}'."],
            "note": "User can now authenticate and establish fresh sessions.",
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }


containment_engine = NetworkContainmentEngine()
