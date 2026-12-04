"""Vulnerability matching engine integrating NIST NVD CPE v2 / OSV APIs with local caching."""

import json
import logging
import platform
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote_plus
from uuid import uuid4

import httpx

from ..config import settings
from ..models import ThreatSeverity, VulnerabilityRecord

logger = logging.getLogger(__name__)

# Linux/container/package-manager advisory prefixes that do not match Windows desktop installers
NON_WINDOWS_ADVISORY_PREFIXES = (
    "ALSA-",
    "ALBA-",
    "ALEA-",
    "AZL-",
    "BELL-",
    "CLEANSTART-",
    "CLSA-",
    "CGA-",
    "ECHO-",
    "MINI-",
    "MAL-",
    "RUSTSEC-",
    "DSA-",
    "DLA-",
    "DEB-",
    "USN-",
    "RHSA-",
    "RHBA-",
    "RHEA-",
    "RLSA-",
    "SUSE-",
    "MGASA-",
    "FEDORA-",
    "GLSA-",
    "ALPINE-",
    "UBUNTU-",
    "BIT-",
    "OESA-",
    "CLA-",
)

NON_WINDOWS_OSV_ECOSYSTEMS = {
    "almalinux",
    "alpine",
    "azure linux",
    "bellsoft",
    "chainguard",
    "cleanstart",
    "cloudlinux",
    "crates.io",
    "debian",
    "echo",
    "fedora",
    "gentoo",
    "go",
    "mageia",
    "maven",
    "minimos",
    "npm",
    "nuget",
    "opensuse",
    "packagist",
    "pypi",
    "red hat",
    "rocky linux",
    "rubygems",
    "suse",
    "ubuntu",
    "wolfi",
}

SKIP_APP_PATTERNS = (
    r"^microsoft visual c\+\+",
    r"^update for ",
    r"^security update for ",
    r"^microsoft update ",
    r"^microsoft office ",
    r"^windows pc health check",
    r"^windows 11 installation",
    r"^microsoft windows desktop runtime",
    r"^python launcher",
    r"^mozilla maintenance service",
    r"^mysql installer",
    r"^microsoft edge webview",
    r"^client authentication agent",
    r"^microsoft onedrive",
    r"^copilot$",
    r"^pawnio\b",
    r"^fancontrol\b",
    r"^antigravity\b",
)

GENERIC_STOPWORDS = {
    "microsoft",
    "oracle",
    "adobe",
    "google",
    "mozilla",
    "windows",
    "update",
    "client",
    "system",
    "systems",
    "runtime",
    "launcher",
    "installer",
    "service",
    "services",
    "tools",
    "driver",
    "server",
    "ce",
    "user",
    "pro",
    "plus",
    "professional",
    "standard",
    "enterprise",
    "development",
    "kit",
}

# Known exact NVD CPE 2.3 (vendor, product) pairs for common Windows applications
KNOWN_CPE_MAP: list[tuple[str, str, str, list[str]]] = [
    ("adobe reader", "adobe", "acrobat_reader", ["reader", "adobe"]),
    ("acrobat reader", "adobe", "acrobat_reader", ["reader", "adobe"]),
    ("nmap", "nmap", "nmap", ["nmap"]),
    ("npcap", "nmap", "npcap", ["npcap"]),
    ("wireshark", "wireshark", "wireshark", ["wireshark"]),
    ("winrar", "rarlab", "winrar", ["winrar"]),
    ("virtualbox", "oracle", "virtualbox", ["virtualbox"]),
    ("vmware workstation", "vmware", "workstation", ["vmware", "workstation"]),
    ("thunderbird", "mozilla", "thunderbird", ["thunderbird"]),
    ("mysql server", "oracle", "mysql", ["mysql"]),
    ("mysql shell", "oracle", "mysql", ["mysql", "shell"]),
    ("mysql workbench", "oracle", "mysql_workbench", ["mysql", "workbench"]),
    ("git", "git-scm", "git", ["git"]),
    ("google chrome", "google", "chrome", ["chrome"]),
    ("microsoft edge", "microsoft", "edge", ["edge"]),
    ("visual studio code", "microsoft", "visual_studio_code", ["visual studio code"]),
    ("node.js", "nodejs", "node.js", ["node.js", "nodejs"]),
    ("python", "python", "python", ["python"]),
    ("cisco packet tracer", "cisco", "packet_tracer", ["packet tracer"]),
]


def parse_version_tuple(v_str: str) -> tuple[int, ...]:
    """Extract numeric version components for comparison."""
    if not v_str or v_str.lower() in ("unknown", ""):
        return (0,)
    nums = re.findall(r"\d+", v_str)
    return tuple(int(n) for n in nums) if nums else (0,)


def _cmp_versions(a: str, b: str) -> int:
    """Compare two version strings: -1 if a < b, 0 if equal, 1 if a > b."""
    va = parse_version_tuple(a)
    vb = parse_version_tuple(b)
    max_len = max(len(va), len(vb))
    va_pad = va + (0,) * (max_len - len(va))
    vb_pad = vb + (0,) * (max_len - len(vb))
    if va_pad < vb_pad:
        return -1
    if va_pad > vb_pad:
        return 1
    return 0


def is_version_vulnerable(installed_str: str, fixed_str: str, min_str: str = "0.0.0") -> bool:
    """Compare installed version against fixed and minimum thresholds."""
    return _cmp_versions(installed_str, min_str) >= 0 and _cmp_versions(installed_str, fixed_str) < 0


def normalize_app_query(app_name: str, version: str) -> tuple[str | None, str, list[str], tuple[str, str] | None]:
    """Extract specific product query, normalized version, verification tokens, and optional CPE vendor:product."""
    raw_name = app_name.strip()
    lower = raw_name.lower()

    for pat in SKIP_APP_PATTERNS:
        if re.search(pat, lower):
            return None, version, [], None

    # Normalize Windows MSI Python registry version (e.g. 3.14.6150.0 -> 3.14.6)
    norm_ver = version.strip()
    if "python" in lower:
        m = re.search(r"(\d+\.\d+\.\d+)", raw_name)
        if m:
            norm_ver = m.group(1)

    for match_sub, cpe_vendor, cpe_prod, req_tokens in KNOWN_CPE_MAP:
        if match_sub in lower:
            # Handle exact "git" check carefully so it does not match substrings like "digital"
            if match_sub == "git" and lower != "git" and not lower.startswith("git "):
                continue
            return cpe_prod.replace("_", " "), norm_ver, req_tokens, (cpe_vendor, cpe_prod)

    cleaned = re.sub(r"\([^)]*\)", " ", lower)
    cleaned = re.sub(r"\b(x64|x86|64-bit|32-bit|en-us|ce|se|user|release)\b", " ", cleaned)
    cleaned = re.sub(r"\b\d+(\.\d+)+\b", " ", cleaned)
    cleaned = re.sub(r"\b(xi|2019|2022|2024|2025|2026)\b", " ", cleaned)
    cleaned = re.sub(r"[\s\-_]+", " ", cleaned).strip()

    tokens = [t for t in cleaned.split() if len(t) >= 3 and t not in GENERIC_STOPWORDS]
    if not tokens:
        return None, norm_ver, [], None

    product = " ".join(tokens[:2])
    return product, norm_ver, [tokens[0]], None


class VulnerabilityMatcher:
    """Matches software inventory against CVEs using live OSV and NIST NVD v2 APIs."""

    def __init__(self, timeout_sec: float = 4.0) -> None:
        self.timeout = timeout_sec
        self._cache: dict[str, list[dict[str, Any]]] = {}
        self.is_windows = platform.system().lower() == "windows"
        self._last_nvd_call: float = 0.0
        self._disk_cache_loaded = False

    def _get_cache_path(self) -> Path:
        return Path(settings.SQLITE_DB_PATH).resolve().parent / ".soar_vuln_cache.json"

    def _load_disk_cache(self) -> None:
        """Load unexpired CVE cache from disk (skipped in unit tests)."""
        if self._disk_cache_loaded:
            return
        self._disk_cache_loaded = True
        import os
        if os.getenv("PYTEST_CURRENT_TEST"):
            return
        cache_path = self._get_cache_path()
        if not cache_path.exists():
            return
        try:
            ttl = int(settings.YAML_CONFIG.get("vuln", {}).get("cache_ttl_seconds", 86400))
            data = json.loads(cache_path.read_text(encoding="utf-8"))
            now = time.time()
            for key, entry in data.items():
                if now - entry.get("cached_at", 0) < ttl:
                    self._cache[key] = entry.get("records", [])
        except Exception:
            pass

    def _save_disk_cache(self) -> None:
        """Persist successful CVE query cache to disk."""
        import os
        if os.getenv("PYTEST_CURRENT_TEST"):
            return
        try:
            now = time.time()
            payload = {k: {"cached_at": now, "records": v} for k, v in self._cache.items()}
            self._get_cache_path().write_text(json.dumps(payload), encoding="utf-8")
        except Exception:
            pass

    def match_software(self, app_name: str, version: str, device_id: str | None = None) -> list[VulnerabilityRecord]:
        """Check an installed application against known CVE definitions using OSV / NVD APIs."""
        self._load_disk_cache()
        device_id = device_id or settings.get_device_id()
        name_clean = app_name.lower().strip()
        ver_clean = version.strip()
        cache_key = f"{name_clean}:{ver_clean}"

        if cache_key in self._cache:
            return [self._dict_to_record(item, device_id) for item in self._cache[cache_key]]

        matched_records: list[dict[str, Any]] = []
        nvd_rate_limited = False

        if ver_clean and ver_clean.lower() != "unknown":
            osv_results = self._query_osv_api(app_name, ver_clean, device_id)
            matched_records.extend(osv_results)

            if not matched_records:
                nvd_results = self._query_nvd_api(app_name, ver_clean, device_id)
                nvd_rate_limited = getattr(self, "_last_query_rate_limited", False)
                matched_records.extend(nvd_results)

        # Only cache if we weren't aborted due to NVD HTTP 429 rate limiting
        if not nvd_rate_limited:
            self._cache[cache_key] = matched_records
            self._save_disk_cache()

        return [self._dict_to_record(item, device_id) for item in matched_records]

    def _is_nvd_cve_applicable(
        self,
        cve_obj: dict[str, Any],
        version: str,
        required_tokens: list[str],
    ) -> bool:
        """Verify CVE description/CPE actually matches the software product and version range."""
        descriptions = cve_obj.get("descriptions", [])
        desc_text = (descriptions[0].get("value", "") if descriptions else "").lower()

        if "rejected reason:" in desc_text or "** reject **" in desc_text:
            return False

        # Filter obvious wrong-platform / plugin hits for Windows desktop apps
        if self.is_windows:
            if "wordpress" in desc_text or "mobile sign android" in desc_text:
                return False
            if "android" in desc_text and "windows" not in desc_text:
                return False
            # Avoid matching MySQL Shell component CVEs onto MySQL Server
            if required_tokens == ["mysql"] and "mysql shell" in desc_text:
                return False

        cpe_matches: list[dict[str, Any]] = []
        for cfg in cve_obj.get("configurations", []):
            for node in cfg.get("nodes", []):
                cpe_matches.extend(node.get("cpeMatch", []))

        cpe_text = " ".join(str(m.get("criteria", "")).lower() for m in cpe_matches)
        combined_text = f"{desc_text} {cpe_text}"

        if required_tokens:
            if not all(tok in combined_text for tok in required_tokens) and not any(
                tok in cpe_text for tok in required_tokens
            ):
                return False

        relevant_cpes = [
            m for m in cpe_matches
            if m.get("vulnerable", True) and any(tok in str(m.get("criteria", "")).lower() for tok in required_tokens)
        ]
        if relevant_cpes:
            for m in relevant_cpes:
                v_start_inc = m.get("versionStartIncluding")
                v_start_exc = m.get("versionStartExcluding")
                v_end_exc = m.get("versionEndExcluding")
                v_end_inc = m.get("versionEndIncluding")

                if any([v_start_inc, v_start_exc, v_end_exc, v_end_inc]):
                    ok = True
                    if v_start_inc and _cmp_versions(version, v_start_inc) < 0:
                        ok = False
                    if v_start_exc and _cmp_versions(version, v_start_exc) <= 0:
                        ok = False
                    if v_end_exc and _cmp_versions(version, v_end_exc) >= 0:
                        ok = False
                    if v_end_inc and _cmp_versions(version, v_end_inc) > 0:
                        ok = False
                    if ok:
                        return True
                else:
                    parts = str(m.get("criteria", "")).split(":")
                    if len(parts) > 5 and parts[5] not in ("*", "-", ""):
                        if _cmp_versions(version, parts[5]) == 0:
                            return True
            return False

        ver_prefix = ".".join(version.split(".")[:2])
        return version.lower() in desc_text or (len(ver_prefix) >= 3 and ver_prefix in desc_text)

    def _parse_nvd_vulns(
        self,
        vulnerabilities: list[dict[str, Any]],
        app_name: str,
        norm_ver: str,
        required_tokens: list[str],
        device_id: str,
    ) -> list[dict[str, Any]]:
        """Extract verified CVE entries from NVD API v2 payload."""
        results: list[dict[str, Any]] = []
        for vuln_item in vulnerabilities:
            if len(results) >= 3:
                break
            cve_obj = vuln_item.get("cve", {})
            if not self._is_nvd_cve_applicable(cve_obj, norm_ver, required_tokens):
                continue

            cve_id = cve_obj.get("id", "CVE-UNKNOWN")
            descriptions = cve_obj.get("descriptions", [])
            desc_text = descriptions[0].get("value", "") if descriptions else ""

            metrics = cve_obj.get("metrics", {})
            cvss_data = metrics.get("cvssMetricV31", metrics.get("cvssMetricV30", []))
            cvss_score = 7.5
            sev = ThreatSeverity.HIGH
            if cvss_data:
                base_score = cvss_data[0].get("cvssData", {}).get("baseScore")
                if base_score is not None:
                    cvss_score = float(base_score)
                    sev = (
                        ThreatSeverity.CRITICAL
                        if cvss_score >= 9.0
                        else ThreatSeverity.HIGH
                        if cvss_score >= 7.0
                        else ThreatSeverity.MEDIUM
                        if cvss_score >= 4.0
                        else ThreatSeverity.LOW
                    )

            results.append({
                "vuln_id": f"vuln-{uuid4().hex[:8]}",
                "device_id": device_id,
                "cve_id": cve_id,
                "title": f"{cve_id}: {desc_text[:80]}",
                "software_name": app_name,
                "installed_version": norm_ver,
                "fixed_version": "Vendor Patch",
                "cvss_score": cvss_score,
                "severity": sev.value,
                "description": desc_text[:300],
                "status": "open",
                "detected_at": datetime.now(timezone.utc).isoformat(),
            })
        return results

    def _query_nvd_api(self, app_name: str, version: str, device_id: str) -> list[dict[str, Any]]:
        """Query NIST NVD API v2 using exact CPE virtualMatchString (preferred) or scoped keywordSearch."""
        self._last_query_rate_limited = False
        if getattr(self, "_nvd_rate_limited_until", 0) > time.time():
            self._last_query_rate_limited = True
            return []

        product_query, norm_ver, required_tokens, cpe_pair = normalize_app_query(app_name, version)
        if not product_query:
            return []

        results: list[dict[str, Any]] = []
        try:
            headers = {"User-Agent": "SOAR-Lite-Vuln-Scanner/2.1"}
            nvd_key = getattr(settings, "NVD_API_KEY", None)
            if nvd_key:
                headers["apiKey"] = nvd_key

            # Respect public NVD API rate limits lightly when running live scans without an API key
            import os
            if not nvd_key and not os.getenv("PYTEST_CURRENT_TEST"):
                elapsed = time.time() - self._last_nvd_call
                if elapsed < 1.2:
                    time.sleep(1.2 - elapsed)

            if cpe_pair:
                cpe_vendor, cpe_prod = cpe_pair
                ver_short = ".".join(norm_ver.split(".")[:3])
                cpe_str = f"cpe:2.3:a:{cpe_vendor}:{cpe_prod}:{ver_short}:*:*:*:*:*:*:*"
                base_url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?virtualMatchString={quote_plus(cpe_str)}&resultsPerPage=15"
            else:
                base_url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch={quote_plus(product_query)}&resultsPerPage=15"

            with httpx.Client(timeout=self.timeout) as client:
                self._last_nvd_call = time.time()
                resp = client.get(base_url, headers=headers)
                if resp.status_code == 429:
                    self._nvd_rate_limited_until = time.time() + 45.0
                    self._last_query_rate_limited = True
                    logger.debug("NVD API rate limit encountered (HTTP 429). Pausing NVD queries for 45s.")
                    return []

                if resp.status_code == 200:
                    data = resp.json()
                    total_results = int(data.get("totalResults", 0))
                    vulns = data.get("vulnerabilities", [])

                    # If NVD returned many historical CVEs oldest-first, also fetch the newest page
                    if total_results > 15:
                        start_idx = max(0, total_results - 15)
                        self._last_nvd_call = time.time()
                        latest_resp = client.get(f"{base_url}&startIndex={start_idx}", headers=headers)
                        if latest_resp.status_code == 200:
                            vulns = latest_resp.json().get("vulnerabilities", []) + vulns

                    results = self._parse_nvd_vulns(vulns, app_name, norm_ver, required_tokens, device_id)
        except Exception as exc:
            logger.debug("NVD API query notice for %s: %s", app_name, exc)
        return results

    def _is_osv_vuln_applicable(
        self,
        vuln: dict[str, Any],
        product_query: str,
        required_tokens: list[str],
    ) -> bool:
        """Filter out non-Windows distro/package-manager advisories and verify product relevance."""
        vuln_id = str(vuln.get("id", "")).upper()
        if self.is_windows and vuln_id.startswith(NON_WINDOWS_ADVISORY_PREFIXES):
            return False

        affected = vuln.get("affected", [])
        if self.is_windows and affected:
            ecosystems = {
                str(a.get("package", {}).get("ecosystem", "")).lower().split(":")[0]
                for a in affected
                if isinstance(a, dict)
            }
            ecosystems.discard("")
            if ecosystems and ecosystems.issubset(NON_WINDOWS_OSV_ECOSYSTEMS):
                return False

        pkg_names = " ".join(
            str(a.get("package", {}).get("name", "")).lower()
            for a in affected
            if isinstance(a, dict)
        )
        text = f"{vuln.get('summary', '')} {vuln.get('details', '')} {pkg_names}".lower()
        if required_tokens and not any(tok in text for tok in required_tokens):
            return False

        return True

    def _query_osv_api(self, app_name: str, version: str, device_id: str) -> list[dict[str, Any]]:
        """Query OSV API for package vulnerability data with ecosystem filtering."""
        product_query, norm_ver, required_tokens, _ = normalize_app_query(app_name, version)
        if not product_query:
            return []

        results: list[dict[str, Any]] = []
        try:
            url = "https://api.osv.dev/v1/query"
            payload = {
                "version": norm_ver,
                "package": {"name": product_query.replace(" ", "-") if " " in product_query else product_query},
            }
            with httpx.Client(timeout=self.timeout) as client:
                resp = client.post(url, json=payload)
                if resp.status_code == 200:
                    data = resp.json()
                    for vuln in data.get("vulns", []):
                        if len(results) >= 3:
                            break
                        if not self._is_osv_vuln_applicable(vuln, product_query, required_tokens):
                            continue

                        cve_id = vuln.get("id", "OSV-VULN")
                        aliases = vuln.get("aliases", [])
                        for al in aliases:
                            if str(al).startswith("CVE-"):
                                cve_id = al
                                break

                        details = vuln.get("details", "")
                        summary = vuln.get("summary") or f"Vulnerability in {app_name}"

                        cvss = 7.5
                        sev = ThreatSeverity.HIGH
                        for sev_item in vuln.get("severity", []):
                            if sev_item.get("type") == "CVSS_V3":
                                score_str = str(sev_item.get("score", ""))
                                if re.match(r"^\d+(\.\d+)?$", score_str):
                                    cvss = float(score_str)
                                    sev = (
                                        ThreatSeverity.CRITICAL
                                        if cvss >= 9.0
                                        else ThreatSeverity.HIGH
                                        if cvss >= 7.0
                                        else ThreatSeverity.MEDIUM
                                        if cvss >= 4.0
                                        else ThreatSeverity.LOW
                                    )

                        results.append({
                            "vuln_id": f"vuln-{uuid4().hex[:8]}",
                            "device_id": device_id,
                            "cve_id": cve_id,
                            "title": f"{cve_id}: {summary[:80]}",
                            "software_name": app_name,
                            "installed_version": norm_ver,
                            "fixed_version": "Latest Available",
                            "cvss_score": cvss,
                            "severity": sev.value,
                            "description": details[:300] or summary[:300],
                            "status": "open",
                            "detected_at": datetime.now(timezone.utc).isoformat(),
                        })
        except Exception as exc:
            logger.debug("OSV query notice for %s: %s", app_name, exc)
        return results

    def _dict_to_record(self, item: dict[str, Any], device_id: str) -> VulnerabilityRecord:
        """Convert dictionary to Pydantic VulnerabilityRecord."""
        return VulnerabilityRecord(
            vuln_id=item["vuln_id"],
            device_id=device_id,
            cve_id=item.get("cve_id", ""),
            title=item["title"],
            software_name=item.get("software_name", ""),
            installed_version=item.get("installed_version", ""),
            fixed_version=item.get("fixed_version", ""),
            cvss_score=float(item.get("cvss_score", 0.0)),
            severity=ThreatSeverity(item.get("severity", "medium")),
            description=item.get("description", ""),
            status=item.get("status", "open"),
            detected_at=datetime.fromisoformat(item["detected_at"]) if isinstance(item["detected_at"], str) else item["detected_at"],
        )


vuln_matcher = VulnerabilityMatcher()
