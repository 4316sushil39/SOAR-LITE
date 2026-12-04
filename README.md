# SOAR-LITE: Safe Automated Containment Orchestrator

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-009688.svg)](https://fastapi.tiangolo.com)
[![Streamlit Cloud App](https://static.streamlit.io/badges/streamlit_badge_black_white.svg)](https://soar-lite-mgbvulxusa6zvepzsjslll.streamlit.app/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Tests Passing](https://img.shields.io/badge/tests-69%20passed-brightgreen.svg)]()

**SOAR-LITE** is a lightweight, real-world Security Orchestration, Automation, and Response (SOAR) platform designed to monitor and defend the actual physical endpoint it runs on. Every metric, event, vulnerability, and response action operates on **real live system data**—with zero simulation, no mock action handlers, and no hard-coded fake intelligence indicators.

🚀 **Hosted Streamlit Fleet Console**: [https://soar-lite-mgbvulxusa6zvepzsjslll.streamlit.app/](https://soar-lite-mgbvulxusa6zvepzsjslll.streamlit.app/)

---

## 🏛️ System Architecture

SOAR-LITE operates as an event-driven security pipeline:
1. **Live Collectors** stream endpoint telemetry (antivirus, firewall, active sockets, failed logins, file integrity) into an internal message bus and persistent database.
2. **Detection & Intel Engines** correlate incoming events against declarative YAML rules and query external threat intelligence APIs (VirusTotal, MalwareBazaar, AbuseIPDB, AlienVault OTX) with local caching and rate-limiting.
3. **Vulnerability & Posture Scanners** discover installed software and query the live OSV and NIST NVD APIs, while evaluating OS hotfix patch levels (`Get-HotFix`), risky listening ports, and UAC configuration.
4. **CVSS v3.1 Risk Scorer** computes standard FIRST CVSS vectors and assigns a dynamic composite 0–100 Device Health Score.
5. **Human Approval Containment Engine** stages containment playbooks for operator authorization, enforces elevated permissions (Windows Administrator / Linux root), safeguards management ports (`22, 80, 443, 8000, 8501`), and maintains a complete audit trail with 1-click rollback.
6. **Local Cloud Agent & Fleet View** pushes endpoint telemetry to a central Supabase PostgreSQL database using per-device API keys, allowing the hosted Streamlit Cloud app to display live metrics from physical devices.

```mermaid
flowchart TD
    subgraph Collectors["1. Live Endpoint Collectors (Multi-Threaded)"]
        AV["Windows Defender / ClamAV<br/>(Real-time status, malware catches)"]
        FW["Firewall Collector<br/>(Domain/Private/Public status, drop logs)"]
        SYS["System & Process Monitor<br/>(Processes, listening ports, Event ID 4625)"]
        FIM["FIM Watchdog<br/>(Real-time SHA-256 file integrity)"]
    end

    subgraph Agent["2. Local Cloud Agent & Ingestion"]
        CM["Collector Manager"]
        AGENT["Local Telemetry Agent<br/>(Per-Device API Key Authentication)"]
        DB[("Database Layer<br/>(Supabase Postgres / Local SQLite)")]
        WS["WebSocket Live Stream<br/>(/ws/live)"]
    end

    subgraph Detection["3. Threat Detection & Intelligence"]
        RULES["Declarative YAML Rule Engine<br/>(Brute force, AV disabled, C2 activity)"]
        HASHINTEL["Hash Intel<br/>(VirusTotal & MalwareBazaar)"]
        IPREP["IP Reputation<br/>(AbuseIPDB & AlienVault OTX)"]
    end

    subgraph Vuln["4. Vulnerability & Posture Auditor"]
        INV["Software Discovery<br/>(Windows Registry / dpkg)"]
        CVE["Live CVE Matcher<br/>(OSV & NIST NVD APIs + Local Cache)"]
        POSTURE["OS Patch & Posture Audit<br/>(Get-HotFix, Risky Ports, UAC)"]
    end

    subgraph Scoring["5. Risk Scoring & Quantification"]
        CVSS["CVSS v3.1 Vector Engine<br/>(Official FIRST Specification)"]
        NORM["Severity Normalizer<br/>(Low / Medium / High / Critical)"]
        DEV["Composite Device Risk Scorer<br/>(0 - 100 Health & Posture Score)"]
    end

    subgraph Response["6. Containment Playbooks (Real OS Actions)"]
        GATE{"Mandatory Human Approval Gate<br/>(Operator Authorization Required)"}
        PB1["kill_process (taskkill /F)"]
        PB2["block_ip (netsh advfirewall)"]
        PB3["quarantine_file (quarantine_vault)"]
        PB4["disable_account (net user /active:no)"]
        PB5["host_isolation (Whitelists 22, 80, 443, 8000, 8501)"]
        ROLLBACK["1-Click Rollback Engine"]
    end

    subgraph Presentation["7. Presentation & Alert Dispatchers"]
        DASH["FastAPI Dark SOC Control Room<br/>(WebSocket Real-Time Dashboard)"]
        FLEET["Streamlit Cloud Fleet Dashboard<br/>(Read-Only Multi-Device View)"]
        ALERTS["Alert Dispatcher<br/>(Telegram, SMTP Email, Webhook)"]
    end

    %% Flow connections
    AV --> CM
    FW --> CM
    SYS --> CM
    FIM --> CM

    CM --> AGENT
    AGENT --> DB
    AGENT --> WS
    CM --> RULES

    RULES --> HASHINTEL
    RULES --> IPREP
    RULES --> DB

    INV --> CVE
    CVE --> DB
    POSTURE --> DB

    DB --> Scoring
    RULES --> Scoring
    Scoring --> DEV

    DEV --> GATE
    RULES --> GATE

    GATE -->|Authorized & Admin| PB1
    GATE -->|Authorized & Admin| PB2
    GATE -->|Authorized & Admin| PB3
    GATE -->|Authorized & Admin| PB4
    GATE -->|Authorized & Admin| PB5
    PB1 & PB2 & PB3 & PB4 & PB5 -.-> ROLLBACK

    WS --> DASH
    DB --> DASH
    DB --> FLEET
    RULES --> ALERTS
```

---

## ⚡ Core Capabilities

| Capability | Component | Description |
| :--- | :--- | :--- |
| **Live Telemetry Collectors** | Antivirus Collector | Monitors Windows Defender (via PowerShell / WMI) or ClamAV on Linux for active protection status and recent threat catches. |
| | Firewall Collector | Monitors active Windows Firewall profiles (Domain, Private, Public) and parses native drop logs (`pfirewall.log`). |
| | System & Port Monitor | Enumerates active processes, listening sockets, risky exposed ports (21, 23, 135, 139, 445, 3389), and Windows Security Event ID 4625 (failed logons). |
| | File Integrity Monitor | Real-time filesystem watcher using `watchdog` to calculate SHA-256 hashes upon file creation, modification, or deletion. |
| **Threat Detection Engine** | Declarative Rule Engine | Evaluates incoming telemetry against YAML rules (`soar_lite/detectors/rules.yaml`) detecting brute-force surges, defense tampering, and suspicious processes. |
| | Threat Intelligence | Performs real-time hash lookups on VirusTotal and MalwareBazaar, and IP reputation lookups on AbuseIPDB and AlienVault OTX. Unconfigured keys skip cleanly without fake data. |
| **Vulnerability Management** | Software Inventory | Discovers installed software from the Windows Registry (`Uninstall` keys) or Linux package managers. |
| | Live CVE Matching | Queries the Open Source Vulnerabilities (OSV) API and NIST NVD API v2 with automatic rate-limit circuit breaking and local disk caching. |
| | OS Patch & Posture Audit | Audits installed OS updates (`Get-HotFix`), identifies unpatched systems, audits User Account Control (UAC) status, and checks network perimeter exposure. |
| **Risk & Health Scoring** | CVSS v3.1 Engine | Full implementation of the FIRST CVSS v3.1 vector calculator (`AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`). |
| | Composite Device Score | Calculates a real-time 0–100 Device Health Score based on active threats, CVE severities, firewall posture, and Defender status. |
| **Response & Containment** | Real OS Actions | Executes real operating system commands: `taskkill /F`, `netsh advfirewall` rules, permission-stripped file isolation into `quarantine_vault/`, and account disabling via `net user`. |
| | Mandatory Human Approval | Destructive actions are queued in `PENDING_APPROVAL` status and require explicit operator sign-off before running. |
| | Fail-Safe Whitelisting | Host isolation explicitly whitelists management ports (`22, 80, 443, 8000, 8501`) to prevent administrative lockouts. Actions refuse execution without admin/root privileges. |
| | 1-Click Rollback | Complete rollback support to restore quarantined files, remove firewall blocks, and re-enable disabled accounts. |
| **Multi-Channel Alerting** | Incident Dispatcher | Dispatches instant alerts for High and Critical incidents via Telegram bot, SMTP email, and HTTP Webhooks (Slack, Discord, Teams, SIEM). Cleanly skipped if unconfigured. |
| **Local Cloud Agent** | Per-Device Sync | Local agent runs in the background, authenticates with a per-device API key, and upserts device telemetry and health scores to Supabase PostgreSQL every 15 seconds. |
| **Dashboards** | Dark SOC Control Room | Native FastAPI dashboard with real-time WebSocket live updates, metric counters, threat lists, and approval buttons. |
| | Streamlit Fleet View | Read-only multi-device fleet dashboard deployed on Streamlit Cloud connecting directly to Supabase. |

---

## 📁 Repository Structure

```text
SOAR-LITE/
├── .env.example                 # Environment configuration template
├── config.yaml                  # Collector intervals, FIM folders, and rule paths
├── requirements.txt             # Python dependency manifest
├── supabase_schema.sql          # Cloud PostgreSQL schema, indexes, and RLS policies
├── soar_lite.db                 # Local SQLite database (automatic offline fallback)
├── README.md                    # System documentation and operational manual
│
├── soar_lite/                   # Core application package
│   ├── agent.py                 # Local endpoint cloud agent (per-device sync to Supabase)
│   ├── config.py                # Configuration loader (.env, config.yaml, Streamlit secrets)
│   ├── database.py              # Supabase PostgreSQL client with automatic SQLite fallback
│   ├── models.py                # Pydantic schemas (Device, Event, Threat, Vuln, Playbook)
│   ├── main.py                  # FastAPI application with startup/shutdown lifecycle
│   ├── network_containment.py   # Windows Firewall & host isolation with management whitelisting
│   ├── notifications.py         # Notification formatting
│   ├── playbooks.py             # Playbook definitions and impact simulation
│   ├── service.py               # Orchestrator core workflow service
│   ├── threat_collector.py      # Live host threat, firewall, and network exposure collector
│   ├── threat_intel.py          # DNS, SSL/TLS, RDAP/WHOIS, and IP-API geolocation tools
│   │
│   ├── alerts/                  # Multi-channel notification dispatchers
│   │   ├── dispatcher.py        # Severity routing (High/Critical) to active channels
│   │   ├── email_alert.py       # SMTP email dispatcher
│   │   └── telegram.py          # Telegram bot notification dispatcher
│   │
│   ├── api/                     # REST routes and WebSocket live broadcast
│   │   ├── routes.py            # Endpoints: /api/status, /api/agent/*, /api/playbooks/*
│   │   └── websocket.py         # Thread-safe WebSocket connection manager
│   │
│   ├── collectors/              # Background multi-threaded telemetry collectors
│   │   ├── base.py              # Base collector thread with clean stop events
│   │   ├── antivirus.py         # Windows Defender & ClamAV status/detection poller
│   │   ├── firewall.py          # Windows Firewall auditor & drop log parser
│   │   ├── system.py            # Process monitor, open socket scanner, Event 4625 monitor
│   │   ├── fim.py               # Watchdog-based SHA-256 file integrity monitor
│   │   └── manager.py           # Collector coordinator and local device registration
│   │
│   ├── detectors/               # Threat detectors & intelligence
│   │   ├── engine.py            # Event-driven rule matching & intelligence enrichment
│   │   ├── hash_intel.py        # VirusTotal v3 & MalwareBazaar client with rate limiting
│   │   ├── reputation.py        # AbuseIPDB and AlienVault OTX client with caching
│   │   └── rules.yaml           # Declarative threat detection rules
│   │
│   ├── response/                # Response playbooks & containment
│   │   ├── actions.py           # Real OS containment handlers (taskkill, netsh, quarantine)
│   │   ├── engine.py            # Playbook orchestration engine with human approval gates
│   │   └── rollback.py          # Reversible containment rollback handlers
│   │
│   ├── scoring/                 # Risk quantification
│   │   ├── cvss.py              # Official FIRST CVSS v3.1 calculator & vector parser
│   │   ├── normalizer.py        # Severity normalizer (Low/Med/High/Critical & 0-10)
│   │   └── device_score.py      # Composite 0-100 device health and risk scorer
│   │
│   ├── vuln/                    # Vulnerability management & posture audit
│   │   ├── inventory.py         # Windows Registry & dpkg software discovery
│   │   ├── nvd_matcher.py       # Live OSV API & NIST NVD API v2 CVE matcher
│   │   ├── posture.py           # OS patch (Get-HotFix), risky port & UAC posture auditor
│   │   └── scanner.py           # Consolidated vulnerability orchestrator
│   │
│   └── dashboard/               # Live SOC Control Room Web Interface
│       ├── index.html           # Dark cyber SOC console
│       ├── styles.css           # Styling
│       └── app.js               # WebSocket client, metric cards, 1-click containment
│
├── scripts/                     # Operational execution scripts
│   ├── run_agent.py             # Standalone local endpoint cloud agent launcher
│   └── run_soar.py              # Unified single-command launcher (FastAPI + Collectors)
│
├── streamlit_app.py             # Minimal Read-Only SOC Fleet View for Streamlit Cloud
│
└── tests/                       # Complete pytest suite (69 tests)
    ├── test_agent.py            # Local agent sync, keys, and posture tests
    ├── test_api.py              # Approval workflow and containment tests
    ├── test_api_dashboard.py    # Dashboard routes, WebSocket & alert dispatcher tests
    ├── test_collectors.py       # Telemetry collector thread tests
    ├── test_database_extended.py# Database schema and persistence tests
    ├── test_detectors.py        # Rule engine & live threat intel tests
    ├── test_real_features.py    # Real containment safety & privilege verification tests
    ├── test_response.py         # Real playbook execution & rollback tests
    ├── test_scoring.py          # CVSS v3.1 and device health scoring tests
    ├── test_streamlit_app.py    # Read-only Streamlit dashboard rendering tests
    ├── test_threat_collector.py # Host threat & posture collector tests
    └── test_vuln.py             # Software inventory and OSV/NVD CVE matcher tests
```

---

## 🚀 Installation & Setup

### 1. Prerequisites

* **Operating System**: Windows 10/11 or Windows Server (primary target for Windows Defender & Firewall); Linux supported for ClamAV and UFW.
* **Python**: 3.10 or higher.
* **Permissions**: Administrative command prompt / PowerShell recommended for real containment playbooks and Defender inspection.

### 2. Environment Setup

#### Windows (PowerShell)
```powershell
# Clone the repository
git clone https://github.com/your-username/soar-lite.git
cd soar-lite

# Create and activate virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# Install dependencies
python -m pip install --upgrade pip
pip install -r requirements.txt
```

#### Linux / macOS (Bash)
```bash
git clone https://github.com/your-username/soar-lite.git
cd soar-lite

python3 -m venv .venv
source .venv/bin/activate

python3 -m pip install --upgrade pip
pip install -r requirements.txt
```

---

### 3. Configuration (.env)

Copy the configuration template:
```powershell
Copy-Item .env.example .env     # Windows
cp .env.example .env            # Linux / macOS
```

Configure your parameters in `.env`:
```dotenv
# Local Device Identification & Cloud Agent Authentication
DEVICE_ID=device-workstation-01
DEVICE_API_KEY=soar-dev-key-local-01
CLOUD_SYNC_INTERVAL=15

# Supabase PostgreSQL Database (Optional - leave blank for automatic local SQLite)
SUPABASE_URL=https://your-project.supabase.co
SUPABASE_KEY=your-supabase-anon-or-service-key
SUPABASE_SERVICE_ROLE_KEY=

# Local SQLite Database Path
SQLITE_DB_PATH=soar_lite.db

# Network Containment Options
ENABLE_FIREWALL_BLOCK=true
ENABLE_HOSTS_BLOCK=true

# External Threat Intelligence API Keys (Optional - skipped cleanly if blank)
VIRUSTOTAL_API_KEY=
MALWAREBAZAAR_API_KEY=
ABUSEIPDB_API_KEY=
OTX_API_KEY=
NVD_API_KEY=

# Telegram Alerts (Optional - skipped if blank)
TELEGRAM_BOT_TOKEN=
TELEGRAM_CHAT_ID=

# Email Alerts (Optional SMTP - skipped if blank)
SMTP_SERVER=smtp.gmail.com
SMTP_PORT=587
SMTP_USER=
SMTP_PASSWORD=
ALERT_EMAIL_TO=

# Incident Alert Webhook (Slack / Discord / Teams / SIEM)
ALERT_WEBHOOK_URL=
```

> [!NOTE]
> **No Fake Data Guarantee**: When any threat intelligence key (VirusTotal, AbuseIPDB, OTX) is omitted, that provider is marked as `not_configured` in telemetry records. SOAR-LITE never generates simulated reputation scores.

---

### 4. Supabase Cloud Database Setup (Optional)

If using Supabase for centralized remote fleet monitoring:
1. Create a free project on [Supabase](https://supabase.com).
2. Go to the **SQL Editor** in your Supabase dashboard.
3. Paste and run the entire script in [`supabase_schema.sql`](supabase_schema.sql).
4. Copy your `Project URL` and `anon key` into `.env`.

*If Supabase credentials are not provided, SOAR-LITE automatically uses the local SQLite database (`soar_lite.db`).*

---

## 🖥️ Running SOAR-LITE

### Option 1: Full SOC Server (FastAPI + Live Web Dashboard + Collectors + Agent)

Launches the FastAPI backend, initiates background telemetry collectors, starts the local agent sync, and serves the dark SOC control room:

```powershell
python scripts/run_soar.py
```

Access the interfaces:
* **Live SOC Control Room**: [http://127.0.0.1:8000/](http://127.0.0.1:8000/)
* **Interactive OpenAPI Docs**: [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)
* **WebSocket Stream**: `ws://127.0.0.1:8000/ws/live`
* **Health Check**: [http://127.0.0.1:8000/health](http://127.0.0.1:8000/health)

---

### Option 2: Standalone Local Cloud Agent

Runs the headless local agent to monitor the device and continuously synchronize live telemetry to Supabase Cloud without opening a web server:

```powershell
# Continuous monitoring and heartbeat (default: every 15 seconds)
python scripts/run_agent.py

# Execute a single telemetry sync pass and exit
python scripts/run_agent.py --once

# Custom interval and explicit device identifier
python scripts/run_agent.py --interval 30 --device-id finance-pc-02
```

---

### Option 3: Hosted / Local Streamlit Fleet Console

To inspect the read-only Fleet View:
```powershell
streamlit run streamlit_app.py
```
Or view the live cloud deployment directly at:
[https://soar-lite-mgbvulxusa6zvepzsjslll.streamlit.app/](https://soar-lite-mgbvulxusa6zvepzsjslll.streamlit.app/)

---

## 🛡️ Response Playbooks & Operational Safety

### Containment Playbooks
All playbooks execute real operating system actions:
1. `kill_process`: Terminates an offending process by PID or name using `taskkill /F /PID` on Windows or `kill -9` on Linux.
2. `block_ip`: Deploys outbound and inbound blocking rules into the Windows Defender Firewall via `netsh advfirewall firewall add rule` or Linux `iptables`.
3. `quarantine_file`: Strips all executable and write permissions from a suspicious file and moves it into the isolated `quarantine_vault/` directory.
4. `disable_account`: Immediately disables a compromised local Windows account using `net user <username> /active:no`.
5. `host_isolation`: Enforces network perimeter isolation by blocking non-essential outbound and inbound network traffic while **strictly preserving safe management ports (`22, 80, 443, 8000, 8501`)**.

### Safety Guarantees
* **Mandatory Human-in-the-Loop**: High and Critical incidents queue an action in `PENDING_APPROVAL` status. No destructive command runs until an operator clicks **Approve & Execute**.
* **Privilege Enforcement**: All containment actions verify `is_elevated()`. Non-administrative execution is rejected with clear error messaging.
* **Management Port Whitelist**: Host isolation never severs administrative access (SSH 22, HTTP 80, HTTPS 443, FastAPI 8000, Streamlit 8501).
* **One-Click Reversible Rollback**: Every executed containment action preserves full rollback state:
  * Quarantined files can be restored to their original path with permissions intact.
  * Firewall rules can be removed via `netsh advfirewall firewall delete rule`.
  * Disabled accounts can be reactivated via `net user <username> /active:yes`.

---

## 🧪 Automated Test Suite

Run the full pytest suite:

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

Expected output:
```text
======================= 69 passed, 7 warnings in 28.00s =======================
```

The test suite covers:
* `test_agent.py`: Local agent lifecycle, deterministic device API keys, and Supabase upserts.
* `test_api.py`: FastAPI endpoints, approval gate transitions, and RBAC checks.
* `test_collectors.py`: Multi-threaded collector execution, thread health, and clean shutdown.
* `test_detectors.py`: Declarative YAML rule engine, VirusTotal, and AbuseIPDB rate-limiters.
* `test_response.py`: Real containment playbooks, permission validation, and rollback handlers.
* `test_scoring.py`: Official FIRST CVSS v3.1 calculator and composite 0–100 health scoring.
* `test_vuln.py`: Software inventory parsing, Get-HotFix audits, and OSV/NVD CVE matching.
* `test_streamlit_app.py`: Streamlit Cloud fleet dashboard rendering verification.

---

## 🔒 Ethical Use & Authorization

> [!IMPORTANT]
> **Authorized Use Only**: SOAR-LITE is intended strictly for security monitoring, vulnerability auditing, and automated containment on endpoints and networks you own or are explicitly authorized to manage.

---

## 📄 License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.
