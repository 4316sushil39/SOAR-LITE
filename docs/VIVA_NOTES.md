# SOAR-LITE: Viva & Sessional Defense Guide

> **Prepared for College Internal Sessional Viva Exam**  
> Simple, clear, plain-English explanations of how SOAR-LITE works, why each module exists, and how data moves across the system.

---

## 1. What is SOAR-LITE? (The 30-Second Pitch)

**SOAR-LITE** stands for **Security Orchestration, Automation, and Response (Lightweight)**.  
It is a real, working cybersecurity tool that defends the physical machine it runs on.

* **Orchestration**: Connects disparate security tools together (Windows Defender, Firewall, Process Manager, File Integrity Watchdog, Threat Intelligence APIs, and Cloud Database).
* **Automation**: Automatically detects threats, pulls CVE vulnerabilities, evaluates risks, and alerts the team within seconds.
* **Response**: Executes real operating system containment actions (killing rogue processes, quarantining suspicious files, blocking attacker IPs in the firewall, or isolating the host from the network) with **mandatory human approval** and **1-click rollback**.

---

## 2. End-to-End Data Flow (How an Event Becomes Containment)

```text
[ Physical Endpoint ]
         │
         ▼
1. COLLECTORS (Background Threads)
   Reads Defender status, Firewall drop logs, running processes, open ports,
   Event ID 4625 (failed logons), and watchdog filesystem events.
         │
         ▼
2. DETECTORS & THREAT INTEL
   Telemetry matches declarative YAML rules (rules.yaml).
   If a file hash or IP is seen, queries MalwareBazaar, VirusTotal, AbuseIPDB, or OTX.
         │
         ▼
3. THREAT RECORD GENERATED & COMPOSITE SCORING
   A structured ThreatRecord is generated (e.g. Critical severity).
   Device Risk Score is updated (0 - 100), and alerts fire to Telegram / Email / Webhook.
         │
         ▼
4. MANDATORY APPROVAL GATE (Human-in-the-Loop)
   Containment is queued in "pending_approval" status.
   The operator sees the exact command, target, and threat evidence on the SOC dashboard.
         │
         ▼
5. OPERATOR APPROVAL & REAL EXECUTION
   Operator clicks "Approve & Execute". Elevated privileges (Admin/root) are verified.
   The playbook runs real OS commands (e.g., moves file to quarantine_vault/).
         │
         ▼
6. AUDIT TRAIL & 1-CLICK ROLLBACK
   The entire action, timestamp, and reversibility data are saved in Supabase / SQLite.
   If needed, clicking "Rollback" instantly restores the file or removes firewall rules.
```

---

## 3. Module-by-Module Breakdown

### 1. Collectors (`soar_lite/collectors/`)
* **Why it exists**: Security tools are useless without fresh endpoint data. Collectors continuously gather low-level OS telemetry in background daemon threads with clean shutdown signals.
* **What they do**:
  * `antivirus.py`: Queries Windows Defender (`Get-MpComputerStatus` and `Get-MpThreatDetection`) or ClamAV on Linux to detect engine tampering or intercepted malware.
  * `firewall.py`: Audits active firewall profiles (Domain, Private, Public) and parses drop connection logs (`pfirewall.log`).
  * `system.py`: Enumerate active processes against known attack binaries (mimikatz, nc, psexec), flags dangerous listening ports (135, 445, 3306), and monitors Windows Security Event ID 4625 (failed logins).
  * `fim.py`: Uses `watchdog` to monitor watched directories (e.g., `monitored_files/`). When any file is created, modified, or deleted, it calculates its SHA-256 hash.

### 2. Threat Detectors & Intelligence (`soar_lite/detectors/`)
* **Why it exists**: Raw events are just noise; the detector engine finds true security incidents.
* **What it does**:
  * `rules.yaml`: Declarative detection rules mapping event types to severities, MITRE ATT&CK techniques, and recommended playbooks.
  * `hash_intel.py`: Checks file SHA-256 hashes against MalwareBazaar and VirusTotal with rate limiting (4 requests/min) and in-memory caching.
  * `reputation.py`: Checks external remote IPs against AbuseIPDB and AlienVault OTX while skipping private RFC-1918 IPs (192.168.x.x, 10.x.x.x, 127.0.0.1).
  * *Honest Error Handling*: When an API key is missing, it skips cleanly and marks the source as `not_configured`—never fabricating fake data.

### 3. Vulnerability Scanner (`soar_lite/vuln/`)
* **Why it exists**: Proactive posture management. Attackers exploit known unpatched vulnerabilities (CVEs).
* **What it does**:
  * `inventory.py`: Discovers software installed on the machine from Windows Registry uninstall keys (`HKLM` / `HKCU`) or Linux `dpkg`.
  * `nvd_matcher.py`: Queries the live Open Source Vulnerabilities (OSV) API and NIST NVD API v2 with automatic rate-limit circuit breaking (pauses 45s on HTTP 429) and local disk caching.
  * `posture.py`: Audits installed Windows Updates using `Get-HotFix`, checks User Account Control (UAC) status, and flags listening high-risk ports.

### 4. Scoring Engine (`soar_lite/scoring/`)
* **Why it exists**: Security teams need quantitative numbers to prioritize responses.
* **What it does**:
  * `cvss.py`: Full mathematical implementation of the official FIRST CVSS v3.1 vector calculator (`AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`).
  * `normalizer.py`: Normalizes diverse scores into standard severities (Low: 0.1–3.9, Medium: 4.0–6.9, High: 7.0–8.9, Critical: 9.0–10.0).
  * `device_score.py`: Computes a 0–100 composite Device Health Score based on active threats, CVE severities, firewall state, and antivirus status.

### 5. Response & Containment (`soar_lite/response/`)
* **Why it exists**: Detection without response leaves systems vulnerable. Automated containment halts attacks in real time.
* **What it does**:
  * `actions.py`: Real OS actions:
    * `kill_process`: `taskkill /F /PID <pid>` on Windows; `kill -9` on Linux.
    * `block_ip`: Deploys inbound/outbound rules via `netsh advfirewall firewall add rule`.
    * `quarantine_file`: Strips executable permissions (`chmod 0400`) and moves suspicious files to `quarantine_vault/`.
    * `disable_account`: Disables compromised local Windows accounts using `net user <user> /active:no`.
    * `host_isolation`: Blocks non-management network traffic while whitelisting safe management ports (`22, 80, 443, 8000, 8501`).
  * `engine.py`: Human approval gate. High/Critical playbooks are queued in `pending_approval` until an operator approves them.
  * `rollback.py`: Reverses containment with 1 click (restores quarantined files, deletes firewall rules, reactivates accounts).

### 6. Cloud Agent & Streamlit Fleet Console (`soar_lite/agent.py`, `streamlit_app.py`)
* **Why it exists**: Cloud platforms (like Streamlit Cloud) cannot directly access private laptops. The local agent acts as a bridge.
* **What it does**:
  * `soar_lite/agent.py`: Runs on the physical machine, authenticates with a per-device API key (`soar-dev-key-...`), and pushes live device posture and health scores to Supabase PostgreSQL every 15 seconds.
  * `streamlit_app.py`: Deployed on Streamlit Cloud, it acts as a lightweight, read-only viewer displaying live device health, open vulnerabilities, and containment logs.

### 7. Multi-Channel Alerting (`soar_lite/alerts/`)
* **Why it exists**: SOC analysts cannot stare at dashboards 24/7.
* **What it does**:
  * Dispatches instant alerts for High and Critical incidents via Telegram bot, SMTP email, and HTTP Webhooks (Slack/Discord/Teams).
  * If unconfigured in `.env`, channels are cleanly skipped without crashing.

### 8. Database Layer (`soar_lite/database.py`)
* **Why it exists**: Persistent storage for audit compliance and real-time state.
* **What it does**:
  * Connects to Supabase PostgreSQL Cloud.
  * If internet is unavailable or credentials are not supplied, it automatically falls back to local SQLite (`soar_lite.db`).

---

## 4. Top 15 Viva Questions & Simple Answers

### Q1: What is SOAR and how does it differ from a SIEM?
> **Answer**: A **SIEM** (Security Information and Event Management) collects, aggregates, and analyzes logs. A **SOAR** goes a step further: it *orchestrates* disparate security tools and *automates* active response playbooks (like isolating a computer or quarantining a file) to stop threats immediately.

### Q2: Why is human approval mandatory in SOAR-LITE?
> **Answer**: Fully automated response can cause accidental outages—for instance, isolating a database server or blocking a critical router IP. SOAR-LITE implements a **Human-in-the-Loop Approval Gate** where high-impact actions enter `pending_approval`. The operator inspects the proposed command and evidence before clicking "Approve".

### Q3: How do you prevent host isolation from locking out the administrator?
> **Answer**: In `soar_lite/network_containment.py`, we implement a strict **Management Port Whitelist**:
> * Port 22: SSH remote administration
> * Ports 80 & 443: Web traffic & Cloud API connectivity
> * Port 8000: SOAR-LITE FastAPI SOC dashboard & WebSocket stream
> * Port 8501: Streamlit fleet console
> Isolation blocks attacker traffic while keeping administrative channels open.

### Q4: How does File Integrity Monitoring (FIM) work?
> **Answer**: FIM uses Python's `watchdog` library to monitor filesystem events on configured folders (like `monitored_files/`). Whenever a file is created or modified, it calculates its SHA-256 hash and sends it to the Threat Intel service (VirusTotal/MalwareBazaar) to verify whether the file is malicious.

### Q5: How did you test malware detection without infecting your laptop?
> **Answer**: We used the industry-standard **EICAR Anti-Malware Test File** (`X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`). EICAR is recognized by all certified antivirus engines (including Windows Defender) and security systems as a test signature without containing dangerous code. When placed in `monitored_files/`, our system detected it, generated a Critical threat, held quarantine in pending approval, executed quarantine, and successfully restored it via rollback.

### Q6: How does rollback work?
> **Answer**: When any action executes, SOAR-LITE stores a JSON rollback state:
> * For `quarantine_file`: stores original path and destination vault path. Rollback moves the file back and restores permissions.
> * For `block_ip`: stores the firewall rule name. Rollback runs `netsh advfirewall firewall delete rule name=...`.
> * For `disable_account`: stores the username. Rollback runs `net user <username> /active:yes`.

### Q7: How does your tool get software vulnerabilities?
> **Answer**: The vulnerability scanner reads the software inventory from Windows Registry uninstall entries (`HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall`). It then queries the Google Open Source Vulnerabilities (OSV) API and NIST NVD API to find matching CVEs and CVSS severity scores.

### Q8: What is CVSS v3.1?
> **Answer**: CVSS stands for **Common Vulnerability Scoring System**. It provides a standardized formula (0.0 to 10.0) based on metric vectors like Attack Vector (Network, Local), Attack Complexity (Low, High), Privileges Required (None, Low, High), User Interaction, and CIA impact (Confidentiality, Integrity, Availability).

### Q9: How does the cloud connection work between your laptop and hosted Streamlit?
> **Answer**: Streamlit Cloud runs on remote servers and cannot reach our private IP (e.g. `10.x.x.x` or `127.0.0.1`). We wrote a local agent (`soar_lite/agent.py`) that periodically runs collectors on the laptop, tags the data with a unique per-device API key (`soar-dev-key-...`), and writes it to a shared Supabase PostgreSQL cloud database. Streamlit Cloud reads from Supabase and shows real live data.

### Q10: What happens if an external API key (like VirusTotal) is missing or rate-limited?
> **Answer**: SOAR-LITE never fabricates fake scores. If a key is missing, it marks that intel source as `not_configured` and skips cleanly. For VirusTotal free tier (4 req/minute) and NIST NVD, we built in-memory rate-limit trackers and circuit breakers that pause requests automatically when rate limits are approached.

### Q11: What happens if the internet disconnects or Supabase is down?
> **Answer**: The `DatabaseService` in `soar_lite/database.py` has an automatic **SQLite fallback**. If Supabase connection fails or credentials are omitted, it transparently directs all reads and writes to a local SQLite database (`soar_lite.db`).

### Q12: Why are real OS commands used instead of simulation?
> **Answer**: Simulation code creates a false sense of security. SOAR-LITE is an operational product designed for real defense: it executes real `taskkill`, real `netsh advfirewall`, real file quarantining, and real Registry software audits.

### Q13: How does the WebSocket stream work on the dashboard?
> **Answer**: When an endpoint collector detects an event, it dispatches it to `CollectorManager`, which broadcasts it over a FastAPI WebSocket connection (`/ws/live`). The dark SOC dashboard (`dashboard/app.js`) listens on the WebSocket and updates metric counters and event tables instantly without full-page reloads.

### Q14: What prevents non-administrators from executing containment playbooks?
> **Answer**: `soar_lite/response/actions.py` calls `is_elevated()`, which checks `ctypes.windll.shell32.IsUserAnAdmin()` on Windows or `os.geteuid() == 0` on Linux. If the process is not elevated, the action is refused with a clear privilege error.

### Q15: How many automated tests exist and what do they verify?
> **Answer**: The project contains **68 passing automated pytest tests** covering collectors, database persistence, rule engine matching, CVSS scoring, containment execution, rollback, approval workflows, and Streamlit dashboard rendering.
