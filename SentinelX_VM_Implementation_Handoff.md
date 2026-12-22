# SentinelX — Ubuntu VM & Monitoring Agent Implementation Handoff

**Audience:** SentinelX frontend and backend teammates  
**Owner of this work:** Infrastructure / Ubuntu VM implementation  
**Environment:** VMware Workstation, Ubuntu 22.04.5 LTS  
**Document purpose:** Explain exactly what has been prepared and implemented on the Ubuntu VM, what the monitoring agent currently emits, how the frontend/backend should integrate with it, and what remains unfinished.

> **Status note:** This document distinguishes tested work from planned work. The Ubuntu collectors have produced real events and metrics locally. The VM agent is **not yet connected to FastAPI**, and defensive command execution and independent verification are **not yet implemented**.

---

## 1. Executive summary

The Ubuntu VM is being used as the real monitored Linux server for SentinelX. It has been prepared with Python, system logging, Linux Audit (`auditd`), and the required Python libraries. A Python monitoring agent has been assembled from three collectors:

1. **SSH authentication log collector** — reads new records from `/var/log/auth.log` and recognizes failed logins, successful logins, and invalid usernames.
2. **System metrics collector** — measures CPU, memory, disk, network throughput/counters, and process count.
3. **Linux audit collector** — reads configured records from `/var/log/audit/audit.log`, including authentication, process execution, file-path and configuration-related records.

The three collectors are started by `agent.py` in separate threads and write JSON Lines events to standard output. The uploaded test output demonstrated that the unified program emitted all three categories of data, including a real local SSH test failure, audit records for the SSH process, and repeated system metric samples.

### Current completion status

| Area | Status | Notes |
|---|---|---|
| VMware / Ubuntu preparation | **Done** | Ubuntu VM boots and has network connectivity. |
| Python environment and dependencies | **Done** | Virtual environment and imports were verified. |
| SSH log collector | **Tested** | Detected the controlled invalid-user SSH test. |
| Metrics collector | **Tested** | Produced repeated real metric samples. |
| Audit service and rules | **Configured and tested** | `auditd` active; SentinelX rules loaded; audit records appeared. |
| Unified `agent.py` | **Tested locally** | Combined collectors and emitted JSON Lines output. |
| Audit parser cleanup | **Needs verification** | A trailing quote was seen in parsed `res` values; a parser fix was provided but has not been confirmed in a subsequent test. |
| Durable buffering | **Not implemented** | Current queue is in memory only. |
| Agent authentication / enrollment | **Not implemented** | Must be agreed with backend. |
| Agent-to-FastAPI WebSocket | **Not implemented** | Awaiting backend endpoint and message contract. |
| Command reception / defensive execution | **Not implemented** | Future work; must be allowlisted and approval-gated. |
| Independent verification | **Not implemented** | Future work; must inspect actual Linux firewall state. |
| Automatic systemd startup | **Not implemented** | Future work after integration is stable. |

---

## 2. Architecture and team boundary

### 2.1 Intended project flow

```mermaid
flowchart TD
    VM["VMware Ubuntu VM"] --> MON["SentinelX Monitoring Agent\nSSH logs + audit logs + metrics"]
    MON -->|"Secure WebSocket / HTTPS\nagent authentication"| API["FastAPI backend"]
    API --> DET["Detection engine\nrules + risk calculation"]
    DET --> INV["AI investigation\nGemini or Groq"]
    INV --> RESP["Response workflow\npolicy + human approval"]
    RESP -->|"approved, allowlisted command"| MON
    MON -->|"execution result + observed state"| API
    API --> DB[("Supabase PostgreSQL")]
    API -->|"REST + dashboard WebSocket"| UI["React frontend"]
```

### 2.2 What runs where

**Inside the Ubuntu VM (this handoff):**
- One Python monitoring agent.
- Linux log/audit/metrics collection.
- Later: authenticated outbound connection to FastAPI.
- Later: restricted execution of explicitly approved, predefined defensive actions.
- Later: read-only verification of the actual result on Ubuntu.

**Inside the FastAPI backend (backend teammate):**
- Agent enrollment and authentication.
- Agent WebSocket endpoint and message validation.
- Event ingestion, deduplication and persistence.
- Detection rules, correlation and risk score calculation.
- Gemini/Groq investigation workflow.
- Response policy and human approval state.
- Dispatch of allowlisted commands to the connected VM agent.
- Dashboard WebSocket broadcasting.
- Supabase database access.

**Inside React (frontend teammate):**
- Display server/agent connectivity and last heartbeat.
- Display real events, metrics, incidents, risk score and AI investigation.
- Display approval/rejection controls.
- Display action execution and independent verification evidence.
- React must not connect directly to the Ubuntu VM or write privileged records directly to Supabase.

**Important:** The Detection, Investigation, Response and Verification agents are backend-side services/workflows. They do not run as separate AI programs inside VMware. The VM hosts the monitoring agent and the controlled Linux executor/verification interface.

---

## 3. Ubuntu VM environment

### 3.1 System details observed

| Property | Observed value |
|---|---|
| Distribution | Ubuntu 22.04.5 LTS |
| Release codename | `jammy` |
| Kernel | `6.8.0-138-generic` |
| Architecture | `x86_64` |
| Virtualization | VMware |
| Hostname | `shrav-virtual-machine` |
| Python | `Python 3.10.12` |
| Primary network interface | `ens33` |
| VM IPv4 address at time of check | `192.168.118.130/24` |
| Default gateway at time of check | `192.168.118.2` |
| Network | VMware NAT setup was used for outbound connectivity |

The VM IP is a private DHCP address and may change. Do not hardcode it as a permanent identity or assume it is reachable from teammates' laptops. The monitoring agent should initiate an outbound connection to the backend.

### 3.2 Network checks performed

Commands run and results:

```bash
lsb_release -a
hostnamectl
ip -br addr
ip route
ping -c 4 8.8.8.8
getent hosts google.com
```

Observed:
- Ubuntu version and VM identity reported correctly.
- `ens33` was UP with `192.168.118.130/24`.
- Default route was via `192.168.118.2`.
- Ping to `8.8.8.8` succeeded with 0% packet loss in the test.
- DNS lookup for `google.com` returned IPv6 addresses.
- Other visible interfaces included `ovs-system`, `br-int`, `br-ex` and `virbr0`; they were DOWN during the check. They are not used by the current SentinelX monitoring agent.

### 3.3 Firewall and services observed

Commands run:

```bash
sudo ufw status verbose
systemctl is-active ssh
systemctl is-active rsyslog
systemctl is-active auditd
```

Observed at the time of checks:
- UFW status: **inactive**.
- SSH service: **active**.
- rsyslog service: **active**.
- auditd service: **active**.

**Do not enable UFW or apply firewall rules blindly.** Future defensive testing must protect the VM's management access and the backend connection. Use a controlled test source, an allowlist, a short expiry and a rollback path.

---

## 4. Installed software and Python environment

### 4.1 System packages installed

The following preparation command was used:

```bash
sudo apt update
sudo apt install -y \
  python3-venv \
  python3-pip \
  python3-psutil \
  auditd \
  audispd-plugins \
  curl \
  jq
```

`auditd` was enabled and started:

```bash
sudo systemctl enable --now auditd
```

### 4.2 Project directory and virtual environment

Project directory:

```text
~/sentinelx-agent/
```

Environment creation and activation:

```bash
mkdir -p ~/sentinelx-agent
cd ~/sentinelx-agent
python3 -m venv .venv
source .venv/bin/activate
```

### 4.3 Python packages installed

```bash
python -m pip install --upgrade pip
pip install psutil websockets httpx python-dotenv
pip freeze > requirements.txt
```

Imports were verified successfully with:

```bash
python -c "import psutil, websockets, httpx, dotenv; print('All SentinelX dependencies installed successfully')"
```

Output observed:

```text
All SentinelX dependencies installed successfully
```

Package purpose:

| Package | Current / intended use |
|---|---|
| `psutil` | CPU, memory, disk, network counters and process count. |
| `websockets` | Intended outbound agent WebSocket client; not yet integrated into `agent.py`. |
| `httpx` | Intended HTTP calls such as enrollment or health checks; not yet integrated. |
| `python-dotenv` | Intended environment configuration; a production `.env` setup is not yet complete. |

---

## 5. Linux log sources and permissions

### 5.1 SSH authentication log

Source:

```text
/var/log/auth.log
```

Observed permission:

```text
-rw-r----- 1 syslog adm ... /var/log/auth.log
```

The current Linux user `shrav` belongs to the `adm` group, so it can read the file without running the complete monitoring process as root.

User/group output observed:

```text
uid=1000(shrav) gid=1000(shrav) groups=1000(shrav),4(adm),24(cdrom),27(sudo),30(dip),46(plugdev),122(lpadmin),135(lxd),136(sambashare),146(libvirt)
```

### 5.2 Linux audit log

Source:

```text
/var/log/audit/audit.log
```

Observed permission:

```text
-rw-r----- 1 root adm ... /var/log/audit/audit.log
```

The user also belongs to `adm`, which allows the collector to read this file without running the full agent as root.

### 5.3 Audit subsystem state

Command:

```bash
sudo auditctl -s
```

Observed values included:

```text
enabled 1
failure 1
rate_limit 0
backlog_limit 8192
lost 0
backlog 0
loginuid_immutable 0 unlocked
```

This confirms the audit subsystem was enabled and showed zero lost records at the time of the check. It does not by itself prove that every desired activity is audited; audit rules are required for many event categories.

---

## 6. SentinelX Linux Audit rules configured

A rules file was created at:

```text
/etc/audit/rules.d/50-sentinelx.rules
```

Rules added:

```text
# SentinelX: Monitor user account changes
-w /etc/passwd -p wa -k sentinelx_identity
-w /etc/shadow -p wa -k sentinelx_identity
-w /etc/group -p wa -k sentinelx_identity
-w /etc/gshadow -p wa -k sentinelx_identity

# SentinelX: Monitor sudo permission changes
-w /etc/sudoers -p wa -k sentinelx_sudoers
-w /etc/sudoers.d/ -p wa -k sentinelx_sudoers

# SentinelX: Monitor SSH configuration changes
-w /etc/ssh/sshd_config -p wa -k sentinelx_ssh_config

# SentinelX: Monitor commands executed by interactive users
-a always,exit -F arch=b64 -S execve -F auid>=1000 -F auid!=4294967295 -k sentinelx_process_execution

# Support 32-bit compatibility applications
-a always,exit -F arch=b32 -S execve -F auid>=1000 -F auid!=4294967295 -k sentinelx_process_execution
```

Rules were loaded with:

```bash
sudo augenrules --load
```

They were checked with:

```bash
sudo auditctl -l
```

The configured keys are:
- `sentinelx_identity`
- `sentinelx_sudoers`
- `sentinelx_ssh_config`
- `sentinelx_process_execution`

No immutable audit configuration (`-e 2`) was applied during development, so rules can still be changed while testing.

### What these rules cover

| Rule key | Intended observation |
|---|---|
| `sentinelx_identity` | Writes/attribute changes to user and group account files. |
| `sentinelx_sudoers` | Changes to sudoers policy files. |
| `sentinelx_ssh_config` | Changes to the SSH daemon configuration file. |
| `sentinelx_process_execution` | `execve` activity for processes attributed to logged-in users with valid login UIDs, for both 64-bit and 32-bit architectures. |

These rules do not mean every file read, every network connection, or every process action on the machine is recorded. The current policy is a targeted starting point for the hackathon MVP.

---

## 7. Python project files implemented

Current implemented files:

```text
sentinelx-agent/
├── .venv/
├── collect_logs.py
├── collect_metrics.py
├── collect_audit.py
├── agent.py
└── requirements.txt
```

The `.venv` folder is the local virtual environment. The actual Python source files are described below.

### 7.1 `collect_logs.py` — SSH authentication collector

**Purpose:** Follow `/var/log/auth.log` and convert relevant new SSH log lines into JSON events.

**Recognized SSH patterns:**
- `Failed password for ... from IP port ...` → `ssh_auth_failure`
- `Accepted ... for ... from IP port ...` → `ssh_auth_success`
- `Invalid user ... from IP port ...` → `ssh_invalid_user`

**Important behaviour:**
- Starts at the end of the log by default and processes new records only.
- Supports `--from-beginning` when run standalone, for historical testing.
- Parses timestamp, username, source IP, source port and authentication method where present.
- Includes the hostname, source path, raw SSH message, event UUID and collection timestamp.
- Follows the log file and has basic inode-based handling for file replacement/rotation.
- It does not yet persist a cursor across agent restarts.

**Run standalone:**

```bash
cd ~/sentinelx-agent
source .venv/bin/activate
python -u collect_logs.py
```

### 7.2 `collect_metrics.py` — system metrics collector

**Purpose:** Sample real Ubuntu machine health and output a `server_metrics` JSON event.

**Default interval:** 5 seconds.

**Collected metrics:**
- CPU utilization percentage via `psutil.cpu_percent()`.
- RAM utilization percentage, used bytes and total bytes via `psutil.virtual_memory()`.
- Root filesystem disk utilization percentage, used bytes and total bytes via `psutil.disk_usage('/')`.
- Network upload/download bytes per second, calculated from the difference between cumulative network byte counters between samples.
- Cumulative network bytes sent and received.
- Total running process count via `psutil.pids()`.
- Hostname and operating-system/platform string.

**Run standalone:**

```bash
cd ~/sentinelx-agent
source .venv/bin/activate
python -u collect_metrics.py
```

The first network-rate sample may be zero because there is no previous sample to compare. CPU measurement is initialized before the sampling loop.

### 7.3 `collect_audit.py` — Linux Audit collector

**Purpose:** Follow `/var/log/audit/audit.log`, parse selected audit record types and emit structured JSON events.

**Selected record types:**
- `USER_AUTH`
- `USER_LOGIN`
- `USER_ACCT`
- `USER_CMD`
- `EXECVE`
- `SYSCALL`
- `CONFIG_CHANGE`
- `ANOM_LOGIN_FAILURES`
- `ANOM_LOGIN_TIME`
- `ANOM_PROMISCUOUS`
- `PATH`

**Event categories currently produced:**
- `audit_authentication`
- `audit_user_command`
- `audit_process_activity`
- `audit_configuration_change`
- `audit_anomaly`
- `audit_file_activity`

**Important fields:**
- A unique collector-generated `event_id` for each emitted record.
- `audit_event_id` made from audit timestamp and serial (for example `1797836453.193:1100`). This is important: multiple audit records such as `SYSCALL`, `EXECVE` and `PATH` can belong to one underlying audit event and should be correlated by this ID in the backend.
- `audit_record_type`, event timestamp, collection timestamp, hostname, source log path and selected parsed fields.

**Run standalone:**

```bash
cd ~/sentinelx-agent
source .venv/bin/activate
python -u collect_audit.py
```

**Known parser issue requiring verification:** In the combined test output, parsed audit `res` values appeared with a trailing apostrophe, such as `failed'` and `success'`. A replacement parser pattern and `extract_fields()` function were provided to handle single-quoted fields. The fix must be applied and retested before the backend treats `res` values as normalized booleans/status strings. Do not assume this issue is fixed until the test below passes:

```bash
python -c "from collect_audit import extract_fields; print(extract_fields(\"res='failed' uid=1000\"))"
```

Expected:

```text
{'res': 'failed', 'uid': '1000'}
```

The parser currently uses an allowlist of fields. It does not currently preserve every audit field or every `EXECVE` argument. Backend logic should not assume that a full command line is present in every audit event.

### 7.4 `agent.py` — unified local monitoring process

**Purpose:** Start all three collectors concurrently and write their events through a shared queue to standard output.

**Current behaviour:**
- Starts an SSH collector thread.
- Starts an audit collector thread.
- Starts a metrics collector thread.
- Uses a shared in-memory queue with a maximum size of 5,000 events.
- The queue writer emits each event as one JSON line to standard output.
- Operational status messages are written to standard error, keeping stdout usable as a JSON Lines stream.
- Handles Ctrl+C / SIGTERM for graceful shutdown.
- Reports a dropped-event counter if the in-memory queue becomes full and a queue insertion times out.
- Collectors start tailing new log entries; they do not replay the full historical logs by default.

**Run unified agent:**

```bash
cd ~/sentinelx-agent
source .venv/bin/activate
python -u agent.py
```

Stop with `Ctrl+C` during interactive testing.

**Current limitation:** This is a local event multiplexer only. It does not yet connect to FastAPI, send WebSocket messages, authenticate the VM, persist events to disk, receive commands, or send heartbeats. The queue is memory-only; queued events can be lost if the process or VM stops. Collector threads are daemon threads and are not yet supervised/restarted automatically if a collector exits unexpectedly.

---

## 8. Tests performed and evidence observed

### 8.1 Controlled SSH authentication test

A local SSH test was executed against the same VM using a deliberately invalid username:

```bash
ssh -o StrictHostKeyChecking=accept-new \
  -o PreferredAuthentications=password \
  -o PubkeyAuthentication=no \
  -o NumberOfPasswordPrompts=1 \
  sentinelx_demo_invalid@127.0.0.1
```

A throwaway incorrect password was entered. SSH returned:

```text
Permission denied (publickey,password).
```

This was an intentional test against `127.0.0.1`, not evidence of an external attack. It created a known-host entry for localhost on the first connection.

The collector output included records such as:

```json
{
  "event_type": "ssh_invalid_user",
  "source_ip": "127.0.0.1",
  "source_port": 58372,
  "username": "sentinelx_demo_invalid",
  "source": "/var/log/auth.log"
}
```

and:

```json
{
  "event_type": "ssh_auth_failure",
  "source_ip": "127.0.0.1",
  "username": "sentinelx_demo_invalid",
  "raw_message": "Failed password for invalid user sentinelx_demo_invalid from 127.0.0.1 port ... ssh2"
}
```

The source port is ephemeral and will differ between tests.

### 8.2 Audit test

Commands such as `id` and the SSH test generated audit records. The combined output included:
- `SYSCALL` records for executable activity such as `/usr/bin/ssh` and `/usr/bin/id`.
- `EXECVE` records.
- `PATH` records.
- `USER_LOGIN`, `USER_AUTH` and `USER_ACCT` records.
- `USER_CMD` records for sudo-related command auditing.

Several records belonging to the same audit event shared the same `audit_event_id`, confirming that the backend should correlate these records rather than treating every one as a totally unrelated activity.

### 8.3 Metrics test

The uploaded unified-agent output contained repeated `server_metrics` events at approximately five-second intervals. Observed examples included:

| Metric | Observed range in uploaded output |
|---|---:|
| CPU | Approximately 1.3%–5.8% |
| Memory utilization | Approximately 33.6%–33.9% |
| Root disk utilization | Approximately 38.5% |
| Process count | Approximately 497–500 |

Network rates and cumulative byte counters were also populated. These are values from the test run, not fixed baselines or thresholds.

### 8.4 Unified stream result

The uploaded output showed the unified agent writing:
- `server_metrics` events;
- `audit_process_activity` and `audit_file_activity` events;
- `audit_authentication` / `audit_user_command` records;
- `ssh_invalid_user` and `ssh_auth_failure` events.

This demonstrates local collection and multiplexing. It does **not** demonstrate delivery to FastAPI, Supabase persistence, dashboard rendering, AI investigation or defensive action execution.

---

## 9. Current event formats emitted by the VM agent

The following are the **current local collector formats**, not yet a finalized backend wire protocol.

### 9.1 SSH event

Typical shape:

```json
{
  "event_id": "collector-generated-uuid",
  "event_type": "ssh_auth_failure",
  "event_timestamp": "local-offset-timestamp",
  "collected_at": "local-offset-timestamp",
  "hostname": "shrav-virtual-machine",
  "source": "/var/log/auth.log",
  "source_ip": "127.0.0.1",
  "source_port": 58372,
  "username": "sentinelx_demo_invalid",
  "auth_method": null,
  "raw_message": "Failed password for invalid user ..."
}
```

Possible `event_type` values:
- `ssh_auth_failure`
- `ssh_auth_success`
- `ssh_invalid_user`

### 9.2 System metrics event

Typical shape:

```json
{
  "event_id": "collector-generated-uuid",
  "event_type": "server_metrics",
  "timestamp": "UTC-timestamp",
  "hostname": "shrav-virtual-machine",
  "operating_system": "Linux-...",
  "metrics": {
    "cpu_usage_percent": 2.5,
    "memory_usage_percent": 33.6,
    "memory_used_bytes": 5620449280,
    "memory_total_bytes": 16721100800,
    "disk_usage_percent": 38.5,
    "disk_used_bytes": 38156951552,
    "disk_total_bytes": 104556617728,
    "network_upload_bytes_per_second": 47990.26,
    "network_download_bytes_per_second": 2515777.2,
    "network_bytes_sent_total": 24589283,
    "network_bytes_received_total": 206837629,
    "process_count": 500
  }
}
```

### 9.3 Audit event

Typical shape:

```json
{
  "event_id": "collector-generated-uuid",
  "event_type": "audit_process_activity",
  "audit_record_type": "SYSCALL",
  "audit_event_id": "1797836453.193:1100",
  "event_timestamp": "UTC-timestamp",
  "collected_at": "UTC-timestamp",
  "hostname": "shrav-virtual-machine",
  "source": "/var/log/audit/audit.log",
  "fields": {
    "arch": "c000003e",
    "syscall": "59",
    "success": "yes",
    "exit": "0",
    "pid": "10844",
    "auid": "1000",
    "uid": "1000",
    "comm": "id",
    "exe": "/usr/bin/id",
    "key": "sentinelx_process_execution"
  }
}
```

### 9.4 Data normalization considerations for backend

The current collector formats are not completely uniform:
- SSH log timestamps use the VM's local timezone offset.
- Metrics and audit timestamps use UTC.
- SSH events and audit events use `event_timestamp`; metrics currently use `timestamp`.
- Audit records include `audit_event_id`; this is a correlation ID for multiple audit records.
- Every emitted record has a collector-generated UUID `event_id`.

The backend should normalize all timestamps to UTC and map the timestamp field to one canonical name, such as `event_timestamp`. Do not discard `audit_event_id`. Retain the original source fields for evidence and troubleshooting.

---

## 10. Backend integration requirements

The agent is not yet connected to FastAPI. The backend teammate should provide and agree on the following before the VM connection code is added.

### Required backend contract

1. **Agent enrollment / registration API**
   - How a new VM is registered.
   - How the backend assigns or returns a stable `server_id` / `agent_id`.
   - How an agent credential is issued, rotated and revoked.

2. **Agent WebSocket endpoint**
   - Actual URL, for example `wss://<backend-host>/ws/agent` (placeholder only).
   - Whether the agent authenticates via a bearer token header, a short-lived ticket or another documented method.
   - Required TLS/WSS configuration.
   - Reconnect and ping/pong expectations.

3. **Event message schema**
   - Accepted envelope for `ssh_auth_failure`, `ssh_auth_success`, `ssh_invalid_user`, audit events and metrics.
   - Required `server_id`, event UUID, timestamp, event type and payload fields.
   - Acknowledgement format and deduplication rules.
   - Maximum message size and rate limits.

4. **Heartbeat schema**
   - Heartbeat interval.
   - Required hostname, agent version, timestamp and status fields.
   - How the backend determines online, stale and offline status.

5. **Command protocol**
   - Exact message format for a predefined action.
   - Command ID, incident/action ID, target, expiry and allowed parameters.
   - Agent acknowledgement, execution result and error schema.
   - How approval state is verified by the backend before dispatch.

6. **Verification report schema**
   - Expected state, observed state, check type, result, evidence, timestamp and associated action ID.

### Suggested integration flow

```text
Ubuntu agent
   |-- enroll / authenticate
   |-- connect outbound to FastAPI using WSS
   |-- send security events and metrics
   |-- send heartbeat
   |-- receive only predefined approved commands
   |-- validate command locally
   |-- execute permitted operation
   |-- return execution result
   |-- perform independent read-only check
   |-- return verification evidence
   v
FastAPI backend
   |-- validate and deduplicate messages
   |-- store in Supabase
   |-- run detection / AI / approval workflow
   |-- send dashboard updates to React
```

### Important implementation rule

The VM agent must not connect directly to Supabase and must not contain the Gemini/Groq API key. The agent talks to FastAPI only. FastAPI owns database access, AI API credentials, detection, approvals and orchestration.

---

## 11. Frontend integration guidance

The React frontend should consume data from FastAPI, not read from the VM directly.

### Suggested screens and fields

**Server / Agent status**
- Hostname: `shrav-virtual-machine`
- Server ID: assigned by backend during enrollment (not available yet)
- OS/platform: from metrics event
- Agent version: to be added
- Connection status: reported by backend heartbeat/WebSocket
- Last heartbeat timestamp
- Last event received timestamp

**Live monitoring**
- SSH authentication events with type, username, source IP, source port and timestamp.
- Audit events with audit record type, key, process/executable fields and `audit_event_id`.
- Metrics cards and charts: CPU, RAM, disk, network throughput and process count.
- Filters by server, event category, time and severity once severity is assigned by backend.

**Agent Activity Centre**
- Monitoring Agent: actual VM agent connection and collection state.
- Detection Agent: backend state and detection result.
- Investigation Agent: Gemini/Groq workflow status and report.
- Response Agent: recommendation and approval state.
- Verification Agent: actual verification result returned by the VM/backend workflow.

The four backend agents must not be shown as running on VMware. The frontend displays their backend-reported status and outputs. Do not show an agent as `Active`, a threat as detected, or an action as successful unless the backend has supplied corresponding evidence.

**Incident details**
- Incident ID and server ID.
- Related source event IDs.
- For audit groups, preserve `audit_event_id` correlation.
- Rule name / detector evidence.
- Risk score and score features from backend.
- Investigation summary, facts and hypotheses.
- Response action and human approval.
- Command execution status.
- Independent verification status and evidence.

---

## 12. Known limitations and issues to resolve

These are important for the backend/frontend teams to know.

1. **No FastAPI connection yet.** `websockets` is installed, but `agent.py` currently prints JSON Lines to stdout. There is no agent WebSocket client in the current unified agent.
2. **No agent identity or authentication yet.** A stable server/agent registration and revocable credential are required.
3. **No durable buffer.** `agent.py` uses an in-memory queue with a 5,000-event limit. Events can be lost on process crash, VM shutdown, queue saturation or prolonged disconnection.
4. **No delivery acknowledgement / deduplication protocol yet.** Backend must define acknowledgements and idempotency. Collector event IDs can be used as deduplication identifiers.
5. **No heartbeat yet.** Backend cannot currently derive the VM's online/stale state from the agent.
6. **No command receiver or executor yet.** There is no code to receive or execute defensive commands.
7. **No firewall action configured.** UFW was inactive during the environment check. No firewall block action has been applied or tested.
8. **No independent verification module yet.** No actual firewall rule check has been implemented.
9. **No systemd service yet.** The unified agent has been run manually from the terminal; automatic startup/restart is not configured.
10. **Audit parser `res` field needs re-test.** The uploaded output showed a trailing apostrophe, e.g. `failed'`. A parser correction was supplied; test it before relying on these values.
11. **Timestamp naming/timezone differs by collector.** Backend should normalize timestamps to UTC and a single field name.
12. **Audit records are multi-record events.** `SYSCALL`, `EXECVE` and `PATH` records can share `audit_event_id`; backend must correlate them.
13. **Audit field coverage is intentionally limited.** The collector filters fields through an allowlist and does not capture every field/argument.
14. **Log rotation handling needs robust production testing.** The collectors implement basic rotation/truncation handling, but restart/replay/copy-truncate scenarios should be tested before relying on them operationally.
15. **Collector threads are not supervised.** If a collector thread exits due to an exception, the current agent logs the error but does not automatically restart that collector.
16. **The SSH test was local loopback.** `127.0.0.1` verifies the collector pipeline, not remote attack attribution or an external network attack.
17. **No attack prediction model exists on the VM.** The VM collects telemetry. Detection/risk calculation and AI investigation belong in the backend.

---

## 13. Security and operational constraints

- Do not place Gemini/Groq API keys in the VM agent or React frontend.
- Do not let the LLM send arbitrary shell commands.
- Backend should issue only predefined action types with validated parameters.
- Agent must independently validate command type, target, expiry and policy before execution.
- Human approval must be checked by FastAPI before dispatch.
- Protect the VM's management IP and backend connectivity from blocking actions.
- Use a test-only source IP and short TTL for the first firewall demonstration.
- Implement rollback/expiry and report failure clearly.
- Use WSS/TLS for remote agent communication.
- Store agent credentials securely and support revocation/rotation.
- Do not run the whole monitoring agent as root merely to read the current log files; current `adm` group access is sufficient for the observed files. If a privileged operation is later needed, isolate it behind a narrowly scoped executor/helper.
- Do not claim a response is successful based only on a command exit code. Verification must inspect actual system state.

---

## 14. Remaining work on the VM side, in order

### Before backend integration

- [ ] Apply and verify the single-quote audit parser correction.
- [ ] Test `agent.py` again after the parser correction.
- [ ] Normalize timestamp field names and timezone in a later agent update, or let the backend normalize at ingestion.
- [ ] Add persistent local event buffering and retry.
- [ ] Add stable agent identity / enrollment configuration.

### After backend teammate shares the API contract

- [ ] Implement outbound authenticated WSS connection.
- [ ] Send SSH, audit and metrics events using the agreed envelope.
- [ ] Send heartbeat messages.
- [ ] Handle backend acknowledgements and deduplication.
- [ ] Reconnect after network interruptions and drain buffered events.
- [ ] Confirm the events appear in Supabase and React through FastAPI.

### Defensive action and verification

- [ ] Agree with backend on the predefined action schema and allowlist.
- [ ] Implement local command validation.
- [ ] Implement the first controlled temporary source-IP block only after safe target/management-IP checks and rollback are designed.
- [ ] Report execution status and evidence.
- [ ] Implement independent read-only firewall-state verification.
- [ ] Test approval, rejection, expiry, execution failure and verification failure paths.

### Operational hardening

- [ ] Add collector supervision and controlled restart.
- [ ] Test log rotation and VM/backend disconnection.
- [ ] Configure a least-privilege systemd service after the integration is stable.
- [ ] Add agent version reporting and configuration management.
- [ ] Test the complete end-to-end flow from an actual Ubuntu event to the React dashboard and back to a verified defensive action.

---

## 15. Commands for the team to reproduce the current local test

```bash
# Enter the project and activate the virtual environment
cd ~/sentinelx-agent
source .venv/bin/activate

# Check Python source syntax
python -m py_compile \
  collect_logs.py \
  collect_metrics.py \
  collect_audit.py \
  agent.py

# Check audit service and rules
systemctl is-active auditd
sudo auditctl -s
sudo auditctl -l

# Run the unified local monitoring agent
python -u agent.py
```

While `agent.py` is running, use a second terminal to generate controlled local test activity:

```bash
# Test a deliberately invalid local SSH username.
# Enter a throwaway password when prompted; do not enter a real password.
ssh -o PreferredAuthentications=password \
  -o PubkeyAuthentication=no \
  -o NumberOfPasswordPrompts=1 \
  sentinelx_demo_invalid@127.0.0.1

# Generate ordinary process execution activity for audit testing.
id
whoami
```

The unified agent should output metrics periodically and new SSH/audit JSON records when the tests generate them. Stop the agent with `Ctrl+C`.

---

## 16. Message to frontend and backend teammates

The Ubuntu VM is prepared and the local SentinelX monitoring agent has been implemented and tested. It collects real SSH authentication events from `/var/log/auth.log`, configured audit events from `/var/log/audit/audit.log`, and CPU/RAM/disk/network/process metrics. `agent.py` combines the three collectors and emits JSON Lines locally.

The VM agent is not yet connected to FastAPI. Backend team: please provide the agent enrollment API, actual WSS endpoint, authentication method, event and metrics message schemas, heartbeat protocol, acknowledgements/deduplication requirements, and the approved-command/execution-result/verification schemas. I will implement the VM-side connection against that agreed contract.

Frontend team: please consume agent/server status, events, metrics, incidents, investigation status, response approvals and verification results from FastAPI. The VM hosts only the monitoring agent and controlled Linux action executor; the Detection, Investigation, Response and Verification workflows run in the backend and their real states should be displayed by React.

**Current proof:** local test output contains real `ssh_invalid_user` / `ssh_auth_failure` events, audit records including `SYSCALL`, `EXECVE`, `PATH` and authentication records, and repeated `server_metrics` events. This proves local collection, not yet remote delivery, AI analysis or automated defense.

---

## 17. Final status statement

The VMware/Ubuntu environment and local monitoring foundation are implemented. The three data collectors have been combined and observed working in one local JSON event stream. The next milestone is integration with the actual FastAPI backend contract. The remaining VM responsibilities are reliable event delivery, agent authentication/heartbeat, controlled command execution, independent verification and service hardening.

---

## 18. Frontend Implementation Status and Milestone Log

**Stack:** Vite (`^8.4.3`), React (`^19.3.1`), TypeScript (`~7.0.2`), Tailwind CSS v4 (`^4.3.5` via `@tailwindcss/vite`), `@tanstack/react-query` (`^5.108.9`), `lucide-react` (`^1.94.0`), `oxlint` (`^1.97.0`).  
**Design reference:** Root `code.html` (Stitch Command Centre export), adapted to the simplified Command Centre structure.  
**Backend connectivity status:** **Not connected.** The frontend currently operates strictly in an explicitly labeled demonstration shell (`Demo Mode · Awaiting Backend`) and does not claim live FastAPI connectivity, real threat detection, approvals, command execution, or verification.

### Frontend Milestone Status

| Milestone | Scope | Status | Verification |
|---|---|---|---|
| **M1** | Design tokens, Tailwind v4 `@theme`, typography, background artwork, and navigation shell | **Done (Approved)** | `pnpm lint` (0 errors, 0 warnings) & `pnpm build` (passed) |
| **M2** | Command Centre sections (Security Overview, Abstract Cyber Network, Threat Activity, Compact Server Health, Recent Security Events) with isolated `DEMO DATA` | **Done (Approved)** | `pnpm lint` (0 errors, 0 warnings) & `pnpm build` (passed) |
| **M3** | Incident Management & AI Investigation connected workspaces with isolated `DEMO DATA` | **Done (Approved & Committed `2e94e62`)** | `pnpm lint` (0 errors, 0 warnings) & `pnpm build` (passed) |
| **M4** | Response Centre (human approval/rejection UI, allowlisted policy boundaries) & Verification Centre (independent Linux state inspection UI) with honest disconnected backend boundary | **Done (Awaiting Review)** | `pnpm lint` (0 errors, 0 warnings) & `pnpm build` (passed) |
| **M5** | Live FastAPI REST + WebSocket integration (replacing M2/M3 demo datasets and wiring M4 approval/verification endpoints) | **Pending review / backend** | Not started |

### Milestone Log

#### M1 — Design Tokens, Typography, Background Artwork & Navigation Shell (2026-12-21)

**Files created or modified:**
- `frontend/index.html` *(modified)* — Enabled `dark` class on `<html>`, updated document title to `SentinelX — Command Centre`, loaded `Inter` and `IBM Plex Mono` Google Fonts, and applied dark base body classes.
- `frontend/src/index.css` *(modified)* — Migrated Stitch color palette, typography scale (`display-xl` through `mono-sm`), spacing tokens (`gutter-*`, `section`, `page-margin`), border radii, and motion tokens into Tailwind CSS v4 `@theme`; added `.sx-tech-grid`, `.sx-glow-cyan`, `.sx-glow-violet`, `.sx-reveal`, `.sx-draw-path`, and `prefers-reduced-motion` rules.
- `frontend/src/components/layout/BackgroundArtwork.tsx` *(created)* — Fixed technical grid, cyan/violet radial glows, and a reduced-motion-aware `<canvas>` ambient particle field with cleanup on unmount.
- `frontend/src/components/layout/TopNavBar.tsx` *(created)* — Sticky navigation bar with SentinelX SVG mark, simplified Command Centre section links (`Command Centre`, `Live Monitoring`, `Incidents`, `AI Investigation`, `Response Centre`, `Server Health`), `lucide-react` status icons, and an honest `Demo Mode · Awaiting Backend` status indicator.
- `frontend/src/App.tsx` *(modified)* — Wrapped application shell with `@tanstack/react-query` `QueryClientProvider`, integrated `BackgroundArtwork` and `TopNavBar`, and added an explicitly labeled M1 demonstration shell section.

**Checks run after final M1 edit:**
- `pnpm lint` (`oxlint`): **Passed** — `Found 0 warnings and 0 errors.` (`5 files`, `116 rules`).
- `pnpm build` (`tsc -b && vite build`): **Passed** — `2276 modules transformed`, built in `2.35s` (`dist/index.html` `1.05 kB`, `dist/assets/index-BsfMymIG.css` `17.19 kB`, `dist/assets/index-BdEirb7O.js` `253.95 kB`).

**Notes:**
- Live browser visual verification was not run in this step; awaiting user review of M1 before starting M2.

#### M2 — Command Centre Sections & Isolated Demonstration Data (2026-12-21)

**Implementation summary:**
Implemented the five core Command Centre sections on top of the approved M1 foundation (`BackgroundArtwork`, `TopNavBar`, Tailwind v4 `@theme` tokens), keeping all demonstration telemetry isolated from presentation components and explicitly labeled `DEMO DATA`.

**New components and files created:**
- `frontend/src/types/commandCentre.ts` *(created)* — TypeScript contracts for `SecurityPostureSummary`, `ThreatRangeDataset`, `ServerHealthSnapshot`, `SecurityEventItem`, `EventEvidenceField`, `ThreatTimeRange`, `SecurityEventCategory`, and `SecurityEventSeverity`, preserving `eventId`, `auditEventId`, `hostname`, `source`, `timestampUtc`, and `rawMessage`.
- `frontend/src/data/mockCommandCentre.ts` *(created)* — Isolated demonstration dataset (`DEMO_SECURITY_POSTURE`, `DEMO_THREAT_RANGES`, `DEMO_SERVER_HEALTH`, `DEMO_SECURITY_EVENTS`) modeled after the Ubuntu monitoring agent collector schemas (`/var/log/auth.log`, `/var/log/audit/audit.log`, `audit_event_id`, `ssh_auth_failure`, `ssh_invalid_user`, `audit_process_activity`, `audit_configuration_change`, `audit_authentication`) using neutral demo hostnames (`ubuntu-node-01`, `prod-auth-01`, `linux-server-01`).
- `frontend/src/components/overview/CyberNetworkTopology.tsx` *(created)* — Custom isometric SVG cyber network visual with cyan/violet accents, restrained `<animateMotion>` packet flow, and `prefers-reduced-motion` support.
- `frontend/src/components/overview/SecurityOverviewHero.tsx` *(created)* — Security Overview hero with `DEMO DATA · FastAPI Backend Not Connected` pill, animated circular Security Posture gauge, simulated connected-server and active-incident metrics, and `CyberNetworkTopology`.
- `frontend/src/components/telemetry/ThreatActivityChart.tsx` *(created)* — Interactive dual-series SVG waveform (`Baseline` vs. `Suspicious`), `1H`/`6H`/`24H`/`7D` timeframe tabs, series visibility toggles, clickable/keyboard-accessible critical & warning event markers, pointer crosshair scrubber (`getPointAtLength`), and responsive edge-flipping telemetry tooltip.
- `frontend/src/components/telemetry/ServerHealthStrip.tsx` *(created)* — Compact 3-column Server Health strip displaying CPU, memory, and disk utilisation with SVG bar and ring visuals.
- `frontend/src/components/events/RecentEventsPanel.tsx` *(created)* — Recent Security Events list displaying SSH and Linux audit events with `All`/`Critical`/`Warning`/`Info` severity filtering and expandable collector telemetry drawers (`Source Log`, `Event ID`, `Audit Correlation`, `raw_message`).

**Modified files:**
- `frontend/src/App.tsx` *(modified)* — Replaced M1 placeholder content with `SecurityOverviewHero`, `ThreatActivityChart`, `ServerHealthStrip`, and `RecentEventsPanel` fed from `mockCommandCentre.ts`.

**Demonstration data disclosure:**
- All values across Security Overview (`94.2` posture score, `1 / 1` server count, `2` active incidents), Threat Activity waveforms (`1H`/`6H`/`24H`/`7D`), Server Health (`5.4%` CPU, `33.8%` RAM, `38.5%` disk), and Recent Security Events (`5` SSH/audit items) are **DEMO DATA** defined in `frontend/src/data/mockCommandCentre.ts`.
- Top navigation continues to report `Demo Mode · Awaiting Backend`.

**Current frontend limitations:**
- No FastAPI REST or WebSocket client is connected yet; metrics and events are static local demonstration snapshots.
- Focused AI Investigation, Human Approval controls, Command Execution status, and Independent Verification evidence views are deferred until M3 / backend contract alignment.
- `TopNavBar.tsx` retains `#ai-investigation` and `#response-status` links from M1 for planned M3 sections (those target sections are not rendered in M2).
- Mobile drawer menu is not yet implemented for `< md` viewports (`TopNavBar` links remain `hidden md:flex` as approved in M1).

**Checks run after final M2 edit (post-UI corrections):**
- Frontend identifier scan (`frontend/index.html` and `frontend/src/`): **0** matches for internal teammate names or personal development-machine identifiers.
- `pnpm lint` (`oxlint`): **Passed** — `Found 0 warnings and 0 errors.` (`12 files`, `116 rules`).
- `pnpm build` (`tsc -b && vite build`): **Passed** — `2282 modules transformed`, built in `620ms` (`dist/index.html` `1.05 kB`, `dist/assets/index-CSLQmdqV.css` `28.50 kB`, `dist/assets/index-Dxpn7QGK.js` `287.43 kB`).

#### M2 UI Correction — Removal of Internal Teammate & Personal VM References (2026-12-21)

- Audited `frontend/index.html` and all files under `frontend/src/` for personal teammate names and development-machine identifiers.
- Updated `frontend/src/data/mockCommandCentre.ts` to replace personal development-machine identifiers (`shrav-virtual-machine`) and local account references with neutral SOC demonstration examples (`ubuntu-node-01`, `prod-auth-01`, `linux-server-01`, `ops-admin`, `deploy-test`, `svc-backup`, and RFC 5737 TEST-NET IP `198.51.100.42`) and clear security operations descriptions (e.g., `Linux server · Sudoers configuration modified (Demo)`).
- Verified that all reusable UI components (`CyberNetworkTopology.tsx`, `SecurityOverviewHero.tsx`, `ServerHealthStrip.tsx`, `RecentEventsPanel.tsx`) accept hostnames dynamically via props/data rather than hardcoding host identifiers.

#### M2 Final Correction — Server Health Process Count Label (2026-12-21)

- Updated `DEMO_SERVER_HEALTH.cpuDetail` in `frontend/src/data/mockCommandCentre.ts` from `'498 active processes'` to `'498 processes'` to accurately reflect `psutil.pids()` (total process count rather than actively executing processes), leaving layout and component structure unchanged.

#### M3 — Incident Management & AI Investigation Workspaces (2026-12-21)

**Implementation summary:**
Implemented two connected product workspaces on top of the preserved M1/M2 foundation: **Incident Management** and **AI Investigation**, wired into the top navigation bar and mobile page switcher without adding external routing dependencies. Command Centre (`M2`) remains unchanged.

**New components and files created:**
- `frontend/src/types/incidents.ts` *(created)* — Strongly typed contracts for `SecurityIncident`, `IncidentSeverity` (`critical | high | medium | low`), `IncidentStatus`, `InvestigationStatus`, `EvidenceClassification` (`confirmed | hypothesis`), `TimelineEvidenceItem`, `AiFindingItem`, `RiskFactor`, `EvidenceGraphNode`, `EvidenceGraphEdge`, and `RecommendedDefensiveAction`.
- `frontend/src/data/mockIncidents.ts` *(created)* — Isolated demonstration dataset (`DEMO_INCIDENTS`) covering `critical`, `high`, `medium`, and `low` incidents (`INC-2026-0104` through `INC-2026-0101`) using neutral infrastructure hostnames (`ubuntu-node-01`, `prod-auth-01`, `linux-server-01`, `edge-bastion-02`), preserving `event_id` and `audit_event_id` correlation fields, and explicitly separating confirmed telemetry from AI hypotheses.
- `frontend/src/components/incidents/IncidentDetailPanel.tsx` *(created)* — Detailed incident view showing Incident ID, severity/status badges, affected host, UTC timestamp, risk score bar, detection rule, side-by-side **Confirmed Evidence** vs. **Investigation Hypotheses (Unverified · DEMO)** blocks, chronological SSH & Linux audit evidence timeline, and **Open AI Investigation** navigation action.
- `frontend/src/components/incidents/IncidentManagementPage.tsx` *(created)* — Master-detail Incident Management workspace with `DEMO DATA` disclosure, severity totals, search input (incident ID, host, IP, rule), severity filter tabs (`All`/`Critical`/`High`/`Medium`/`Low`), status filter dropdown, and functional incident selection.
- `frontend/src/components/investigation/EvidenceRelationshipGraph.tsx` *(created)* — Data-driven SVG neural evidence graph rendering incident-specific nodes, confidence-weighted edges (dashed for hypothesis links), and interactive node inspection.
- `frontend/src/components/investigation/AiInvestigationPage.tsx` *(created)* — AI Investigation workspace with `DEMO AI INVESTIGATION · No Live LLM Connected` indicator, incident switcher, investigation status badge, confidence assessment bar with explanation, confirmed-fact vs. AI-hypothesis findings, `EvidenceRelationshipGraph`, weighted risk assessment factors, correlated security events, and policy-gated recommended defensive actions (inspection preview only; no browser-side command execution).

**Modified files:**
- `frontend/src/components/layout/TopNavBar.tsx` *(modified)* — Wired `Incidents` and `AI Investigation` navigation links, cross-section navigation on Command Centre, disabled/planned treatment for `Response Centre` (`M4`), and a compact `md:hidden` mobile page switcher.
- `frontend/src/App.tsx` *(modified)* — Added page state switching between `command-centre`, `incidents`, and `investigation`, preserving selected `incidentId` across views and keeping the M2 Command Centre intact.

**Demo-only functionality & current limitations:**
- All incidents, AI findings, confidence percentages, risk factors, and defensive recommendations are isolated demonstration data (`DEMO_INCIDENTS`) with no live LLM/Gemini/Groq calls or FastAPI connection.
- Action recommendations display an execution-policy preview notice only; human approval state changes, command dispatch, and independent Linux verification await M4 / FastAPI integration.
- Live browser visual verification was not automated in this turn; build and lint checks passed after the final edit.

**Checks run after final M3 edit:**
- Frontend identifier scan (`frontend/index.html` and `frontend/src/`): **0** matches for internal teammate names or personal development-machine identifiers.
- `pnpm lint` (`oxlint`): **Passed** — `Found 0 warnings and 0 errors.` (`18 files`, `116 rules`).
- `pnpm build` (`tsc -b && vite build`): **Passed** — `2287 modules transformed`, built in `904ms` (`dist/index.html` `1.05 kB`, `dist/assets/index-C0B4S9D9.css` `36.78 kB`, `dist/assets/index-KmtYYviI.js` `341.07 kB`).

#### M4 — Response Centre & Independent Verification Centre (2026-12-21)

**Implementation summary:**
Implemented the M4 **Response & Verification Centre** and shared project knowledge (`AGENTS.md`) on top of the committed M1–M3 baseline (`2e94e62`), keeping all M1–M3 pages visually unchanged. No additional mocked operational records, fake approvals, synthetic execution results, or fabricated verification evidence were introduced; when FastAPI is disconnected, the UI renders an honest unavailable/disconnected state with disabled approval controls.

**New components and files created:**
- `AGENTS.md` *(created at repo root)* — Shared agent ruleset covering architecture, Rakesh/Shrav team responsibilities, tech stack, frontend conventions, backend boundaries, non-fabrication rules, allowlist/approval constraints, explainability/verification rules, and mandatory reading of `SentinelX_VM_Implementation_Handoff.md`.
- `frontend/src/types/response.ts` *(created)* — Strongly typed frontend domain models for `ResponseRecommendation`, `ResponseApprovalStatus`, `AllowlistedActionPolicy`, `IndependentVerificationRecord`, `VerificationResultStatus` (`verified | failed | inconclusive`), `ResponseCentreSnapshot`, and `ApprovalDecisionPayload`.
- `frontend/src/services/responseService.ts` *(created)* — Backend integration boundary (`fetchResponseCentreState`, `submitApprovalDecision`, `BackendUnavailableError`, and static guardrail definitions `ALLOWLISTED_ACTION_POLICIES`). Returns `{ backendConnected: false, recommendations: [], verifications: [] }` until FastAPI contracts are confirmed.
- `frontend/src/components/response/ResponseApprovalSection.tsx` *(created)* — Controlled Response & Approval Queue rendering all 8 required operational/approval/expiry/rollback/execution fields, disabled `Approve Action` / `Reject Action` controls while disconnected, and predefined allowlisted action policy guardrails (prohibiting arbitrary AI shell commands).
- `frontend/src/components/response/VerificationCentreSection.tsx` *(created)* — Independent Verification Centre displaying result-state definitions and filters (`All`, `Verified`, `Failed`, `Inconclusive`), the rule that command exit code `0` is never sufficient proof, and the 7-field inspection layout in an honest awaiting-integration state while disconnected.
- `frontend/src/components/response/ResponseCentrePage.tsx` *(created)* — Page container with honest connectivity status (`Backend Disconnected · Awaiting FastAPI Contract`), sub-view tabs (`Combined View`, `Response Approvals`, `Verification Centre`), and composition of `ResponseApprovalSection` and `VerificationCentreSection`.

**Modified files:**
- `frontend/src/components/layout/TopNavBar.tsx` *(modified)* — Enabled `Response Centre` in desktop navigation and added `Response Centre` to the mobile navigation switcher.
- `frontend/src/App.tsx` *(modified)* — Wired `@tanstack/react-query` (`useQuery` on `fetchResponseCentreState`) and page switching for `'response'` (`ResponseCentrePage`) while preserving M1–M3 views intact.

**Technical decisions & non-fabrication guarantees:**
- Kept presentation components decoupled from backend transport via `frontend/src/services/responseService.ts`.
- Disabled approval/rejection buttons whenever `!backendConnected` and made `submitApprovalDecision` throw `BackendUnavailableError` so no local fake state transitions can occur.
- Preserved M2 (`mockCommandCentre.ts`) and M3 (`mockIncidents.ts`) demonstration datasets strictly isolated and labeled `DEMO DATA`; they will **not** be promoted into production services.

**Demo dataset replacement requirements (for M5 / live FastAPI wiring):**
- `frontend/src/data/mockCommandCentre.ts` (`DEMO_SECURITY_POSTURE`, `DEMO_THREAT_RANGES`, `DEMO_SERVER_HEALTH`, `DEMO_SECURITY_EVENTS`) → replace via FastAPI REST + WebSocket feeds for live server heartbeats, `server_metrics`, SSH/audit event streams, and posture/incident counts.
- `frontend/src/data/mockIncidents.ts` (`DEMO_INCIDENTS`) → replace via FastAPI REST endpoints returning real backend incidents, correlated `event_id` / `audit_event_id` timelines, and Gemini/Groq investigation outputs.
- `frontend/src/services/responseService.ts` → wire `fetchResponseCentreState` and `submitApprovalDecision` only after Shrav confirms the exact FastAPI routes and schemas.

**Proposed integration contracts requiring Shrav's confirmation (do not hardcode before confirmation):**
1. **Response queue & approval API:** FastAPI endpoints to list pending/historical `ResponseRecommendation` items and submit operator `approve` / `reject` decisions with operator identity, timestamp, and optional reason.
2. **Command execution & expiry tracking:** FastAPI/WebSocket events reporting `dispatched`, `executed`, `failed`, or `expired` states alongside TTL and rollback metadata.
3. **Independent verification API:** FastAPI endpoints/events returning `IndependentVerificationRecord` (`verified | failed | inconclusive`, expected state, observed Linux state, read-only verification method, UTC timestamp, and observed command/firewall evidence).
4. **Telemetry & incident APIs:** Confirmed REST + dashboard WebSocket contracts for servers/heartbeats, `server_metrics`, SSH/audit events, incidents, and AI investigations, plus CORS/WS origin allowance for `http://localhost:5173`.

**Checks run after final M4 review corrections:**
- Internal identifier scan (`frontend/index.html` and `frontend/src/`): **0** matches for internal teammate names or personal development-machine identifiers.
- `pnpm lint` (`oxlint`): **Passed** — `Found 0 warnings and 0 errors.` (`23 files`, `116 rules`).
- `pnpm build` (`tsc -b && vite build`): **Passed** — `2291 modules transformed`, built in `958ms` (`dist/index.html` `1.05 kB`, `dist/assets/index-0sRzj00H.css` `38.21 kB`, `dist/assets/index-YcYQeR0o.js` `378.43 kB`).
- **Vite SSR & Guardrail Verification (`renderToStaticMarkup`):** **Passed** — confirmed `TopNavBar` excludes standalone `Server Health` and renders the 5 synchronized nav links (`#overview`, `#threat-activity`, `#incidents`, `#ai-investigation`, `#response-status`), `ResponseCentrePage` renders `"No response records available"` and `"Proposed Defensive Action Policies — Pending Backend Implementation"` alongside all 3 tab labels (`Combined View`, `Response Approvals`, `Verification Centre`), `Approve Action` / `Reject Action` buttons are `disabled` (`2` disabled buttons), all `4` verification result filter buttons (`All`, `Verified`, `Failed`, `Inconclusive`) are `disabled` when `verifications` is empty while the 3 outcome explanations remain visible, and `submitApprovalDecision` rejects with `BackendUnavailableError`.
- **Automated browser check (`chrome_devtools` MCP):** Not completed because Chrome remote debugging was not active (`Could not find DevToolsActivePort ... ENOENT`). Live interactive browser click-through (Response Centre tab switching and URL hash transitions) remains for Rakesh's local browser review at `http://localhost:5173/`.

#### M4 Review Corrections & Navigation Refinement (2026-12-21)

- **Honest status wording:** Replaced `"0 fabricated records"` with `"No response records available"` in `ResponseCentrePage.tsx`, and updated `responseService.ts` / `ResponseApprovalSection.tsx` / `App.tsx` to explain that actual response and verification records will appear after FastAPI integration.
- **Policy ownership clarity:** Renamed `"Allowlisted Action Policy Boundaries"` to `"Proposed Defensive Action Policies — Pending Backend Implementation"` in `ResponseApprovalSection.tsx` and clarified that command allowlisting and enforcement belong to FastAPI and the Ubuntu agent, not React.
- **Verification filter gating:** Disabled `All`, `Verified`, `Failed`, and `Inconclusive` filter tabs in `VerificationCentreSection.tsx` (`disabled` + `aria-disabled`) while `verifications.length === 0`, keeping the 3 outcome definition cards visible as explanations.
- **URL/hash synchronization:** Updated `App.tsx` (`resolveRouteFromHash`, `syncUrlHash` via `window.history.pushState`, and `hashchange` / `popstate` listeners) so transitions across Command Centre (`#overview`), Live Monitoring (`#threat-activity`), Incidents (`#incidents`), AI Investigation (`#ai-investigation`), and Response Centre (`#response-status`) always keep `window.location.hash` synchronized (e.g., Response Centre never remains at `#threat-activity`).
- **Navigation refinement:** Removed the standalone `Server Health` item from `TopNavBar.tsx` while keeping `ServerHealthStrip` and its underlying types inside the Command Centre (`#server-health` section preserved). Clarified this navigation architecture in `AGENTS.md`.

**Current limitations:**
- FastAPI backend is not connected; Response Centre displays empty/unavailable operational states with disabled approval actions.
- Automated headless/DevTools browser inspection was blocked by Chrome remote debugging not being enabled on the host.

**Next development milestone:**
- **M5** (pending Rakesh's review of M4 and Shrav's confirmed FastAPI REST/WebSocket contracts): Connect React Query + WebSocket services to FastAPI, replace M2/M3 demo datasets with live backend responses, and test end-to-end Ubuntu VM → FastAPI → React approval and verification flows.

#### M5 Frontend Product Shell — Real-Data Boundary Rebuild (2026-12-21)

**Implementation summary:**
- Replaced the runtime hash-based demo shell with React Router routes for `/login`, `/dashboard`, `/agents`, `/servers`, `/servers/:id`, and `/profile`.
- Added Supabase Auth provider and JWT-aware protected-route support. Supabase is not loaded unless public environment variables are configured.
- Added a typed API client under `frontend/src/api/client.ts` and centralized backend contracts under `frontend/src/types/contracts.ts`.
- Added authenticated dashboard WebSocket support with Live, Reconnecting, and Offline status and exponential reconnect backoff.
- Removed mock datasets from runtime dashboard, incident, agent, server, and profile paths. No metrics, events, incidents, agent stages, server records, or verification outcomes are generated in the frontend.
- Added the dashboard, multi-agent command centre, fleet/server detail, and profile experiences with loading, empty, offline, error, and “Not available yet” states.
- Preserved the dark SOC design tokens and added reusable panel, button, severity badge, and empty-state components.

#### M5 Agent Scan Workflow (2026-12-21)

**Implementation summary:**
- Added a server scan bar to the existing Agents page with OS and registered-server filters, a 5m/15m/1h time window, start/new scan actions, online-server validation, and status messaging.
- Added the four-stage Detection, Investigation, Response, and Verification scan cards with backend-driven waiting/running/approval/completed/skipped/failed states, real elapsed time, expanding results, and reduced-motion scanning behavior.
- Added typed scan contracts and scan API handling for `POST /api/v1/scans`, `GET /api/v1/scans/{scan_id}`, dashboard `scan.updated` / `agent.run` WebSocket updates, reload restoration, reconnect refetch, 404/409 handling, no-threat skipping, and response-action approval/rejection reuse.
- Added no fake scan progress. WebSocket messages and restored API state are the only sources of card transitions.

**Files changed for this milestone:**
- `frontend/src/pages/AgentsPage.tsx`
- `frontend/src/api/client.ts`
- `frontend/src/types/contracts.ts`
- `frontend/src/hooks/useDashboardSocket.ts`
- `frontend/src/index.css`
- `SentinelX_VM_Implementation_Handoff.md`

**Checks:**
- `npm run build`: **Passed** — strict TypeScript and Vite production build completed successfully.
- Live FastAPI, WebSocket scan messages, and the scan endpoints were not available in this workspace and were not fabricated or live-tested.

#### Backend & Integration Milestone (2026-12-21)

**Implementation summary:**
- Added a FastAPI application, SQLAlchemy async database models, REST routes, agent and dashboard WebSockets, SSH/audit detection, bounded AI investigation service, response policy, verification persistence, scan restoration endpoints, Docker Compose, and pytest coverage.
- Added `/ws/agent` envelope validation, UTC timestamp normalization, `event_id` deduplication, SSH/Audit metric ingestion, heartbeat and inventory handling, ACKs after database commit, and real agent-command broadcast support.
- Added an outbound Ubuntu agent implementation with persistent agent UUID, SQLite unsent-message queue, heartbeat, inventory, metrics, reconnecting WebSocket behavior, and a root-owned allowlisted firewall-helper stub.
- Removed the frontend Supabase client dependency and login gate. Frontend API and WebSocket configuration now uses `VITE_API_URL` and `VITE_WS_URL`; Profile stores the operator name locally for approval audit payloads.
- No live Supabase database, Gemini/Groq provider, VM agent connection, SSH attack, UFW execution or independent verification was available in this workspace. Those flows remain real-data integrations and are not represented by fabricated UI or test results.

**Checks:**
- Backend pytest: **4 passed**.
- Frontend `npm run build`: **Passed** — strict TypeScript and Vite production build completed successfully.
- Live backend health: **Passed** — `GET /api/v1/health` returned `{"status":"ok","database":"connected"}` using the local SQLite development fallback.

#### Backend Folder Separation (2026-12-21)

**Implementation summary:**
- Moved the FastAPI application, database models, routes, detection, agents, orchestration, response, WebSocket, migrations, tests, requirements, Docker configuration, environment template, and backend runner into [backend/](/C:/Users/Shravani/Desktop/SentinelX/backend).
- Updated Docker Compose to build from [backend/](/C:/Users/Shravani/Desktop/SentinelX/backend) and retained the backend's `app.main:app` Uvicorn entrypoint.
- Kept the frontend API and WebSocket configuration unchanged at `VITE_API_URL=http://127.0.0.1:8000` and `VITE_WS_URL=ws://127.0.0.1:8000/ws/dashboard`.

**Checks:**
- Backend pytest from [backend/](/C:/Users/Shravani/Desktop/SentinelX/backend): **4 passed**.
- Frontend `npm run build`: **Passed**.
- Backend started from [backend/](/C:/Users/Shravani/Desktop/SentinelX/backend) and `GET /api/v1/health`: **Passed**.

#### Frontend-Backend Connectivity Verification (2026-12-21)

**Implementation summary:**
- Added explicit frontend local defaults for `VITE_API_URL=http://127.0.0.1:8000` and `VITE_WS_URL=ws://127.0.0.1:8000/ws/dashboard`.
- Restarted Vite explicitly on `127.0.0.1:5173` and retained the FastAPI listener on `127.0.0.1:8000`.
- Updated the dashboard unavailable-state text to name the FastAPI base URL.

**Checks:**
- Frontend dashboard: `HTTP 200` from `http://127.0.0.1:5173/dashboard`.
- Backend health: `{"status":"ok","database":"connected"}`.
- Servers REST endpoint: reached successfully and returned `[]` because no agent is registered.
- Dashboard summary REST endpoint: reached successfully and returned zero real counts.
- CORS: frontend origin `http://127.0.0.1:5173` is allowed.
- Dashboard WebSocket: a probe connected successfully to `ws://127.0.0.1:8000/ws/dashboard`.

#### VMware Host API Configuration (2026-12-21)

**Implementation summary:**
- Updated the frontend API and WebSocket constants to `http://192.168.118.1:8000` and `ws://192.168.118.1:8000/ws/dashboard`.
- Updated `.env.local`, `.env.example`, backend CORS origins, Docker bindings, and the root README accordingly.
- Retained both the frontend environment-variable override and VMware-host fallback values.

**Checks:**
- Confirmed the host address `192.168.118.1` exists on VMware Network Adapter VMnet8.
- Backend health through VMnet8: **Passed**.
- CORS preflight for `http://127.0.0.1:5173`: **Passed**.
- Dashboard WebSocket through `ws://192.168.118.1:8000/ws/dashboard`: **Passed**.
- Frontend build: **Passed**.

#### Agent Heartbeat Fix (2026-12-21)

**Implementation summary:**
- Updated `/ws/agent` `hello` handling to set `last_heartbeat` immediately and broadcast `server.status`.
- Added 5-second server refetching and server-status WebSocket invalidation/refetch on the Agents page.
- Updated server detail status calculation to use heartbeat age.
- Updated the Ubuntu agent to report the real Linux distribution name and connected VMnet8 IP.

**Current limitation:**
- The screenshot server remains Offline until the Ubuntu agent actually connects to `/ws/agent` and sends `hello` or `heartbeat`. No fake heartbeat or online state is generated in the frontend.

#### Ollama AI Provider Integration (2026-12-21)

**Implementation summary:**
- Added `OLLAMA_API_KEY`, `OLLAMA_BASE_URL`, and `OLLAMA_MODEL` to backend configuration and `.env.example`.
- Updated the Investigation Agent to call Ollama through `/api/chat` and fall back to `/v1/chat/completions`.
- Added optional bearer authorization for hosted Ollama-compatible endpoints.
- Added JSON output parsing for plain and fenced model responses.
- Added Ollama configuration details to `/api/v1/health` for provider/model visibility.

**Secret handling:**
- API credentials belong only in `backend/.env`.
- No Ollama key is included in frontend environment variables or source.
- Local Ollama normally leaves `OLLAMA_API_KEY` empty.

**Checks:**
- Backend pytest: **6 passed**.
- Frontend build: **Passed**.
- Python syntax check: **Passed**.
- Live Ollama availability was not tested because a running Ollama model endpoint was not provided.

#### Ordered Real Scan Pipeline (2026-12-21)

**Implementation summary:**
- Added [backend/app/orchestration/scan.py](/C:/Users/Shravani/Desktop/SentinelX/backend/app/orchestration/scan.py) to execute real windowed scans.
- `POST /api/v1/scans` now starts a background scan task instead of creating an inert scan row.
- The executor reads real events and metrics in the selected 5m/15m/60m window.
- Runs Detection, Investigation, Response, and Verification stages sequentially through persisted progress and WebSocket `scan.updated` broadcasts.
- Investigation uses the configured Ollama provider and bounded telemetry evidence.
- Threat findings with a valid block target create a real proposed `ResponseAction`; protected targets and no-threat findings skip later stages.
- Added cancellation guards and frontend handling for `scan.updated` payload envelopes.

**Checks:**
- Python scan/API syntax: **Passed**.
- Backend pytest: **6 passed**.
- Frontend production build: **Passed**.
- Ollama response quality, VM heartbeat and live UFW verification require the real Ubuntu agent and Ollama service and were not fabricated.

#### Scan Cancellation and Time Window (2026-12-21)

**Implementation summary:**
- Added `POST /api/v1/scans/{scan_id}/cancel` to cancel a real running scan record and broadcast `scan.updated`.
- Added a Stop Scan button to the Agents page and stale active-scan cleanup after reload.
- Cancelled the previously persisted running scan `b75ef6c8-2784-4d17-b005-4172ecd2312d`.

**Time window meaning:**
- 5m scans the last five minutes.
- 15m scans the last fifteen minutes.
- 1h scans the last sixty minutes.
- It changes the backend scan window sent as `window_minutes`; it does not add fake progress or reduce server runtime.

#### Four-Agent Backend Formula Modules (2026-12-22)

**Files created or modified:**
- `backend/app/agents/common.py` — shared clamping, weighted-risk, severity, response-utility and verification-score helpers.
- `backend/app/agents/detection_agent.py` — Pydantic detection input/output and configurable weighted detection formula.
- `backend/app/agents/investigation_agent.py` — Pydantic wrapper around the existing bounded Gemini/Groq/Ollama investigation service.
- `backend/app/agents/response_agent.py` — Pydantic response utility and existing allowlist/protected-IP policy wrapper.
- `backend/app/agents/verification_agent.py` — Pydantic verification result model and score/status calculation; no live state is fabricated.
- `backend/app/config.py` — added detection weights, response thresholds and verification thresholds with deterministic defaults.
- `backend/app/detection/detector.py` — now uses the shared detection formula and severity helper.
- `backend/app/orchestration/scan.py` — uses the detection, investigation and response agent modules while preserving real telemetry boundaries.
- `backend/app/orchestration/workflow.py` — uses the investigation agent module for Gemini/Groq/Ollama provider handling.
- `backend/tests/test_detection.py` — added worked formula tests for detection, response utility and verification statuses.

**Implemented behavior:**
- Detection is a weighted 0–100 risk calculation with deterministic severity classification.
- Investigation uses the existing provider configuration and returns bounded, schema-validated provider output.
- Response utility is calculated in backend code; dispatch still requires existing target validation and explicit human approval.
- Verification calculates status only from supplied check observations. No VM or UFW result is generated as a positive verification without a real report.

**Demo-only boundary:** Formula worked examples are unit-test data only. They are not inserted into incidents, dashboards or verification records.

**Checks:**
- Backend focused pytest: `tests/test_detection.py tests/test_ollama.py` passed: **8 passed**.

**Remaining integration gaps:**
- Live Gemini/Groq credentials and provider availability require real configuration and network access.
- The Ubuntu agent WebSocket, approved command executor and independent read-only UFW/nftables verifier remain outstanding.
- Verification reports must come from the real Ubuntu agent; no live verification result is fabricated.

**Gemini migration correction (2026-12-22):**
- The hosted Ollama 402 failure was traced to unavailable/exhausted hosted credits and a live Ollama API key was removed from `backend/.env.example`.
- Gemini is now the active provider in `backend/.env` and `/api/v1/ai/test`; `GEMINI_MODEL=gemini-2.5-flash` is the verified live test model.
- Live provider test: `/api/v1/ai/test` returned `configured=true`, provider `gemini`, model `gemini-2.5-flash`, and a valid JSON success result.
- Ollama remains in the backend only as an optional legacy/fallback implementation and must not be presented as the active provider.

**Formula implementation status (2026-12-22):**
- Added exact `percentage()` and `weighted_average()` helpers.
- Detection module includes velocity, authentication ratio, robust z-score, behavioural scoring, criticality and configurable severity bands.
- Investigation module includes evidence-quality feature calculation and 93.0 worked-example support.
- Response module implements `block_ip`/`alert_only` utility equations and a second safety-gate helper.
- Verification module implements C1-C4 pass/None checks, 100/75/Failed worked cases and the specified status names.

