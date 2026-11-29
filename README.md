# Active Deception Honeypot

> A low-interaction **SSH honeypot** in pure Python. It pretends to be an old, vulnerable Ubuntu SSH server, records everyone who touches it, and checks each visitor's IP against the **AbuseIPDB** threat-intelligence database.

|  |  |
| - | - |
| **Version** | 1.0.0 |
| **Author** | Akula Ashrith |
| **Platform** | EndeavourOS (Arch Linux), Python 3.11+ |
| **Licence** | MIT (see [`LICENSE`](file:///home/ashrith/Documents/Project/active-deception-honeypot/LICENSE)) |
| **Status** | Working lab build. Setup and the full attack simulation pass on the target laptop (EndeavourOS, 28 Nov 2026): 25/25 expected events logged. Results: [`docs/TEST_PLAN.md`](file:///home/ashrith/Documents/Project/active-deception-honeypot/docs/TEST_PLAN.md). |



## Table of contents

1. [Words you need (glossary)](#1-words-you-need-glossary)

2. [What this project is](#2-what-this-project-is)

3. [Architecture](#3-architecture)

4. [Quick start (EndeavourOS)](#4-quick-start-endeavouros)

5. [Manual steps only you can do](#5-manual-steps-only-you-can-do)

6. [Configuration](#6-configuration)

7. [Log format and sample alert](#7-log-format-and-sample-alert)

8. [MITRE ATT&CK mapping](#8-mitre-attck-mapping)

9. [Motivation — why I built it](#9-motivation--why-i-built-it)

10. [Why this direction — design decisions](#10-why-this-direction--design-decisions)

11. [Long-term plan (roadmap)](#11-long-term-plan-roadmap)

12. [Project assessment](#12-project-assessment)

13. [Build log: problems, errors, and how they were solved](#13-build-log-problems-errors-and-how-they-were-solved)

14. [Known limitations](#14-known-limitations)

15. [Legal and ethical use](#15-legal-and-ethical-use)

16. [Repository layout](#16-repository-layout)

17. [References](#17-references)


## 1. Words you need (glossary)

| Term | Plain-English meaning |
| - | - |
| **Honeypot** | A fake system that exists only to be attacked. Real users never touch it, so *any* connection to it is suspicious. |
| **Low-interaction honeypot** | A honeypot that only *pretends* at the surface (sends a greeting, then hangs up). Very safe, because there is no real login or shell to break into. |
| **Deception** | Defence by lying to the attacker: making them waste time on something fake while you watch. |
| **Port** | A numbered "door" on a computer. SSH normally uses door 22; this honeypot uses 2222. |
| **Socket** | The piece of code that opens a port and talks over it. |
| **TCP handshake** | The 3-step "hello" (SYN → SYN-ACK → ACK) that opens a TCP connection. |
| **Banner** | The first line an SSH server sends, e.g. `SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.1`. Scanners read it to guess the software and version. |
| **Fingerprinting** | Working out what software a server runs from how it answers. `nmap -sV` does this. |
| **Threat intelligence (TI)** | Shared data about known attackers. Here: AbuseIPDB's 0–100 "abuse confidence score" for an IP. |
| **IOC** | *Indicator of Compromise*: a piece of evidence such as a bad IP address. |
| **SIEM** | *Security Information and Event Management*: a tool (Splunk, Elastic, Wazuh) that collects logs from many machines and raises alerts. |
| **JSONL** | "JSON Lines": one JSON object per line. Easy for SIEMs to read. |
| **MITRE ATT&CK** | A public catalogue of attacker techniques, each with an ID (e.g. T1046). Used so every security team talks about attacks the same way. |
| **nftables** | Linux's built-in firewall / packet-rewriting system. Used here to redirect port 22 to 2222. |
| **Virtual environment (venv)** | A private Python folder just for one project, so its libraries don't touch the system Python. |



## 2. What this project is

The honeypot listens on TCP port **2222** and does four things to every visitor:

1. **Deceives** by instantly sending a fake, outdated SSH banner. Nmap then reports `OpenSSH 8.2p1 Ubuntu`: an old version that looks juicy to an attacker.

2. **Observes** by reading the visitor's reply. Real SSH tools announce themselves (e.g. `SSH-2.0-OpenSSH_9.6p1`, `SSH-2.0-libssh`), which reveals the attacker's tooling.

3. **Enriches** by looking up the source IP on AbuseIPDB to see if the rest of the internet has already reported it.

4. **Records** to a human-readable alert log and a machine-readable JSONL event log, with a severity and MITRE ATT&CK tags on every event.

It **never** gives a real login, never runs a command, and refuses to run as root.


## 3. Architecture

### 3.1 Data flow

```
flowchart LR
    A[Attacker / Scanner<br/>nmap, ssh, nc] -- "TCP :22 (optional)" --> R{{nftables redirect<br/>22 → 2222}}
    A -- "TCP :2222" --> H
    R --> H[honeypot.py<br/>socket listener<br/>1 thread per visitor]
    H -- "① fake SSH banner" --> A
    A -- "② client banner" --> H
    H -- "③ after hang-up:<br/>HTTPS GET /api/v2/check" --> T[(AbuseIPDB API)]
    T -- "abuse score, country, ISP" --> H
    H -- "④" --> L1[logs/honeypot_alerts.log<br/>for humans]
    H -- "④" --> L2[logs/events.jsonl<br/>for SIEM / scripts]
```

### 3.2 How a packet reaches the script (OS level)

1. Your laptop has two network interfaces: the **loopback** `lo` (127.0.0.1, "this machine talking to itself") and your **Wi-Fi/Ethernet** card (e.g. 192.168.1.x).

2. The script binds to `0.0.0.0:2222`, meaning "port 2222 on *every* interface".

3. When a packet arrives for port 2222, the Linux kernel finishes the TCP handshake and puts the connection in a queue. `accept()` takes it out of the queue and gives it to the script.

4. *(Optional)* With `scripts/redirect_port22.sh on`, nftables rewrites packets headed to port **22** so they land on **2222**. The attacker sees "port 22 = SSH", exactly as in the original design diagram, but the honeypot still runs as a normal user (ports below 1024 normally need root).

### 3.3 Per-connection sequence

```
Attacker                   honeypot.py                         AbuseIPDB
   |---- TCP connect ------->|                                      |
   |<--- "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.1" (instant)        |
   |---- "SSH-2.0-<tool>" -->|  (read up to 256 bytes, 5 s timeout) |
   |<--- connection closed --|                                      |
   |                         |---- GET /check?ipAddress=… --------->|  (skipped for private IPs,
   |                         |<--- {abuseConfidenceScore: 87, …} ---|   cached 6 h, daily budget)
   |                         |-- write alerts.log + events.jsonl    |
```

**Key design point:** the banner is sent *before* the slow internet lookup, so a scanner always gets an instant, realistic reply.


## 4. Quick start (EndeavourOS)

> 🖥️ **Terminal 1** = runs the honeypot (leave it open). **Terminal 2** = the "attacker".

```
# Terminal 1 — one-time setup
cd active-deception-honeypot     # the unzipped / cloned project folder
bash scripts/setup_arch.sh        # installs python, nmap, netcat; builds .venv; runs tests
nano .env                         # paste your AbuseIPDB key (see §5)

source .venv/bin/activate
python honeypot.py --check-ip 118.25.6.39   # proves your API key works, then exits
python honeypot.py                          # start the honeypot, leave running

# Terminal 2 — run as your NORMAL user, not with sudo (see BUG-009)
cd active-deception-honeypot
bash scripts/simulate_attack.sh
tail -n 25 logs/honeypot_alerts.log
```

Expected `nmap -sV` line:

```
2222/tcp open  ssh     OpenSSH 8.2p1 Ubuntu 4ubuntu0.1 (Ubuntu Linux; protocol 2.0)
```

Stop the honeypot with **Ctrl+C** in Terminal 1.


## 5. Manual steps only you can do

| \# | Step | Where | Done? |
| - | - | - | - |
| M1 | Create a free AbuseIPDB account → **Account → API → Create Key** → copy it | abuseipdb.com | ✅ |
| M2 | `cp .env.example .env` (setup script does this) and paste the key after `ABUSEIPDB_API_KEY=` | `.env` | ✅ (honeypot starts with `threat intel: ON`) |
| M3 | Run `bash scripts/setup_arch.sh` (asks for your sudo password once, for pacman) | Terminal 1 | ✅ no errors |
| M4 | Run `python honeypot.py --check-ip 118.25.6.39` and confirm `"status": "ok"` | Terminal 1 | ✅ |
| M5 | Run the test plan and fill in the **"Your result"** column | `docs/TEST_PLAN.md` | ◐ TC-01…07, 09 done |
| M6 | *(LAN test only)* EndeavourOS ships **firewalld**. Check `systemctl is-active firewalld`; if active, open the port **temporarily**: `sudo firewall-cmd --add-port=2222/tcp` (gone after reboot; undo with `--remove-port`) | Terminal 1 | ☐ |
| M7 | *(LAN test only)* Find your laptop's IP with `ip -4 addr show`, then scan it from a phone (Termux + nmap) or a second laptop | other device | ☐ |
| M8 | Take screenshots of Terminal 1 + `nmap` output for the portfolio | `docs/screenshots/` | ☐ |


> 🔒 Never commit `.env`. It's already in `.gitignore`. If a key ever leaks, delete it on AbuseIPDB and create a new one.


## 6. Configuration

All settings live in `.env` (copied from `.env.example`). Real environment variables override the file.

| Variable | Default | Meaning |
| - | - | - |
| `ABUSEIPDB_API_KEY` | *(placeholder)* | Your key. If missing, the honeypot still runs, with TI turned off. |
| `HONEYPOT_BIND` | `0.0.0.0` | `0.0.0.0` = reachable from LAN; `127.0.0.1` = this laptop only |
| `HONEYPOT_PORT` | `2222` | Listening port (no root needed above 1024) |
| `HONEYPOT_BANNER` | `SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.1` | The fake identity |
| `ABUSEIPDB_MAX_AGE_DAYS` | `90` | How far back AbuseIPDB looks |
| `ABUSEIPDB_DAILY_BUDGET` | `900` | Self-imposed cap under the free plan's 1,000 checks/day |
| `INTEL_CACHE_TTL_SECONDS` | `21600` | Same IP is only re-checked every 6 h |
| `HONEYPOT_LOG_DIR` | `logs` | Where logs go |


CLI flags: `--port`, `--bind`, `--no-intel`, `--check-ip IP`.


## 7. Log format and sample alert

**Human log** (Terminal 1, and `logs/honeypot_alerts.log` with a timestamp in front). Real output from the EndeavourOS run on 28 Nov 2026:

```
[INFO] ALARM ssh_client_handshake | src=127.0.0.1:39480 -> port 2222 | client_banner=SSH-2.0-SimulatedAttacker_1.0 | threat_score=skipped_private_ip | severity=INFO
[INFO] ALARM ssh_client_handshake | src=127.0.0.1:39486 -> port 2222 | client_banner=SSH-2.0-OpenSSH_10.6 | threat_score=skipped_private_ip | severity=INFO
[INFO] ALARM connection | src=127.0.0.1:39488 -> port 2222 | client_banner=- | threat_score=skipped_private_ip | severity=INFO
```

**Machine log** (`logs/events.jsonl`, one object per line). The fields are named in the style of the Elastic Common Schema, so a SIEM can import them easily:

```
{
  "timestamp": "2026-11-28T06:48:53.198+00:00",
  "event_type": "ssh_client_handshake",
  "sensor": "endeavour-laptop",
  "src_ip": "203.0.113.45",
  "src_port": 59466,
  "dst_port": 2222,
  "protocol": "tcp",
  "service_emulated": "ssh",
  "banner_sent": "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.1",
  "client_banner": "SSH-2.0-libssh_0.9.6",
  "threat_intel": {
    "status": "ok",
    "abuse_confidence_score": 87,
    "country": "XX",
    "isp": "Example Hosting",
    "total_reports": 312
  },
  "severity": "high",
  "mitre_attack": ["T1046", "T1595", "T1021.004"]
}
```

*(The public-IP example above is **illustrative**: 203.0.113.0/24 is a range reserved for documentation. A home-network test can't produce a public source IP, because the router hides devices behind one shared address (NAT). Real scores in the event log arrive in Phase 4.)*

### 7.1 Quick summary of all events

Run this in **Terminal 2**, inside the project folder:

```
python - <<'EOF'
import json, collections
ev = [json.loads(l) for l in open("logs/events.jsonl")]
print(f"Total events: {len(ev)}  ({ev[0]['timestamp']} → {ev[-1]['timestamp']})\n")
for title, key in [("By source IP","src_ip"),("By event type","event_type"),("By severity","severity"),("By attacker tool","client_banner")]:
    print(title)
    for k, n in collections.Counter(e.get(key) or "-" for e in ev).most_common():
        print(f"   {n:>4}  {k}")
    print()
EOF
```

### 7.2 Live threat-intel lookup (real output, TC-07)

`python honeypot.py --check-ip 118.25.6.39` on the laptop, 28 Nov 2026:

```
{
  "status": "ok",
  "abuse_confidence_score": 0,
  "country": "CN",
  "isp": "Tencent Cloud Computing (Beijing) Co., Ltd",
  "usage_type": "Data Center/Web Hosting/Transit",
  "total_reports": 2,
  "is_tor": false,
  "last_reported_at": "2026-09-17T22:17:21+00:00"
}
```

**What this shows:**

- **The pipeline works:** key accepted, HTTPS call made, every field parsed.

- **A score of 0 is not the same as "safe".** This IP *has* been reported (2 reports, the last in Sept 2026), yet the score is 0. AbuseIPDB's confidence score weighs things like how recent and how numerous the reports are and who filed them. A couple of older reports can give a score of 0 (this explanation is my reading of AbuseIPDB's public description, not something tested here). Under the current rules this IP would be logged as `low`.

- **`usage_type: Data Center/Web Hosting`** matters on its own. Scanning bots usually run on rented cloud servers, not home connections, so traffic from a data centre to an SSH port is more suspicious than the score alone suggests. This is the input for the Phase 2 severity improvement listed in §14.

### Severity rules

| Severity | Rule | Meaning |
| - | - | - |
| `info` | Source is a private/loopback IP | Your own tests or your LAN |
| `low` | Public IP, score \< 25 or no TI available | Probably background internet noise |
| `medium` | Score 25–74 | Reported by others, worth a look |
| `high` | Score ≥ 75 | Known-bad IP; follow `docs/INCIDENT_RUNBOOK.md` |


### Threat-intel status codes

| `threat_intel.status` | Meaning |
| :-: | - |
| `ok` | Lookup worked |
| `skipped_private_ip` | 127.x / 10.x / 192.168.x etc.; no point asking AbuseIPDB |
| `disabled_no_api_key` | `.env` still has the placeholder |
| `error_bad_api_key` | HTTP 401: key wrong or revoked |
| `error_rate_limited` | HTTP 429: daily quota used up |
| `error_timeout` / `error_network` | AbuseIPDB unreachable |
| `skipped_daily_budget_reached` | Our own safety cap hit |



## 8. MITRE ATT&CK mapping

| Observed behaviour | Technique | Tactic | How the honeypot detects it |
| - | - | - | - |
| Port scan reaches 2222 | **T1046** Network Service Discovery | Discovery | Any completed TCP connection |
| Banner / version probing (`nmap -sV`, `nc`) | **T1595** Active Scanning | Reconnaissance | Connection with or without a client banner |
| SSH client starts a handshake | **T1021.004** Remote Services: SSH | Lateral Movement | Client sends an `SSH-2.0-…` line |
| Many rapid connections from one IP | **T1110** Brute Force *(candidate)* | Credential Access | Not auto-tagged yet. TC-06 on the laptop produced exactly this pattern (20 connections from 127.0.0.1 within about a second), which is the test data for the Phase 2 rate rule |


On the **defence** side, the project is an example of the *decoy system / lure* ideas in **MITRE Engage** (MITRE's framework for adversary engagement and deception) and the "decoy" family in **MITRE D3FEND**.


## 9. Motivation — why I built it

- **To learn defence by building it.** Firewalls and antivirus *block* attacks. A honeypot lets you *watch* them, which teaches how attackers actually behave: what they scan, which tools they use, how fast they move.

- **High signal, low noise.** On a normal server, real users and attackers are mixed together. On a honeypot, every connection is suspicious by definition, so even a tiny script produces useful alerts.

- **To practise the full detection pipeline on a small scale:** sensor → enrichment (threat intel) → structured logging → severity → framework mapping (MITRE) → response runbook. That is the same pipeline a SOC (*Security Operations Centre*) runs at scale.

- **A portfolio piece for security roles** that shows networking (sockets, TCP, nftables), Python, secure coding (input sanitising, no root, secrets out of code), and security documentation (threat model, test plan, runbook).


## 10. Why this direction — design decisions

Each decision is written in short **ADR** (*Architecture Decision Record*) style: what was chosen, what was rejected, and why.

| \# | Decision | Alternatives considered | Why this one |
| - | - | - | - |
| ADR-1 | **Low-interaction** (banner only) | Medium/high-interaction (fake shell, e.g. Cowrie) | Lowest risk on a personal laptop: there is nothing to break into. Learn the basics first, then grow (see roadmap). |
| ADR-2 | **Pure Python standard library + `requests`** | Cowrie, T-Pot, OpenCanary | Ready-made tools hide the learning. Writing the socket layer myself shows I understand it. Cowrie is the planned Phase-3 comparison. |
| ADR-3 | **Fake SSH on 2222** + optional redirect from 22 | Bind to 22 directly as root | Running a network listener as root is a classic mistake: one bug and the attacker owns the machine. Redirecting with nftables gives the realism of port 22 without root. |
| ADR-4 | **Old OpenSSH 8.2p1 / Ubuntu 20.04 banner** | Current OpenSSH version | An old version looks more attractive to scanners hunting for known CVEs (*Common Vulnerabilities and Exposures*). It also matches the nmap test in the original design. |
| ADR-5 | **AbuseIPDB** for TI | GreyNoise, VirusTotal, AlienVault OTX | Free tier (1,000 checks/day), simple single endpoint, IP-focused, community-reported. Others are planned as extra enrichers. |
| ADR-6 | **Banner first, TI lookup after hang-up**, one thread per visitor | Original: lookup → then banner, single thread | A slow or offline API must never make the fake service slow (that would give the trick away) or block other visitors. |
| ADR-7 | **Skip private IPs, cache 6 h, daily budget** | Look up every connection | Protects the free quota and avoids pointless lookups for 127.0.0.1. |
| ADR-8 | **Two logs:** text + JSONL | Text only | Text is for me; JSONL is for SIEMs, scripts and future dashboards. |
| ADR-9 | **Secrets in `.env`**, `chmod 600`, git-ignored | Key hard-coded in the script | A hard-coded key leaks the moment the repo is public. |
| ADR-10 | **Refuse to run as root** | Trust the user | Least privilege (give a program only the access it needs) is the core rule for anything attackers will touch. |



## 11. Long-term plan (roadmap)

```
flowchart LR
    P0[Phase 0<br/>Prototype<br/>single script] --> P1[Phase 1 ✅<br/>Hardened sensor<br/>TI + JSON + tests]
    P1 --> P2[Phase 2<br/>Realism<br/>port 22, systemd,<br/>brute-force rule]
    P2 --> P3[Phase 3<br/>Visibility<br/>SIEM + dashboard<br/>+ GeoIP]
    P3 --> P4[Phase 4<br/>Real internet<br/>isolated cloud VPS]
    P4 --> P5[Phase 5<br/>Research output<br/>30-day report,<br/>auto-blocklist]
```

| Phase | Goal | Deliverables | Done when… |
| - | - | - | - |
| **0 — Prototype** ✅ | Prove the idea | Original single script | Nmap shows the fake banner |
| **1 — Hardened sensor** ✅ *(this release)* | Make it correct and safe | Threading, SO\_REUSEADDR, TI cache/budget, private-IP skip, sanitised input, JSONL logs, severity, MITRE tags, 11 automated tests, setup and attack scripts | All TCs in `docs/TEST_PLAN.md` pass on my laptop |
| **2 — Realism & automation** | Look and run like a real server | nftables 22→2222 (script ready), systemd user service (unit ready), **brute-force rule** (N connections from one IP in M seconds → tag T1110, raise severity), log rotation, multiple banner profiles (Debian, CentOS) | Runs for 7 days unattended without crashing |
| **3 — Visibility** | See patterns, not lines | Ship `events.jsonl` to **Wazuh** or **Elastic/Kibana** (or Grafana Loki); dashboard (top IPs, countries, client tools, events/hour); offline GeoIP (MaxMind GeoLite2); a **Sigma** rule (a vendor-neutral detection-rule format) for the brute-force pattern; compare against **Cowrie** | A dashboard screenshot answers "who attacked me this week?" |
| **4 — Real-world data** | Catch real attackers | Deploy on a **separate, disposable cloud VPS** (never the personal laptop), with real SSH moved to a non-standard port with key-only login; medium-interaction mode with `paramiko` to capture attempted usernames/passwords (*never* accept them); more fake services (HTTP login page 8080, Telnet 2323, Redis 6379) | 30 days of internet attack data collected safely |
| **5 — Research & response** | Turn data into defence | A written analysis of 30 days of attacks (top sources, tools, timing); an automatic **blocklist feed** (high-severity IPs → nftables set / fail2ban); careful, rate-limited **reporting back to AbuseIPDB** (categories 18 *Brute-Force* and 22 *SSH*) | A published write-up plus a blocklist that other machines use |


**Why this order:** each phase depends on the one before it. You can't dashboard bad data (P3 needs P1). You shouldn't expose anything to the internet before it has run safely unattended (P4 needs P2). You can't report on attackers you haven't collected (P5 needs P4).


## 12. Project assessment

| Criterion | Original draft | v1.0 (this repo) | Notes |
| - | - | - | - |
| Runs at all | ❌ (`NameError`) | ✅ | BUG-001 |
| Correctness under load | ⚠️ single-threaded, blocking | ✅ threaded, concurrency cap | ADR-6 |
| Security of the honeypot itself | ⚠️ key in code, log injection possible | ✅ `.env`, sanitising, no root | Threat model |
| Threat-intel usefulness | ⚠️ looks up 127.0.0.1 | ✅ skip/cache/budget/error codes | ADR-7 |
| Matches the design diagram | ❌ no redirection | ✅ nftables script (tested) | BUG-010 |
| Documentation | none | README, threat model, test plan, runbook |  |
| **Overall (my rating)** | **≈ 4/10** | **≈ 7.5/10** | To reach 9+: Phases 2–3 (dashboard + real data) |



## 13. Build log: problems, errors, and how they were solved

> Format: each entry has a **symptom → root cause → fix → proof**. "✅ Reproduced" means the error was actually seen during the build. "⚠️ Not reproduced" means it is expected from known platform behaviour but wasn't observed in the build environment.

### 13.1 Errors in the original draft

#### BUG-001 — Script exits immediately with `NameError` ✅ Reproduced

```
  File "original.py", line 34, in <module>
    if _name_ == '_main_':
       ^^^^^^
NameError: name '_name_' is not defined. Did you mean: '__name__'?
```

- **Root cause:** Python's special variable is `__name__` (two underscores each side). Single underscores are just an undefined name. This often happens when text is copied through chat/markdown, which turns `__x__` into bold or italic.

- **Fix:** `if __name__ == "__main__":`

- **Proof:** after the fix, `nmap -sV` returned `2222/tcp open ssh OpenSSH 8.2p1 Ubuntu 4ubuntu0.1`.

#### BUG-002 — `pip install requests` refused on Arch ⚠️ Not reproduced (known Arch behaviour)

```
error: externally-managed-environment
× This environment is externally managed
```

- **Root cause:** Arch marks its system Python as managed by `pacman` (rule **PEP 668**) so pip can't break system packages.

- **Fix:** use a virtual environment (`python -m venv .venv`), done automatically by `scripts/setup_arch.sh`. Alternative: `sudo pacman -S python-requests`. Do **not** use `--break-system-packages` on your own OS.

#### BUG-003 — `OSError: [Errno 98] Address already in use` on restart ✅ Reproduced

- **Root cause:** after a server closes, Linux keeps the port in a `TIME_WAIT` state for up to about 60 s. Without `SO_REUSEADDR`, binding again fails.

- **Fix:** `server.setsockopt(SOL_SOCKET, SO_REUSEADDR, 1)` before `bind()`.

- **Follow-up finding (✅ reproduced):** the error appeared *once more* when restarting 0.3 s after stopping. Cause: the old process was still alive, because the listener checks for "stop" once per second (`settimeout(1.0)`). Waiting about 1.5 s fixed it. That isn't a bug: two live processes really can't share a port. **Regression test:** `test_restart_same_port_no_address_in_use`.

#### BUG-004 — Every lookup said `Threat Score: Offline`, with no reason ✅ Reproduced

- **Root cause (two parts):**

  1. `except Exception: return "Offline"` swallowed every error. A wrong key, rate limit, DNS failure and timeout all looked identical. (In the build environment the cause was simply no internet route to AbuseIPDB, but the code couldn't say so.)

  2. The test traffic came from `127.0.0.1`, a private address that AbuseIPDB can't score. The lookup was pointless and wasted quota.

- **Fix:** distinct status codes (`error_bad_api_key`, `error_rate_limited`, `error_timeout`…), `timeout=5` on the request, skip non-public IPs with `ipaddress.ip_address(ip).is_global`, and a `--check-ip` flag to test the key on a real public IP.

- **Proof:** unit tests `test_intel_*` (mocked API), **and a live check on the laptop** (TC-07, 28 Nov 2026): `--check-ip 118.25.6.39` returned `"status": "ok"` with every field filled (see §7.2).

#### BUG-005 — Fake service paused during API calls (design flaw) — found by code review

- **Root cause:** the original order was *accept → API lookup (up to several seconds) → send banner*, all in one thread. A slow API delays the banner (a real SSH server answers instantly, so this can reveal the trick), and every other visitor waits in the queue.

- **Fix:** send the banner first, look up after hang-up, one thread per connection, with a `BoundedSemaphore(50)` cap so a flood can't exhaust the laptop.

#### BUG-006 — API key hard-coded in source (security flaw) — found by code review

- **Fix:** `.env` file, `chmod 600`, listed in `.gitignore`; `.env.example` holds only a placeholder.

### 13.2 Errors hit while building v1.0

#### BUG-007 — Client banner logged as `SSH-2.0-TestClient_1.0\x0d\x0a` ✅ Reproduced (caught by a test)

- **Symptom:** `test_end_to_end_banner_and_logging` failed. The trailing line ending showed up as literal `\x0d\x0a`.

- **Root cause:** the sanitiser escaped control characters *before* stripping whitespace, so `\r\n` had already become visible text that `.strip()` couldn't remove.

- **Fix:** strip first, then escape. Escaping is still needed: it stops **log injection**, where an attacker sends `\n` plus a fake log line, or terminal escape codes (`\x1b[…`). Covered by `test_sanitize_blocks_log_injection`.

#### BUG-008 — "Refusing to run as root" during testing ✅ Reproduced (working as designed)

- **Symptom:** the honeypot wouldn't start in the build environment, because it ran as root.

- **Resolution:** created an unprivileged user and ran it as that user. The guard stays. On your laptop, just don't use `sudo python honeypot.py`.

#### BUG-009 — `sudo nmap` scan logged **zero** events ✅ Reproduced (important finding)

| Scan | Runs as | Scan type | Events logged |
| - | - | - | - |
| `sudo nmap -p 2222 127.0.0.1` | root | SYN ("half-open") | **0** |
| `nmap -p 2222 127.0.0.1` | normal user | TCP connect | 1 |
| `nmap -sV -p 2222 127.0.0.1` | normal user | connect + version probes | 2 |


- **Root cause:** as root, nmap sends a SYN, gets a SYN-ACK, then sends a reset instead of finishing the handshake. The kernel never hands that half-open connection to `accept()`, so **a socket-level honeypot cannot see SYN scans**.

- **Resolution:** documented as a limitation (§14). The test script warns if run as root. Roadmap: catch SYN scans with an nftables `log` rule or a packet sniffer (Scapy / `tcpdump`) in Phase 2.

#### BUG-010 — Design diagram promised "traffic redirection" the code didn't do ✅ Resolved

- **Fix:** `scripts/redirect_port22.sh` adds a dedicated nftables table (`inet honeypot_redirect`) with a `prerouting` rule (traffic from other devices) and an `output` rule on `lo` (traffic from the laptop to itself). The `off` command deletes the whole table, so cleanup is one command.

- **Proof:** with the redirect on, `nmap -sV -p 22 127.0.0.1` returned `22/tcp open ssh OpenSSH 8.2p1 Ubuntu 4ubuntu0.1`.

### 13.3 On-device run (EndeavourOS, 28 Nov 2026)

**Machine:** EndeavourOS (Arch Linux), Intel i7-14700HX, 16 GB DDR5. Honeypot started with `threat intel: ON`.

**Setup:** `scripts/setup_arch.sh` finished with **no errors**. The venv approach avoided BUG-002 and all 11 tests passed.

**Attack simulation:** `bash scripts/simulate_attack.sh` produced **25 events, exactly as predicted**:

| Events | Test case | What the honeypot saw |
| - | - | - |
| 1 | TC-02 `nmap -sT` | `connection`, no client banner (scanner hangs up right after the handshake) |
| 2 | TC-03 `nmap -sV` | 2 × `connection`: nmap connects once to read the banner, then again to probe |
| 1 | TC-04 netcat | `ssh_client_handshake`, `client_banner=SSH-2.0-SimulatedAttacker_1.0` |
| 1 | TC-05 real SSH client | `ssh_client_handshake`, `client_banner=SSH-2.0-OpenSSH_10.6` (the laptop's own OpenSSH, so the attacker's tool was identified correctly) |
| 20 | TC-06 burst | 20 × `connection`, 20 different source ports, no crash or dropped events |


All 25 events had `threat_score=skipped_private_ip` and severity `INFO`. That's correct, because every connection came from `127.0.0.1`.

#### DEV-001 — "Results don't appear on AbuseIPDB" (misunderstanding, not a bug)

- **Symptom:** after the test, nothing about the attack appeared on abuseipdb.com.

- **Root cause:** the honeypot only **checks** IPs (read-only lookups). It never **reports** IPs to AbuseIPDB; reporting is planned for Phase 5. On top of that, the test traffic came from `127.0.0.1`, so no lookup was made at all (ADR-7).

- **Resolution:** results live locally in Terminal 1, `logs/honeypot_alerts.log` and `logs/events.jsonl`. Added a summary command in §7.1. Real public-IP enrichment needs internet-facing traffic (Phase 4).

---|---|---|---|---|---| | DEV-001 | | | | | | | DEV-002 | | | | | |


## 14. Known limitations

| Limitation | Impact | Planned mitigation |
| - | - | - |
| Can't see SYN (half-open) scans (BUG-009) | Stealthy scanners are missed | Phase 2: nftables `log` rule / packet sniffer |
| Banner-only: a skilled attacker notices the connection drops right after the version exchange | Fools scanners, not humans | Phase 4: medium-interaction (`paramiko`) |
| IPv4 only (`AF_INET`) | IPv6 attackers are missed | Add an `AF_INET6` dual-stack socket |
| TI cache is in memory | Restart = cache lost = more API calls | Persist to SQLite |
| No log rotation | `events.jsonl` grows forever | Phase 2: `logging.handlers.RotatingFileHandler` / logrotate |
| On a home network, NAT (*Network Address Translation*, your router sharing one public IP) means only LAN devices can reach it | Few real attackers | Phase 4: isolated VPS |
| AbuseIPDB score alone can be misleading (score 0 despite past reports, see §7.2) | A real attacker can look "clean" | Phase 2: also weigh `total_reports` and `usage_type`; add a second TI source (GreyNoise / OTX) |



## 15. Legal and ethical use

- Only scan and test **machines you own** or have written permission to test. Scanning other people's systems can be illegal (in India, for example, under the IT Act, 2000).

- Don't expose the honeypot to the public internet from your **personal laptop**. Phase 4 uses a separate, disposable VPS.

- Logs contain IP addresses (personal data under laws like India's DPDP Act). Keep them private and delete old ones.

- When reporting to AbuseIPDB (Phase 5), only report IPs that really attacked the honeypot, and follow their reporting guidelines.


## 16. Repository layout

```
active-deception-honeypot/
├── honeypot.py                 # the sensor (listener + TI + logging)
├── .env.example                # config template → copy to .env, add your key
├── LICENSE                     # MIT
├── requirements.txt
├── .gitignore                  # keeps .env and logs out of git
├── scripts/
│   ├── setup_arch.sh           # pacman deps + venv + self-test
│   ├── simulate_attack.sh      # TC-02…TC-06 in one go
│   └── redirect_port22.sh      # optional nftables 22 → 2222 (on/off/status)
├── systemd/
│   └── honeypot.service        # optional background service (systemd user unit)
├── tests/
│   └── test_honeypot.py        # 11 tests, no internet needed
├── docs/
│   ├── THREAT_MODEL.md         # STRIDE analysis of the honeypot itself
│   ├── TEST_PLAN.md            # test cases with expected / build / your results
│   └── INCIDENT_RUNBOOK.md     # what to do when a HIGH alert fires
└── logs/                       # created at runtime (git-ignored)
```


## 17. References

- AbuseIPDB API v2 documentation — [https://docs.abuseipdb.com/](https://docs.abuseipdb.com/)

- MITRE ATT&CK — [https://attack.mitre.org/](https://attack.mitre.org/) (T1046, T1595, T1021.004, T1110)

- MITRE Engage (adversary engagement & deception) — [https://engage.mitre.org/](https://engage.mitre.org/)

- MITRE D3FEND — [https://d3fend.mitre.org/](https://d3fend.mitre.org/)

- Nmap reference guide: port scanning techniques (`-sS` vs `-sT`) — [https://nmap.org/book/man-port-scanning-techniques.html](https://nmap.org/book/man-port-scanning-techniques.html)

- PEP 668, externally managed environments — [https://peps.python.org/pep-0668/](https://peps.python.org/pep-0668/)

- Python `socket` module — [https://docs.python.org/3/library/socket.html](https://docs.python.org/3/library/socket.html)

- nftables wiki — [https://wiki.nftables.org/](https://wiki.nftables.org/)

- Spitzner, L., *Honeypots: Tracking Hackers* (Addison-Wesley, 2002)

- Cowrie (medium-interaction SSH honeypot, for later comparison) — [https://github.com/cowrie/cowrie](https://github.com/cowrie/cowrie)

