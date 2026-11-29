# Test Plan — Active Deception Honeypot v1.0

**Who tests what:** the "Build result" column was filled in during development in a Linux build environment (Ubuntu-based, Python 3.13, nmap 7.94). The **"Laptop result"** column comes from runs on the target machine (EndeavourOS, i7-14700HX, 16 GB) by the author. "Not run yet" means exactly that.

**Setup before testing:** finish README §5 steps M1–M4.
**Terminal 1** = honeypot running (`source .venv/bin/activate && python honeypot.py`).
**Terminal 2** = attacker commands, run as your **normal user** (no `sudo`).

| ID | Purpose | Terminal | Command | Expected | Build result | Laptop result (28 Nov 2026) |
|---|---|---|---|---|---|---|
| TC-01 | Automated tests | 2 | `.venv/bin/python -m pytest -v` | `11 passed` | ✅ 11 passed | ✅ setup script ran tests, no errors |
| TC-02 | Port discovery is logged (T1046) | 2 | `nmap -sT -p 2222 127.0.0.1` | `2222/tcp open`; 1 `ALARM connection` in T1 | ✅ 1 event | ✅ 1 `connection` event |
| TC-03 | Deception: nmap is fooled | 2 | `nmap -sV -p 2222 127.0.0.1` | `ssh OpenSSH 8.2p1 Ubuntu 4ubuntu0.1 (Ubuntu Linux; protocol 2.0)` | ✅ exact match | ✅ 2 `connection` events logged (nmap output itself not recorded in this run) |
| TC-04 | Banner grab + client banner captured | 2 | `echo "SSH-2.0-Test" \| nc -w 2 127.0.0.1 2222` | Fake banner printed; log shows `client_banner=SSH-2.0-Test` | ✅ | ✅ `client_banner=SSH-2.0-SimulatedAttacker_1.0` |
| TC-05 | Real SSH client identified | 2 | `ssh -p 2222 -o BatchMode=yes root@127.0.0.1` | `Connection closed`; log shows your OpenSSH version | ✅ `SSH-2.0-OpenSSH_9.6p1…` | ✅ `client_banner=SSH-2.0-OpenSSH_10.6` |
| TC-06 | Burst / concurrency | 2 | `bash scripts/simulate_attack.sh` | No crash; ≈25 events total for the whole script | ✅ 25 events | ✅ 25 events total, no crash |
| TC-07 | API key works | 1 | `python honeypot.py --check-ip 118.25.6.39` | `"status": "ok"` and a numeric `abuse_confidence_score` | ⚠️ Not run (no internet route to AbuseIPDB in build env) | ✅ `"status": "ok"`, score 0, CN, Tencent Cloud, 2 reports (README §7.2) |
| TC-08 | Bad key is reported clearly | 1 | Put a wrong key in `.env`, repeat TC-07 | `"status": "error_bad_api_key"` | ✅ unit test (mocked) | Not run yet |
| TC-09 | Private IPs aren't sent to the API | 1 | Look at TC-02…05 log lines | `threat_score=skipped_private_ip`, severity `INFO` | ✅ | ✅ all 25 events `skipped_private_ip`, `INFO` |
| TC-10 | Fast restart works | 1 | Ctrl+C, wait 2 s, start again | Starts, no `Errno 98` | ✅ (after ≥1.5 s wait) | Not run yet |
| TC-11 | Refuses root | 1 | `sudo .venv/bin/python honeypot.py` | "Refusing to run as root", exit | ✅ | Not run yet |
| TC-12 | **Known blind spot**: SYN scan | 2 | `sudo nmap -sS -p 2222 127.0.0.1` | Port shows open but **0 new events** (documented limitation) | ✅ 0 events | Not run yet |
| TC-13 | Log injection blocked | 2 | `printf 'x\nFAKE - INFO - ALARM fake\x1b[31m' \| nc -w 2 127.0.0.1 2222` | One log line; `\x0a` and `\x1b` shown escaped | ✅ unit test | Not run yet |
| TC-14 | Redirect 22 → 2222 | 1 | `sudo bash scripts/redirect_port22.sh on`, then T2: `nmap -sV -p 22 127.0.0.1`, then `… off` | Port 22 shows the fake OpenSSH 8.2p1 | ✅ | Not run yet |
| TC-15 | LAN visibility | other device | Find laptop IP (`ip -4 addr show`); open firewalld port (README M6); from phone/second laptop: `nmap -sV -p 2222 <laptop-ip>` | Event with the other device's 192.168.x.x IP | Not possible in build env | Not run yet |

## Evidence to keep (portfolio)
- Screenshot of TC-03 (nmap fooled) next to Terminal 1 showing the alert.
- `logs/events.jsonl` excerpt from TC-07 (a real `ok` lookup).
- Screenshot of TC-15 from a second device.

## Run summary — 28 Nov 2026 (laptop)
`bash scripts/simulate_attack.sh` → 25 events, which matches the prediction exactly (1 + 2 + 1 + 1 + 20). Breakdown in README §13.3.
TC-07 passed separately (live AbuseIPDB lookup). Still to run: TC-08, TC-10 to TC-15.

## Pass criteria for v1.0
All of TC-01…TC-11, TC-13 and TC-14 pass on your laptop. TC-12 behaves as documented. TC-15 passes or is noted as blocked (with the reason).
