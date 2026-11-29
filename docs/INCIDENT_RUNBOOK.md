# Incident Runbook — Honeypot Alerts

A **runbook** (or playbook) is a step-by-step checklist for what to do when an alert fires, so the response is the same every time and nothing is forgotten. The phases follow **NIST SP 800-61** (*Computer Security Incident Handling Guide*): Detection & Analysis → Containment → Eradication & Recovery → Post-incident activity.

> Reminder: honeypot traffic is suspicious by definition, but it **did not reach anything real**. Most alerts need recording, not panic.

## Triage table

| Severity | Typical cause | Response time | Action |
|---|---|---|---|
| `info` | Your own tests / LAN device | None | Ignore, or confirm it was you |
| `low` | Internet background scanning | Weekly review | Count it in stats |
| `medium` | IP reported by others (score 25–74) | Within 24 h | Steps 1–3 |
| `high` | Known-bad IP (score ≥ 75) **or** an unknown device on your LAN | Same day | Steps 1–5 |

> ⚠️ **An unexpected private IP (192.168.x.x) that isn't one of your devices is the most serious case.** It means something *inside* your network is scanning. Treat it as `high`, whatever the score.

## Steps

**1. Detect & analyse**
```bash
# all events from one IP
grep '"src_ip": "1.2.3.4"' logs/events.jsonl | python -m json.tool
# how many times, and which tools it used
grep -c '"src_ip": "1.2.3.4"' logs/events.jsonl
grep '"src_ip": "1.2.3.4"' logs/events.jsonl | grep -o '"client_banner": "[^"]*"' | sort | uniq -c
```
Record: first seen, last seen, count, client tool, AbuseIPDB score/country/ISP.

**2. Enrich (manual)**: check the IP on abuseipdb.com, plus `whois 1.2.3.4`. Note the ISP and whether it's a hosting provider (common for attack bots).

**3. Classify**: one-off scan / repeated scanning / brute-force pattern (many connections in a short time = T1110).

**4. Contain** (only if the IP also touches *real* services on your network):
```bash
sudo nft add table inet blocklist
sudo nft add chain inet blocklist input '{ type filter hook input priority 0; }'
sudo nft add rule inet blocklist input ip saddr 1.2.3.4 drop
# undo: sudo nft delete table inet blocklist
```
For an unknown LAN device: identify it in your router's device list, then disconnect or change the Wi-Fi password.

**5. Post-incident**: fill in an incident record (template below) under `docs/incidents/` (create the folder; keep it out of public repos if it holds real IPs).

## Incident record template
```
ID:            INC-YYYYMMDD-NN
Detected:      <UTC time>           Severity: <low/medium/high>
Source IP:     <ip>  (AbuseIPDB score <n>%, country <cc>, ISP <isp>)
Events:        <count> between <first> and <last>
Client tool:   <client_banner values>
ATT&CK:        <T1046 / T1595 / T1021.004 / T1110>
Assessment:    <scan / brute force / internal device / test>
Actions taken: <none / blocked / reported>
Lessons:       <what to change in the honeypot or network>
```
