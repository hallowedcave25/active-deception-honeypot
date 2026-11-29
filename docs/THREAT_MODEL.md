# Threat Model — Active Deception Honeypot v1.0

**Method:** STRIDE (Spoofing, Tampering, Repudiation, Information disclosure, Denial of service, Elevation of privilege). This is a checklist for "what could go wrong *with the honeypot itself*". A honeypot invites attackers in, so it must be safer than a normal program.

## 1. Scope and assets

| Asset | Why it matters |
|---|---|
| The host laptop (EndeavourOS) | Personal machine. Must never be compromised through the honeypot. |
| `.env` / AbuseIPDB API key | If stolen, someone can burn the quota or file reports in your name. |
| Logs (`logs/`) | Evidence; also contain IP addresses (personal data). |
| AbuseIPDB daily quota (1,000) | If used up, threat intel stops working. |

## 2. Trust boundaries

```
 [ Untrusted: anyone on LAN / internet ] ──TCP 2222──▶ ║ honeypot.py (normal user) ║ ──HTTPS──▶ [ AbuseIPDB (semi-trusted) ]
                                                        ║   writes ▼                ║
                                                        ║   logs/ (trusted, local)  ║
```
Every byte from the left side is **attacker-controlled**.

## 3. STRIDE analysis

| # | Category | Threat | Likelihood | Impact | Mitigation in v1.0 | Residual risk |
|---|---|---|---|---|---|---|
| T1 | **S**poofing | Attacker spoofs a source IP to get an innocent IP into your logs / reports | Low (TCP needs a full handshake, so spoofing is hard) | Medium | Only *completed* TCP connections are logged; no automatic reporting yet | Low |
| T2 | **T**ampering | **Log injection**: attacker sends `\n` plus a fake log line, or terminal escape codes (`\x1b[…`) that mess up your terminal when you `cat` the log | Medium | Medium | `sanitize()` escapes every non-printable byte and limits reads to 256 bytes; JSON encoding with `ensure_ascii` | Low |
| T3 | **R**epudiation | Can't prove when an event happened | Low | Low | UTC ISO-8601 timestamps with milliseconds; append-only JSONL | Low. Phase 3: ship logs off-box to a SIEM so a compromised host can't edit them. |
| T4 | **I**nformation disclosure | API key leaked via GitHub | Medium | Medium | Key in `.env`, `chmod 600`, `.gitignore`; never printed | Low |
| T5 | **I**nformation disclosure | Honeypot reveals it is fake (fingerprinting the decoy) | High for skilled humans | Low | Instant banner (ADR-6); realistic Ubuntu banner | Accepted for low-interaction |
| T6 | **D**enial of service | Connection flood exhausts threads/RAM | Medium | Medium | `BoundedSemaphore(50)`, 5 s socket timeout, extra connections dropped | Low |
| T7 | **D**enial of service | Flood of unique IPs burns the API quota | Medium | Low | Private-IP skip, 6 h cache, daily budget of 900 | Low |
| T8 | **D**enial of service | Disk fills with logs | Low (lab) | Medium | None yet | **Open**. Phase 2: log rotation. |
| T9 | **E**levation of privilege | Bug in the honeypot lets the attacker run code | Very low (no parsing beyond `recv` + decode, no shell, no `eval`) | Critical | Refuses to run as root; port 2222 needs no privileges; systemd unit uses `NoNewPrivileges` | Very low |
| T10 | **E**levation of privilege | Redirect script hides a real `sshd` on port 22 | Low | Medium | Script refuses to turn on if `sshd` is active; `off` removes everything | Low |

## 4. Assumptions
- The laptop is behind a home router (NAT), so only LAN devices can reach it unless port forwarding is configured. **Do not** port-forward 2222 to this laptop (see README §15).
- AbuseIPDB answers are useful but not perfect: a score of 0 doesn't mean "safe".

## 5. Review
Re-do this model before Phase 4 (internet exposure). New threats then: credential capture storage, VPS compromise, outbound abuse.
