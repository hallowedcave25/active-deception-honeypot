#!/usr/bin/env python3
"""
Active Deception Honeypot (low-interaction, fake SSH service)

What it does, in plain words:
  1. Opens a TCP port (default 2222) and pretends to be an old Ubuntu SSH server.
  2. When anything connects, it sends a fake SSH "banner" (the greeting line a real
     SSH server sends), reads whatever the visitor sends back, then hangs up.
  3. It looks up the visitor's IP on AbuseIPDB (a public database of reported
     bad IPs) to get an "abuse confidence score" from 0 to 100.
  4. It writes every event to two logs:
       - logs/honeypot_alerts.log  -> easy for a human to read
       - logs/events.jsonl         -> one JSON object per line, easy for tools (SIEM) to read

Nothing here is a real SSH server. No shell, no login, no commands are ever run.
That is the point of a "low-interaction" honeypot: very little attack surface.

Run:  python honeypot.py               (uses settings from .env)
      python honeypot.py --check-ip 8.8.8.8   (one-off API test, then exit)
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import logging
import os
import signal
import socket
import sys
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

try:
    import requests
except ImportError:  # the honeypot still works without threat intel
    requests = None

BASE_DIR = Path(__file__).resolve().parent
VERSION = "1.0.0"


# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #
def load_dotenv(path: Path) -> None:
    """Tiny .env reader (KEY=VALUE lines) so we don't need an extra library.
    Real environment variables always win over the file."""
    if not path.is_file():
        return
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


@dataclass
class Config:
    api_key: str = ""
    bind: str = "0.0.0.0"
    port: int = 2222
    banner: str = "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.1"
    log_dir: Path = BASE_DIR / "logs"
    max_age_days: int = 90
    cache_ttl_s: int = 6 * 3600
    daily_api_budget: int = 900        # free plan = 1000 checks/day; keep a safety margin
    client_read_timeout_s: float = 5.0
    max_concurrent: int = 50
    intel_enabled: bool = True

    @classmethod
    def from_env(cls) -> "Config":
        load_dotenv(BASE_DIR / ".env")
        c = cls()
        c.api_key = os.getenv("ABUSEIPDB_API_KEY", "").strip()
        c.bind = os.getenv("HONEYPOT_BIND", c.bind)
        c.port = int(os.getenv("HONEYPOT_PORT", c.port))
        c.banner = os.getenv("HONEYPOT_BANNER", c.banner)
        c.log_dir = Path(os.getenv("HONEYPOT_LOG_DIR", str(c.log_dir)))
        c.max_age_days = int(os.getenv("ABUSEIPDB_MAX_AGE_DAYS", c.max_age_days))
        c.cache_ttl_s = int(os.getenv("INTEL_CACHE_TTL_SECONDS", c.cache_ttl_s))
        c.daily_api_budget = int(os.getenv("ABUSEIPDB_DAILY_BUDGET", c.daily_api_budget))
        if c.api_key in ("", "YOUR_API_KEY_HERE", "PASTE_YOUR_ABUSEIPDB_KEY_HERE"):
            c.intel_enabled = False
        return c


# --------------------------------------------------------------------------- #
# Threat intelligence (AbuseIPDB)
# --------------------------------------------------------------------------- #
def is_public_ip(ip: str) -> bool:
    """True only for internet-routable IPs. 127.0.0.1, 192.168.x.x, 10.x.x.x etc.
    are private: AbuseIPDB has nothing useful to say about them."""
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def severity_from_score(score: int | None, public: bool) -> str:
    if not public:
        return "info"          # lab / LAN traffic (your own tests)
    if score is None:
        return "low"           # public IP but no intel available
    if score >= 75:
        return "high"
    if score >= 25:
        return "medium"
    return "low"


@dataclass
class ThreatIntel:
    api_key: str
    max_age_days: int = 90
    cache_ttl_s: int = 6 * 3600
    daily_budget: int = 900
    timeout_s: float = 5.0
    enabled: bool = True
    _cache: dict = field(default_factory=dict)
    _calls_today: int = 0
    _day: str = ""
    _lock: threading.Lock = field(default_factory=threading.Lock)

    URL = "https://api.abuseipdb.com/api/v2/check"

    def lookup(self, ip: str) -> dict:
        """Always returns a dict with at least a 'status' key. Never raises."""
        if not is_public_ip(ip):
            return {"status": "skipped_private_ip"}
        if not self.enabled:
            return {"status": "disabled_no_api_key"}
        if requests is None:
            return {"status": "disabled_requests_not_installed"}

        now = time.time()
        with self._lock:
            hit = self._cache.get(ip)
            if hit and now - hit[0] < self.cache_ttl_s:
                return {**hit[1], "cached": True}
            today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
            if today != self._day:
                self._day, self._calls_today = today, 0
            if self._calls_today >= self.daily_budget:
                return {"status": "skipped_daily_budget_reached"}
            self._calls_today += 1

        result = self._query(ip)
        if result["status"] == "ok":
            with self._lock:
                self._cache[ip] = (now, result)
        return result

    def _query(self, ip: str) -> dict:
        try:
            r = requests.get(
                self.URL,
                headers={"Accept": "application/json", "Key": self.api_key},
                params={"ipAddress": ip, "maxAgeInDays": str(self.max_age_days)},
                timeout=self.timeout_s,
            )
        except requests.exceptions.Timeout:
            return {"status": "error_timeout"}
        except requests.exceptions.RequestException as exc:
            return {"status": "error_network", "detail": type(exc).__name__}

        if r.status_code == 200:
            d = r.json().get("data", {})
            return {
                "status": "ok",
                "abuse_confidence_score": d.get("abuseConfidenceScore"),
                "country": d.get("countryCode"),
                "isp": d.get("isp"),
                "usage_type": d.get("usageType"),
                "total_reports": d.get("totalReports"),
                "is_tor": d.get("isTor"),
                "last_reported_at": d.get("lastReportedAt"),
            }
        status_map = {401: "error_bad_api_key", 422: "error_invalid_ip", 429: "error_rate_limited"}
        return {"status": status_map.get(r.status_code, f"error_http_{r.status_code}")}


# --------------------------------------------------------------------------- #
# Logging
# --------------------------------------------------------------------------- #
class EventLogger:
    def __init__(self, log_dir: Path):
        log_dir.mkdir(parents=True, exist_ok=True)
        self.json_path = log_dir / "events.jsonl"
        self._lock = threading.Lock()
        self.human = logging.getLogger("honeypot")
        self.human.setLevel(logging.INFO)
        self.human.handlers.clear()
        fh = logging.FileHandler(log_dir / "honeypot_alerts.log", encoding="utf-8")
        fh.setFormatter(logging.Formatter("%(asctime)s - %(levelname)s - %(message)s"))
        sh = logging.StreamHandler(sys.stdout)
        sh.setFormatter(logging.Formatter("[%(levelname)s] %(message)s"))
        self.human.addHandler(fh)
        self.human.addHandler(sh)

    def event(self, ev: dict) -> None:
        with self._lock:
            with self.json_path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(ev, ensure_ascii=True) + "\n")
        intel = ev.get("threat_intel", {})
        score = intel.get("abuse_confidence_score")
        score_txt = f"{score}%" if score is not None else intel.get("status", "n/a")
        level = logging.WARNING if ev["severity"] in ("medium", "high") else logging.INFO
        self.human.log(
            level,
            "ALARM %s | src=%s:%s -> port %s | client_banner=%s | threat_score=%s | severity=%s",
            ev["event_type"], ev["src_ip"], ev["src_port"], ev["dst_port"],
            ev.get("client_banner") or "-", score_txt, ev["severity"].upper(),
        )


# --------------------------------------------------------------------------- #
# The honeypot listener
# --------------------------------------------------------------------------- #
def sanitize(data: bytes, limit: int = 200) -> str:
    """Attackers control these bytes. Make them safe to print/log (no terminal
    escape codes, no newlines that could forge fake log lines)."""
    # Strip the normal line ending FIRST; any other control byte gets escaped.
    text = data[:limit].decode("utf-8", errors="replace").strip()
    return "".join(ch if ch.isprintable() else f"\\x{ord(ch):02x}" for ch in text)


class Honeypot:
    def __init__(self, cfg: Config, intel: ThreatIntel, log: EventLogger):
        self.cfg, self.intel, self.log = cfg, intel, log
        self._slots = threading.BoundedSemaphore(cfg.max_concurrent)
        self._stop = threading.Event()
        self.server: socket.socket | None = None

    def start(self) -> None:
        self.server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        # SO_REUSEADDR: lets us restart instantly instead of "Address already in use"
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server.bind((self.cfg.bind, self.cfg.port))
        self.server.listen(64)
        self.server.settimeout(1.0)  # so Ctrl+C / stop() is noticed within 1 second
        intel_state = "ON" if self.intel.enabled else "OFF (no API key in .env)"
        self.log.human.info("Honeypot v%s listening on %s:%s | threat intel: %s",
                            VERSION, self.cfg.bind, self.cfg.port, intel_state)
        while not self._stop.is_set():
            try:
                client, addr = self.server.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            if not self._slots.acquire(blocking=False):
                client.close()  # overloaded: drop rather than crash the machine
                continue
            threading.Thread(target=self._handle, args=(client, addr), daemon=True).start()
        self.server.close()

    def stop(self) -> None:
        self._stop.set()

    def _handle(self, client: socket.socket, addr) -> None:
        src_ip, src_port = addr[0], addr[1]
        client_banner = ""
        try:
            client.settimeout(self.cfg.client_read_timeout_s)
            # 1) Deception payload FIRST, so scanners get an instant, realistic reply.
            client.sendall(self.cfg.banner.encode() + b"\r\n")
            # 2) Real SSH clients answer with their own version line. Capture it:
            #    it tells you which tool the attacker used (nmap, OpenSSH, libssh...).
            try:
                client_banner = sanitize(client.recv(256))
            except (socket.timeout, ConnectionResetError):
                pass
        except OSError:
            pass
        finally:
            client.close()
            self._slots.release()

        # 3) Enrichment + logging happen AFTER hanging up, so a slow API never
        #    delays the fake service.
        intel = self.intel.lookup(src_ip)
        public = is_public_ip(src_ip)
        event = {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            "event_type": "connection" if not client_banner else "ssh_client_handshake",
            "sensor": socket.gethostname(),
            "src_ip": src_ip,
            "src_port": src_port,
            "dst_port": self.cfg.port,
            "protocol": "tcp",
            "service_emulated": "ssh",
            "banner_sent": self.cfg.banner,
            "client_banner": client_banner or None,
            "threat_intel": intel,
            "severity": severity_from_score(intel.get("abuse_confidence_score"), public),
            "mitre_attack": ["T1046", "T1595"] if not client_banner else ["T1046", "T1595", "T1021.004"],
        }
        self.log.event(event)


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #
def main(argv: list[str] | None = None) -> int:
    cfg = Config.from_env()
    p = argparse.ArgumentParser(description="Low-interaction SSH deception honeypot")
    p.add_argument("--port", type=int, default=cfg.port)
    p.add_argument("--bind", default=cfg.bind, help="0.0.0.0 = all interfaces, 127.0.0.1 = this machine only")
    p.add_argument("--no-intel", action="store_true", help="never call AbuseIPDB")
    p.add_argument("--check-ip", metavar="IP", help="test the AbuseIPDB key on one IP and exit")
    args = p.parse_args(argv)
    cfg.port, cfg.bind = args.port, args.bind
    if args.no_intel:
        cfg.intel_enabled = False

    intel = ThreatIntel(cfg.api_key, cfg.max_age_days, cfg.cache_ttl_s,
                        cfg.daily_api_budget, enabled=cfg.intel_enabled)

    if args.check_ip:
        if not cfg.intel_enabled:
            print("No API key found. Put ABUSEIPDB_API_KEY=... in the .env file first.")
            return 2
        print(json.dumps(intel.lookup(args.check_ip), indent=2))
        return 0

    if os.name == "posix" and os.geteuid() == 0:
        print("Refusing to run as root. A honeypot must have as few privileges as possible.")
        print("Use port 2222 (no root needed) and the optional nftables redirect for port 22.")
        return 1

    hp = Honeypot(cfg, intel, EventLogger(cfg.log_dir))
    signal.signal(signal.SIGTERM, lambda *_: hp.stop())
    try:
        hp.start()
    except KeyboardInterrupt:
        hp.stop()
    except OSError as exc:
        print(f"Could not open port {cfg.port}: {exc}")
        return 1
    print("\n[*] Honeypot stopped.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
