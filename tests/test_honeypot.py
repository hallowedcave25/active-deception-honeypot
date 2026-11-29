"""Unit + integration tests. Run:  python -m pytest -v
No internet and no API key needed: the AbuseIPDB call is faked (mocked)."""
import json
import socket
import sys
import threading
import time
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import honeypot as hp  # noqa: E402


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


# ---------- pure functions ----------
def test_private_ips_are_not_public():
    for ip in ["127.0.0.1", "192.168.1.5", "10.0.0.1", "172.16.0.9", "::1"]:
        assert hp.is_public_ip(ip) is False


def test_public_ip_detected():
    assert hp.is_public_ip("8.8.8.8") is True


def test_severity_levels():
    assert hp.severity_from_score(None, public=False) == "info"
    assert hp.severity_from_score(None, public=True) == "low"
    assert hp.severity_from_score(10, public=True) == "low"
    assert hp.severity_from_score(50, public=True) == "medium"
    assert hp.severity_from_score(90, public=True) == "high"


def test_sanitize_blocks_log_injection():
    evil = b"SSH-2.0-x\r\n2026-01-01 - INFO - FAKE LOG LINE\x1b[31m"
    out = hp.sanitize(evil)
    assert "\n" not in out and "\x1b" not in out
    assert "\\x0a" in out and "\\x1b" in out


# ---------- threat intel ----------
def _fake_response(status=200, score=88):
    r = mock.Mock()
    r.status_code = status
    r.json.return_value = {"data": {"abuseConfidenceScore": score, "countryCode": "CN",
                                    "isp": "Example ISP", "totalReports": 42}}
    return r


def test_intel_skips_private_ip_without_calling_api():
    ti = hp.ThreatIntel(api_key="k")
    with mock.patch.object(hp.requests, "get") as g:
        assert ti.lookup("127.0.0.1")["status"] == "skipped_private_ip"
        g.assert_not_called()


def test_intel_ok_and_cached():
    ti = hp.ThreatIntel(api_key="k")
    with mock.patch.object(hp.requests, "get", return_value=_fake_response()) as g:
        first = ti.lookup("8.8.8.8")
        second = ti.lookup("8.8.8.8")
    assert first["abuse_confidence_score"] == 88
    assert second.get("cached") is True
    assert g.call_count == 1  # second answer came from cache, saving API quota


def test_intel_bad_key_reported():
    ti = hp.ThreatIntel(api_key="wrong")
    with mock.patch.object(hp.requests, "get", return_value=_fake_response(status=401)):
        assert ti.lookup("1.1.1.1")["status"] == "error_bad_api_key"


def test_intel_daily_budget():
    ti = hp.ThreatIntel(api_key="k", daily_budget=1)
    with mock.patch.object(hp.requests, "get", return_value=_fake_response()):
        ti.lookup("8.8.8.8")
        assert ti.lookup("1.1.1.1")["status"] == "skipped_daily_budget_reached"


def test_intel_timeout_does_not_crash():
    ti = hp.ThreatIntel(api_key="k")
    with mock.patch.object(hp.requests, "get", side_effect=hp.requests.exceptions.Timeout):
        assert ti.lookup("8.8.8.8")["status"] == "error_timeout"


# ---------- end-to-end over a real socket ----------
def test_end_to_end_banner_and_logging(tmp_path):
    cfg = hp.Config(bind="127.0.0.1", port=free_port(), log_dir=tmp_path, intel_enabled=False)
    pot = hp.Honeypot(cfg, hp.ThreatIntel(api_key="", enabled=False), hp.EventLogger(tmp_path))
    t = threading.Thread(target=pot.start, daemon=True)
    t.start()
    time.sleep(0.3)

    c = socket.create_connection(("127.0.0.1", cfg.port), timeout=3)
    banner = c.recv(100)
    c.sendall(b"SSH-2.0-TestClient_1.0\r\n")
    c.close()
    time.sleep(0.5)
    pot.stop()
    t.join(timeout=3)

    assert banner.startswith(b"SSH-2.0-OpenSSH_8.2p1")
    events = [json.loads(l) for l in (tmp_path / "events.jsonl").read_text().splitlines()]
    assert len(events) == 1
    ev = events[0]
    assert ev["src_ip"] == "127.0.0.1"
    assert ev["client_banner"] == "SSH-2.0-TestClient_1.0"
    assert ev["threat_intel"]["status"] == "skipped_private_ip"
    assert ev["severity"] == "info"
    assert (tmp_path / "honeypot_alerts.log").read_text().count("ALARM") == 1


def test_restart_same_port_no_address_in_use(tmp_path):
    """Regression test for BUG-003 (Errno 98 after a quick restart)."""
    port = free_port()
    for _ in range(2):
        cfg = hp.Config(bind="127.0.0.1", port=port, log_dir=tmp_path, intel_enabled=False)
        pot = hp.Honeypot(cfg, hp.ThreatIntel(api_key="", enabled=False), hp.EventLogger(tmp_path))
        t = threading.Thread(target=pot.start, daemon=True)
        t.start()
        time.sleep(0.3)
        socket.create_connection(("127.0.0.1", port), timeout=2).close()
        time.sleep(0.2)
        pot.stop()
        t.join(timeout=3)
        assert not t.is_alive()
