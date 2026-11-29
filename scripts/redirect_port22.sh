#!/usr/bin/env bash
# OPTIONAL (Phase 2). Makes the diagram's "traffic redirection" real:
# packets sent to port 22 are quietly redirected to the honeypot on 2222,
# so attackers think they hit the real SSH port. The honeypot still runs as a normal user.
#
#   sudo bash scripts/redirect_port22.sh on
#   sudo bash scripts/redirect_port22.sh off      <- always undo when finished
#   sudo bash scripts/redirect_port22.sh status
#
# WARNING: if you run a REAL ssh server (sshd) on this laptop, 'on' hides it.
#          Check first:  systemctl is-active sshd
set -euo pipefail
TABLE="honeypot_redirect"

case "${1:-status}" in
  on)
    if systemctl is-active --quiet sshd; then
      echo "Real sshd is running. Stop it first (sudo systemctl stop sshd) or you'll hijack it."; exit 1
    fi
    nft add table inet "$TABLE"
    # prerouting = traffic arriving from OTHER machines (phone, second laptop)
    nft add chain inet "$TABLE" prerouting '{ type nat hook prerouting priority dstnat; }'
    nft add rule  inet "$TABLE" prerouting tcp dport 22 redirect to :2222
    # output = traffic from THIS laptop to itself, so 'nmap -p 22 127.0.0.1' also gets redirected
    nft add chain inet "$TABLE" output '{ type nat hook output priority -100; }'
    nft add rule  inet "$TABLE" output oifname "lo" tcp dport 22 redirect to :2222
    echo "Redirect ON: port 22 -> 2222"
    ;;
  off)
    nft delete table inet "$TABLE" 2>/dev/null && echo "Redirect OFF" || echo "Was not on."
    ;;
  status)
    nft list table inet "$TABLE" 2>/dev/null || echo "Redirect is OFF"
    ;;
  *) echo "usage: $0 on|off|status"; exit 2 ;;
esac
