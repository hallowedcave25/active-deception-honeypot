#!/usr/bin/env bash
# Attack simulation against YOUR OWN honeypot. Never point this at machines you don't own.
#   bash scripts/simulate_attack.sh [target_ip] [port]
set -uo pipefail
TARGET="${1:-127.0.0.1}"
PORT="${2:-2222}"

if [[ $EUID -eq 0 ]]; then
  echo "NOTE: you are root. Root nmap uses a SYN scan, which a socket honeypot cannot see."
  echo "      Run this script as your normal user for the test to be meaningful."
fi

echo "== TC-02  Port discovery (TCP connect scan, MITRE T1046)"
nmap -sT -p "$PORT" "$TARGET" | grep -E "/tcp"

echo "== TC-03  Service/version fingerprint (nmap -sV)"
nmap -sV -p "$PORT" "$TARGET" | grep -E "/tcp"

echo "== TC-04  Manual banner grab with netcat"
echo "SSH-2.0-SimulatedAttacker_1.0" | nc -w 2 "$TARGET" "$PORT"

echo "== TC-05  Real SSH client login attempt (will fail by design)"
ssh -p "$PORT" -o BatchMode=yes -o ConnectTimeout=3 \
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@"$TARGET" 2>&1 | tail -1

echo "== TC-06  Burst of 20 rapid connections (crude brute-force noise)"
for i in $(seq 1 20); do (echo | nc -w 1 "$TARGET" "$PORT" >/dev/null 2>&1 &); done
wait
sleep 2

echo
echo "Done. Check Terminal 1 and:  tail -n 25 logs/honeypot_alerts.log"
