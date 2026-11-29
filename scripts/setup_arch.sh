#!/usr/bin/env bash
# One-time setup for EndeavourOS / Arch Linux. Run from the project folder:
#   bash scripts/setup_arch.sh
set -euo pipefail
cd "$(dirname "$0")/.."

echo "[1/4] System packages (asks for your sudo password)"
# python  -> interpreter, nmap -> attack simulation, openbsd-netcat -> 'nc' banner grabs
sudo pacman -S --needed --noconfirm python nmap openbsd-netcat openssh

echo "[2/4] Python virtual environment (.venv)"
# Arch blocks 'pip install' into the system Python (PEP 668 'externally-managed-environment').
# A venv is a private Python folder just for this project, so pip works there.
python -m venv .venv
./.venv/bin/pip install --upgrade pip >/dev/null
./.venv/bin/pip install -r requirements.txt

echo "[3/4] Config file"
if [[ ! -f .env ]]; then
  cp .env.example .env
  chmod 600 .env            # only your user can read the API key
  echo "      Created .env  ->  open it and paste your AbuseIPDB key."
else
  echo "      .env already exists, left untouched."
fi

echo "[4/4] Self-test"
./.venv/bin/python -m pytest -q

cat <<'EOF'

Setup done. Next:
  1. nano .env                          (paste ABUSEIPDB_API_KEY)
  2. source .venv/bin/activate
  3. python honeypot.py --check-ip 118.25.6.39    (proves the key works)
  4. python honeypot.py                 (Terminal 1, leave it running)
  5. bash scripts/simulate_attack.sh    (Terminal 2)
EOF
