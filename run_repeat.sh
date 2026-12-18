#!/bin/bash
# Starts the lab, runs both repeat tests, and saves every trial in results/.
# Usage: bash run_repeat.sh [trials]      (default 10, about 30 minutes)
set -euo pipefail
cd "$(dirname "$0")"
TRIALS="${1:-10}"

docker info >/dev/null 2>&1 || { echo "Open Docker Desktop first, then run this again."; exit 1; }
PY=""
for p in python3.13 python3.12 python3.11 python3; do
  if command -v "$p" >/dev/null && "$p" -c 'import sys; sys.exit(sys.version_info < (3, 11))'; then PY="$p"; break; fi
done
[ -n "$PY" ] || { echo "Python 3.11 or newer is needed."; exit 1; }

[ -d .venv ] || "$PY" -m venv .venv
.venv/bin/pip install -q -e ".[dev]"
.venv/bin/python -m pytest -q

docker compose -f docker/docker-compose.yml up -d --build
echo "Waiting for the target container..."
for _ in $(seq 60); do
  docker exec soc-target pgrep -x rsyslogd >/dev/null 2>&1 && break
  sleep 2
done
sleep 20  # let Filebeat find the log files

AWAKE=""
command -v caffeinate >/dev/null && AWAKE="caffeinate -i"
$AWAKE .venv/bin/python -m benchmark.repeat T1136.001 --trials "$TRIALS"
$AWAKE .venv/bin/python -m benchmark.repeat T1053.003 --trials "$TRIALS"

echo "Done. Open the .md files to read your results:"
ls -1t results/repeat_*.md | head -2
echo "To stop the lab: docker compose -f docker/docker-compose.yml stop"
