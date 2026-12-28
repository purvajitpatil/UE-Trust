#!/usr/bin/env bash
# Starts the scoring service, the NWDAF and the dashboard. Stops all on exit.
set -euo pipefail
cd "$(dirname "$0")/.."
py=${PYTHON:-.venv/bin/python}
pids=()
trap 'kill "${pids[@]}" 2>/dev/null || true; wait' EXIT
trap 'exit 0' INT TERM

"$py" -m uvicorn uetrust.service:app --host 127.0.0.1 --port 8091 --log-level warning & pids+=($!)
for _ in $(seq 60); do
  curl -sf http://127.0.0.1:8091/healthz >/dev/null && break
  kill -0 "${pids[0]}" 2>/dev/null || exit 1
  sleep 0.5
done
nwdaf/nwdaf -c nwdaf/nwdafcfg.yaml & pids+=($!)
"$py" -m streamlit run dashboard/app.py & pids+=($!)
echo "dashboard: http://localhost:8501"
wait -n          # if one stops, stop the others
