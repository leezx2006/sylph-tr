#!/usr/bin/env bash
set -euo pipefail

port="${TAMARIN_PORT:-3001}"
bind="${TAMARIN_BIND:-127.0.0.1}"
workdir="${1:-${HOME}/tamarin-work}"
logfile="${HOME}/tamarin-gui.log"
pidfile="${HOME}/.tamarin-gui.pid"
tamarin="${HOME}/.local/bin/tamarin-prover"

if [[ ! -x "${tamarin}" ]]; then
  echo "Tamarin executable not found: ${tamarin}" >&2
  exit 1
fi

mkdir -p "${workdir}"

if curl -fsS "http://127.0.0.1:${port}/" >/dev/null 2>&1; then
  echo "Tamarin GUI is already running at http://127.0.0.1:${port}/"
  exit 0
fi

nohup "${tamarin}" interactive \
  --interface="${bind}" \
  --port="${port}" \
  "${workdir}" \
  >"${logfile}" 2>&1 < /dev/null &
echo "$!" > "${pidfile}"

for _ in {1..30}; do
  if curl -fsS "http://127.0.0.1:${port}/" >/dev/null 2>&1; then
    echo "TAMARIN_GUI_READY http://127.0.0.1:${port}/"
    exit 0
  fi
  sleep 1
done

echo "Tamarin GUI did not become ready; inspect ${logfile}" >&2
tail -40 "${logfile}" >&2 || true
exit 1
