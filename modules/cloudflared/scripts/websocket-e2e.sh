#!/bin/sh
# End-to-end WebSocket echo through a real Cloudflare quick tunnel.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
PORT=${PORT:-8781}
LOG=$(mktemp "${TMPDIR:-/tmp}/ws-tunnel.XXXXXX")
ECHO_LOG=$(mktemp "${TMPDIR:-/tmp}/ws-echo.XXXXXX")
TUNNEL_PID=
ECHO_PID=

cleanup() {
    [ -n "${TUNNEL_PID}" ] && kill "${TUNNEL_PID}" 2>/dev/null || true
    [ -n "${ECHO_PID}" ] && kill "${ECHO_PID}" 2>/dev/null || true
    wait 2>/dev/null || true
    rm -f "${LOG}" "${ECHO_LOG}"
}
trap cleanup EXIT INT TERM

cd "${ROOT}"
make host-tunnel >/dev/null
python3 tests/ws_echo.py "${PORT}" >"${ECHO_LOG}" 2>&1 &
ECHO_PID=$!
sleep 1
./host-tunnel --quick --port "${PORT}" >"${LOG}" 2>&1 &
TUNNEL_PID=$!

for _ in $(seq 1 30); do
    grep -q 'registered' "${LOG}" 2>/dev/null && break
    kill -0 "${TUNNEL_PID}" 2>/dev/null || { cat "${LOG}" >&2; exit 1; }
    sleep 1
done

HOSTNAME=$(sed -n 's|^quick tunnel: https://\([^ ]*\) .*|\1|p' "${LOG}" | head -1)
[ -n "${HOSTNAME}" ] || { cat "${LOG}" >&2; exit 1; }

IP=
for _ in $(seq 1 60); do
    for SERVER in 1.1.1.1 8.8.8.8; do
        IP=$(dig @"${SERVER}" +short "${HOSTNAME}" 2>/dev/null | head -1)
        [ -n "${IP}" ] && break
    done
    [ -n "${IP}" ] && break
    sleep 1
done
[ -n "${IP}" ] || IP=104.16.230.132

SUCCESS=
for _ in $(seq 1 12); do
    if python3 tests/ws_client.py "${HOSTNAME}" "${IP}" /ws >"${LOG}.ws" 2>&1; then
        SUCCESS=1
        break
    fi
    sleep 5
done
[ -n "${SUCCESS}" ] || { cat "${LOG}.ws" >&2; cat "${LOG}" >&2; exit 1; }

echo "PASS wss://${HOSTNAME}/ws -> ws://127.0.0.1:${PORT}/ws"
cat "${LOG}.ws"
