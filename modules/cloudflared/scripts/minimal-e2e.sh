#!/bin/sh
# End-to-end check of the portable minimal HTTP/2 connector.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
PORT=${PORT:-8780}
LOG=$(mktemp "${TMPDIR:-/tmp}/minimal-h2.XXXXXX")
ORIGIN_LOG=$(mktemp "${TMPDIR:-/tmp}/minimal-origin.XXXXXX")
ORIGIN_PID=
TUNNEL_PID=

cleanup() {
    [ -n "${TUNNEL_PID}" ] && kill "${TUNNEL_PID}" 2>/dev/null || true
    [ -n "${ORIGIN_PID}" ] && kill "${ORIGIN_PID}" 2>/dev/null || true
    wait 2>/dev/null || true
    rm -f "${LOG}" "${ORIGIN_LOG}"
}
trap cleanup EXIT INT TERM

cd "${ROOT}"
make host-tunnel >/dev/null
python3 -m http.server "${PORT}" --bind 127.0.0.1 >"${ORIGIN_LOG}" 2>&1 &
ORIGIN_PID=$!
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

STATUS=
for _ in $(seq 1 30); do
    STATUS=$(curl -sS -o "${LOG}.body" -w '%{http_code}' --max-time 20 \
        --resolve "${HOSTNAME}:443:${IP}" "https://${HOSTNAME}/" || true)
    [ "${STATUS}" = "200" ] && break
    [ "${STATUS}" = "502" ] && break
    sleep 3
done
[ "${STATUS}" = "200" ] || { echo "expected 200, got ${STATUS}" >&2; cat "${LOG}" >&2; exit 1; }
grep -q 'Directory listing' "${LOG}.body" || { echo "origin body missing" >&2; exit 1; }

NOT_FOUND=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 20 \
    --resolve "${HOSTNAME}:443:${IP}" "https://${HOSTNAME}/missing-path")
[ "${NOT_FOUND}" = "404" ] || { echo "expected 404, got ${NOT_FOUND}" >&2; exit 1; }

echo "PASS https://${HOSTNAME}/ -> http://127.0.0.1:${PORT} (200, 404)"
