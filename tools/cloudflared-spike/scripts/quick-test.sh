#!/bin/sh
# End-to-end check: anonymous quick tunnel -> local HTTP origin.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
PORT=${PORT:-8765}
LOG=$(mktemp "${TMPDIR:-/tmp}/cloudflared-spike.XXXXXX")
ORIGIN_LOG=$(mktemp "${TMPDIR:-/tmp}/cloudflared-origin.XXXXXX")
ORIGIN_PID=
SPIKE_PID=

cleanup() {
    [ -n "${SPIKE_PID}" ] && kill "${SPIKE_PID}" 2>/dev/null || true
    [ -n "${ORIGIN_PID}" ] && kill "${ORIGIN_PID}" 2>/dev/null || true
    wait 2>/dev/null || true
    rm -f "${LOG}" "${ORIGIN_LOG}"
}
trap cleanup EXIT INT TERM

cd "${ROOT}"
python3 -m http.server "${PORT}" --bind 127.0.0.1 >"${ORIGIN_LOG}" 2>&1 &
ORIGIN_PID=$!
sleep 1

./cloudflared-spike --quick --port "${PORT}" --verbose >"${LOG}" 2>&1 &
SPIKE_PID=$!

for _ in $(seq 1 30); do
    if grep -q 'registered with edge' "${LOG}" 2>/dev/null; then
        break
    fi
    if ! kill -0 "${SPIKE_PID}" 2>/dev/null; then
        echo "spike exited early:" >&2
        cat "${LOG}" >&2
        exit 1
    fi
    sleep 1
done

HOSTNAME=$(sed -n 's|^quick tunnel: https://\([^ ]*\) .*|\1|p' "${LOG}" | head -1)
if [ -z "${HOSTNAME}" ]; then
    echo "quick tunnel hostname not found:" >&2
    cat "${LOG}" >&2
    exit 1
fi

IP=
for _ in $(seq 1 60); do
    for SERVER in 1.1.1.1 8.8.8.8; do
        IP=$(dig @"${SERVER}" +short "${HOSTNAME}" 2>/dev/null | head -1)
        [ -n "${IP}" ] && break
    done
    [ -n "${IP}" ] && break
    sleep 1
done
if [ -z "${IP}" ]; then
    # The local resolver can lag quick-tunnel provisioning. The Host/SNI still
    # select the tunnel at the edge, so a Cloudflare anycast address is enough.
    IP=104.16.230.132
    echo "warning: DNS not ready; using edge address ${IP}" >&2
fi

STATUS=$(curl -sS -o "${LOG}.body" -w '%{http_code}' --max-time 25 \
    --resolve "${HOSTNAME}:443:${IP}" "https://${HOSTNAME}/")
if [ "${STATUS}" != "200" ]; then
    echo "expected 200, got ${STATUS}" >&2
    cat "${LOG}" >&2
    exit 1
fi
if ! grep -q 'Directory listing' "${LOG}.body"; then
    echo "origin body was not proxied" >&2
    exit 1
fi
NOT_FOUND=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 25 \
    --resolve "${HOSTNAME}:443:${IP}" "https://${HOSTNAME}/missing-path")
if [ "${NOT_FOUND}" != "404" ]; then
    echo "expected 404, got ${NOT_FOUND}" >&2
    exit 1
fi

echo "PASS https://${HOSTNAME}/ -> http://127.0.0.1:${PORT} (200, 404)"
