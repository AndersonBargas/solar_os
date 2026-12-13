# Standalone mbedTLS TLS 1.3 implementation

This branch implements the Cloudflare Tunnel edge transport entirely inside the
external cloudflared ELF, without Core, firmware or public-ABI changes.

## Design

The module uses only public services:

- `net.tcp_connect`, `net.send`, `net.receive`, `net.channel_close`;
- `crypto.random` for the PSA external RNG;
- `memory.alloc`/`memory.free` for mbedTLS/PSA heaps;
- `time.now_us` for deadlines and `mbedtls_ms_time`;
- `clock.epoch_ms` for X.509 validity and `mbedtls_time`;
- the module's pinned Cloudflare Origin CA PEM.

mbedTLS **3.6.8** and PSA Crypto are vendored under `third_party/mbedtls`
(Apache-2.0), built as a private archive, and linked into the ELF. The module
supplies its own platform callbacks for memory, UTC time, milliseconds,
snprintf and PSA external RNG. TLS 1.3 and PSA are enabled; TLS 1.2, server
mode, DTLS, filesystem, net sockets, timing and persistent PSA storage are
disabled.

`net.tls_connect_ca` is neither called nor required. The original
`net.tls_connect` remains in use only for the Quick Tunnel HTTPS API.

## Independence evidence

Built against `e45beefe^` (the pre-`tls_connect_ca` SDK):

- final ELF: **483,232 bytes**
- imports: `memcmp`, `memcpy`, `memmove`, `memset`, `strlen`,
  `solar_os_native_job_host_v1`
- `tls_connect_ca`: absent
- mbedTLS/PSA symbols: private to the ELF
- private firmware symbols: absent
- Core/firmware/public-header/ABI diff: absent

## QEMU baseline result

Firmware: the same pre-ABI commit, unmodified, QEMU ESP32-S3, PSRAM enabled.

- ELF loaded and registered as a job.
- TLS 1.3 handshake to `region1.v2.argotunnel.com` succeeded with certificate
  chain, hostname and time validation enabled.
- Quick Tunnel registered for real:

```text
tunnel https://ser-overview-cos-anything.trycloudflare.com -> http://127.0.0.1:80
registered uuid=1e57cc7d4e98403caccd02045d0ef034 location=gru13 remote=yes
```

- Large HTTP response through the edge:

```text
GET /large.bin -> HTTP 200
1,048,576 bytes
SHA256 e302fee981e0d45d9545ddb22042ca40a6ef4f142af41510bf6f151eb35cfe57
```

- A second start after stop produced a new tunnel and registered successfully:

```text
tunnel https://echo-rhode-graduates-breach.trycloudflare.com -> http://127.0.0.1:80
registered uuid=16bcd5d1bbff41b4a946690181c1591e location=gru13 remote=yes
```

Measured memory in QEMU:

```text
running: internal free 105.4 KiB, max 34.0 KiB, PSRAM free 5.4 MiB
stopped: internal free 122.6 KiB, PSRAM free 6.1 MiB
managed PSRAM resident: 456,171 bytes
```

The stop/start cycle returned to the same running values, and PSA was
initialized and freed through the module lifecycle.

## Pending

- Named Tunnel with a real token.
- WebSocket end-to-end through the edge.
- Invalid/expired certificate, wrong CA and hostname mismatch tests.
- Longer reconnect/backoff and repeated unload/reload leak tests.
- Real ESP32-S3 hardware. All results above are QEMU, not silicon.
- Exact TLS cipher-suite capture from inside the device (the edge is TLS 1.3
  only; the configured client is TLS 1.3 only).

## Comparison

| Implementation | ELF bytes | TLS | ABI/Core changes | Result |
|---|---:|---|---|---|
| `feat/cloudflared` | 76,856 | firmware `tls_connect_ca` | yes | functional on matching firmware |
| `feat/cloudflared-standalone-tls` (BearSSL) | 202,080 | TLS 1.2 | none | edge rejects TLS 1.2 |
| `feat/cloudflared-standalone-mbedtls` | 483,232 | mbedTLS 3.6.8 TLS 1.3 + PSA | none | Quick Tunnel + 1 MiB HTTP pass on QEMU baseline |

The measured result validates the architecture: the existing public ABI is
sufficient for a complex protocol client with its own TLS 1.3 stack, without
the operating system knowing about cloudflared.

## Four-connection update (0.6.2)

The connector now opens four independent TLS/HTTP2 edge connections using the
same Connector ID, connection indices 0-3, alternating `region1` and
`region2`, and independent reconnect backoff. The CLI port is optional for
named tunnels; the first local `service` from the edge ingress configuration is
used when it is omitted.

QEMU result for 0.6.2: the job ran, but the temporary diagnostic saw only
`edge 0`, `edge 1`, and `edge 2` connected and no `edge registered` entries
before the timeout. Four registrations are therefore **not yet proven in
QEMU**, and the real Sticky test is required to confirm whether this resolves
the Degraded connector state.
