# cloudflared job

Native SolarOS job that exposes one local HTTP/WebSocket port through a
Cloudflare quick or named tunnel. It speaks the connector protocol directly;
it does not run the Go cloudflared binary.

```text
job start cloudflared 8080
job start cloudflared 8080 eyJhIjoi...<token>
job start cloudflared 8080 /sd/cloudflared.token
job status cloudflared
job stop cloudflared
```

With only the port, the job creates an anonymous `trycloudflare.com` tunnel.
The second argument selects a named tunnel: it is either the one-line base64
token from the Cloudflare dashboard or an absolute path to a file containing
it. The token is copied, parsed and wiped from RAM; the job reconnects with the
same credentials. The hostname (quick) or the named-tunnel mode is written to
the system log. Requests are proxied to `http://127.0.0.1:<port>`.

The inline token is visible in the shell history and the `job start` arguments.
Use the file form if that matters on the device.

## Requirements

- ESP32-S3 with PSRAM and Wi-Fi.
- Unmodified firmware exposing the existing `libc`, `memory`, `crypto`,
  `thread`, `net`, `time`, `clock` and (optionally) `log` services.
- The pinned Cloudflare Origin CA roots in `src/cloudflare_ca.h`.
- Named-tunnel tokens can be passed inline (visible in the command line) or
  read from an absolute file path.

This branch contains a standalone TLS experiment that does not use
`net.tls_connect_ca`. BearSSL is vendored inside the module and built into the
ELF. See [STANDALONE_TLS.md](STANDALONE_TLS.md) for the measured result: the
Cloudflare Tunnel edge requires TLS 1.3, so the current BearSSL transport is
not yet functional. No Core, firmware or public-ABI files are changed.

## Build

```sh
CC=~/.platformio/packages/toolchain-xtensa-esp-elf/bin/xtensa-esp32s3-elf-gcc \
AR=~/.platformio/packages/toolchain-xtensa-esp-elf/bin/xtensa-esp32s3-elf-ar \
OUT=dist/cloudflared ./scripts/package.sh
```

The artifact is `solaros_cloudflared.job.elf`. The host-side protocol tests,
`scripts/minimal-e2e.sh` and `scripts/websocket-e2e.sh` live in this
directory; they are not part of the device ELF. Run both end-to-end scripts
against real quick tunnels:

```sh
./scripts/minimal-e2e.sh
./scripts/websocket-e2e.sh
```

The WebSocket test starts a local echo server and checks a `wss://` upgrade and
two echoed messages through the edge.

`scripts/package.sh` builds the ELF, lays it out as
`job/cloudflared/<version>/<sha256>.elf`, and emits a catalog entry with the
signed-catalog shape. Publishing still needs the OTA signing key and the
`solar-os.eu/ota/modules` catalog update; the private key is not in this
repository.

```sh
CC=~/.platformio/packages/toolchain-xtensa-esp-elf/bin/xtensa-esp32s3-elf-gcc \
  OUT=dist/cloudflared ./scripts/package.sh
```

## Limits

- HTTP request bodies and origin responses are streamed end to end when the
  platform provides `origin_stream_*` callbacks. The device and host harness do;
  bodies are not buffered in the tunnel.
- WebSocket upgrades are proxied full-duplex to the local origin after the
  `101` handshake; each WebSocket stream has an 8 KiB outbound queue.
- A lost edge connection retries with exponential backoff (2 s to 30 s);
  quick tunnels can expire when the connector stays down for too long.
- A quick tunnel is public while the job runs. Do not expose authenticated
  surfaces without an additional access layer.
- The buffered compatibility path remains for platforms without streaming
  callbacks: request bodies over 14 KiB get 413 and responses are limited to
  256 KiB.
