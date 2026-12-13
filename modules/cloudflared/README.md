# cloudflared job

Native SolarOS job that exposes one local HTTP/WebSocket port through a
Cloudflare quick or named tunnel. It speaks the connector protocol directly;
it does not run the Go cloudflared binary.

```text
job start cloudflared 8080
job start cloudflared 8080 eyJhIjoi...<token>
job start cloudflared 8080 /sd/cloudflared.token
job start cloudflared /sd/cloudflared.token
job start cloudflared
job status cloudflared
job stop cloudflared
```

The connector opens four independent TLS/HTTP2 registrations with the same
Connector ID, connection indices 0-3, alternating `region1`/`region2`, and
independent reconnect backoff.

The port is optional. When omitted for a named tunnel, the job reads the
first local `service` URL from the edge ingress configuration
(`http://localhost:<port>` or `http://127.0.0.1:<port>`) and uses that origin.
A port passed on the command line overrides the ingress value. Quick tunnels
have no ingress configuration, so they still require an explicit port.

The token argument is either the one-line base64 token from the Cloudflare
dashboard or an absolute path to a file containing it. The token is copied,
parsed and wiped from RAM; the job reconnects with the same credentials.
Requests are proxied to the selected local origin.

The inline token is visible in the shell history and the `job start` arguments.
Use the file form if that matters on the device.

## Requirements

- ESP32-S3 with PSRAM and Wi-Fi.
- Unmodified firmware exposing the existing `libc`, `memory`, `crypto`,
  `thread`, `net`, `time`, `clock` and (optionally) `log` services.
- The pinned Cloudflare Origin CA roots in `src/cloudflare_ca.h`.
- Named-tunnel tokens can be passed inline (visible in the command line) or
  read from an absolute file path.

This branch contains the standalone mbedTLS TLS 1.3 implementation that does
not use `net.tls_connect_ca`. mbedTLS and PSA are vendored inside the module
and built into the ELF. See [STANDALONE_TLS.md](STANDALONE_TLS.md) for the QEMU
results. No Core, firmware or public-ABI files are changed.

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
