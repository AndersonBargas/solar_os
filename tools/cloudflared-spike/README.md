# cloudflared protocol spike

Host-side C prototype of the Cloudflare Tunnel connector protocol that SolarOS
would need for a native `cloudflared` job. It is a **spike**, not production
code: it proves the wire path and records the constraints for a device port.

## Status

Working end to end with anonymous quick tunnels:

```text
quick tunnel (api.trycloudflare.com)
  -> TLS to region1.v2.argotunnel.com:7844 (SNI h2.cftunnel.com)
  -> HTTP/2 server role over the outbound TLS connection
  -> control stream with Cap'n Proto RPC registerConnection
  -> edge HTTP/2 request streams proxied to http://127.0.0.1:<port>
```

`scripts/quick-test.sh` starts a local origin, creates a quick tunnel, resolves
the `trycloudflare.com` name through 1.1.1.1 (the local resolver can lag) and
checks `200` and `404` through the public URL.

```text
PASS https://<name>.trycloudflare.com/ -> http://127.0.0.1:8765 (200, 404)
```

Named-tunnel tokens (`--token`, base64 JSON `{"a","s","t"}`) are parsed but not
yet exercised against a named tunnel.

## Build and run

The host build needs OpenSSL (headers and libraries) and a locally built
libnghttp2. The repository does not vendor either.

```sh
# once, from tools/cloudflared-spike
mkdir -p .deps && cd .deps
curl -LO https://github.com/nghttp2/nghttp2/releases/download/v1.71.0/nghttp2-1.71.0.tar.gz
tar xzf nghttp2-1.71.0.tar.gz && cd nghttp2-1.71.0
./configure --prefix="$PWD/../nghttp2-install" --enable-lib-only \
  --disable-app --disable-examples --disable-hpack-tools \
  --disable-python-bindings --disable-shared --enable-static
make -j4 && make install
cd ../..

make
./cloudflared-spike --quick --port 8080 --verbose
./scripts/quick-test.sh
```

`OPENSSL_PREFIX` and `NGHTTP2_PREFIX` are Make variables. The default OpenSSL
prefix is the Homebrew `openssl@4` keg.

## Protocol notes

These are the findings that matter for a device implementation.

1. **The connector is an HTTP/2 server, not a client.** The edge dials no
   inbound connection: cloudflared dials TLS to the edge, then runs an HTTP/2
   server on that connection and the edge becomes the HTTP/2 client.
2. **No ALPN is negotiated for the HTTP/2 transport.** cloudflared's
   `Protocol.TLSSettings()` for HTTP/2 sets only SNI `h2.cftunnel.com`
   (`connection/protocol.go`). Offering `h2` makes the handshake fail; the
   edge accepts the connection without ALPN and then sends the client preface.
3. **The edge certificate is a Cloudflare Origin CA certificate.** It is not in
   the public trust store. cloudflared appends the Origin CA roots from
   `tlsconfig/cloudflare_ca.go` to the system pool. `src/cloudflare_ca.h` is
   generated from that bundle and pinned by this spike.
4. **The control stream is a regular HTTP/2 request** whose headers include
   `cf-cloudflared-proxy-connection-upgrade: control-stream`. After the `200`
   response, both request and response bodies carry a Cap'n Proto RPC stream
   (twoparty, level 1). The first message is `Bootstrap` (question 0), then a
   `Call` to `RegistrationServer.registerConnection`
   (`0xf71695ec7fe85497`, method 0) with question id 1.
5. **The registration result is nested.** `Return.results` content is
   `RegistrationServer_registerConnection_Results` (0 data words, 1 pointer),
   which points to `ConnectionResponse`; the response union chooses
   `connectionDetails` or `connectionError`.
6. **The edge sends `ConnectionOptions`-based registration** and expects the
   same client features cloudflared sends. The spike mirrors the five default
   features.
7. **Proxied request streams** carry HTTP/2 pseudo-headers plus
   `cf-cloudflared-request-headers` (base64 name/value pairs joined by `;`).
   Responses must set `cf-cloudflared-response-headers` and
   `cf-cloudflared-response-meta: {"src":"origin"}`; `content-length` is also
   sent as an HTTP/2 header. Origin headers are reconstructed by the edge, so
   ordinary HTTP/2 response headers alone are not enough.
8. **Quick tunnels are remotely managed.** `tunnelIsRemotelyManaged` is true
   and the edge does not require a local ingress configuration for the quick
   hostname. The connector can still choose the local origin from its start
   argument, which matches the intended `job start cloudflared <port>` shape.

## Device port: what is missing

The spike deliberately uses the host's OpenSSL and libnghttp2. A SolarOS job
cannot use those directly.

- **TLS trust anchor.** The `net` service uses `esp_crt_bundle`; the Cloudflare
  Origin CA is not in it. A device job needs a firmware API such as
  `net.tls_connect_ca(host, port, ca_pem, ...)`, or a dedicated tunnel TLS
  service. This is a host ABI change and therefore a firmware release
  requirement; a `pkg` catalog entry can require the new service size.
- **HTTP/2.** libnghttp2 depends on libc symbols (`malloc`, `free`, `calloc`,
  `realloc`, `fprintf`, `clock_gettime`, ...) that the native-module loader
  does not export. The practical device path is a small HTTP/2 server tailored
  to this connector: server preface/SETTINGS, HPACK decode (static + dynamic +
  Huffman), HEADERS/DATA/WINDOW_UPDATE/PING/GOAWAY/RST_STREAM, and HPACK
  encoding for responses. This is smaller and more controllable than porting
  nghttp2 and widening the loader's import surface.
- **Worker stack.** Native jobs can start workers with at most 16 KiB of
  stack. The HTTP/2 state, Cap'n Proto parser and response queues must live in
  PSRAM; the 16 KiB stack is only for the loop and callbacks.
- **Response buffering.** The host spike buffers an origin response up to
  8 MiB. A device job should cap this (for example 256 KiB) and stream or reject
  larger bodies.
- **Credentials.** A quick tunnel needs no account. A named tunnel token is a
  secret and must not be a plain `job start` argument; store it through the
  credentials/NVS surface and accept a reference in the start arguments.

## Files

- `src/capnp.[ch]` — minimal Cap'n Proto builder/reader (single-segment build,
  multi-segment/far-pointer read).
- `src/rpc.[ch]` — registration/bootstrap/exception message construction and
  parsing.
- `src/http2.[ch]` — HTTP/2 server loop, control stream, Cap'n Proto queue,
  origin proxy.
- `src/tls.[ch]` — host TLS client with Cloudflare Origin CA pinning.
- `src/quick.[ch]` — quick tunnel API and token parsing.
- `src/cloudflare_ca.h` — generated from cloudflared's Origin CA bundle.
- `tests/` — Cap'n Proto and RPC unit tests.
- `scripts/quick-test.sh` — end-to-end quick tunnel check.

## Security

This is experimental. TLS verification is pinned to Cloudflare's Origin CA
rather than disabled. Quick tunnels are public while they run and are
rate-limited by Cloudflare. Do not use this spike to expose a shell or any
authenticated surface without an additional access layer.
