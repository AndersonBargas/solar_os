CC ?= cc
CFLAGS ?= -std=c11 -D_GNU_SOURCE -Wall -Wextra -Werror -O1 -g \
          -fsanitize=address,undefined
CPPFLAGS += -Isrc -I../../tools/cloudflared-spike/src -I$(OPENSSL_PREFIX)/include
OPENSSL_PREFIX ?= /opt/homebrew/opt/openssl@4

test: test-hpack test-h2 test-tunnel-stream test-compat test-token
	./test-hpack
	./test-h2
	./test-tunnel-stream
	./test-compat
	./test-token

test-hpack: src/hpack.c tests/test_hpack.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $^ -o $@

test-h2: src/hpack.c src/h2.c tests/test_h2.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $^ -o $@

test-tunnel-stream: src/hpack.c src/h2.c src/capnp.c src/rpc.c src/util.c \
	src/tunnel.c src/ws.c tests/test_tunnel_stream.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $^ -o $@

test-compat: src/compat.c tests/test_compat.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -DCLOUDFLARED_DEVICE -I../../include $^ -o $@

test-token: src/util.c tests/test_token.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $^ -o $@

HOST_TUNNEL_SOURCES = src/hpack.c src/h2.c src/capnp.c src/rpc.c src/util.c \
	src/tunnel.c src/http1.c src/ws.c tests/host_tunnel.c \
	../../tools/cloudflared-spike/src/tls.c \
	../../tools/cloudflared-spike/src/quick.c

host-tunnel: $(HOST_TUNNEL_SOURCES)
	$(CC) $(CPPFLAGS) $(CFLAGS) -O2 $^ -L$(OPENSSL_PREFIX)/lib -lssl -lcrypto -o $@

test-http1: src/http1.c src/util.c tests/test_http1.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $^ -o $@

test-ws: src/ws.c src/util.c tests/test_ws.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $^ -o $@

clean:
	rm -f test-hpack test-h2 test-tunnel-stream test-compat test-token host-tunnel test-http1 test-ws

.PHONY: test clean host-tunnel test-http1
