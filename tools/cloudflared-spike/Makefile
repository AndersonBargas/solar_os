CC ?= cc
OPENSSL_PREFIX ?= /opt/homebrew/opt/openssl@4
NGHTTP2_PREFIX ?= $(CURDIR)/.deps/nghttp2-install

CFLAGS ?= -std=c11 -D_GNU_SOURCE -Wall -Wextra -Werror -O2 -g
CPPFLAGS += -Isrc -I$(NGHTTP2_PREFIX)/include -I$(OPENSSL_PREFIX)/include
LDFLAGS += -L$(NGHTTP2_PREFIX)/lib -L$(OPENSSL_PREFIX)/lib -lnghttp2 -lssl -lcrypto

SOURCES = src/capnp.c src/rpc.c src/util.c src/quick.c src/tls.c src/http2.c src/main.c
OBJECTS = $(SOURCES:.c=.o)

all: cloudflared-spike

cloudflared-spike: $(OBJECTS)
	$(CC) $(OBJECTS) $(LDFLAGS) -o $@

src/%.o: src/%.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

test: test-capnp test-rpc
	./test-capnp
	./test-rpc

test-capnp: src/capnp.c tests/test_capnp.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -fsanitize=address,undefined $^ -o $@

test-rpc: src/capnp.c src/rpc.c tests/test_rpc.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -fsanitize=address,undefined $^ -o $@

clean:
	rm -f $(OBJECTS) cloudflared-spike test-capnp test-rpc

.PHONY: all test clean
