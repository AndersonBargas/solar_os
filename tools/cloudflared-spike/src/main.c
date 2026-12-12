#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "http2.h"
#include "quick.h"
#include "rpc.h"
#include "tls.h"

static void usage(const char *program)
{
    fprintf(stderr,
            "usage: %s --port PORT [--quick | --token TOKEN] [--edge HOST] [--verbose]\n"
            "  --port PORT    local HTTP port to expose\n"
            "  --quick        create an anonymous trycloudflare.com tunnel\n"
            "  --token TOKEN  named tunnel token (base64 JSON)\n"
            "  --edge HOST    edge hostname (default region1.v2.argotunnel.com)\n",
            program);
}

int main(int argc, char **argv)
{
    int port = 0;
    bool quick = false;
    bool verbose = false;
    const char *token = NULL;
    const char *edge = "region1.v2.argotunnel.com";

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            port = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--quick") == 0) {
            quick = true;
        } else if (strcmp(argv[i], "--token") == 0 && i + 1 < argc) {
            token = argv[++i];
        } else if (strcmp(argv[i], "--edge") == 0 && i + 1 < argc) {
            edge = argv[++i];
        } else if (strcmp(argv[i], "--verbose") == 0 || strcmp(argv[i], "-v") == 0) {
            verbose = true;
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            usage(argv[0]);
            return 0;
        } else {
            usage(argv[0]);
            return 2;
        }
    }
    if (port <= 0 || port > 65535 || (!quick && !token)) {
        usage(argv[0]);
        return 2;
    }

    quick_tunnel tunnel;
    memset(&tunnel, 0, sizeof(tunnel));
    char error[512];
    if (quick) {
        fprintf(stderr, "requesting a quick tunnel...\n");
        if (quick_create(&tunnel, error, sizeof(error)) != 0) {
            fprintf(stderr, "quick tunnel failed: %s\n", error);
            return 1;
        }
        fprintf(stderr, "quick tunnel: https://%s -> http://127.0.0.1:%d\n",
                tunnel.hostname, port);
    } else {
        if (quick_parse_token(token, &tunnel, error, sizeof(error)) != 0) {
            fprintf(stderr, "invalid token: %s\n", error);
            return 1;
        }
        fprintf(stderr, "named tunnel -> http://127.0.0.1:%d\n", port);
    }

    tls_connection tls;
    memset(&tls, 0, sizeof(tls));
    if (tls_connect(&tls, edge, "7844", "h2.cftunnel.com", NULL,
                    error, sizeof(error)) != 0) {
        fprintf(stderr, "TLS connect to %s failed: %s\n", edge, error);
        quick_clear(&tunnel);
        return 1;
    }
    fprintf(stderr, "TLS connected to %s:7844 (ALPN h2)\n", edge);

    h2_server *server = h2_server_new(&tls, port, &tunnel.credentials, verbose,
                                      error, sizeof(error));
    if (!server) {
        fprintf(stderr, "HTTP/2 server failed: %s\n", error);
        tls_close(&tls);
        quick_clear(&tunnel);
        return 1;
    }
    const int result = h2_server_run(server);
    h2_server_free(server);
    tls_close(&tls);
    quick_clear(&tunnel);
    return result == 0 ? 0 : 1;
}
