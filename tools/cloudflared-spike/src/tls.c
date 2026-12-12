#include "tls.h"

#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#include "cloudflare_ca.h"

static void set_error(char *error, size_t capacity, const char *text)
{
    if (error && capacity > 0U) snprintf(error, capacity, "%s", text ? text : "tls error");
}

static int wait_fd(int fd, short events, int timeout_ms)
{
    struct pollfd descriptor = {.fd = fd, .events = events, .revents = 0};
    const int result = poll(&descriptor, 1, timeout_ms);
    if (result <= 0) return -1;
    if ((descriptor.revents & (events | POLLHUP | POLLERR)) == 0) return -1;
    return 0;
}

static void add_cloudflare_origin_ca(SSL_CTX *context)
{
    BIO *bio = BIO_new_mem_buf(k_cloudflare_origin_ca_pem, -1);
    if (!bio) return;
    X509 *certificate = NULL;
    while ((certificate = PEM_read_bio_X509(bio, NULL, NULL, NULL)) != NULL) {
        X509_STORE_add_cert(SSL_CTX_get_cert_store(context), certificate);
        X509_free(certificate);
    }
    BIO_free(bio);
}

static int connect_tcp(const char *host, const char *port, int *out_fd,
                       char *error, size_t error_capacity)
{
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo *addresses = NULL;
    const int lookup = getaddrinfo(host, port, &hints, &addresses);
    if (lookup != 0) {
        set_error(error, error_capacity, gai_strerror(lookup));
        return -1;
    }
    int fd = -1;
    for (const struct addrinfo *address = addresses; address; address = address->ai_next) {
        fd = socket(address->ai_family, address->ai_socktype, address->ai_protocol);
        if (fd < 0) continue;
        const int flags = fcntl(fd, F_GETFL, 0);
        fcntl(fd, F_SETFL, flags | O_NONBLOCK);
        const int connected = connect(fd, address->ai_addr, address->ai_addrlen);
        if (connected != 0 && errno != EINPROGRESS) {
            close(fd);
            fd = -1;
            continue;
        }
        if (connected != 0) {
            if (wait_fd(fd, POLLOUT, 15000) != 0) {
                close(fd);
                fd = -1;
                continue;
            }
            int socket_error = 0;
            socklen_t length = sizeof(socket_error);
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &socket_error, &length) != 0 ||
                socket_error != 0) {
                close(fd);
                fd = -1;
                continue;
            }
        }
        fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
        struct timeval timeout = {.tv_sec = 20, .tv_usec = 0};
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
        break;
    }
    freeaddrinfo(addresses);
    if (fd < 0) {
        set_error(error, error_capacity, "could not connect");
        return -1;
    }
    *out_fd = fd;
    return 0;
}

int tls_connect(tls_connection *connection, const char *host, const char *port,
                const char *server_name, const char *alpn,
                char *error, size_t error_capacity)
{
    if (!connection) return -1;
    memset(connection, 0, sizeof(*connection));
    connection->fd = -1;

    if (connect_tcp(host, port, &connection->fd, error, error_capacity) != 0) {
        return -1;
    }

    SSL_CTX *context = SSL_CTX_new(TLS_client_method());
    if (!context) {
        set_error(error, error_capacity, "SSL_CTX_new failed");
        tls_close(connection);
        return -1;
    }
    SSL_CTX_set_min_proto_version(context, TLS1_2_VERSION);
    SSL_CTX_set_verify(context, SSL_VERIFY_PEER, NULL);
    if (SSL_CTX_set_default_verify_paths(context) != 1) {
        set_error(error, error_capacity, "could not load trust store");
        SSL_CTX_free(context);
        tls_close(connection);
        return -1;
    }
    add_cloudflare_origin_ca(context);
    if (alpn) {
        unsigned char wire[64];
        const size_t length = strlen(alpn);
        if (length == 0U || length > 63U) {
            set_error(error, error_capacity, "invalid ALPN");
            SSL_CTX_free(context);
            tls_close(connection);
            return -1;
        }
        wire[0] = (unsigned char)length;
        memcpy(wire + 1, alpn, length);
        SSL_CTX_set_alpn_protos(context, wire, (unsigned int)(length + 1U));
    }

    SSL *ssl = SSL_new(context);
    if (!ssl) {
        set_error(error, error_capacity, "SSL_new failed");
        SSL_CTX_free(context);
        tls_close(connection);
        return -1;
    }
    connection->context = context;
    connection->ssl = ssl;

    SSL_set_fd(ssl, connection->fd);
    if (server_name) {
        SSL_set_tlsext_host_name(ssl, server_name);
        X509_VERIFY_PARAM *param = SSL_get0_param(ssl);
        X509_VERIFY_PARAM_set1_host(param, server_name, 0);
    }
    const int connected = SSL_connect(ssl);
    if (connected != 1) {
        const int ssl_error = SSL_get_error(ssl, connected);
        unsigned long openssl_error = ERR_get_error();
        char detail[256];
        if (openssl_error != 0) {
            ERR_error_string_n(openssl_error, detail, sizeof(detail));
        } else {
            snprintf(detail, sizeof(detail), "SSL error %d", ssl_error);
        }
        set_error(error, error_capacity, detail);
        tls_close(connection);
        return -1;
    }
    if (SSL_get_verify_result(ssl) != X509_V_OK) {
        set_error(error, error_capacity, "certificate verification failed");
        tls_close(connection);
        return -1;
    }
    if (alpn) {
        const unsigned char *selected = NULL;
        unsigned int selected_length = 0;
        SSL_get0_alpn_selected(ssl, &selected, &selected_length);
        if (!selected || selected_length != strlen(alpn) ||
            memcmp(selected, alpn, selected_length) != 0) {
            set_error(error, error_capacity, "ALPN was not negotiated");
            tls_close(connection);
            return -1;
        }
    }
    return 0;
}

ssize_t tls_read(tls_connection *connection, void *buffer, size_t capacity)
{
    if (!connection || !connection->ssl || capacity == 0U) return -1;
    for (;;) {
        const int result = SSL_read((SSL *)connection->ssl, buffer, (int)capacity);
        if (result > 0) return result;
        const int ssl_error = SSL_get_error((SSL *)connection->ssl, result);
        if (ssl_error == SSL_ERROR_WANT_READ) {
            if (wait_fd(connection->fd, POLLIN, 20000) != 0) return -1;
            continue;
        }
        if (ssl_error == SSL_ERROR_WANT_WRITE) {
            if (wait_fd(connection->fd, POLLOUT, 20000) != 0) return -1;
            continue;
        }
        if (ssl_error == SSL_ERROR_ZERO_RETURN) return 0;
        return -1;
    }
}

ssize_t tls_write(tls_connection *connection, const void *buffer, size_t length)
{
    if (!connection || !connection->ssl || (!buffer && length)) return -1;
    size_t offset = 0;
    while (offset < length) {
        const int result = SSL_write((SSL *)connection->ssl,
                                     (const uint8_t *)buffer + offset,
                                     (int)(length - offset));
        if (result > 0) {
            offset += (size_t)result;
            continue;
        }
        const int ssl_error = SSL_get_error((SSL *)connection->ssl, result);
        if (ssl_error == SSL_ERROR_WANT_READ) {
            if (wait_fd(connection->fd, POLLIN, 20000) != 0) return -1;
            continue;
        }
        if (ssl_error == SSL_ERROR_WANT_WRITE) {
            if (wait_fd(connection->fd, POLLOUT, 20000) != 0) return -1;
            continue;
        }
        return -1;
    }
    return (ssize_t)length;
}

void tls_close(tls_connection *connection)
{
    if (!connection) return;
    if (connection->ssl) {
        SSL_shutdown((SSL *)connection->ssl);
        SSL_free((SSL *)connection->ssl);
        connection->ssl = NULL;
    }
    if (connection->context) {
        SSL_CTX_free((SSL_CTX *)connection->context);
        connection->context = NULL;
    }
    if (connection->fd >= 0) {
        close(connection->fd);
        connection->fd = -1;
    }
}
