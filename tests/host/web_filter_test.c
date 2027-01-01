#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "solar_os_gfx.h"
#include "solar_os_http_client.h"
#include "solar_os_memory.h"
#include "solar_os_mjpeg.h"
#include "solar_os_text_search.h"
#include "solar_os_tui_widgets.h"
#include "solar_os_web_filter.h"

typedef void *TaskHandle_t;
typedef void *QueueHandle_t;
#define tskIDLE_PRIORITY 0
#define ESP_ERR_HTTP_CONNECT 0x7002
#define ESP_ERR_HTTP_MAX_REDIRECT 0x7001
#define SOLAR_OS_LOGD(...) ((void)0)

#include "web_types.inc"

static web_state_t state;
#define web state

/* Host C libraries differ in whether they have this one. */
#define strlcpy test_strlcpy
static size_t test_strlcpy(char *out, const char *in, size_t capacity)
{
    const size_t len = strlen(in);
    if (capacity > 0) {
        const size_t copied = len < capacity - 1 ? len : capacity - 1;
        memcpy(out, in, copied);
        out[copied] = '\0';
    }
    return len;
}

static bool memory_available = true;
void *solar_os_memory_realloc(void *ptr, size_t size, solar_os_memory_class_t memory_class,
                              const char *tag)
{
    (void)memory_class;
    (void)tag;
    return memory_available ? realloc(ptr, size) : NULL;
}
const char *esp_err_to_name(esp_err_t err) { (void)err; return "ESP_OTHER"; }

typedef struct { int line_height; } web_text_metrics_t;
static web_text_metrics_t web_text_metrics(void) { return (web_text_metrics_t){14}; }
static void web_free_image_data(web_image_t *image) { (void)image; }
static const char *web_current_base_url(void) { return web.base_url; }
static bool web_resolve_url(const char *base, const char *href, char *out, size_t out_len)
{ (void)base; return strlcpy(out, href, out_len) < out_len; }

static unsigned fetched_blocks, decoded_images;
static size_t fetched_len;
void solar_os_memory_free(void *data) { fetched_blocks -= data != NULL; free(data); }
static const char *web_file_url_path(const char *url) { (void)url; return NULL; }
static bool test_network(const void *unused) { (void)unused; return true; }
#define solar_os_network_path_get_preferred test_network
static bool web_url_is_unsupported_image(const char *url) { (void)url; return false; }
static void web_send_message(web_event_type_t type, const char *message) { (void)type; (void)message; }
static void web_update_image_line_heights(void) {}
static esp_err_t web_fetch_bytes(const char *url, size_t max_len, uint8_t **data, size_t *len,
                                 bool *truncated, int *status)
{
    (void)url; (void)max_len;
    *data = malloc(64); *len = fetched_len; *truncated = false; *status = 200;
    fetched_blocks++;
    return ESP_OK;
}
static esp_err_t web_decode_image_bytes(web_image_t *image, const uint8_t *data, size_t len,
                                        const char *src)
{ (void)image; (void)data; (void)len; (void)src; decoded_images++; return ESP_OK; }
#define SOLAR_OS_LOGW(...) ((void)0)

#include "web_page.inc"

static void open_page(void)
{
    free(web.html);
    free(web.lines);
    free(web.links);
    free(web.controls);
    free(web.forms);
    free(web.images);
    free(web.items);
    memset(&web, 0, sizeof(web));
    memory_available = true;
    web.html = malloc(WEB_HTML_MAX + 1U);
    web.html[0] = '\0';
    web.lines = malloc(WEB_LINE_COUNT * sizeof(*web.lines));
    web.line_capacity = WEB_LINE_COUNT;
    web.links = malloc(WEB_LINK_COUNT * sizeof(*web.links));
    web.link_capacity = WEB_LINK_COUNT;
    web.controls = calloc(WEB_CONTROL_COUNT, sizeof(*web.controls));
    web.forms = calloc(WEB_FORM_COUNT, sizeof(*web.forms));
    web.images = calloc(WEB_IMAGE_COUNT, sizeof(*web.images));
    web.items = calloc(WEB_ITEM_COUNT, sizeof(*web.items));
    web.wrap_cols = 50;
}

static void load(const void *data, size_t len, size_t chunk)
{
    open_page();
    for (size_t i = 0; i < len; i += chunk) {
        web_append_html((const uint8_t *)data + i, len - i < chunk ? len - i : chunk);
    }
    web_finish_html();
    assert(web.bytes_read == len);
    assert(web.html_len <= WEB_HTML_MAX && web.html[web.html_len] == '\0');
}

/* The result must not depend on how the network splits the page. */
static void expect_html(const char *page, const char *reduced)
{
    const size_t len = strlen(page);
    for (size_t chunk = 1; chunk <= len + 1U; chunk++) {
        load(page, len, chunk);
        if (strcmp((const char *)web.html, reduced) != 0) {
            fprintf(stderr, "chunk %zu\n got: %s\nwant: %s\n", chunk, web.html, reduced);
            abort();
        }
        assert(!web.html_truncated);
    }
}

static bool page_shows(const char *text)
{
    for (size_t i = 0; i < web.line_count; i++) {
        if (strstr(web.lines[i].text, text) != NULL) {
            return true;
        }
    }
    return false;
}

static void test_reduction(void)
{
    expect_html("", "");
    expect_html("hi", "hi");
    expect_html("<!DOCTYPE html><html><head><title>A  title</title>"
                "<script>if (a < b) document.write('</p><a href=x>');</script>"
                "<style>p > a { color: red }</style></head>"
                "<body class='x'>\n\n <p>One</p></body></html>",
                "<title>A title</title>One<p>");
    /* Closing names must match in full, in any case. */
    expect_html("a<SCRIPT src=x>'</scripty></ script><</Script >b", "ab");
    expect_html("a<svg viewBox='0 0 1 1'><title>icon</title><path d='M0'/></svg>b", "ab");
    expect_html("a<!-- it's > \"not\" shown -- > <a href=x> -->b<!---->c<!-->d", "abcd");
    expect_html("a<?xml version='1'?>b</>c</3>d", "abcd");
    expect_html("<div><section><div>one</div></section></div><div>two<br><br>three</div>",
                "one<p>two<br>three<p>");
    expect_html("one <span> two </span>\n\t three", "one two three");
    expect_html("1 < 2 && 3 <4 <", "1 &lt; 2 && 3 &lt;4 &lt;");
    expect_html("<ul><li>a</li><li>b</ul><h2 id=x>H</h2>", "<li>a<p><li>b<h1>H</h1>");
}

static void test_attributes(void)
{
    expect_html("<a class=\"a > b\" data-x='{\"href\":\"no\"}' HREF='/x?a=1&amp;b=2' title=t>go</a>",
                "<a href=\"/x?a=1&b=2\">go</a>");
    expect_html("<a href=/plain>go</a><a name=top>anchor</a>",
                "<a href=\"/plain\">go</a>anchor</a>");
    expect_html("<a href = '/say\"it\"'>go</a>", "<a href='/say\"it\"'>go</a>");
    expect_html("<img src='data:image/gif;base64,R0' data-src=/real.jpg alt='A cat'>",
                "<img src=\"/real.jpg\" alt=\"A cat\">");
    expect_html("<img srcset='/small.jpg 1x, /big.jpg 2x'><img srcset='/b.jpg' src=/a.jpg>",
                "<img src=\"/small.jpg\"><img src=\"/a.jpg\">");
    expect_html("<form action=/s method=post><input type=checkbox name=c value=1 checked>"
                "<input disabled name=q placeholder='Find it'/></form>",
                "<form action=\"/s\" method=\"post\">"
                "<input type=\"checkbox\" name=\"c\" value=\"1\" checked=\"\">"
                "<input name=\"q\" placeholder=\"Find it\"></form>");

    /* A cut address leads elsewhere, so the text stays without its link. */
    char page[800];
    char address[400];
    memset(address, 'x', sizeof(address) - 1U);
    address[sizeof(address) - 1U] = '\0';
    snprintf(page, sizeof(page), "<a href=\"/%s\">long</a>", address);
    expect_html(page, "long</a>");
    snprintf(page, sizeof(page), "<a href=\"/%.254s\">fits</a>", address);
    load(page, strlen(page), 7);
    web_parse_html();
    assert(web.link_count == 1 && strlen(web.links[0].href) == 255);
}

static void test_parsed_page(void)
{
    static const char page[] =
        "<html><head><title>News</title><script>var a='<a href=/no>';</script></head><body>"
        "<div><h2>Top</h2><a class=c href='/one'><span>First story</span></a></div>"
        "<img src=/p.png alt=Photo><form action=/find><input name=q></form>"
        "caf\xc3\xa9 &amp; p\xc3\xa3o</body></html>";
    load(page, sizeof(page) - 1U, 5);
    web_parse_html();
    assert(page_shows("News") && page_shows("Top") && page_shows("[1] First story"));
    assert(page_shows("caf\xc3\xa9 & p\xc3\xa3o") && page_shows("[image: Photo]"));
    assert(web.link_count == 1 && !strcmp(web.links[0].href, "/one"));
    assert(web.image_count == 1 && !strcmp(web.images[0].src, "/p.png"));
    assert(web.control_count == 1 && web.form_count == 1 && web.item_count == 2);
    assert(!web.html_truncated);
}

static void expect_lines(const char *page, const char *const *lines)
{
    load(page, strlen(page), 9);
    web_parse_html();
    for (size_t i = 0; i < web.line_count; i++) {
        if (lines[i] == NULL || strcmp(web.lines[i].text, lines[i]) != 0) {
            fprintf(stderr, "line %zu is '%s'\n", i, web.lines[i].text);
            abort();
        }
    }
    assert(lines[web.line_count] == NULL);
}

/* A link's number always stands next to a label. */
static void test_link_labels(void)
{
    expect_lines("<a href=/><div><img src=/l.png alt=Logo></div> Home page </a>",
                 (const char *const[]){"[image: Logo]", "[1] Home page ", NULL});
    expect_lines("<a href=/><div><p>Home</div></a><a href=/b>&lt;b</a>",
                 (const char *const[]){"[1] Home", "[2] <b", NULL});
    expect_lines("<a href=/><img src=/l.png alt=Logo></a> after",
                 (const char *const[]){"[image: Logo]", "[1] Logo after", NULL});
    expect_lines("<a href=/><img src=/l.png alt=Logo>",
                 (const char *const[]){"[image: Logo]", "[1] Logo", NULL});
    expect_lines("<a href=/><img alt=Logo></a>",
                 (const char *const[]){"[1] [image: Logo]", NULL});
    /* Without any label the link can still be selected. */
    expect_lines("<a href=/a></a><a href=/b>b</a>",
                 (const char *const[]){"[1] [2] b", NULL});
    assert(web.link_count == 2);
}

/* The page that led here: everything visible comes after more script than
 * the buffer can hold. */
static void test_content_after_large_script(void)
{
    const size_t script = 3U * WEB_HTML_MAX;
    char *page = malloc(script + 200000U);
    size_t len = (size_t)sprintf(page, "<title>Portal</title><script>");
    memset(page + len, 'x', script);
    len += script;
    len += (size_t)sprintf(page + len, "</script><body>");
    for (int i = 0; i < 400; i++) {
        len += (size_t)sprintf(page + len,
            "<div class=\"%0100d\"><a href=\"https://example.com/story/%d\">Story %d</a></div>",
            i, i, i);
    }
    load(page, len, 1024);
    web_parse_html();
    assert(!web.html_truncated && web.link_count == 400 && page_shows("[400] Story 399"));

    /* Growth stops cleanly when memory runs out. */
    load(page, len, 1024);
    memory_available = false;
    web_parse_html();
    assert(web.html_truncated && web.link_count == WEB_LINK_COUNT && page_shows("Story 399"));
    free(page);
}

static void test_limits(void)
{
    /* Too many links and lines: the page is cut and says so. */
    const size_t size = 200000U;
    char *page = malloc(size);
    size_t len = 0;
    for (int i = 0; i < 4000; i++) {
        len += (size_t)sprintf(page + len, "<p><a href=/%d>x</a>", i);
    }
    load(page, len, 1000);
    assert(!web.html_truncated);
    web_parse_html();
    assert(web.html_truncated && web.link_count == WEB_LINK_COUNT_MAX);
    assert(web.line_count <= WEB_LINE_COUNT_MAX && web.line_capacity == WEB_LINE_COUNT_MAX);

    /* Text without any break fills the lines to the last one. */
    memset(page, 'x', size);
    load(page, size, 1000);
    assert(web.html_truncated && web.html_len == WEB_HTML_MAX);
    web_parse_html();

    /* A full buffer never keeps half a tag. */
    memset(page, 'x', size);
    static const char link[] = "<a href=\"/abcdefghij\">y</a>";
    memcpy(page + WEB_HTML_MAX - 10U, link, sizeof(link) - 1U);
    load(page, size, 1000);
    assert(web.html_truncated && web.html_len == WEB_HTML_MAX - 10U);

    /* Images are not HTML and are stored untouched. */
    memcpy(page, "\x89PNG\r\n\x1a\n<script>", 16);
    load(page, 5000, 3);
    assert(web.html_len == 5000 && !memcmp(web.html, page, 5000));
    free(page);
}

/* An answer without a body must give its download buffer back. */
static void test_empty_image(void)
{
    static const char page[] = "<img src=/a.gif><img src=/b.gif>";
    for (fetched_len = 0; fetched_len <= 8; fetched_len += 8) {
        load(page, sizeof(page) - 1U, 7);
        web_parse_html();
        decoded_images = 0;
        web_load_images();
        assert(fetched_blocks == 0 && decoded_images == (fetched_len ? 2U : 0U));
    }
}

static void expect_error(esp_err_t err, int status, const char *expected)
{
    char message[WEB_STATUS_MAX];
    web_describe_http_error(err, status, message, sizeof(message));
    assert(!strcmp(message, expected));
}

static void test_error_messages(void)
{
    expect_error(ESP_FAIL, -1, "server closed connection");
    expect_error(ESP_FAIL, 200, "connection lost while loading");
    expect_error(ESP_FAIL, 301, "after redirect, server closed connection");
    expect_error(ESP_ERR_HTTP_CONNECT, 302, "after redirect, could not connect");
    expect_error(ESP_ERR_HTTP_MAX_REDIRECT, 302, "too many redirects");
    expect_error(ESP_ERR_TIMEOUT, -1, "server did not answer in time");
    expect_error(12345, -1, "ESP_OTHER");
}

static int show_page(const char *path)
{
    FILE *file = fopen(path, "rb");
    assert(file != NULL);
    char *data = malloc(16U * 1024U * 1024U);
    const size_t len = fread(data, 1, 16U * 1024U * 1024U, file);
    fclose(file);
    load(data, len, 1024);
    const bool cut = web.html_truncated;
    web_parse_html();
    printf("%zu bytes, %zu kept%s, %zu lines, %zu links, %zu images%s\n", len, web.html_len,
           cut ? " (full)" : "", web.line_count, web.link_count, web.image_count,
           web.html_truncated ? ", truncated" : "");
    if (getenv("WEB_FILTER_TEXT") != NULL) {
        for (size_t i = 0; i < web.line_count; i++) {
            puts(web.lines[i].text);
        }
    }
    free(data);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 2) {
        return show_page(argv[1]);
    }
    test_reduction();
    test_attributes();
    test_parsed_page();
    test_link_labels();
    test_content_after_large_script();
    test_limits();
    test_empty_image();
    test_error_messages();
    open_page();
    return 0;
}
