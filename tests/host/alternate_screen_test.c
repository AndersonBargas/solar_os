#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

typedef int esp_err_t;
#define ESP_OK 0
#define ESP_ERR_INVALID_ARG 0x102

typedef struct {
    bool ansi;
    bool alternate_screen, screen_restored;
    uint16_t cols, rows;
    size_t cursor_row, cursor_col, saved_cursor_row, saved_cursor_col;
    uint32_t screen_generation;
} solar_os_shell_io_t;
typedef struct { bool preserve; } solar_os_context_t;
typedef struct { solar_os_shell_io_t io; } solar_os_shell_session_t;
typedef struct { int app_class; } solar_os_app_t;
typedef struct {
    solar_os_context_t ctx;
    solar_os_shell_session_t *session;
} port_shell_state_t;

static char wire[256];
static size_t wire_len;
static unsigned clears, newlines, prompts;
static const solar_os_app_t shell_app;

static bool shell_io_port_supports_ansi_controls(const solar_os_shell_io_t *io) { return io != NULL && io->ansi; }
static esp_err_t shell_io_port_write_bytes(solar_os_shell_io_t *io, const char *data, size_t len)
{
    (void)io;
    assert(wire_len + len < sizeof(wire));
    memcpy(wire + wire_len, data, len);
    wire_len += len;
    wire[wire_len] = '\0';
    return ESP_OK;
}
static solar_os_shell_io_t *solar_os_shell_session_io(solar_os_shell_session_t *session) { return &session->io; }
static const solar_os_app_t *solar_os_shell_app(void) { return &shell_app; }
static void solar_os_context_set_app_class(solar_os_context_t *ctx, int app_class) { (void)ctx; (void)app_class; }
static void port_shell_reset_terminal_state(port_shell_state_t *state) { (void)state; }
static bool solar_os_context_take_terminal_preserve(solar_os_context_t *ctx)
{ const bool preserve = ctx->preserve; ctx->preserve = false; return preserve; }
static esp_err_t solar_os_shell_io_clear(solar_os_shell_io_t *io) { io->cursor_row = io->cursor_col = 0; ++clears; return ESP_OK; }
static size_t solar_os_shell_io_cursor_col(const solar_os_shell_io_t *io) { return io->cursor_col; }
static esp_err_t solar_os_shell_io_newline(solar_os_shell_io_t *io) { io->cursor_col = 0; ++newlines; return ESP_OK; }
static void solar_os_shell_session_prompt(solar_os_context_t *ctx, solar_os_shell_session_t *session)
{ (void)ctx; (void)session; ++prompts; }

#include "alternate_screen.inc"

static void expect(const char *bytes)
{
    assert(strcmp(wire, bytes) == 0);
    wire_len = 0;
    wire[0] = '\0';
}

int main(void)
{
    solar_os_shell_session_t session = {.io = {.ansi = true, .cursor_row = 7, .cursor_col = 0}};
    solar_os_shell_io_t *io = &session.io;
    port_shell_state_t state = {.session = &session};

    /* Entering starts the app at the top of its own screen. */
    assert(solar_os_shell_io_set_alternate_screen(io, true) == ESP_OK);
    expect("\x1b[?1049h\x1b[H");
    assert(solar_os_shell_io_alternate_screen(io) && io->cursor_row == 0 && io->screen_generation == 1);
    assert(solar_os_shell_io_set_alternate_screen(io, true) == ESP_OK);
    expect("");

    /* The app ends: the shell's screen and cursor come back, and the prompt
     * goes under what was there instead of clearing it. */
    io->cursor_row = 20;
    io->cursor_col = 33;
    assert(solar_os_shell_io_set_alternate_screen(io, false) == ESP_OK);
    expect("\x1b[?1049l");
    assert(!solar_os_shell_io_alternate_screen(io) && io->cursor_row == 7 && io->cursor_col == 0);
    port_shell_show_prompt(&state, false);
    assert(clears == 0 && newlines == 0 && prompts == 1);

    /* Ctrl+Z reaches the prompt with the app still on the alternate screen. */
    assert(solar_os_shell_io_set_alternate_screen(io, true) == ESP_OK);
    expect("\x1b[?1049h\x1b[H");
    port_shell_show_prompt(&state, false);
    expect("\x1b[?1049l");
    assert(clears == 0 && prompts == 2 && !solar_os_shell_io_alternate_screen(io));

    /* A window made smaller while the app was open keeps the cursor inside. */
    io->cursor_row = 30;
    io->cols = 80;
    io->rows = 40;
    assert(solar_os_shell_io_set_alternate_screen(io, true) == ESP_OK);
    io->rows = 24;
    assert(solar_os_shell_io_set_alternate_screen(io, false) == ESP_OK);
    assert(io->cursor_row == 23 && solar_os_shell_io_take_screen_restored(io));
    expect("\x1b[?1049h\x1b[H\x1b[?1049l");

    /* Without an alternate screen the prompt clears as it always did. */
    port_shell_show_prompt(&state, false);
    assert(clears == 1 && prompts == 3);
    expect("");

    /* A terminal without cursor controls never sees the sequence. */
    io->ansi = false;
    assert(solar_os_shell_io_set_alternate_screen(io, true) == ESP_OK);
    assert(!solar_os_shell_io_alternate_screen(io) && !solar_os_shell_io_take_screen_restored(io));
    expect("");
    assert(solar_os_shell_io_set_alternate_screen(NULL, true) == ESP_ERR_INVALID_ARG);
    return 0;
}
