/* Connection protocol (RFC 4254): session channels backed by streams.
 *
 * Channel data is never buffered here. Incoming data is handed to the stream
 * straight from the decrypted packet, and outgoing data is produced by the
 * stream straight into the packet being built. Each direction is paced by
 * SSH flow control alone: the receive window follows what the stream says
 * it can take, the send side follows the client's window. */
#include "ssh_internal.h"

/* Payload bytes of a data packet around the data itself. */
#define DATA_HEADER 9U
/* Do not build a data packet for less room than this unless the client's
 * limits force it; small packets waste cipher and TCP work. */
#define DATA_ROOM_MIN 512U
/* Room needed to finish a channel: EOF, exit-status and CLOSE. Room is
 * what one packet may carry, so this also covers the wire overhead of the
 * other two with the largest MAC (2 x 88 bytes) on top of 34 of payload. */
#define FINISH_ROOM 256U
/* Payload of a window adjustment. */
#define ADJUST_ROOM 9U
#define COMMAND_MAX 256U
/* Largest receive window ever advertised. */
#define WINDOW_MAX 0x40000000U

enum {
    OPEN_ADMINISTRATIVELY_PROHIBITED = 1,
    OPEN_UNKNOWN_CHANNEL_TYPE = 3,
    OPEN_RESOURCE_SHORTAGE = 4,
};

static void send_simple(ssh_conn_t *conn, uint8_t type, uint32_t remote_id)
{
    ssh_writer_t w;
    ssh_tx_begin(conn, &w, type);
    ssh_put_u32(&w, remote_id);
    ssh_tx_end(conn, &w);
}

static void stream_close(ssh_channel_t *channel)
{
    if (!channel->ops) return;
    channel->ops->close(channel->stream);
    channel->ops = NULL;
    channel->stream = NULL;
}

static void input_open(ssh_conn_t *conn, ssh_reader_t *r)
{
    const ssh_view_t type = ssh_get_string(r);
    const uint32_t remote_id = ssh_get_u32(r);
    const uint32_t window = ssh_get_u32(r);
    const uint32_t packet = ssh_get_u32(r);
    if (r->bad) {
        ssh_fail(conn, SSH_DISCONNECT_PROTOCOL_ERROR, "malformed channel open");
        return;
    }
    unsigned slot = 0;
    while (slot < SSH_CHANNEL_MAX && conn->channels[slot].state != SSH_CHANNEL_FREE) slot++;
    const bool session = ssh_view_is(type, "session");
    ssh_writer_t w;
    if (!session || slot == SSH_CHANNEL_MAX || packet == 0U) {
        ssh_tx_begin(conn, &w, SSH_MSG_CHANNEL_OPEN_FAILURE);
        ssh_put_u32(&w, remote_id);
        ssh_put_u32(&w, session ? OPEN_RESOURCE_SHORTAGE : OPEN_UNKNOWN_CHANNEL_TYPE);
        ssh_put_cstring(&w, session ? "too many channels" : "unsupported channel type");
        ssh_put_cstring(&w, "");
        ssh_tx_end(conn, &w);
        return;
    }
    ssh_channel_t *channel = &conn->channels[slot];
    memset(channel, 0, sizeof(*channel));
    channel->state = SSH_CHANNEL_OPEN;
    channel->remote_id = remote_id;
    channel->remote_window = window;
    channel->remote_packet = packet;
    ssh_tx_begin(conn, &w, SSH_MSG_CHANNEL_OPEN_CONFIRMATION);
    ssh_put_u32(&w, remote_id);
    ssh_put_u32(&w, slot);
    ssh_put_u32(&w, 0); /* Opened by window_update once a stream exists. */
    ssh_put_u32(&w, conn->rx_capacity - SSH_PACKET_OVERHEAD);
    ssh_tx_end(conn, &w);
}

static bool start_stream(ssh_conn_t *conn, ssh_channel_t *channel, ssh_stream_kind_t kind, ssh_view_t command)
{
    char text[COMMAND_MAX];
    if (channel->ops || channel->done || !ssh_view_copy(command, text, sizeof(text))) return false;
    const ssh_stream_request_t request = {
        .kind = kind,
        .command = text,
        .user = conn->user,
        .term = channel->term,
        .has_pty = channel->has_pty,
        .columns = channel->columns,
        .rows = channel->rows,
    };
    return conn->server->stream_open(conn->server->user, &request, &channel->ops, &channel->stream);
}

static uint16_t clamp_u16(uint32_t value)
{
    return value > 0xffffU ? 0xffffU : (uint16_t)value;
}

static void input_request(ssh_conn_t *conn, ssh_channel_t *channel, ssh_reader_t *r)
{
    const ssh_view_t type = ssh_get_string(r);
    const bool want_reply = ssh_get_bool(r);
    bool ok = false;
    if (ssh_view_is(type, "pty-req")) {
        const ssh_view_t term = ssh_get_string(r);
        const uint32_t columns = ssh_get_u32(r), rows = ssh_get_u32(r);
        ok = !r->bad && !channel->ops && ssh_view_copy(term, channel->term, sizeof(channel->term));
        if (ok) {
            channel->has_pty = true;
            channel->columns = clamp_u16(columns);
            channel->rows = clamp_u16(rows);
        }
    } else if (ssh_view_is(type, "window-change")) {
        const uint32_t columns = ssh_get_u32(r), rows = ssh_get_u32(r);
        ok = !r->bad && channel->has_pty;
        if (ok) {
            channel->columns = clamp_u16(columns);
            channel->rows = clamp_u16(rows);
            if (channel->ops && channel->ops->resize) {
                channel->ops->resize(channel->stream, channel->columns, channel->rows);
            }
        }
    } else if (ssh_view_is(type, "shell")) {
        ok = start_stream(conn, channel, SSH_STREAM_SHELL, (ssh_view_t){(const uint8_t *)"", 0});
    } else if (ssh_view_is(type, "exec")) {
        const ssh_view_t command = ssh_get_string(r);
        ok = !r->bad && start_stream(conn, channel, SSH_STREAM_EXEC, command);
    } else if (ssh_view_is(type, "subsystem")) {
        const ssh_view_t name = ssh_get_string(r);
        ok = !r->bad && start_stream(conn, channel, SSH_STREAM_SUBSYSTEM, name);
    }
    if (want_reply) send_simple(conn, ok ? SSH_MSG_CHANNEL_SUCCESS : SSH_MSG_CHANNEL_FAILURE, channel->remote_id);
}

/* Raise the client's send allowance to what the stream can take now. Small
 * increases wait until they add up, so typing does not cost a packet per
 * key and bulk transfers adjust once per burst. */
static bool window_update(ssh_conn_t *conn, ssh_channel_t *channel)
{
    if (!channel->ops || channel->close_sent) return false;
    const size_t wanted = channel->ops->window(channel->stream);
    const uint32_t target = wanted > WINDOW_MAX ? WINDOW_MAX : (uint32_t)wanted;
    if (target <= channel->local_window || target - channel->local_window < (target + 1U) / 2U) return false;
    /* The pump calls this with whatever room a slow link has left, which
     * can be none at all: the adjustment then waits for the next step. */
    if (ssh_tx_room(conn) < ADJUST_ROOM) return false;
    ssh_writer_t w;
    ssh_tx_begin(conn, &w, SSH_MSG_CHANNEL_WINDOW_ADJUST);
    ssh_put_u32(&w, channel->remote_id);
    ssh_put_u32(&w, target - channel->local_window);
    ssh_tx_end(conn, &w);
    channel->local_window = target;
    return true;
}

static void input_close(ssh_conn_t *conn, ssh_channel_t *channel)
{
    stream_close(channel);
    if (!channel->close_sent) send_simple(conn, SSH_MSG_CHANNEL_CLOSE, channel->remote_id);
    channel->state = SSH_CHANNEL_FREE;
}

void ssh_channel_input(ssh_conn_t *conn, uint8_t type, const uint8_t *payload, size_t size)
{
    ssh_reader_t r = ssh_reader(payload, size);
    ssh_writer_t w;
    switch (type) {
    case SSH_MSG_GLOBAL_REQUEST:
        /* Nothing global is supported; a refusal also answers keepalives. */
        (void)ssh_get_string(&r);
        if (ssh_get_bool(&r)) {
            ssh_tx_begin(conn, &w, SSH_MSG_REQUEST_FAILURE);
            ssh_tx_end(conn, &w);
        }
        return;
    case SSH_MSG_REQUEST_SUCCESS:
    case SSH_MSG_REQUEST_FAILURE:
        return; /* Replies to our keepalive probes. */
    case SSH_MSG_CHANNEL_OPEN:
        input_open(conn, &r);
        return;
    default:
        break;
    }

    const uint32_t id = ssh_get_u32(&r);
    if (r.bad || id >= SSH_CHANNEL_MAX || conn->channels[id].state == SSH_CHANNEL_FREE) {
        ssh_fail(conn, SSH_DISCONNECT_PROTOCOL_ERROR, "bad channel");
        return;
    }
    ssh_channel_t *channel = &conn->channels[id];
    switch (type) {
    case SSH_MSG_CHANNEL_DATA:
    case SSH_MSG_CHANNEL_EXTENDED_DATA: {
        if (type == SSH_MSG_CHANNEL_EXTENDED_DATA) (void)ssh_get_u32(&r);
        const ssh_view_t data = ssh_get_string(&r);
        if (r.bad || data.size > channel->local_window) {
            ssh_fail(conn, SSH_DISCONNECT_PROTOCOL_ERROR, "channel window exceeded");
            return;
        }
        channel->local_window -= (uint32_t)data.size;
        /* Extended data has no use on a server; it only spends window. */
        if (type == SSH_MSG_CHANNEL_DATA && channel->ops && data.size) {
            channel->ops->write(channel->stream, data.data, data.size);
            (void)window_update(conn, channel);
        }
        return;
    }
    case SSH_MSG_CHANNEL_WINDOW_ADJUST: {
        const uint32_t more = ssh_get_u32(&r);
        if (r.bad || more > UINT32_MAX - channel->remote_window) {
            ssh_fail(conn, SSH_DISCONNECT_PROTOCOL_ERROR, "bad window adjustment");
        } else {
            channel->remote_window += more;
        }
        return;
    }
    case SSH_MSG_CHANNEL_EOF:
        if (channel->ops && channel->ops->eof) channel->ops->eof(channel->stream);
        return;
    case SSH_MSG_CHANNEL_CLOSE:
        input_close(conn, channel);
        return;
    case SSH_MSG_CHANNEL_REQUEST:
        input_request(conn, channel, &r);
        return;
    default:
        return; /* Confirmations of requests we never make. */
    }
}

/* The stream ended: tell the client and release the stream now; the slot
 * is freed when the client's CLOSE arrives. */
static void finish(ssh_conn_t *conn, ssh_channel_t *channel)
{
    ssh_writer_t w;
    send_simple(conn, SSH_MSG_CHANNEL_EOF, channel->remote_id);
    ssh_tx_begin(conn, &w, SSH_MSG_CHANNEL_REQUEST);
    ssh_put_u32(&w, channel->remote_id);
    ssh_put_cstring(&w, "exit-status");
    ssh_put_u8(&w, 0);
    ssh_put_u32(&w, channel->exit_status);
    ssh_tx_end(conn, &w);
    send_simple(conn, SSH_MSG_CHANNEL_CLOSE, channel->remote_id);
    channel->close_sent = true;
    stream_close(channel);
}

/* Service one channel: reopen its receive window and move one packet of
 * stream output. Returns true when a packet was sent. */
static bool pump_one(ssh_conn_t *conn, ssh_channel_t *channel)
{
    if (!channel->ops) return false;
    bool sent = window_update(conn, channel);
    const size_t room = ssh_tx_room(conn);
    if (channel->done) {
        if (room < FINISH_ROOM) return sent;
        finish(conn, channel);
        return true;
    }
    size_t limit = channel->remote_window < channel->remote_packet ? channel->remote_window : channel->remote_packet;
    if (limit == 0U || room < DATA_HEADER + (limit < DATA_ROOM_MIN ? limit : DATA_ROOM_MIN)) return sent;
    if (limit > room - DATA_HEADER) limit = room - DATA_HEADER;

    ssh_writer_t w;
    ssh_tx_begin(conn, &w, SSH_MSG_CHANNEL_DATA);
    ssh_put_u32(&w, channel->remote_id);
    uint8_t *mark = ssh_put_string_begin(&w);
    uint8_t *space = ssh_put_space(&w, limit);
    if (!space) return sent;
    bool done = false;
    const size_t produced = channel->ops->read(channel->stream, space, limit, &done, &channel->exit_status);
    channel->done = done;
    if (produced == 0U || produced > limit) return sent || done; /* The unsent packet is simply abandoned. */
    w.at = space + produced;
    ssh_put_string_end(&w, mark);
    ssh_tx_end(conn, &w);
    channel->remote_window -= (uint32_t)produced;
    return true;
}

bool ssh_channel_pump(ssh_conn_t *conn)
{
    bool sent = false;
    /* One packet per channel per step: channels share the link fairly and
     * the caller's loop keeps stepping while anything moves. */
    for (unsigned i = 0; i < SSH_CHANNEL_MAX; i++) {
        ssh_channel_t *channel = &conn->channels[i];
        if (channel->state != SSH_CHANNEL_FREE && pump_one(conn, channel)) sent = true;
    }
    return sent;
}

void ssh_channel_close_all(ssh_conn_t *conn)
{
    for (unsigned i = 0; i < SSH_CHANNEL_MAX; i++) {
        stream_close(&conn->channels[i]);
        conn->channels[i].state = SSH_CHANNEL_FREE;
    }
}
