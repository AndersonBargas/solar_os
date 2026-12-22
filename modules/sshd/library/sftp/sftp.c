/* SFTP version 3 server. See sftp.h for the design. */
#include "sftp.h"

enum {
    FXP_INIT = 1, FXP_VERSION = 2, FXP_OPEN = 3, FXP_CLOSE = 4, FXP_READ = 5, FXP_WRITE = 6,
    FXP_LSTAT = 7, FXP_FSTAT = 8, FXP_SETSTAT = 9, FXP_FSETSTAT = 10, FXP_OPENDIR = 11,
    FXP_READDIR = 12, FXP_REMOVE = 13, FXP_MKDIR = 14, FXP_RMDIR = 15, FXP_REALPATH = 16,
    FXP_STAT = 17, FXP_RENAME = 18, FXP_READLINK = 19, FXP_SYMLINK = 20,
    FXP_STATUS = 101, FXP_HANDLE = 102, FXP_DATA = 103, FXP_NAME = 104, FXP_ATTRS = 105,
    FXP_EXTENDED = 200, FXP_EXTENDED_REPLY = 201,
};

enum { FXF_READ = 1, FXF_WRITE = 2, FXF_APPEND = 4, FXF_CREAT = 8, FXF_TRUNC = 0x10, FXF_EXCL = 0x20 };
enum { ATTR_SIZE = 1, ATTR_UIDGID = 2, ATTR_PERMISSIONS = 4, ATTR_ACMODTIME = 8, ATTR_EXTENDED = 0x80000000U };

#define MODE_DIRECTORY 040755U
#define MODE_FILE 0100644U

/* Packet space each kind of response needs before its request is run, so a
 * request is never half done when the packet turns out to be full. */
#define ROOM_STATUS 48U
#define ROOM_HANDLE 24U
#define ROOM_ATTRS 48U
#define ROOM_VERSION 96U
#define ROOM_LIMITS 48U
#define ROOM_NAME_ENTRY (2U * (4U + SFTP_PATH_MAX) + 64U + 32U)
#define ROOM_NAME (SFTP_DATA_OVERHEAD + ROOM_NAME_ENTRY)
/* Fixed part of a write request up to its data: length, type, id, handle,
 * offset and data length. */
#define WRITE_HEADER 29U
#define WRITE_MAX 0x100000U

/* ---- paths ---- */

/* Resolve a client path against the home directory and normalize it: no
 * empty, "." or ".." components, no trailing slash. Returns false when the
 * result does not fit. */
static bool resolve(const sftp_t *sftp, ssh_view_t given, char out[SFTP_PATH_MAX])
{
    size_t size = 0;
    if (given.size == 0U || given.data[0] != '/') {
        size = strlen(sftp->config->home);
        if (size >= SFTP_PATH_MAX) return false;
        memcpy(out, sftp->config->home, size);
        while (size && out[size - 1U] == '/') size--;
    }
    for (size_t at = 0; at < given.size;) {
        size_t end = at;
        while (end < given.size && given.data[end] != '/') end++;
        const size_t part = end - at;
        if (part == 2U && given.data[at] == '.' && given.data[at + 1U] == '.') {
            while (size && out[--size] != '/') {}
        } else if (part != 0U && !(part == 1U && given.data[at] == '.')) {
            if (ssh_find_byte(given.data + at, part, 0) || size + 1U + part >= SFTP_PATH_MAX) return false;
            out[size++] = '/';
            memcpy(out + size, given.data + at, part);
            size += part;
        }
        at = end + 1U;
    }
    if (size == 0U) out[size++] = '/';
    out[size] = '\0';
    return true;
}

/* ---- responses ---- */

static uint8_t *begin(ssh_writer_t *w, uint8_t type, uint32_t id)
{
    uint8_t *mark = ssh_put_string_begin(w);
    ssh_put_u8(w, type);
    ssh_put_u32(w, id);
    return mark;
}

static void put_status(ssh_writer_t *w, uint32_t id, uint32_t code)
{
    static const char *const text[] = {
        "Success", "End of file", "No such file", "Permission denied", "Failure",
        "Bad message", "No connection", "Connection lost", "Operation unsupported",
    };
    uint8_t *mark = begin(w, FXP_STATUS, id);
    ssh_put_u32(w, code);
    ssh_put_cstring(w, code < sizeof(text) / sizeof(text[0]) ? text[code] : "Failure");
    ssh_put_cstring(w, "");
    ssh_put_string_end(w, mark);
}

static void put_attrs(ssh_writer_t *w, const sftp_stat_t *stat)
{
    ssh_put_u32(w, ATTR_SIZE | ATTR_PERMISSIONS | ATTR_ACMODTIME);
    ssh_put_u64(w, stat->size);
    ssh_put_u32(w, stat->directory ? MODE_DIRECTORY : MODE_FILE);
    ssh_put_u32(w, (uint32_t)stat->modified_seconds);
    ssh_put_u32(w, (uint32_t)stat->modified_seconds);
}

/* Decimal text of a 64-bit value by long division over 16-bit pieces, so
 * that no 64-bit division helper is needed. */
static void put_decimal(ssh_writer_t *w, uint64_t value, unsigned width, char pad)
{
    uint32_t pieces[4] = {(uint32_t)(value >> 48), (uint32_t)(value >> 32) & 0xffffU,
                          (uint32_t)(value >> 16) & 0xffffU, (uint32_t)value & 0xffffU};
    char digits[20];
    unsigned count = 0;
    do {
        uint32_t remainder = 0;
        for (unsigned i = 0; i < 4U; i++) {
            const uint32_t current = remainder << 16 | pieces[i];
            pieces[i] = current / 10U;
            remainder = current % 10U;
        }
        digits[count++] = (char)('0' + remainder);
    } while (pieces[0] | pieces[1] | pieces[2] | pieces[3]);
    for (unsigned i = count; i < width; i++) ssh_put_u8(w, (uint8_t)pad);
    while (count) ssh_put_u8(w, (uint8_t)digits[--count]);
}

/* The "ls -l" style line that clients print for a directory entry. */
static void put_longname(ssh_writer_t *w, const char *name, const sftp_stat_t *stat)
{
    static const char months[] = "JanFebMarAprMayJunJulAugSepOctNovDec";
    uint8_t *mark = ssh_put_string_begin(w);
    ssh_put_raw(w, stat->directory ? "drwxr-xr-x" : "-rw-r--r--", 10);
    ssh_put_raw(w, "    1 root     root     ", 24);
    put_decimal(w, stat->size, 10, ' ');
    /* Days since 1970-03-01 to a civil date (Howard Hinnant's algorithm). */
    const uint32_t seconds = stat->modified_seconds < 0 ? 0U
                           : stat->modified_seconds > (int64_t)UINT32_MAX ? UINT32_MAX
                           : (uint32_t)stat->modified_seconds;
    const uint32_t days = seconds / 86400U + 719468U;
    const uint32_t era_day = days % 146097U;
    const uint32_t era_year = (era_day - era_day / 1460U + era_day / 36524U - era_day / 146096U) / 365U;
    const uint32_t year_day = era_day - (365U * era_year + era_year / 4U - era_year / 100U);
    const uint32_t shifted = (5U * year_day + 2U) / 153U;
    const uint32_t month = shifted < 10U ? shifted + 3U : shifted - 9U;
    const uint32_t year = days / 146097U * 400U + era_year + (month <= 2U ? 1U : 0U);
    ssh_put_u8(w, ' ');
    ssh_put_raw(w, months + (month - 1U) * 3U, 3);
    ssh_put_u8(w, ' ');
    put_decimal(w, year_day - (153U * shifted + 2U) / 5U + 1U, 2, ' ');
    ssh_put_u8(w, ' ');
    put_decimal(w, year, 5, ' ');
    ssh_put_u8(w, ' ');
    ssh_put_raw(w, name, strlen(name));
    ssh_put_string_end(w, mark);
}

/* ---- handles ---- */

static int handle_open(sftp_t *sftp, const char *path, bool directory, bool append)
{
    for (unsigned i = 0; i < SFTP_HANDLE_MAX; i++) {
        sftp_handle_t *handle = &sftp->handles[i];
        if (handle->used) continue;
        const uint8_t generation = (uint8_t)(handle->generation + 1U);
        memset(handle, 0, sizeof(*handle));
        handle->used = true;
        handle->directory = directory;
        handle->append = append;
        handle->generation = generation;
        memcpy(handle->path, path, strlen(path) + 1U);
        return (int)i;
    }
    return -1;
}

/* A handle travels as four bytes: slot, generation and two spare. The
 * generation rejects a stale handle after its slot has been reused. */
static sftp_handle_t *handle_get(sftp_t *sftp, ssh_view_t name)
{
    if (name.size != 4U || name.data[0] >= SFTP_HANDLE_MAX) return NULL;
    sftp_handle_t *handle = &sftp->handles[name.data[0]];
    return handle->used && handle->generation == name.data[1] ? handle : NULL;
}

static void put_handle(ssh_writer_t *w, uint32_t id, const sftp_t *sftp, int slot)
{
    const uint8_t name[4] = {(uint8_t)slot, sftp->handles[slot].generation, 0, 0};
    uint8_t *mark = begin(w, FXP_HANDLE, id);
    ssh_put_string(w, name, sizeof(name));
    ssh_put_string_end(w, mark);
}

/* ---- requests ---- */

/* Attributes of a request. Only a size change is acted on. */
static bool get_attrs(ssh_reader_t *r, bool *has_size, uint64_t *size)
{
    const uint32_t flags = ssh_get_u32(r);
    *has_size = (flags & ATTR_SIZE) != 0U;
    *size = *has_size ? ssh_get_u64(r) : 0U;
    if (flags & ATTR_UIDGID) (void)ssh_get_raw(r, 8);
    if (flags & ATTR_PERMISSIONS) (void)ssh_get_u32(r);
    if (flags & ATTR_ACMODTIME) (void)ssh_get_raw(r, 8);
    if (flags & ATTR_EXTENDED) {
        for (uint32_t count = ssh_get_u32(r); count && !r->bad; count--) {
            (void)ssh_get_string(r);
            (void)ssh_get_string(r);
        }
    }
    return !r->bad;
}

static uint32_t do_open(sftp_t *sftp, ssh_reader_t *r, int *slot)
{
    const sftp_fs_t *fs = sftp->config->fs;
    void *user = sftp->config->fs_user;
    char path[SFTP_PATH_MAX];
    const ssh_view_t name = ssh_get_string(r);
    const uint32_t flags = ssh_get_u32(r);
    bool has_size;
    uint64_t size;
    if (!get_attrs(r, &has_size, &size)) return SFTP_BAD_MESSAGE;
    if (!resolve(sftp, name, path)) return SFTP_NO_SUCH_FILE;
    sftp_stat_t stat;
    const int found = fs->stat(user, path, &stat);
    if (found == SFTP_OK && stat.directory) return SFTP_FAILURE;
    if (found == SFTP_OK && (flags & FXF_CREAT) && (flags & FXF_EXCL)) return SFTP_FAILURE;
    if (found != SFTP_OK && !(found == SFTP_NO_SUCH_FILE && (flags & FXF_CREAT))) return (uint32_t)found;
    if (found != SFTP_OK || (flags & FXF_TRUNC)) {
        if (!(flags & FXF_WRITE)) return SFTP_PERMISSION_DENIED;
        const int created = fs->create(user, path);
        if (created != SFTP_OK) return (uint32_t)created;
    }
    *slot = handle_open(sftp, path, false, (flags & FXF_APPEND) != 0U);
    return *slot < 0 ? SFTP_FAILURE : SFTP_OK;
}

/* A read response is built in the packet itself: the file is read straight
 * into the place its bytes are sent from. */
static void do_read(sftp_t *sftp, ssh_reader_t *r, uint32_t id, ssh_writer_t *w, uint32_t length)
{
    sftp_handle_t *handle = handle_get(sftp, ssh_get_string(r));
    const uint64_t offset = ssh_get_u64(r);
    if (r->bad || !handle || handle->directory) {
        put_status(w, id, r->bad ? SFTP_BAD_MESSAGE : SFTP_FAILURE);
        return;
    }
    uint8_t *mark = begin(w, FXP_DATA, id);
    uint8_t *count_mark = ssh_put_string_begin(w);
    uint8_t *space = ssh_put_space(w, length);
    size_t count = 0;
    const int result = space ? sftp->config->fs->read_at(sftp->config->fs_user, handle->path, offset,
                                                         space, length, &count)
                             : SFTP_FAILURE;
    if (result != SFTP_OK || count == 0U || count > length) {
        w->at = mark;
        put_status(w, id, result != SFTP_OK ? (uint32_t)result : count ? SFTP_FAILURE : SFTP_EOF);
        return;
    }
    w->at = space + count;
    ssh_put_string_end(w, count_mark);
    ssh_put_string_end(w, mark);
}

static void do_readdir(sftp_t *sftp, ssh_reader_t *r, uint32_t id, ssh_writer_t *w)
{
    sftp_handle_t *handle = handle_get(sftp, ssh_get_string(r));
    if (r->bad || !handle || !handle->directory) {
        put_status(w, id, r->bad ? SFTP_BAD_MESSAGE : SFTP_FAILURE);
        return;
    }
    uint8_t *mark = begin(w, FXP_NAME, id);
    uint8_t *count_mark = ssh_put_space(w, 4);
    uint32_t count = 0;
    int result = SFTP_OK;
    while (!handle->list_done && (size_t)(w->end - w->at) >= ROOM_NAME_ENTRY) {
        char name[SFTP_PATH_MAX];
        sftp_stat_t stat;
        result = sftp->config->fs->list(sftp->config->fs_user, handle->path, &handle->cursor, name, &stat);
        if (result != SFTP_OK) {
            handle->list_done = true;
            break;
        }
        ssh_put_cstring(w, name);
        put_longname(w, name, &stat);
        put_attrs(w, &stat);
        count++;
    }
    if (count == 0U) {
        w->at = mark;
        put_status(w, id, result == SFTP_OK || result == SFTP_EOF ? SFTP_EOF : (uint32_t)result);
        return;
    }
    if (count_mark) ssh_store_u32(count_mark, count);
    ssh_put_string_end(w, mark);
}

static void do_extended(sftp_t *sftp, ssh_reader_t *r, uint32_t id, ssh_writer_t *w)
{
    const sftp_fs_t *fs = sftp->config->fs;
    const ssh_view_t name = ssh_get_string(r);
    if (ssh_view_is(name, "limits@openssh.com")) {
        /* Tells the client the read size that fits one of our packets, so
         * it never sees a short read. */
        uint8_t *mark = begin(w, FXP_EXTENDED_REPLY, id);
        ssh_put_u64(w, WRITE_MAX);                /* max-packet-length */
        ssh_put_u64(w, sftp->config->max_read);   /* max-read-length */
        ssh_put_u64(w, WRITE_MAX - 1024U);        /* max-write-length */
        ssh_put_u64(w, SFTP_HANDLE_MAX);          /* max-open-handles */
        ssh_put_string_end(w, mark);
    } else if (ssh_view_is(name, "posix-rename@openssh.com")) {
        char from[SFTP_PATH_MAX], to[SFTP_PATH_MAX];
        const bool ok = resolve(sftp, ssh_get_string(r), from) && resolve(sftp, ssh_get_string(r), to) && !r->bad;
        put_status(w, id, ok ? (uint32_t)fs->rename(sftp->config->fs_user, from, to, true) : SFTP_NO_SUCH_FILE);
    } else {
        put_status(w, id, SFTP_UNSUPPORTED);
    }
}

/* Run one complete request (anything but a write) and write its response. */
static void run(sftp_t *sftp, uint8_t type, ssh_reader_t *r, ssh_writer_t *w, uint32_t read_length)
{
    const sftp_fs_t *fs = sftp->config->fs;
    void *user = sftp->config->fs_user;
    char path[SFTP_PATH_MAX];
    sftp_stat_t stat;
    bool has_size;
    uint64_t size;
    uint8_t *mark;

    if (type == FXP_INIT) {
        mark = ssh_put_string_begin(w);
        ssh_put_u8(w, FXP_VERSION);
        ssh_put_u32(w, 3);
        ssh_put_cstring(w, "limits@openssh.com");
        ssh_put_cstring(w, "1");
        ssh_put_cstring(w, "posix-rename@openssh.com");
        ssh_put_cstring(w, "1");
        ssh_put_string_end(w, mark);
        return;
    }
    const uint32_t id = ssh_get_u32(r);
    uint32_t status = SFTP_OK;
    switch (type) {
    case FXP_OPEN: {
        int slot = -1;
        status = do_open(sftp, r, &slot);
        if (status == SFTP_OK) {
            put_handle(w, id, sftp, slot);
            return;
        }
        break;
    }
    case FXP_OPENDIR: {
        if (!resolve(sftp, ssh_get_string(r), path)) {
            status = SFTP_NO_SUCH_FILE;
            break;
        }
        status = (uint32_t)fs->stat(user, path, &stat);
        if (status == SFTP_OK && !stat.directory) status = SFTP_FAILURE;
        if (status != SFTP_OK) break;
        const int slot = handle_open(sftp, path, true, false);
        if (slot < 0) {
            status = SFTP_FAILURE;
            break;
        }
        put_handle(w, id, sftp, slot);
        return;
    }
    case FXP_CLOSE: {
        sftp_handle_t *handle = handle_get(sftp, ssh_get_string(r));
        if (!handle) {
            status = SFTP_FAILURE;
            break;
        }
        handle->used = false;
        if (!handle->directory && sftp->config->fs->settle) {
            status = sftp->config->fs->settle(sftp->config->fs_user, handle->path);
        }
        break;
    }
    case FXP_READ:
        do_read(sftp, r, id, w, read_length);
        return;
    case FXP_READDIR:
        do_readdir(sftp, r, id, w);
        return;
    case FXP_STAT:
    case FXP_LSTAT:
    case FXP_FSTAT: {
        const ssh_view_t name = ssh_get_string(r);
        const char *target = path;
        if (type == FXP_FSTAT) {
            const sftp_handle_t *handle = handle_get(sftp, name);
            target = handle ? handle->path : NULL;
        } else if (!resolve(sftp, name, path)) {
            target = NULL;
        }
        status = target ? (uint32_t)fs->stat(user, target, &stat) : SFTP_NO_SUCH_FILE;
        if (status != SFTP_OK) break;
        mark = begin(w, FXP_ATTRS, id);
        put_attrs(w, &stat);
        ssh_put_string_end(w, mark);
        return;
    }
    case FXP_SETSTAT:
    case FXP_FSETSTAT: {
        const ssh_view_t name = ssh_get_string(r);
        const char *target = path;
        if (type == FXP_FSETSTAT) {
            const sftp_handle_t *handle = handle_get(sftp, name);
            target = handle ? handle->path : NULL;
        } else if (!resolve(sftp, name, path)) {
            target = NULL;
        }
        if (!get_attrs(r, &has_size, &size)) status = SFTP_BAD_MESSAGE;
        else if (!target) status = SFTP_NO_SUCH_FILE;
        else if (has_size) status = (uint32_t)fs->truncate(user, target, size);
        break;
    }
    case FXP_REMOVE:
    case FXP_RMDIR:
        status = resolve(sftp, ssh_get_string(r), path) ? (uint32_t)fs->remove(user, path, type == FXP_RMDIR)
                                                        : SFTP_NO_SUCH_FILE;
        break;
    case FXP_MKDIR:
        status = resolve(sftp, ssh_get_string(r), path) ? (uint32_t)fs->mkdir(user, path) : SFTP_NO_SUCH_FILE;
        break;
    case FXP_RENAME: {
        char to[SFTP_PATH_MAX];
        status = resolve(sftp, ssh_get_string(r), path) && resolve(sftp, ssh_get_string(r), to)
                     ? (uint32_t)fs->rename(user, path, to, false) : SFTP_NO_SUCH_FILE;
        break;
    }
    case FXP_REALPATH:
        if (!resolve(sftp, ssh_get_string(r), path)) {
            status = SFTP_NO_SUCH_FILE;
            break;
        }
        mark = begin(w, FXP_NAME, id);
        ssh_put_u32(w, 1);
        ssh_put_cstring(w, path);
        ssh_put_cstring(w, path);
        ssh_put_u32(w, 0);
        ssh_put_string_end(w, mark);
        return;
    case FXP_EXTENDED:
        do_extended(sftp, r, id, w);
        return;
    default:
        status = SFTP_UNSUPPORTED; /* Including READLINK and SYMLINK. */
        break;
    }
    put_status(w, id, r->bad ? SFTP_BAD_MESSAGE : status);
}

/* ---- request stream ---- */

static void in_consume(sftp_t *sftp, size_t size)
{
    sftp->in_size -= (uint32_t)size;
    memmove(sftp->in, sftp->in + size, sftp->in_size);
}

static void body_write(sftp_t *sftp, const uint8_t *data, size_t size)
{
    if (sftp->body_result == SFTP_OK) {
        sftp->body_result = (uint8_t)sftp->config->fs->write_at(
            sftp->config->fs_user, sftp->handles[sftp->body_handle].path, sftp->body_offset, data, size);
    }
    sftp->body_offset += size;
    sftp->body_left -= (uint32_t)size;
    if (sftp->body_left == 0U) {
        sftp->status_pending = true;
        sftp->status_id = sftp->body_id;
        sftp->status_code = sftp->body_result;
    }
}

/* If a write request heads the window and nothing is waiting to be sent,
 * start taking its data: from here on it bypasses the window entirely. */
static void body_start(sftp_t *sftp)
{
    if (sftp->failed || sftp->status_pending || sftp->body_left || sftp->in_size < 5U ||
        sftp->in[4] != FXP_WRITE) {
        return;
    }
    const uint32_t length = ssh_load_u32(sftp->in);
    if (length < WRITE_HEADER - 4U || length > WRITE_MAX) {
        sftp->failed = true;
        return;
    }
    if (sftp->in_size < WRITE_HEADER) return;
    ssh_reader_t r = ssh_reader(sftp->in + 5U, WRITE_HEADER - 5U);
    sftp->body_id = ssh_get_u32(&r);
    const sftp_handle_t *handle = handle_get(sftp, ssh_get_string(&r));
    sftp->body_offset = ssh_get_u64(&r);
    const uint32_t size = ssh_get_u32(&r);
    /* Handles are always four bytes, so the header size is fixed. */
    if (r.bad || size != length - (WRITE_HEADER - 4U)) {
        sftp->failed = true;
        return;
    }
    sftp->body_result = handle && !handle->directory ? SFTP_OK : SFTP_FAILURE;
    sftp->body_handle = handle ? (uint8_t)(handle - sftp->handles) : 0;
    if (handle && handle->append) {
        sftp_stat_t stat;
        if (sftp->config->fs->stat(sftp->config->fs_user, handle->path, &stat) == SFTP_OK) {
            sftp->body_offset = stat.size;
        }
    }
    sftp->body_left = size;
    size_t have = sftp->in_size - WRITE_HEADER;
    if (have > size) have = size;
    if (size == 0U) {
        sftp->status_pending = true;
        sftp->status_id = sftp->body_id;
        sftp->status_code = sftp->body_result;
    } else if (have) {
        body_write(sftp, sftp->in + WRITE_HEADER, have);
    }
    in_consume(sftp, WRITE_HEADER + have);
}

static size_t stream_window(void *stream)
{
    const sftp_t *sftp = stream;
    if (sftp->failed) return 0;
    return (size_t)sftp->body_left + (SFTP_REQUEST_MAX - sftp->in_size);
}

static void stream_write(void *stream, const uint8_t *data, size_t size)
{
    sftp_t *sftp = stream;
    while (size && !sftp->failed) {
        size_t taken = size;
        if (sftp->body_left) {
            if (taken > sftp->body_left) taken = sftp->body_left;
            body_write(sftp, data, taken);
        } else {
            const size_t space = SFTP_REQUEST_MAX - sftp->in_size;
            if (space == 0U) {
                sftp->failed = true; /* The client overran its window. */
                break;
            }
            if (taken > space) taken = space;
            memcpy(sftp->in + sftp->in_size, data, taken);
            sftp->in_size += (uint32_t)taken;
            body_start(sftp);
        }
        data += taken;
        size -= taken;
    }
}

static size_t stream_read(void *stream, uint8_t *out, size_t capacity, bool *done, uint32_t *exit_status)
{
    sftp_t *sftp = stream;
    ssh_writer_t w = ssh_writer(out, capacity);
    while (!sftp->failed) {
        const size_t room = (size_t)(w.end - w.at);
        if (sftp->status_pending) {
            if (room < ROOM_STATUS) break;
            put_status(&w, sftp->status_id, sftp->status_code);
            sftp->status_pending = false;
        }
        body_start(sftp);
        if (sftp->body_left || sftp->status_pending || sftp->in_size < 5U) {
            if (sftp->status_pending) continue;
            break;
        }
        const uint32_t length = ssh_load_u32(sftp->in);
        const uint8_t type = sftp->in[4];
        if (type == FXP_WRITE) break; /* Its header is still arriving. */
        if (length < 1U || length > SFTP_REQUEST_MAX - 4U) {
            sftp->failed = true;
            break;
        }
        if (sftp->in_size < 4U + length) break;
        ssh_reader_t r = ssh_reader(sftp->in + 5U, length - 1U);

        /* Reserve the response's space before the request has any effect. */
        size_t need = ROOM_NAME;
        uint32_t read_length = 0;
        if (type == FXP_READ) {
            /* The requested length is the request's last field. */
            read_length = length >= 25U ? ssh_load_u32(sftp->in + length) : 0U;
            if (read_length > sftp->config->max_read) read_length = sftp->config->max_read;
            need = SFTP_DATA_OVERHEAD + read_length;
            if (need < ROOM_STATUS) need = ROOM_STATUS;
        } else if (type == FXP_INIT) {
            need = ROOM_VERSION;
        } else if (type != FXP_READDIR && type != FXP_REALPATH) {
            need = ROOM_STATUS;
        }
        if (room < need) break;
        run(sftp, type, &r, &w, read_length);
        in_consume(sftp, 4U + length);
        if (w.bad) sftp->failed = true;
    }
    const size_t produced = ssh_writer_size(&w);
    if (sftp->failed || (sftp->client_eof && produced == 0U && !sftp->status_pending)) {
        *done = true;
        *exit_status = sftp->failed ? 1U : 0U;
        return sftp->failed ? 0U : produced;
    }
    return produced;
}

static void stream_eof(void *stream)
{
    ((sftp_t *)stream)->client_eof = true;
}

static void stream_close(void *stream)
{
    sftp_t *sftp = stream;
    if (sftp->config->release) sftp->config->release(sftp->config->owner, sftp);
}

const ssh_stream_ops_t sftp_stream_ops = {
    .window = stream_window,
    .write = stream_write,
    .read = stream_read,
    .eof = stream_eof,
    .close = stream_close,
};

void sftp_init(sftp_t *sftp, const sftp_config_t *config)
{
    memset(sftp, 0, sizeof(*sftp));
    sftp->config = config;
}
