/* SFTP version 3 server (draft-ietf-secsh-filexfer-02), as spoken by
 * OpenSSH's sftp and scp, WinSCP, FileZilla and libssh2.
 *
 * An sftp_t is the stream behind an SSH "sftp" subsystem channel. It keeps
 * no data buffers of its own: file data moves between the SSH packet and
 * the filesystem directly, and at most one response is ever pending. The
 * only buffering is a small window of unparsed requests.
 *
 * The filesystem is reached through path-based, stateless operations, so an
 * open SFTP handle is just a remembered path; nothing stays open between
 * requests. Not supported: symbolic links and changing ownership, modes or
 * times (such requests succeed without effect so that scp -p and friends
 * work). */
#pragma once

#include "ssh.h"

#define SFTP_PATH_MAX 160U      /* Longest absolute path, including the terminator. */
#define SFTP_HANDLE_MAX 8U      /* Open files and directories per session. */
#define SFTP_REQUEST_MAX 1024U  /* Window of unparsed requests. */
/* Smallest value allowed for sftp_config_t.max_read. */
#define SFTP_READ_MIN 1024U
/* Protocol bytes around the data of a read response. */
#define SFTP_DATA_OVERHEAD 13U

/* Results of filesystem operations (SSH_FX_* status codes). */
enum {
    SFTP_OK = 0,
    SFTP_EOF = 1,
    SFTP_NO_SUCH_FILE = 2,
    SFTP_PERMISSION_DENIED = 3,
    SFTP_FAILURE = 4,
    SFTP_BAD_MESSAGE = 5,
    SFTP_UNSUPPORTED = 8,
};

typedef struct {
    uint64_t size;
    int64_t modified_seconds;  /* Unix time; 0 when unknown. */
    bool directory;
} sftp_stat_t;

/* Paths are absolute, normalized and at most SFTP_PATH_MAX - 1 long. Each
 * function returns an SFTP_* result. */
typedef struct {
    int (*stat)(void *fs, const char *path, sftp_stat_t *out);
    /* Next directory entry. *cursor starts at 0 and is opaque after that.
     * Returns SFTP_EOF after the last entry. name holds SFTP_PATH_MAX. */
    int (*list)(void *fs, const char *path, uint64_t *cursor, char *name, sftp_stat_t *out);
    /* *count == 0 with SFTP_OK means end of file. */
    int (*read_at)(void *fs, const char *path, uint64_t offset, uint8_t *out, size_t capacity, size_t *count);
    /* May return before the data is stored; see settle. */
    int (*write_at)(void *fs, const char *path, uint64_t offset, const uint8_t *data, size_t size);
    /* Optional. Called when a file handle is closed: store whatever write_at
     * still holds for the file and return the first error since the last
     * call. Without it, write_at must store data before it returns. */
    int (*settle)(void *fs, const char *path);
    /* Create an empty file, or empty an existing one. */
    int (*create)(void *fs, const char *path);
    int (*truncate)(void *fs, const char *path, uint64_t size);
    int (*mkdir)(void *fs, const char *path);
    int (*remove)(void *fs, const char *path, bool directory);
    /* replace: overwrite an existing target (POSIX rename semantics). */
    int (*rename)(void *fs, const char *from, const char *to, bool replace);
} sftp_fs_t;

typedef struct {
    const sftp_fs_t *fs;
    void *fs_user;
    const char *home;      /* Absolute directory that relative paths start from. */
    /* Largest file read returned in one response. The SSH connection must
     * be able to carry max_read + SFTP_DATA_OVERHEAD bytes in one channel
     * data packet (see SSH_PACKET_OVERHEAD), or reads never complete. */
    uint32_t max_read;
    /* Called when the stream is closed; the sftp_t may be freed here. */
    void (*release)(void *owner, void *sftp);
    void *owner;
} sftp_config_t;

typedef struct {
    bool used, directory, append, list_done;
    uint8_t generation;
    uint64_t cursor;
    char path[SFTP_PATH_MAX];
} sftp_handle_t;

typedef struct sftp {
    const sftp_config_t *config;
    bool failed, client_eof;
    /* A write request whose data is still arriving. */
    uint32_t body_left, body_id;
    uint64_t body_offset;
    uint8_t body_handle;
    uint8_t body_result;
    /* The one response that may be waiting for packet space. */
    bool status_pending;
    uint32_t status_id, status_code;
    uint32_t in_size;
    uint8_t in[SFTP_REQUEST_MAX];
    sftp_handle_t handles[SFTP_HANDLE_MAX];
} sftp_t;

extern const ssh_stream_ops_t sftp_stream_ops;

/* Prepare a session. config must outlive it. */
void sftp_init(sftp_t *sftp, const sftp_config_t *config);
