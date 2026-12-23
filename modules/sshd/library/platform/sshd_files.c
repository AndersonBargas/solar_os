/* SFTP filesystem operations over the SolarOS fs service. */
#include "sshd_internal.h"

static int result_of(int native)
{
    switch (native) {
    case SOLAR_OS_NATIVE_OK: return SFTP_OK;
    case SOLAR_OS_NATIVE_ERROR_NOT_FOUND: return SFTP_NO_SUCH_FILE;
    case SOLAR_OS_NATIVE_ERROR_PERMISSION: return SFTP_PERMISSION_DENIED;
    case SOLAR_OS_NATIVE_ERROR_NOT_SUPPORTED: return SFTP_UNSUPPORTED;
    default: return SFTP_FAILURE;
    }
}

static void fill(const solar_os_native_fs_metadata_v1_t *metadata, sftp_stat_t *out)
{
    out->size = metadata->bytes;
    out->modified_seconds = metadata->modified_seconds;
    out->directory = metadata->type == SOLAR_OS_NATIVE_FS_DIRECTORY;
}

/* Clients see the namespace the shell shows: `/` is the default volume and
 * other volumes keep their mount paths, such as `/sdcard`. */
static bool volume_path(sshd_t *sshd, const char *path, char out[SFTP_PATH_MAX])
{
    return sshd->services.fs->resolve("/", path, out, SFTP_PATH_MAX) == SOLAR_OS_NATIVE_OK;
}

/* Replaces a client path argument with the volume path, in place. */
#define VOLUME_PATH(sshd, path) \
    char path##_volume[SFTP_PATH_MAX]; \
    if (!volume_path(sshd, path, path##_volume)) return SFTP_NO_SUCH_FILE; \
    path = path##_volume

/* ---- write-behind ----
 * Consecutive writes to one file collect in a buffer that is stored when it
 * fills, when anything else touches the filesystem, and when the file is
 * closed. A failure is reported by the write that hits it or, at the
 * latest, by the close. */

static int behind_store(sshd_t *sshd)
{
    int result = SFTP_OK;
    if (sshd->behind.size) {
        size_t written = 0;
        const int native = sshd->services.fs->write_at(sshd->behind.path, sshd->behind.offset, sshd->behind.data,
                                                       sshd->behind.size, false, &written);
        result = native == SOLAR_OS_NATIVE_OK && written != sshd->behind.size ? SFTP_FAILURE : result_of(native);
        sshd->behind.offset += sshd->behind.size;
        sshd->behind.size = 0;
        if (result != SFTP_OK && sshd->behind.error == SFTP_OK) sshd->behind.error = result;
    }
    return result;
}

void sshd_files_release(sshd_t *sshd)
{
    (void)behind_store(sshd);
    if (sshd->behind.data) sshd->services.memory->free(sshd->behind.data);
    sshd->behind.data = NULL;
    sshd->behind.error = SFTP_OK;
    sshd->behind.path[0] = '\0';
}

static int files_settle(void *fs, const char *path)
{
    sshd_t *sshd = fs;
    VOLUME_PATH(sshd, path);
    if (!ssh_text_equal(sshd->behind.path, path)) return SFTP_OK;
    (void)behind_store(sshd);
    const int result = sshd->behind.error;
    sshd_files_release(sshd);
    return result;
}

static int files_stat(void *fs, const char *path, sftp_stat_t *out)
{
    sshd_t *sshd = fs;
    VOLUME_PATH(sshd, path);
    (void)behind_store(sshd);
    solar_os_native_fs_metadata_v1_t metadata;
    const int result = sshd->services.fs->stat(path, &metadata);
    if (result == SOLAR_OS_NATIVE_OK) fill(&metadata, out);
    return result_of(result);
}

/* The fs service lists by position and reopens the directory on every
 * call, so entries are fetched a few at a time. The SFTP cursor packs the
 * position of the current batch with the index inside it. */
static int files_list(void *fs, const char *path, uint64_t *cursor, char *name, sftp_stat_t *out)
{
    sshd_t *sshd = fs;
    VOLUME_PATH(sshd, path);
    uint64_t position = *cursor >> 8;
    uint32_t index = (uint32_t)(*cursor & 0xffU);
    (void)behind_store(sshd);
    if (*cursor == 0U) sshd->list.count = 0; /* A new listing never reuses old entries. */
    for (;;) {
        if (sshd->list.cursor != position || !ssh_text_equal(sshd->list.path, path) || sshd->list.count == 0U) {
            sshd->list.count = 0;
            const int result = sshd->services.fs->scandir(path, position, SSHD_LIST_BATCH, sshd->list.entries,
                                                          &sshd->list.count, &sshd->list.next, &sshd->list.more);
            if (result != SOLAR_OS_NATIVE_OK) return result_of(result);
            sshd->list.cursor = position;
            memcpy(sshd->list.path, path, strlen(path) + 1U);
        }
        if (index < sshd->list.count) break;
        if (!sshd->list.more || sshd->list.next == position) return SFTP_EOF;
        position = sshd->list.next;
        index = 0;
    }
    const solar_os_native_fs_entry_v1_t *entry = &sshd->list.entries[index];
    size_t size = 0;
    while (size < SFTP_PATH_MAX - 1U && entry->name[size]) size++;
    memcpy(name, entry->name, size);
    name[size] = '\0';
    fill(&entry->metadata, out);
    *cursor = position << 8 | (index + 1U);
    return SFTP_OK;
}

static int files_read_at(void *fs, const char *path, uint64_t offset, uint8_t *out, size_t capacity, size_t *count)
{
    sshd_t *sshd = fs;
    VOLUME_PATH(sshd, path);
    (void)behind_store(sshd);
    return result_of(sshd->services.fs->read_at(path, offset, out, capacity, count));
}

static int files_write_at(void *fs, const char *path, uint64_t offset, const uint8_t *data, size_t size)
{
    sshd_t *sshd = fs;
    VOLUME_PATH(sshd, path);
    const bool same = ssh_text_equal(sshd->behind.path, path);
    if (!same || offset != sshd->behind.offset + sshd->behind.size) {
        (void)behind_store(sshd);
        if (!same) {
            /* Another file takes the buffer over; the old one is stored. */
            sshd->behind.error = SFTP_OK;
            memcpy(sshd->behind.path, path, strlen(path) + 1U);
        }
        sshd->behind.offset = offset;
    }
    if (!sshd->behind.data) sshd->behind.data = sshd->services.memory->alloc(SSHD_WRITE_BEHIND);
    if (!sshd->behind.data) {
        /* No memory to gather in: write through. */
        size_t written = 0;
        const int native = sshd->services.fs->write_at(path, offset, data, size, false, &written);
        sshd->behind.offset = offset + size;
        return native == SOLAR_OS_NATIVE_OK && written != size ? SFTP_FAILURE : result_of(native);
    }
    int result = SFTP_OK;
    while (size) {
        size_t taken = SSHD_WRITE_BEHIND - sshd->behind.size;
        if (taken > size) taken = size;
        memcpy(sshd->behind.data + sshd->behind.size, data, taken);
        sshd->behind.size += (uint32_t)taken;
        data += taken;
        size -= taken;
        if (sshd->behind.size == SSHD_WRITE_BEHIND) {
            const int stored = behind_store(sshd);
            if (result == SFTP_OK) result = stored;
        }
    }
    return result;
}

static int files_create(void *fs, const char *path)
{
    sshd_t *sshd = fs;
    VOLUME_PATH(sshd, path);
    (void)behind_store(sshd);
    sshd->list.count = 0;
    return result_of(sshd->services.fs->write(path, "", 0, false));
}

static int files_truncate(void *fs, const char *path, uint64_t size)
{
    sshd_t *sshd = fs;
    VOLUME_PATH(sshd, path);
    (void)behind_store(sshd);
    return result_of(sshd->services.fs->truncate(path, size));
}

static int files_mkdir(void *fs, const char *path)
{
    sshd_t *sshd = fs;
    VOLUME_PATH(sshd, path);
    (void)behind_store(sshd);
    sshd->list.count = 0;
    return result_of(sshd->services.fs->mkdir(path, false, false));
}

static int files_remove(void *fs, const char *path, bool directory)
{
    sshd_t *sshd = fs;
    VOLUME_PATH(sshd, path);
    (void)behind_store(sshd);
    sshd->list.count = 0;
    return result_of(sshd->services.fs->remove(path, directory));
}

static int files_rename(void *fs, const char *from, const char *to, bool replace)
{
    sshd_t *sshd = fs;
    VOLUME_PATH(sshd, from);
    VOLUME_PATH(sshd, to);
    bool exists = false;
    (void)behind_store(sshd);
    sshd->list.count = 0;
    if (sshd->services.fs->exists(to, &exists) == SOLAR_OS_NATIVE_OK && exists) {
        if (!replace) return SFTP_FAILURE;
        const int removed = sshd->services.fs->remove(to, false);
        if (removed != SOLAR_OS_NATIVE_OK) return result_of(removed);
    }
    return result_of(sshd->services.fs->rename(from, to));
}

const sftp_fs_t sshd_files = {
    .stat = files_stat,
    .list = files_list,
    .read_at = files_read_at,
    .write_at = files_write_at,
    .settle = files_settle,
    .create = files_create,
    .truncate = files_truncate,
    .mkdir = files_mkdir,
    .remove = files_remove,
    .rename = files_rename,
};
