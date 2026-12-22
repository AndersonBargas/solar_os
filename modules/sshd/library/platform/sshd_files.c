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

static int files_stat(void *fs, const char *path, sftp_stat_t *out)
{
    const sshd_t *sshd = fs;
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
    uint64_t position = *cursor >> 8;
    uint32_t index = (uint32_t)(*cursor & 0xffU);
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
    const sshd_t *sshd = fs;
    return result_of(sshd->services.fs->read_at(path, offset, out, capacity, count));
}

static int files_write_at(void *fs, const char *path, uint64_t offset, const uint8_t *data, size_t size)
{
    const sshd_t *sshd = fs;
    size_t written = 0;
    const int result = sshd->services.fs->write_at(path, offset, data, size, false, &written);
    if (result == SOLAR_OS_NATIVE_OK && written != size) return SFTP_FAILURE;
    return result_of(result);
}

static int files_create(void *fs, const char *path)
{
    sshd_t *sshd = fs;
    sshd->list.count = 0;
    return result_of(sshd->services.fs->write(path, "", 0, false));
}

static int files_truncate(void *fs, const char *path, uint64_t size)
{
    const sshd_t *sshd = fs;
    return result_of(sshd->services.fs->truncate(path, size));
}

static int files_mkdir(void *fs, const char *path)
{
    sshd_t *sshd = fs;
    sshd->list.count = 0;
    return result_of(sshd->services.fs->mkdir(path, false, false));
}

static int files_remove(void *fs, const char *path, bool directory)
{
    sshd_t *sshd = fs;
    sshd->list.count = 0;
    return result_of(sshd->services.fs->remove(path, directory));
}

static int files_rename(void *fs, const char *from, const char *to, bool replace)
{
    sshd_t *sshd = fs;
    bool exists = false;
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
    .create = files_create,
    .truncate = files_truncate,
    .mkdir = files_mkdir,
    .remove = files_remove,
    .rename = files_rename,
};
