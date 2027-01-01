/* SFTP filesystem operations on SolarOS storage. */
#include "sshd_internal.h"

#include <errno.h>
#include <stdio.h>
#include <unistd.h>

#include "solar_os_disk_image.h"

static int result_of(esp_err_t error)
{
    switch (error) {
    case ESP_OK: return SFTP_OK;
    case ESP_ERR_NOT_FOUND: return SFTP_NO_SUCH_FILE;
    case ESP_ERR_NOT_ALLOWED: return SFTP_PERMISSION_DENIED;
    case ESP_ERR_NOT_SUPPORTED: return SFTP_UNSUPPORTED;
    default: break;
    }
    switch (errno) {
    case ENOENT: case ENODEV: return SFTP_NO_SUCH_FILE;
    case EACCES: case EPERM: case EROFS: return SFTP_PERMISSION_DENIED;
    case ENOSYS: return SFTP_UNSUPPORTED;
    default: return SFTP_FAILURE;
    }
}

/* Storage reports most failures through errno. */
#define CALL(operation) (errno = 0, result_of(operation))

static void fill(const solar_os_storage_metadata_t *metadata, sftp_stat_t *out)
{
    out->size = metadata->size_bytes;
    out->modified_seconds = metadata->modified_seconds;
    out->directory = metadata->type == SOLAR_OS_STORAGE_ENTRY_DIRECTORY;
}

/* Clients see the namespace the shell shows: `/` is the default volume and
 * other volumes keep their mount paths, such as `/sdcard`. */
static bool volume_path(const char *path, char out[SFTP_PATH_MAX])
{
    return solar_os_storage_resolve_path_at("/", path, out, SFTP_PATH_MAX) == ESP_OK;
}

/* Replaces a client path argument with the volume path, in place. */
#define VOLUME_PATH(path) \
    char path##_volume[SFTP_PATH_MAX]; \
    if (!volume_path(path, path##_volume)) return SFTP_NO_SUCH_FILE; \
    path = path##_volume

/* ---- positioned file access ----
 * Files are opened for each request, so nothing stays open between
 * requests and a client that vanishes leaves nothing behind. Disk images
 * in use are left alone. */

static int file_open(const char *path, const char *mode, bool mutation, FILE **out)
{
    *out = NULL;
    if (mutation && solar_os_disk_image_path_busy(path)) return SFTP_FAILURE;
    errno = 0;
    *out = fopen(path, mode);
    return *out ? SFTP_OK : result_of(ESP_FAIL);
}

static int file_finish(FILE *file, int result, bool mutation)
{
    if (!file) return result;
    if (mutation) {
        if (result == SFTP_OK) result = CALL(solar_os_storage_sync_file(file));
        solar_os_storage_notify_changed();
    }
    if (fclose(file) && result == SFTP_OK) result = SFTP_FAILURE;
    return result;
}

static int store_at(const char *path, uint64_t offset, const uint8_t *data, size_t size)
{
    if (offset > INT32_MAX || size > (uint64_t)INT32_MAX - offset) return SFTP_FAILURE;
    FILE *file;
    solar_os_disk_image_registry_lock();
    int result = file_open(path, "r+b", true, &file);
    if (result == SFTP_OK && fseek(file, (long)offset, SEEK_SET)) result = SFTP_FAILURE;
    if (result == SFTP_OK && size && fwrite(data, 1, size, file) != size) result = SFTP_FAILURE;
    result = file_finish(file, result, true);
    solar_os_disk_image_registry_unlock();
    return result;
}

/* ---- write-behind ----
 * Consecutive writes to one file collect in a buffer that is stored when it
 * fills, when anything else touches the filesystem, and when the file is
 * closed. A failure is reported by the write that hits it or, at the
 * latest, by the close. */

static int behind_store(sshd_t *sshd)
{
    int result = SFTP_OK;
    if (sshd->behind.size) {
        result = store_at(sshd->behind.path, sshd->behind.offset, sshd->behind.data, sshd->behind.size);
        sshd->behind.offset += sshd->behind.size;
        sshd->behind.size = 0;
        if (result != SFTP_OK && sshd->behind.error == SFTP_OK) sshd->behind.error = result;
    }
    return result;
}

void sshd_files_release(sshd_t *sshd)
{
    (void)behind_store(sshd);
    if (sshd->behind.data) solar_os_memory_free(sshd->behind.data);
    sshd->behind.data = NULL;
    sshd->behind.error = SFTP_OK;
    sshd->behind.path[0] = '\0';
}

static int files_settle(void *fs, const char *path)
{
    sshd_t *sshd = fs;
    VOLUME_PATH(path);
    if (!ssh_text_equal(sshd->behind.path, path)) return SFTP_OK;
    (void)behind_store(sshd);
    const int result = sshd->behind.error;
    sshd_files_release(sshd);
    return result;
}

static int files_stat(void *fs, const char *path, sftp_stat_t *out)
{
    sshd_t *sshd = fs;
    VOLUME_PATH(path);
    (void)behind_store(sshd);
    solar_os_storage_metadata_t metadata = {0};
    solar_os_disk_image_registry_lock();
    const int result = CALL(solar_os_storage_stat(path, &metadata));
    solar_os_disk_image_registry_unlock();
    if (result == SFTP_OK) fill(&metadata, out);
    return result;
}

/* Storage lists by position and reopens the directory on every call, so
 * entries are fetched a few at a time. The SFTP cursor packs the position
 * of the current batch with the index inside it. */
static int files_list(void *fs, const char *path, uint64_t *cursor, char *name, sftp_stat_t *out)
{
    sshd_t *sshd = fs;
    VOLUME_PATH(path);
    uint64_t position = *cursor >> 8;
    uint32_t index = (uint32_t)(*cursor & 0xffU);
    (void)behind_store(sshd);
    if (*cursor == 0U) sshd->list.count = 0; /* A new listing never reuses old entries. */
    for (;;) {
        if (sshd->list.cursor != position || !ssh_text_equal(sshd->list.path, path) || sshd->list.count == 0U) {
            size_t count = 0, next = 0;
            sshd->list.count = 0;
            solar_os_disk_image_registry_lock();
            const int result = CALL(solar_os_storage_scandir(path, (size_t)position, SSHD_LIST_BATCH,
                                                             sshd->list.entries, &count, &next, &sshd->list.more));
            solar_os_disk_image_registry_unlock();
            if (result != SFTP_OK) return result;
            sshd->list.count = count > SSHD_LIST_BATCH ? SSHD_LIST_BATCH : (uint32_t)count;
            sshd->list.next = next;
            sshd->list.cursor = position;
            memcpy(sshd->list.path, path, strlen(path) + 1U);
        }
        if (index < sshd->list.count) break;
        if (!sshd->list.more || sshd->list.next == position) return SFTP_EOF;
        position = sshd->list.next;
        index = 0;
    }
    const solar_os_storage_entry_t *entry = &sshd->list.entries[index];
    size_t size = 0;
    while (size < SFTP_PATH_MAX - 1U && size < sizeof(entry->name) && entry->name[size]) size++;
    memcpy(name, entry->name, size);
    name[size] = '\0';
    fill(&entry->metadata, out);
    *cursor = position << 8 | (index + 1U);
    return SFTP_OK;
}

static int files_read_at(void *fs, const char *path, uint64_t offset, uint8_t *out, size_t capacity, size_t *count)
{
    sshd_t *sshd = fs;
    VOLUME_PATH(path);
    (void)behind_store(sshd);
    *count = 0;
    if (offset > INT32_MAX) return SFTP_FAILURE;
    FILE *file;
    solar_os_disk_image_registry_lock();
    int result = file_open(path, "rb", false, &file);
    if (result == SFTP_OK && fseek(file, (long)offset, SEEK_SET)) result = SFTP_FAILURE;
    if (result == SFTP_OK && capacity) {
        *count = fread(out, 1, capacity, file);
        if (ferror(file)) result = SFTP_FAILURE;
    }
    result = file_finish(file, result, false);
    solar_os_disk_image_registry_unlock();
    return result;
}

static int files_write_at(void *fs, const char *path, uint64_t offset, const uint8_t *data, size_t size)
{
    sshd_t *sshd = fs;
    VOLUME_PATH(path);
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
    if (!sshd->behind.data) {
        sshd->behind.data = solar_os_memory_alloc(SSHD_WRITE_BEHIND, SOLAR_OS_MEMORY_EXTERNAL_PREFERRED, "sshd.upload");
    }
    if (!sshd->behind.data) {
        /* No memory to gather in: write through. */
        sshd->behind.offset = offset + size;
        return store_at(path, offset, data, size);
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
    VOLUME_PATH(path);
    (void)behind_store(sshd);
    sshd->list.count = 0;
    solar_os_disk_image_registry_lock();
    const int result = CALL(solar_os_storage_write_file(path, "", 0, false));
    solar_os_disk_image_registry_unlock();
    return result;
}

static int files_truncate(void *fs, const char *path, uint64_t size)
{
    sshd_t *sshd = fs;
    VOLUME_PATH(path);
    (void)behind_store(sshd);
    if (size > INT32_MAX) return SFTP_FAILURE;
    FILE *file;
    solar_os_disk_image_registry_lock();
    int result = file_open(path, "r+b", true, &file);
    if (result == SFTP_OK && ftruncate(fileno(file), (off_t)size)) result = SFTP_FAILURE;
    result = file_finish(file, result, true);
    solar_os_disk_image_registry_unlock();
    return result;
}

static int files_mkdir(void *fs, const char *path)
{
    sshd_t *sshd = fs;
    VOLUME_PATH(path);
    (void)behind_store(sshd);
    sshd->list.count = 0;
    return CALL(solar_os_storage_mkdir(path));
}

static int files_remove(void *fs, const char *path, bool directory)
{
    sshd_t *sshd = fs;
    VOLUME_PATH(path);
    (void)behind_store(sshd);
    sshd->list.count = 0;
    solar_os_disk_image_registry_lock();
    const int result = directory ? CALL(solar_os_storage_rmdir(path)) : CALL(solar_os_storage_remove(path));
    solar_os_disk_image_registry_unlock();
    return result;
}

static int files_rename(void *fs, const char *from, const char *to, bool replace)
{
    sshd_t *sshd = fs;
    VOLUME_PATH(from);
    VOLUME_PATH(to);
    bool exists = false;
    (void)behind_store(sshd);
    sshd->list.count = 0;
    solar_os_disk_image_registry_lock();
    int result = SFTP_OK;
    if (solar_os_storage_exists(to, &exists) == ESP_OK && exists) {
        result = replace ? CALL(solar_os_storage_remove(to)) : SFTP_FAILURE;
    }
    if (result == SFTP_OK) result = CALL(solar_os_storage_rename(from, to));
    solar_os_disk_image_registry_unlock();
    return result;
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
