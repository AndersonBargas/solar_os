/* libc symbols referenced by some mbedTLS translation units. They resolve
 * inside the module so the ELF never imports firmware libc or mbedTLS state. */
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

#include "compat.h"
#include "platform_mbedtls.h"

/* The module build maps these names to cf_*; define the raw libc spellings. */
#undef calloc
#undef free
#undef gmtime
#undef printf
#undef putchar
#undef puts
#undef rand
#undef snprintf
#undef strchr
#undef strcmp
#undef strstr
#undef time
#undef vsnprintf

void *calloc(size_t count, size_t size)
{
    return cf_platform_calloc(count, size);
}

void free(void *buffer)
{
    cf_platform_free(buffer);
}

char *strchr(const char *text, int character)
{
    return cf_strchr(text, character);
}

int strcmp(const char *left, const char *right)
{
    return cf_strcmp(left, right);
}

char *strstr(const char *text, const char *needle)
{
    return cf_strstr(text, needle);
}

int snprintf(char *buffer, size_t capacity, const char *format, ...)
{
    va_list arguments;
    va_start(arguments, format);
    const int result = cf_vsnprintf(buffer, capacity, format, arguments);
    va_end(arguments);
    return result;
}

int vsnprintf(char *buffer, size_t capacity, const char *format, va_list arguments)
{
    return cf_vsnprintf(buffer, capacity, format, arguments);
}

time_t time(time_t *output)
{
    const time_t value = (time_t)cf_platform_time(NULL);
    if (output) *output = value;
    return value;
}

struct tm *gmtime(const time_t *value)
{
    static struct tm result;
    int64_t seconds = value ? (int64_t)*value : 0;
    const int64_t days = seconds / 86400;
    int64_t day_seconds = seconds % 86400;
    if (day_seconds < 0) { day_seconds += 86400; }
    /* Civil-from-days, Howard Hinnant's algorithm, UTC. */
    int64_t z = days + 719468;
    const int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    const unsigned doe = (unsigned)(z - era * 146097);
    const unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    const int64_t year = (int64_t)yoe + era * 400;
    const unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const unsigned mp = (5 * doy + 2) / 153;
    const unsigned day = doy - (153 * mp + 2) / 5 + 1;
    const unsigned month = mp < 10 ? mp + 3 : mp - 9;
    result.tm_year = (int)(year + (month <= 2) - 1900);
    result.tm_mon = (int)month - 1;
    result.tm_mday = (int)day;
    result.tm_hour = (int)(day_seconds / 3600);
    result.tm_min = (int)((day_seconds % 3600) / 60);
    result.tm_sec = (int)(day_seconds % 60);
    result.tm_wday = (int)((days + 4) % 7);
    result.tm_yday = 0;
    result.tm_isdst = 0;
    return &result;
}

int rand(void)
{
    uint32_t value = 0;
    return cf_platform_random(&value, sizeof(value)) == 0 ? (int)(value & 0x7fffffffU) : 0;
}

int printf(const char *format, ...)
{
    (void)format;
    return 0;
}

int puts(const char *text)
{
    (void)text;
    return 0;
}

int putchar(int character)
{
    (void)character;
    return 0;
}
