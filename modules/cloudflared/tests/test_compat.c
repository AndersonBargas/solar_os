#include <assert.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "compat.h"

static int fake_format(char *buffer, size_t size, const char *format, va_list arguments)
{
    return vsnprintf(buffer, size, format, arguments);
}

static const solar_os_native_libc_api_v1_t fake_libc = {
    .abi_version = 1,
    .struct_size = sizeof(fake_libc),
    .format = fake_format,
};

int main(void)
{
    cloudflared_set_libc(&fake_libc);

    assert(cf_strcmp("alpha", "alpha") == 0);
    assert(cf_strcmp("alpha", "beta") < 0);
    assert(cf_strcasecmp("Alpha", "alpha") == 0);
    assert(cf_strncmp("alpha", "alpine", 2) == 0);
    assert(cf_strncasecmp("Alpha", "alpha", 5) == 0);

    char copy[32];
    assert(strcmp(cf_strcpy(copy, "hello"), "hello") == 0);
    assert(cf_strchr(copy, 'l') == copy + 2);
    assert(cf_strrchr(copy, 'l') == copy + 3);
    char phrase[32];
    strcpy(phrase, "one two three");
    assert(cf_strstr(phrase, "two") == phrase + 4);

    char tokens[] = "a,b;c";
    char *save = NULL;
    char *token = cf_strtok_r(tokens, ",;", &save);
    assert(token && strcmp(token, "a") == 0);
    token = cf_strtok_r(NULL, ",;", &save);
    assert(token && strcmp(token, "b") == 0);
    token = cf_strtok_r(NULL, ",;", &save);
    assert(token && strcmp(token, "c") == 0);
    assert(cf_strtok_r(NULL, ",;", &save) == NULL);

    assert(cf_atoi("  -8042xyz") == -8042);
    assert(cf_strtoul(" 767", NULL, 10) == 767);
    assert(cf_strtoul("0x1f", NULL, 0) == 31);

    char formatted[64];
    const int written = cf_snprintf(formatted, sizeof(formatted), "%s=%d/%zu",
                                    "port", 8080, (size_t)42);
    assert(written > 0);
    assert(strcmp(formatted, "port=8080/42") == 0);

    printf("compat tests passed\n");
    return 0;
}
