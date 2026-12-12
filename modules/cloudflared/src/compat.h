#ifndef CLOUDFLARED_COMPAT_H
#define CLOUDFLARED_COMPAT_H

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>

#ifdef CLOUDFLARED_DEVICE
#include "solar_os_native_libc_abi.h"

void cloudflared_set_libc(const solar_os_native_libc_api_v1_t *libc);
int cf_vsnprintf(char *buffer, size_t size, const char *format, va_list arguments);
int cf_snprintf(char *buffer, size_t size, const char *format, ...);
int cf_strcmp(const char *left, const char *right);
int cf_strncmp(const char *left, const char *right, size_t length);
int cf_strcasecmp(const char *left, const char *right);
int cf_strncasecmp(const char *left, const char *right, size_t length);
char *cf_strcpy(char *destination, const char *source);
char *cf_strncpy(char *destination, const char *source, size_t length);
char *cf_strchr(const char *text, int character);
char *cf_strrchr(const char *text, int character);
char *cf_strstr(const char *text, const char *needle);
char *cf_strtok_r(char *text, const char *delimiters, char **save);
void *cf_memchr(const void *data, int character, size_t length);
int cf_atoi(const char *text);
unsigned long cf_strtoul(const char *text, char **end, int base);
#endif

#endif
