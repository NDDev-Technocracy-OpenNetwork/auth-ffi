/* Reads the lines that `auth-vectors --live` writes. For the tests only. */
#pragma once

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

_Noreturn static inline void fail(const char *what, const char *name) {
    fprintf(stderr, "%s: %s\n", what, name);
    exit(1);
}

static inline char *read_live_file(const char *directory, const char *name) {
    char path[4096];
    int length = snprintf(path, sizeof(path), "%s/%s", directory, name);
    if (length < 0 || (size_t)length >= sizeof(path)) {
        fail("path too long", name);
    }
    FILE *file = NULL;
#ifdef _MSC_VER
    if (fopen_s(&file, path, "rb") != 0) {
        file = NULL;
    }
#else
    file = fopen(path, "rb");
#endif
    if (file == NULL) {
        fail("cannot open", path);
    }
    size_t size = 0, capacity = 1 << 16;
    char *text = malloc(capacity);
    while (text != NULL) {
        size += fread(text + size, 1, capacity - size - 1, file);
        if (size + 1 < capacity) {
            break;
        }
        capacity *= 2;
        char *larger = realloc(text, capacity);
        if (larger == NULL) {
            free(text);
        }
        text = larger;
    }
    if (text == NULL || ferror(file)) {
        fail("cannot read", path);
    }
    fclose(file);
    text[size] = '\0';
    return text;
}

/* Cuts the text at `end` and moves past it. Unlike strtok, it keeps empty fields. */
static inline char *cut(char **text, char end) {
    char *start = *text;
    char *stop = strchr(start, end);
    if (stop == NULL) {
        *text = start + strlen(start);
    } else {
        *stop = '\0';
        *text = stop + 1;
    }
    return start;
}

static inline char *next_field(char **line) {
    return cut(line, '\t');
}

/* A copy of the line whose first field is `name`. It lives until the program ends. */
static inline char *find_line(const char *text, const char *name) {
    size_t length = strlen(name);
    for (const char *line = text; line != NULL && *line != '\0';) {
        const char *end = strchr(line, '\n');
        if (strncmp(line, name, length) == 0 && line[length] == '\t') {
            size_t size = end == NULL ? strlen(line) : (size_t)(end - line);
            char *copy = malloc(size + 1);
            if (copy == NULL) {
                fail("no memory", name);
            }
            memcpy(copy, line, size);
            copy[size] = '\0';
            return copy;
        }
        line = end == NULL ? NULL : end + 1;
    }
    fail("not found", name);
}

static inline uint8_t *unhex(const char *text, size_t *length) {
    static const char digits[] = "0123456789abcdef";
    *length = strlen(text) / 2;
    uint8_t *bytes = malloc(*length + 1);
    if (bytes == NULL) {
        fail("no memory", "unhex");
    }
    for (size_t i = 0; i < *length; ++i) {
        const char *high = strchr(digits, text[2 * i]);
        const char *low = strchr(digits, text[2 * i + 1]);
        if (high == NULL || low == NULL) {
            fail("not hexadecimal", text);
        }
        bytes[i] = (uint8_t)((high - digits) * 16 + (low - digits));
    }
    return bytes;
}
