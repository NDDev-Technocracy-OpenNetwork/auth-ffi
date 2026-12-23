/* SPDX-License-Identifier: Apache-2.0 */
#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <spawn.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "oxi_auth_verify.h"

extern char **environ;

enum {
    MAX_REQUEST_BYTES = 32768,
    MAX_CA_PEM_BYTES = 65536,
    MAX_TOKEN_BYTES = 8192,
};

typedef struct {
    char *data;
    size_t len;
    size_t cap;
} strbuf_t;

typedef struct {
    const char *ptr;
    size_t len;
} slice_t;

typedef struct {
    uint16_t port;
    const char *issuer;
    const char *audience;
    const char *jwks_url;
    const char *ca_cert_path;
    const char *me_url;
    uint64_t verifier;
} config_t;

typedef enum {
    ME_ACTIVE = 0,
    ME_REVOKED = 1,
    ME_ERROR = 2,
} me_status_t;

static volatile sig_atomic_t g_stop = 0;

static void handle_stop_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

static void sleep_ms(long ms) {
    struct timespec ts = {
        .tv_sec = ms / 1000,
        .tv_nsec = (ms % 1000) * 1000000L,
    };
    while (nanosleep(&ts, &ts) == -1 && errno == EINTR && !g_stop) {
    }
}

static bool set_cloexec(int fd) {
    int flags = fcntl(fd, F_GETFD);
    return flags >= 0 && fcntl(fd, F_SETFD, flags | FD_CLOEXEC) == 0;
}

static bool sb_reserve(strbuf_t *sb, size_t extra) {
    if (extra > SIZE_MAX - sb->len - 1) {
        return false;
    }
    size_t needed = sb->len + extra + 1;
    if (needed <= sb->cap) {
        return true;
    }
    size_t next = sb->cap == 0 ? 256 : sb->cap;
    while (next < needed) {
        if (next > SIZE_MAX / 2) {
            next = needed;
            break;
        }
        next *= 2;
    }
    char *grown = realloc(sb->data, next);
    if (!grown) {
        return false;
    }
    sb->data = grown;
    sb->cap = next;
    return true;
}

static bool sb_append(strbuf_t *sb, const char *bytes, size_t n) {
    if (!sb_reserve(sb, n)) {
        return false;
    }
    if (n > 0) {
        memcpy(sb->data + sb->len, bytes, n);
        sb->len += n;
    }
    sb->data[sb->len] = '\0';
    return true;
}

static bool sb_append_cstr(strbuf_t *sb, const char *s) {
    return sb_append(sb, s, strlen(s));
}

static bool sb_append_json_str(strbuf_t *sb, const char *s, size_t n) {
    if (!sb_append(sb, "\"", 1)) {
        return false;
    }
    for (size_t i = 0; i < n; ++i) {
        unsigned char c = (unsigned char)s[i];
        switch (c) {
            case '"':
                if (!sb_append(sb, "\\\"", 2)) return false;
                break;
            case '\\':
                if (!sb_append(sb, "\\\\", 2)) return false;
                break;
            case '\b':
                if (!sb_append(sb, "\\b", 2)) return false;
                break;
            case '\f':
                if (!sb_append(sb, "\\f", 2)) return false;
                break;
            case '\n':
                if (!sb_append(sb, "\\n", 2)) return false;
                break;
            case '\r':
                if (!sb_append(sb, "\\r", 2)) return false;
                break;
            case '\t':
                if (!sb_append(sb, "\\t", 2)) return false;
                break;
            default:
                if (c < 0x20) {
                    char esc[7];
                    snprintf(esc, sizeof(esc), "\\u%04x", (unsigned)c);
                    if (!sb_append(sb, esc, 6)) return false;
                } else {
                    char ch = (char)c;
                    if (!sb_append(sb, &ch, 1)) return false;
                }
                break;
        }
    }
    return sb_append(sb, "\"", 1);
}

static void sb_free(strbuf_t *sb) {
    free(sb->data);
    sb->data = NULL;
    sb->len = 0;
    sb->cap = 0;
}

static char *read_file_bounded(const char *path, size_t max_bytes, size_t *out_len) {
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        return NULL;
    }
    char *buf = malloc(max_bytes + 1);
    if (!buf) {
        fclose(fp);
        return NULL;
    }
    size_t total = 0;
    for (;;) {
        size_t n = fread(buf + total, 1, max_bytes - total, fp);
        total += n;
        if (n == 0) {
            break;
        }
        if (total == max_bytes) {
            int extra = fgetc(fp);
            if (extra != EOF) {
                free(buf);
                fclose(fp);
                return NULL;
            }
            break;
        }
    }
    if (ferror(fp) || total == 0) {
        free(buf);
        fclose(fp);
        return NULL;
    }
    fclose(fp);
    buf[total] = '\0';
    *out_len = total;
    return buf;
}

static bool build_policy_json(const config_t *cfg, strbuf_t *out) {
    if (!sb_append_cstr(out, "{\"issuer\":") ||
        !sb_append_json_str(out, cfg->issuer, strlen(cfg->issuer)) ||
        !sb_append_cstr(out, ",\"audience\":") ||
        !sb_append_json_str(out, cfg->audience, strlen(cfg->audience)) ||
        !sb_append_cstr(out, ",\"allowed_principal_kinds\":[\"interactive\",\"service\"]") ||
        !sb_append_cstr(out, ",\"jwks_uri\":") ||
        !sb_append_json_str(out, cfg->jwks_url, strlen(cfg->jwks_url))) {
        return false;
    }
    if (cfg->ca_cert_path) {
        size_t pem_len = 0;
        char *pem = read_file_bounded(cfg->ca_cert_path, MAX_CA_PEM_BYTES, &pem_len);
        if (!pem) {
            fprintf(stderr, "failed to read AUTH_CA_CERT: %s\n", cfg->ca_cert_path);
            return false;
        }
        bool ok = sb_append_cstr(out, ",\"tls_ca_pem\":") &&
                  sb_append_json_str(out, pem, pem_len);
        free(pem);
        if (!ok) {
            return false;
        }
    }
    return sb_append_cstr(out, "}");
}

static char ascii_lower(char c) {
    return (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : c;
}

static bool ascii_ieq(const char *a, size_t a_len, const char *b) {
    size_t b_len = strlen(b);
    if (a_len != b_len) {
        return false;
    }
    for (size_t i = 0; i < a_len; ++i) {
        if (ascii_lower(a[i]) != ascii_lower(b[i])) {
            return false;
        }
    }
    return true;
}

static bool is_jwt_chars(const char *s, size_t n) {
    if (n == 0 || n > MAX_TOKEN_BYTES) {
        return false;
    }
    for (size_t i = 0; i < n; ++i) {
        unsigned char c = (unsigned char)s[i];
        bool ok = (c >= 'A' && c <= 'Z') ||
                  (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') ||
                  c == '-' || c == '_' || c == '.';
        if (!ok) {
            return false;
        }
    }
    return true;
}

/* Skips one JSON string starting at *pos ('"'). Returns true and advances *pos past closing '"'. */
static bool json_skip_string(const char *buf, size_t len, size_t *pos) {
    if (*pos >= len || buf[*pos] != '"') {
        return false;
    }
    (*pos)++;
    while (*pos < len) {
        char c = buf[*pos];
        if (c == '\\') {
            *pos += 2;
            if (*pos > len) {
                return false;
            }
            continue;
        }
        if (c == '"') {
            (*pos)++;
            return true;
        }
        (*pos)++;
    }
    return false;
}

/* Skips one JSON value at *pos. */
static bool json_skip_value(const char *buf, size_t len, size_t *pos) {
    while (*pos < len && (buf[*pos] == ' ' || buf[*pos] == '\t' || buf[*pos] == '\r' || buf[*pos] == '\n')) {
        (*pos)++;
    }
    if (*pos >= len) {
        return false;
    }
    char c = buf[*pos];
    if (c == '"') {
        return json_skip_string(buf, len, pos);
    }
    if (c == '{' || c == '[') {
        int depth = 0;
        while (*pos < len) {
            char cur = buf[*pos];
            if (cur == '"') {
                if (!json_skip_string(buf, len, pos)) {
                    return false;
                }
                continue;
            }
            if (cur == '{' || cur == '[') {
                depth++;
            } else if (cur == '}' || cur == ']') {
                depth--;
                (*pos)++;
                if (depth == 0) {
                    return true;
                }
                continue;
            }
            (*pos)++;
        }
        return false;
    }
    while (*pos < len && buf[*pos] != ',' && buf[*pos] != '}' && buf[*pos] != ']' &&
           buf[*pos] != ' ' && buf[*pos] != '\t' && buf[*pos] != '\r' && buf[*pos] != '\n') {
        (*pos)++;
    }
    return true;
}

/* Extracts the raw JSON string literal (including quotes) for a top-level string field. */
static bool json_find_top_string(const char *buf, size_t len, const char *key, slice_t *out) {
    size_t key_len = strlen(key);
    size_t pos = 0;
    while (pos < len && (buf[pos] == ' ' || buf[pos] == '\t' || buf[pos] == '\r' || buf[pos] == '\n')) {
        pos++;
    }
    if (pos >= len || buf[pos] != '{') {
        return false;
    }
    pos++;
    while (pos < len) {
        while (pos < len && (buf[pos] == ' ' || buf[pos] == '\t' || buf[pos] == '\r' || buf[pos] == '\n')) {
            pos++;
        }
        if (pos >= len || buf[pos] == '}') {
            return false;
        }
        size_t k_start = pos;
        if (!json_skip_string(buf, len, &pos)) {
            return false;
        }
        size_t k_end = pos;
        while (pos < len && (buf[pos] == ' ' || buf[pos] == '\t' || buf[pos] == '\r' || buf[pos] == '\n')) {
            pos++;
        }
        if (pos >= len || buf[pos] != ':') {
            return false;
        }
        pos++;
        while (pos < len && (buf[pos] == ' ' || buf[pos] == '\t' || buf[pos] == '\r' || buf[pos] == '\n')) {
            pos++;
        }
        bool match = (k_end - k_start == key_len + 2) &&
                     (memcmp(buf + k_start + 1, key, key_len) == 0);
        if (match) {
            if (pos >= len || buf[pos] != '"') {
                return false;
            }
            size_t v_start = pos;
            if (!json_skip_string(buf, len, &pos)) {
                return false;
            }
            out->ptr = buf + v_start;
            out->len = pos - v_start;
            return true;
        }
        if (!json_skip_value(buf, len, &pos)) {
            return false;
        }
        while (pos < len && (buf[pos] == ' ' || buf[pos] == '\t' || buf[pos] == '\r' || buf[pos] == '\n')) {
            pos++;
        }
        if (pos < len && buf[pos] == ',') {
            pos++;
        }
    }
    return false;
}

static bool write_all_fd(int fd, const char *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = write(fd, buf + sent, len - sent);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        sent += (size_t)n;
    }
    return true;
}

static void send_http_response(
    int client_fd,
    int code,
    const char *reason,
    const char *content_type,
    const char *body,
    size_t body_len) {
    char header[512];
    int hlen = snprintf(
        header,
        sizeof(header),
        "HTTP/1.1 %d %s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %zu\r\n"
        "Connection: close\r\n"
        "\r\n",
        code,
        reason,
        content_type,
        body_len);
    if (hlen <= 0 || (size_t)hlen >= sizeof(header)) {
        return;
    }
    if (!write_all_fd(client_fd, header, (size_t)hlen)) {
        return;
    }
    if (body_len > 0) {
        (void)write_all_fd(client_fd, body, body_len);
    }
}

static void send_json_error(int client_fd, int code, const char *reason, const char *error_code) {
    char body[128];
    int blen = snprintf(body, sizeof(body), "{\"error\":\"%s\"}", error_code);
    if (blen > 0 && (size_t)blen < sizeof(body)) {
        send_http_response(client_fd, code, reason, "application/json", body, (size_t)blen);
    }
}

/* Verifies a JWT locally, waiting briefly for initial JWKS load or hot key rotation. */
static int32_t verify_with_refresh(
    uint64_t verifier,
    const uint8_t *jwt,
    size_t jwt_len,
    uint8_t *out,
    size_t out_cap,
    size_t *written,
    int32_t *reason) {
    int32_t st = oxi_auth_verify_v1_verify_with_reason(
        verifier, jwt, jwt_len, out, out_cap, written, reason);

    if (st == OXI_AUTH_VERIFY_STATUS_KEYSET_UNAVAILABLE) {
        for (int i = 0; i < 80 && !g_stop; ++i) {
            sleep_ms(25);
            st = oxi_auth_verify_v1_verify_with_reason(
                verifier, jwt, jwt_len, out, out_cap, written, reason);
            if (st != OXI_AUTH_VERIFY_STATUS_KEYSET_UNAVAILABLE) {
                break;
            }
        }
    }

    if (st == OXI_AUTH_VERIFY_STATUS_INVALID_TOKEN && *reason == OXI_AUTH_VERIFY_REASON_KEY_UNKNOWN) {
        (void)oxi_auth_verify_v1_refresh(verifier);
        for (int i = 0; i < 40 && !g_stop; ++i) {
            if (i == 16) {
                (void)oxi_auth_verify_v1_refresh(verifier);
            }
            sleep_ms(25);
            st = oxi_auth_verify_v1_verify_with_reason(
                verifier, jwt, jwt_len, out, out_cap, written, reason);
            if (st != OXI_AUTH_VERIFY_STATUS_INVALID_TOKEN || *reason != OXI_AUTH_VERIFY_REASON_KEY_UNKNOWN) {
                break;
            }
        }
    }

    return st;
}

/* Checks live session revocation via GET $AUTH_ME_URL using curl without a shell. */
static me_status_t check_session_active(const config_t *cfg, const char *token, size_t token_len) {
    if (!is_jwt_chars(token, token_len)) {
        return ME_REVOKED;
    }

    int in_pipe[2] = {-1, -1};
    int out_pipe[2] = {-1, -1};
    if (pipe(in_pipe) != 0) {
        return ME_ERROR;
    }
    if (pipe(out_pipe) != 0) {
        close(in_pipe[0]);
        close(in_pipe[1]);
        return ME_ERROR;
    }
    (void)set_cloexec(in_pipe[0]);
    (void)set_cloexec(in_pipe[1]);
    (void)set_cloexec(out_pipe[0]);
    (void)set_cloexec(out_pipe[1]);

    posix_spawn_file_actions_t actions;
    if (posix_spawn_file_actions_init(&actions) != 0) {
        close(in_pipe[0]);
        close(in_pipe[1]);
        close(out_pipe[0]);
        close(out_pipe[1]);
        return ME_ERROR;
    }
    (void)posix_spawn_file_actions_adddup2(&actions, in_pipe[0], STDIN_FILENO);
    (void)posix_spawn_file_actions_adddup2(&actions, out_pipe[1], STDOUT_FILENO);
    (void)posix_spawn_file_actions_addclose(&actions, in_pipe[0]);
    (void)posix_spawn_file_actions_addclose(&actions, in_pipe[1]);
    (void)posix_spawn_file_actions_addclose(&actions, out_pipe[0]);
    (void)posix_spawn_file_actions_addclose(&actions, out_pipe[1]);

    char a_curl[] = "curl";
    char a_ss[] = "-sS";
    char a_o[] = "-o";
    char a_devnull[] = "/dev/null";
    char a_w[] = "-w";
    char a_fmt[] = "%{http_code}";
    char a_ct[] = "--connect-timeout";
    char a_ctv[] = "3";
    char a_mt[] = "--max-time";
    char a_mtv[] = "5";
    char a_np[] = "--noproxy";
    char a_star[] = "*";
    char a_proto[] = "--proto";
    char a_protos[] = "=https,http";
    char a_tls[] = "--tlsv1.3";
    char a_cacert[] = "--cacert";
    char a_k[] = "-K";
    char a_dash[] = "-";
    char a_end[] = "--";

    char *ca_dup = cfg->ca_cert_path ? strdup(cfg->ca_cert_path) : NULL;
    char *url_dup = strdup(cfg->me_url);
    if (!url_dup || (cfg->ca_cert_path && !ca_dup)) {
        free(ca_dup);
        free(url_dup);
        posix_spawn_file_actions_destroy(&actions);
        close(in_pipe[0]);
        close(in_pipe[1]);
        close(out_pipe[0]);
        close(out_pipe[1]);
        return ME_ERROR;
    }

    char *argv[24];
    size_t argc = 0;
    argv[argc++] = a_curl;
    argv[argc++] = a_ss;
    argv[argc++] = a_o;
    argv[argc++] = a_devnull;
    argv[argc++] = a_w;
    argv[argc++] = a_fmt;
    argv[argc++] = a_ct;
    argv[argc++] = a_ctv;
    argv[argc++] = a_mt;
    argv[argc++] = a_mtv;
    argv[argc++] = a_np;
    argv[argc++] = a_star;
    argv[argc++] = a_proto;
    argv[argc++] = a_protos;
    if (strncmp(cfg->me_url, "https://", 8) == 0) {
        argv[argc++] = a_tls;
        if (ca_dup) {
            argv[argc++] = a_cacert;
            argv[argc++] = ca_dup;
        }
    }
    argv[argc++] = a_k;
    argv[argc++] = a_dash;
    argv[argc++] = a_end;
    argv[argc++] = url_dup;
    argv[argc] = NULL;

    pid_t pid = -1;
    int spawn_rc = posix_spawnp(&pid, "curl", &actions, NULL, argv, environ);
    posix_spawn_file_actions_destroy(&actions);
    free(ca_dup);
    free(url_dup);
    close(in_pipe[0]);
    close(out_pipe[1]);

    if (spawn_rc != 0) {
        close(in_pipe[1]);
        close(out_pipe[0]);
        fprintf(stderr, "failed to spawn curl: %s\n", strerror(spawn_rc));
        return ME_ERROR;
    }

    strbuf_t cfg_line = {0};
    bool wrote = sb_append_cstr(&cfg_line, "header = \"Authorization: Bearer ") &&
                 sb_append(&cfg_line, token, token_len) &&
                 sb_append_cstr(&cfg_line, "\"\n") &&
                 write_all_fd(in_pipe[1], cfg_line.data, cfg_line.len);
    sb_free(&cfg_line);
    close(in_pipe[1]);

    char code_buf[16];
    size_t code_len = 0;
    while (code_len + 1 < sizeof(code_buf)) {
        ssize_t n = read(out_pipe[0], code_buf + code_len, sizeof(code_buf) - 1 - code_len);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (n == 0) {
            break;
        }
        code_len += (size_t)n;
    }
    close(out_pipe[0]);
    code_buf[code_len] = '\0';

    int wstatus = 0;
    while (waitpid(pid, &wstatus, 0) == -1 && errno == EINTR) {
    }

    if (!wrote || !WIFEXITED(wstatus) || WEXITSTATUS(wstatus) != 0) {
        fprintf(stderr, "AUTH_ME_URL check failed (curl exit=%d)\n",
                WIFEXITED(wstatus) ? WEXITSTATUS(wstatus) : -1);
        return ME_ERROR;
    }

    char *endptr = NULL;
    long http_code = strtol(code_buf, &endptr, 10);
    if (endptr == code_buf || *endptr != '\0') {
        return ME_ERROR;
    }
    if (http_code == 200) {
        return ME_ACTIVE;
    }
    if (http_code == 401 || http_code == 403) {
        fprintf(stderr, "session rejected by AUTH_ME_URL (HTTP %ld)\n", http_code);
        return ME_REVOKED;
    }
    fprintf(stderr, "unexpected AUTH_ME_URL status (HTTP %ld)\n", http_code);
    return ME_ERROR;
}

static bool extract_bearer_token(const char *headers, size_t headers_len, slice_t *token_out) {
    bool found = false;
    size_t pos = 0;
    while (pos < headers_len) {
        size_t line_start = pos;
        while (pos < headers_len && headers[pos] != '\n') {
            pos++;
        }
        size_t line_end = pos;
        if (line_end > line_start && headers[line_end - 1] == '\r') {
            line_end--;
        }
        if (pos < headers_len && headers[pos] == '\n') {
            pos++;
        }
        if (line_end == line_start) {
            break;
        }
        const char *colon = memchr(headers + line_start, ':', line_end - line_start);
        if (!colon) {
            continue;
        }
        size_t name_len = (size_t)(colon - (headers + line_start));
        if (!ascii_ieq(headers + line_start, name_len, "Authorization")) {
            continue;
        }
        if (found) {
            /* Duplicate Authorization header: reject. */
            return false;
        }
        const char *val = colon + 1;
        const char *val_end = headers + line_end;
        while (val < val_end && (*val == ' ' || *val == '\t')) {
            val++;
        }
        while (val_end > val && (val_end[-1] == ' ' || val_end[-1] == '\t')) {
            val_end--;
        }
        size_t vlen = (size_t)(val_end - val);
        if (vlen <= 7 || !ascii_ieq(val, 6, "Bearer") || (val[6] != ' ' && val[6] != '\t')) {
            return false;
        }
        val += 7;
        while (val < val_end && (*val == ' ' || *val == '\t')) {
            val++;
        }
        if (val >= val_end) {
            return false;
        }
        for (const char *p = val; p < val_end; ++p) {
            if (*p == ' ' || *p == '\t' || (unsigned char)*p < 0x20 || (unsigned char)*p == 0x7f) {
                return false;
            }
        }
        token_out->ptr = val;
        token_out->len = (size_t)(val_end - val);
        found = true;
    }
    return found;
}

static void handle_protected(int client_fd, const config_t *cfg, const char *headers, size_t headers_len) {
    slice_t token = {0};
    if (!extract_bearer_token(headers, headers_len, &token)) {
        send_json_error(client_fd, 401, "Unauthorized", "unauthorized");
        return;
    }

    uint8_t answer[OXI_AUTH_VERIFY_V1_MAX_OUTPUT_BYTES];
    size_t written = 0;
    int32_t reason = 0;
    int32_t st = verify_with_refresh(
        cfg->verifier,
        (const uint8_t *)token.ptr,
        token.len,
        answer,
        sizeof(answer),
        &written,
        &reason);

    if (st == OXI_AUTH_VERIFY_STATUS_KEYSET_UNAVAILABLE) {
        send_json_error(client_fd, 503, "Service Unavailable", "keyset_unavailable");
        return;
    }
    if (st != OXI_AUTH_VERIFY_STATUS_OK) {
        if (st == OXI_AUTH_VERIFY_STATUS_INVALID_TOKEN) {
            fprintf(stderr, "token refused: %s\n", oxi_auth_verify_v1_reason_name(reason));
        } else {
            fprintf(stderr, "verifier error: status=%d\n", (int)st);
        }
        send_json_error(client_fd, 401, "Unauthorized", "unauthorized");
        return;
    }

    if (cfg->me_url) {
        me_status_t me = check_session_active(cfg, token.ptr, token.len);
        if (me == ME_REVOKED) {
            send_json_error(client_fd, 401, "Unauthorized", "unauthorized");
            return;
        }
        if (me != ME_ACTIVE) {
            send_json_error(client_fd, 503, "Service Unavailable", "auth_service_unavailable");
            return;
        }
    }

    slice_t sub = {0};
    slice_t tenant_id = {0};
    slice_t place_id = { .ptr = "\"\"", .len = 2 };
    slice_t principal_kind = {0};
    const char *json = (const char *)answer;
    if (!json_find_top_string(json, written, "sub", &sub) ||
        !json_find_top_string(json, written, "tenant_id", &tenant_id) ||
        !json_find_top_string(json, written, "principal_kind", &principal_kind)) {
        send_json_error(client_fd, 500, "Internal Server Error", "internal_error");
        return;
    }
    (void)json_find_top_string(json, written, "place_id", &place_id);

    strbuf_t resp = {0};
    bool ok = sb_append_cstr(&resp, "{\"sub\":") &&
              sb_append(&resp, sub.ptr, sub.len) &&
              sb_append_cstr(&resp, ",\"tenant_id\":") &&
              sb_append(&resp, tenant_id.ptr, tenant_id.len) &&
              sb_append_cstr(&resp, ",\"place_id\":") &&
              sb_append(&resp, place_id.ptr, place_id.len) &&
              sb_append_cstr(&resp, ",\"principal_kind\":") &&
              sb_append(&resp, principal_kind.ptr, principal_kind.len) &&
              sb_append_cstr(&resp, "}");
    if (!ok) {
        sb_free(&resp);
        send_json_error(client_fd, 500, "Internal Server Error", "internal_error");
        return;
    }

    send_http_response(client_fd, 200, "OK", "application/json", resp.data, resp.len);
    sb_free(&resp);
}

static void handle_connection(int client_fd, const config_t *cfg) {
    struct timeval tv = { .tv_sec = 5, .tv_usec = 0 };
    (void)setsockopt(client_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(client_fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    char buf[MAX_REQUEST_BYTES + 1];
    size_t total = 0;
    const char *hdr_end = NULL;
    while (total < MAX_REQUEST_BYTES) {
        ssize_t n = recv(client_fd, buf + total, MAX_REQUEST_BYTES - total, 0);
        if (n < 0) {
            if (errno == EINTR && !g_stop) {
                continue;
            }
            return;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
        buf[total] = '\0';
        hdr_end = strstr(buf, "\r\n\r\n");
        if (hdr_end) {
            break;
        }
        hdr_end = strstr(buf, "\n\n");
        if (hdr_end) {
            break;
        }
    }
    if (total == 0) {
        return;
    }
    if (!hdr_end) {
        send_json_error(client_fd, 400, "Bad Request", "bad_request");
        return;
    }

    const char *line_end = memchr(buf, '\n', total);
    if (!line_end) {
        send_json_error(client_fd, 400, "Bad Request", "bad_request");
        return;
    }
    size_t req_line_len = (size_t)(line_end - buf);
    if (req_line_len > 0 && buf[req_line_len - 1] == '\r') {
        req_line_len--;
    }

    const char *sp1 = memchr(buf, ' ', req_line_len);
    if (!sp1) {
        send_json_error(client_fd, 400, "Bad Request", "bad_request");
        return;
    }
    size_t method_len = (size_t)(sp1 - buf);
    const char *target = sp1 + 1;
    size_t rem = req_line_len - method_len - 1;
    const char *sp2 = memchr(target, ' ', rem);
    if (!sp2) {
        send_json_error(client_fd, 400, "Bad Request", "bad_request");
        return;
    }
    size_t path_len = (size_t)(sp2 - target);
    const char *qmark = memchr(target, '?', path_len);
    if (qmark) {
        path_len = (size_t)(qmark - target);
    }

    bool is_get = (method_len == 3 && memcmp(buf, "GET", 3) == 0);
    if (path_len == 8 && memcmp(target, "/healthz", 8) == 0) {
        if (!is_get) {
            send_json_error(client_fd, 405, "Method Not Allowed", "method_not_allowed");
            return;
        }
        send_http_response(client_fd, 200, "OK", "text/plain", "ok", 2);
        return;
    }
    if (path_len == 10 && memcmp(target, "/protected", 10) == 0) {
        if (!is_get) {
            send_json_error(client_fd, 405, "Method Not Allowed", "method_not_allowed");
            return;
        }
        const char *hdr_start = line_end + 1;
        size_t hdr_len = (hdr_end >= hdr_start) ? (size_t)(hdr_end - hdr_start) : 0;
        handle_protected(client_fd, cfg, hdr_start, hdr_len);
        return;
    }

    send_json_error(client_fd, 404, "Not Found", "not_found");
}

static const char *require_env(const char *name) {
    const char *val = getenv(name);
    if (!val || val[0] == '\0') {
        fprintf(stderr, "missing required environment variable: %s\n", name);
        return NULL;
    }
    return val;
}

static const char *optional_env(const char *name) {
    const char *val = getenv(name);
    return (val && val[0] != '\0') ? val : NULL;
}

static bool valid_http_url(const char *url) {
    if (strncmp(url, "https://", 8) != 0 && strncmp(url, "http://", 7) != 0) {
        return false;
    }
    for (const char *p = url; *p != '\0'; ++p) {
        unsigned char c = (unsigned char)*p;
        if (c <= 0x20 || c == 0x7f) {
            return false;
        }
    }
    return true;
}

int main(void) {
    const char *port_str = require_env("PORT");
    const char *issuer = require_env("AUTH_ISSUER");
    const char *audience = require_env("AUTH_AUDIENCE");
    const char *jwks_url = require_env("AUTH_JWKS_URL");
    if (!port_str || !issuer || !audience || !jwks_url) {
        return 2;
    }

    char *endptr = NULL;
    long port_long = strtol(port_str, &endptr, 10);
    if (endptr == port_str || *endptr != '\0' || port_long < 1 || port_long > 65535) {
        fprintf(stderr, "invalid PORT: %s\n", port_str);
        return 2;
    }

    config_t cfg = {
        .port = (uint16_t)port_long,
        .issuer = issuer,
        .audience = audience,
        .jwks_url = jwks_url,
        .ca_cert_path = optional_env("AUTH_CA_CERT"),
        .me_url = optional_env("AUTH_ME_URL"),
        .verifier = 0,
    };

    if (cfg.me_url && !valid_http_url(cfg.me_url)) {
        fprintf(stderr, "invalid AUTH_ME_URL: must be http:// or https:// without whitespace\n");
        return 2;
    }

    uint32_t abi = oxi_auth_verify_v1_abi_version();
    if ((abi >> 16) != (OXI_AUTH_VERIFY_V1_ABI_VERSION >> 16) ||
        (abi & 0xffffu) < (OXI_AUTH_VERIFY_V1_ABI_VERSION & 0xffffu)) {
        fprintf(stderr, "incompatible liboxi_auth_verify ABI version: 0x%08x\n", abi);
        return 1;
    }

    strbuf_t policy = {0};
    if (!build_policy_json(&cfg, &policy)) {
        sb_free(&policy);
        return 1;
    }

    int32_t open_rc = oxi_auth_verify_v1_open((const uint8_t *)policy.data, policy.len, &cfg.verifier);
    sb_free(&policy);
    if (open_rc != OXI_AUTH_VERIFY_STATUS_OK || cfg.verifier == 0) {
        fprintf(stderr, "oxi_auth_verify_v1_open failed: status=%d\n", (int)open_rc);
        return 1;
    }

    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa = {0};
    sa.sa_handler = handle_stop_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    (void)sigaction(SIGINT, &sa, NULL);
    (void)sigaction(SIGTERM, &sa, NULL);

    int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd < 0) {
        perror("socket");
        (void)oxi_auth_verify_v1_close(cfg.verifier);
        return 1;
    }
    (void)set_cloexec(listen_fd);

    int reuse = 1;
    (void)setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    if (inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) != 1) {
        close(listen_fd);
        (void)oxi_auth_verify_v1_close(cfg.verifier);
        return 1;
    }
    addr.sin_port = htons(cfg.port);

    if (bind(listen_fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        perror("bind");
        close(listen_fd);
        (void)oxi_auth_verify_v1_close(cfg.verifier);
        return 1;
    }
    if (listen(listen_fd, 64) != 0) {
        perror("listen");
        close(listen_fd);
        (void)oxi_auth_verify_v1_close(cfg.verifier);
        return 1;
    }

    fprintf(stderr, "listening on http://127.0.0.1:%u\n", (unsigned)cfg.port);
    fflush(stderr);

    while (!g_stop) {
        int client_fd = accept(listen_fd, NULL, NULL);
        if (client_fd < 0) {
            if (errno == EINTR) {
                continue;
            }
            perror("accept");
            break;
        }
        (void)set_cloexec(client_fd);
        handle_connection(client_fd, &cfg);
        close(client_fd);
    }

    close(listen_fd);
    (void)oxi_auth_verify_v1_close(cfg.verifier);
    return 0;
}
