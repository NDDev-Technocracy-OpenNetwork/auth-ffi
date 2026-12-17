#ifndef _WIN32
#  define _POSIX_C_SOURCE 200809L
#endif

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "nddev_auth.h"

#ifdef _WIN32
#  define WIN32_LEAN_AND_MEAN
#  include <windows.h>
#else
#  include <dlfcn.h>
#  include <pthread.h>
#  include <time.h>
#  include <unistd.h>
#endif

static char *read_file_all(const char *path, size_t *out_len) {
    FILE *f = NULL;
#ifdef _MSC_VER
    if (fopen_s(&f, path, "rb") != 0 || !f) {
#else
    f = fopen(path, "rb");
    if (!f) {
#endif
        fprintf(stderr, "failed to open %s\n", path);
        exit(1);
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        fprintf(stderr, "fseek failed for %s\n", path);
        exit(1);
    }
    long sz = ftell(f);
    if (sz < 0) {
        fprintf(stderr, "ftell failed for %s\n", path);
        exit(1);
    }
    rewind(f);
    char *buf = (char *)malloc((size_t)sz + 1);
    if (!buf) {
        fprintf(stderr, "malloc failed\n");
        exit(1);
    }
    size_t n = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    if (n != (size_t)sz) {
        fprintf(stderr, "short read for %s\n", path);
        exit(1);
    }
    buf[n] = '\0';
    *out_len = n;
    return buf;
}

/* Minimal helper to extract a named JSON string value from our generated vector file. */
static char *extract_vector_token(const char *json, const char *vector_name, size_t *out_len) {
    char needle[256];
    int n = snprintf(needle, sizeof(needle), "\"name\": \"%s\"", vector_name);
    assert(n > 0 && (size_t)n < sizeof(needle));

    const char *pos = strstr(json, needle);
    if (!pos) {
        fprintf(stderr, "vector not found: %s\n", vector_name);
        exit(1);
    }
    const char *tok_key = strstr(pos, "\"token\": \"");
    assert(tok_key != NULL);
    const char *start = tok_key + strlen("\"token\": \"");
    const char *end = strchr(start, '"');
    assert(end != NULL);

    size_t len = (size_t)(end - start);
    char *out = (char *)malloc(len + 1);
    assert(out != NULL);
    memcpy(out, start, len);
    out[len] = '\0';
    *out_len = len;
    return out;
}

static char *build_policy_json(const char *jwks_json, size_t *out_len) {
    const char *prefix =
        "{\"issuer\":\"https://issuer.example.test\","
        "\"audience\":\"https://api.example.test\","
        "\"clock_skew_secs\":30,"
        "\"max_token_lifetime_secs\":3600,"
        "\"max_token_bytes\":16384,"
        "\"static_jwks\":";
    const char *suffix = "}";
    size_t total = strlen(prefix) + strlen(jwks_json) + strlen(suffix);
    char *buf = (char *)malloc(total + 1);
    assert(buf != NULL);
    memcpy(buf, prefix, strlen(prefix));
    memcpy(buf + strlen(prefix), jwks_json, strlen(jwks_json));
    memcpy(buf + strlen(prefix) + strlen(jwks_json), suffix, strlen(suffix));
    buf[total] = '\0';
    *out_len = total;
    return buf;
}

typedef struct {
    uint64_t handle;
    const uint8_t *jwt;
    size_t jwt_len;
    size_t ok_count;
} worker_ctx_t;

#ifdef _WIN32
static DWORD WINAPI concurrent_worker(LPVOID arg) {
#else
static void *concurrent_worker(void *arg) {
#endif
    worker_ctx_t *ctx = (worker_ctx_t *)arg;
    uint8_t out[4096];
    for (int i = 0; i < 400; ++i) {
        size_t written = 12345;
        int32_t st = nddev_auth_v1_verify(
            ctx->handle,
            ctx->jwt,
            ctx->jwt_len,
            out,
            sizeof(out),
            &written);
        if (st == NDDEV_AUTH_STATUS_OK) {
            assert(written > 0 && written <= sizeof(out));
            ctx->ok_count++;
        } else if (st == NDDEV_AUTH_STATUS_INVALID_HANDLE) {
            assert(written == 0);
            break;
        } else {
            fprintf(stderr, "unexpected concurrent status: %d\n", st);
            exit(1);
        }
    }
#ifdef _WIN32
    return 0;
#else
    return NULL;
#endif
}

static void test_dynamic_load(const char *lib_path) {
#ifdef _WIN32
    HMODULE lib = LoadLibraryA(lib_path);
    assert(lib != NULL);
    typedef uint32_t (*abi_fn_t)(void);
    FARPROC sym = GetProcAddress(lib, "nddev_auth_v1_abi_version");
    assert(sym != NULL);
    union {
        FARPROC raw;
        abi_fn_t fn;
    } proc;
    proc.raw = sym;
    assert(proc.fn() == NDDEV_AUTH_V1_ABI_VERSION);
    FreeLibrary(lib);
#else
    void *lib = dlopen(lib_path, RTLD_NOW | RTLD_LOCAL);
    if (!lib) {
        fprintf(stderr, "dlopen failed for %s: %s\n", lib_path, dlerror());
        exit(1);
    }
    typedef uint32_t (*abi_fn_t)(void);
    abi_fn_t fn = NULL;
    void *sym = dlsym(lib, "nddev_auth_v1_abi_version");
    assert(sym != NULL);
    memcpy(&fn, &sym, sizeof(fn));
    assert(fn() == NDDEV_AUTH_V1_ABI_VERSION);
    assert(dlclose(lib) == 0);
#endif
}

int main(int argc, char **argv) {
    if (argc < 5) {
        fprintf(stderr,
                "usage: %s <jwks_primary.json> <jwks_rotated.json> <live_vectors.json> <shared_lib_path>\n",
                argv[0]);
        return 2;
    }

    assert(nddev_auth_v1_abi_version() == 0x00010000u);
    assert(nddev_auth_v1_abi_version() == NDDEV_AUTH_V1_ABI_VERSION);

    test_dynamic_load(argv[4]);

    size_t primary_len = 0, rotated_len = 0, vectors_len = 0;
    char *primary_jwks = read_file_all(argv[1], &primary_len);
    char *rotated_jwks = read_file_all(argv[2], &rotated_len);
    char *vectors_json = read_file_all(argv[3], &vectors_len);

    size_t pol1_len = 0, pol2_len = 0;
    char *pol1 = build_policy_json(primary_jwks, &pol1_len);
    char *pol2 = build_policy_json(rotated_jwks, &pol2_len);

    uint64_t h_primary = 0;
    uint64_t h_rotated = 0;
    assert(nddev_auth_v1_open((const uint8_t *)pol1, pol1_len, &h_primary) == NDDEV_AUTH_STATUS_OK);
    assert(h_primary != 0);
    assert(nddev_auth_v1_open((const uint8_t *)pol2, pol2_len, &h_rotated) == NDDEV_AUTH_STATUS_OK);
    assert(h_rotated != 0 && h_rotated != h_primary);

    /* Positive vectors */
    const char *positive_primary[] = {
        "valid_primary_minimal",
        "valid_primary_full_claims",
        "valid_primary_scopes_array",
        "valid_within_clock_skew_nbf",
        "valid_within_clock_skew_exp",
    };

    for (size_t i = 0; i < sizeof(positive_primary) / sizeof(positive_primary[0]); ++i) {
        size_t tlen = 0;
        char *tok = extract_vector_token(vectors_json, positive_primary[i], &tlen);

        /* 1. Null size query */
        size_t req_size = 99999;
        int32_t st = nddev_auth_v1_verify(h_primary, (const uint8_t *)tok, tlen, NULL, 0, &req_size);
        assert(st == NDDEV_AUTH_STATUS_BUFFER_TOO_SMALL);
        assert(req_size > 0 && req_size <= NDDEV_AUTH_V1_MAX_OUTPUT_BYTES);

        /* 2. Short buffer must fail cleanly and write zero partial bytes */
        uint8_t short_buf[16384];
        memset(short_buf, 0xCC, sizeof(short_buf));
        size_t short_written = 0;
        st = nddev_auth_v1_verify(h_primary, (const uint8_t *)tok, tlen, short_buf, req_size - 1, &short_written);
        assert(st == NDDEV_AUTH_STATUS_BUFFER_TOO_SMALL);
        assert(short_written == req_size);
        for (size_t b = 0; b < req_size - 1; ++b) {
            assert(short_buf[b] == 0xCC);
        }

        /* 3. Exact buffer succeeds */
        uint8_t out[NDDEV_AUTH_V1_MAX_OUTPUT_BYTES + 1];
        size_t written = 0;
        st = nddev_auth_v1_verify(h_primary, (const uint8_t *)tok, tlen, out, req_size, &written);
        assert(st == NDDEV_AUTH_STATUS_OK);
        assert(written == req_size);
        assert(memchr(out, '\0', written) == NULL);
        out[written] = '\0';
        assert(strstr((const char *)out, "\"schema_version\":1") != NULL);
        if (strcmp(positive_primary[i], "valid_primary_full_claims") == 0) {
            assert(strstr((const char *)out, "user-\xc3\xbc\xc3\xb1\xc3\xae\xc3\xa7\xc3\xb8\x64\xc3\xa9") != NULL);
        }
        free(tok);
    }

    /* Rotated k2 vector: fails against primary, succeeds against rotated */
    {
        size_t tlen = 0;
        char *tok_k2 = extract_vector_token(vectors_json, "valid_rotated_k2", &tlen);
        uint8_t out[4096];
        size_t written = 777;
        assert(nddev_auth_v1_verify(h_primary, (const uint8_t *)tok_k2, tlen, out, sizeof(out), &written)
               == NDDEV_AUTH_STATUS_INVALID_TOKEN);
        assert(written == 0);

        assert(nddev_auth_v1_verify(h_rotated, (const uint8_t *)tok_k2, tlen, out, sizeof(out), &written)
               == NDDEV_AUTH_STATUS_OK);
        assert(written > 0);
        free(tok_k2);
    }

    /* Negative vectors */
    const char *negatives[] = {
        "invalid_expired",
        "invalid_expired_exact_boundary",
        "invalid_future_nbf",
        "invalid_future_iat",
        "invalid_lifetime_exceeded",
        "invalid_time_order_nbf_before_iat",
        "invalid_time_order_exp_le_nbf",
        "invalid_float_exp",
        "invalid_wrong_issuer",
        "invalid_wrong_audience",
        "invalid_multi_audience_disallowed",
        "invalid_wrong_typ_jwt",
        "invalid_missing_typ",
        "invalid_wrong_alg_none",
        "invalid_wrong_alg_ed25519",
        "invalid_duplicate_header_json_key",
        "invalid_duplicate_payload_json_key",
        "invalid_jwk_header_injection",
        "invalid_jku_header_injection",
        "invalid_x5u_header_injection",
        "invalid_x5c_header_injection",
        "invalid_crit_header",
        "invalid_b64_false_header",
        "invalid_unknown_kid",
        "invalid_tampered_signature",
        "invalid_malformed_base64url_padding",
        "invalid_malformed_base64url_non_canonical",
        "invalid_two_segments_truncated",
        "invalid_four_segments",
        "invalid_oversized_token",
        "invalid_id_token_substitution_nonce",
        "invalid_missing_client_id",
        "invalid_both_scope_and_scopes",
    };

    for (size_t i = 0; i < sizeof(negatives) / sizeof(negatives[0]); ++i) {
        size_t tlen = 0;
        char *tok = extract_vector_token(vectors_json, negatives[i], &tlen);
        uint8_t out[4096];
        size_t written = 555;
        int32_t st = nddev_auth_v1_verify(h_primary, (const uint8_t *)tok, tlen, out, sizeof(out), &written);
        if (st != NDDEV_AUTH_STATUS_INVALID_TOKEN || written != 0) {
            fprintf(stderr,
                    "negative vector failed: name=%s status=%d written=%zu\n",
                    negatives[i],
                    (int)st,
                    written);
            abort();
        }
        free(tok);
    }

    /* Concurrent verify + close test */
    {
        size_t tlen = 0;
        char *tok = extract_vector_token(vectors_json, "valid_primary_minimal", &tlen);
        worker_ctx_t ctxs[6];
#ifdef _WIN32
        HANDLE threads[6];
        for (int i = 0; i < 6; ++i) {
            ctxs[i] = (worker_ctx_t){ h_primary, (const uint8_t *)tok, tlen, 0 };
            threads[i] = CreateThread(NULL, 0, concurrent_worker, &ctxs[i], 0, NULL);
            assert(threads[i] != NULL);
        }
        Sleep(2);
        assert(nddev_auth_v1_close(h_primary) == NDDEV_AUTH_STATUS_OK);
        WaitForMultipleObjects(6, threads, TRUE, INFINITE);
        for (int i = 0; i < 6; ++i) {
            CloseHandle(threads[i]);
        }
#else
        pthread_t threads[6];
        for (int i = 0; i < 6; ++i) {
            ctxs[i] = (worker_ctx_t){ h_primary, (const uint8_t *)tok, tlen, 0 };
            assert(pthread_create(&threads[i], NULL, concurrent_worker, &ctxs[i]) == 0);
        }
        struct timespec ts = { .tv_sec = 0, .tv_nsec = 2000000L };
        nanosleep(&ts, NULL);
        assert(nddev_auth_v1_close(h_primary) == NDDEV_AUTH_STATUS_OK);
        for (int i = 0; i < 6; ++i) {
            assert(pthread_join(threads[i], NULL) == 0);
        }
#endif
        assert(nddev_auth_v1_close(h_primary) == NDDEV_AUTH_STATUS_INVALID_HANDLE);
        free(tok);
    }

    assert(nddev_auth_v1_close(h_rotated) == NDDEV_AUTH_STATUS_OK);
    assert(nddev_auth_v1_close(h_rotated) == NDDEV_AUTH_STATUS_INVALID_HANDLE);

    free(pol1);
    free(pol2);
    free(primary_jwks);
    free(rotated_jwks);
    free(vectors_json);

    printf("C23 binding test passed (direct link + dynamic load + %zu positive + %zu negative + concurrent verify/close)\n",
           (sizeof(positive_primary) / sizeof(positive_primary[0])) + 1,
           sizeof(negatives) / sizeof(negatives[0]));
    return 0;
}
