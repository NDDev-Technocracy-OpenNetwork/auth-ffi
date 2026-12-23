#ifndef _WIN32
#  define _POSIX_C_SOURCE 200809L
#endif

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "oxi_auth_verify.h"
#include "nddev_auth.h"
#include "test_files.h"

#ifdef _WIN32
#  define WIN32_LEAN_AND_MEAN
#  include <windows.h>
#else
#  include <dlfcn.h>
#  include <pthread.h>
#  include <time.h>
#  include <unistd.h>
#endif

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
        int32_t st = oxi_auth_verify_v1_verify(
            ctx->handle,
            ctx->jwt,
            ctx->jwt_len,
            out,
            sizeof(out),
            &written);
        if (st == OXI_AUTH_VERIFY_STATUS_OK) {
            assert(written > 0 && written <= sizeof(out));
            ctx->ok_count++;
        } else if (st == OXI_AUTH_VERIFY_STATUS_INVALID_HANDLE) {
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
    FARPROC sym = GetProcAddress(lib, "oxi_auth_verify_v1_abi_version");
    assert(sym != NULL);
    FARPROC compat_sym = GetProcAddress(lib, "nddev_auth_v1_abi_version");
    assert(compat_sym != NULL);
    union {
        FARPROC raw;
        abi_fn_t fn;
    } proc;
    proc.raw = sym;
    assert(proc.fn() == OXI_AUTH_VERIFY_V1_ABI_VERSION);
    proc.raw = compat_sym;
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
    void *sym = dlsym(lib, "oxi_auth_verify_v1_abi_version");
    assert(sym != NULL);
    memcpy(&fn, &sym, sizeof(fn));
    assert(fn() == OXI_AUTH_VERIFY_V1_ABI_VERSION);
    void *compat_sym = dlsym(lib, "nddev_auth_v1_abi_version");
    assert(compat_sym != NULL);
    memcpy(&fn, &compat_sym, sizeof(fn));
    assert(fn() == NDDEV_AUTH_V1_ABI_VERSION);
    assert(dlclose(lib) == 0);
#endif
}

enum { MAX_POLICIES = 256 };

typedef struct {
    const char *name;
    uint64_t handle;
} policy_t;

static policy_t policies[MAX_POLICIES];
static size_t policy_count = 0;

/* Opens every good policy and checks that every bad one is refused. */
static size_t open_policies(char *text) {
    size_t lines = 0;
    while (*text != '\0') {
        char *line = cut(&text, '\n');
        const char *name = next_field(&line);
        const char *expected = next_field(&line);
        const char *policy = line;
        uint64_t handle = 99;
        int32_t status = oxi_auth_verify_v1_open((const uint8_t *)policy, strlen(policy), &handle);
        if (strcmp(expected, "opens") == 0) {
            if (status != OXI_AUTH_VERIFY_STATUS_OK || handle == 0 || policy_count == MAX_POLICIES) {
                fail("policy was not opened", name);
            }
            policies[policy_count++] = (policy_t){ name, handle };
        } else if (status != OXI_AUTH_VERIFY_STATUS_INVALID_ARGUMENT || handle != 0) {
            fail("bad policy was opened", name);
        }
        ++lines;
    }
    return lines;
}

static uint64_t find_policy(const char *name) {
    for (size_t i = 0; i < policy_count; ++i) {
        if (strcmp(policies[i].name, name) == 0) {
            return policies[i].handle;
        }
    }
    fail("no such policy", name);
}

/* One token: status, reason and every byte of the answer. */
static void check_token(char *line) {
    const char *name = next_field(&line);
    uint64_t handle = find_policy(next_field(&line));
    const char *outcome = next_field(&line);
    size_t length = 0;
    uint8_t *token = unhex(next_field(&line), &length);
    const char *expected = line;
    size_t expected_length = strlen(expected);

    static uint8_t out[OXI_AUTH_VERIFY_V1_MAX_OUTPUT_BYTES];
    memset(out, 0xCC, sizeof(out));
    size_t written = 99999;
    int32_t reason = 99999;
    int32_t status = oxi_auth_verify_v1_verify_with_reason(
        handle, token, length, out, sizeof(out), &written, &reason);
    if (strcmp(outcome, "accepted") != 0) {
        if (status != OXI_AUTH_VERIFY_STATUS_INVALID_TOKEN || written != 0 || out[0] != 0xCC ||
            strcmp(oxi_auth_verify_v1_reason_name(reason), outcome) != 0) {
            fprintf(stderr, "got %s, expected %s\n", oxi_auth_verify_v1_reason_name(reason), outcome);
            fail("wrong refusal", name);
        }
        free(token);
        return;
    }
    if (status != OXI_AUTH_VERIFY_STATUS_OK || reason != 0 || written != expected_length ||
        memcmp(out, expected, expected_length) != 0) {
        fprintf(stderr, "status %d, reason %s\n", (int)status, oxi_auth_verify_v1_reason_name(reason));
        fail("wrong answer", name);
    }

    /* A size query, then a buffer that is one byte too short and stays untouched. */
    status = oxi_auth_verify_v1_verify(handle, token, length, NULL, 0, &written);
    if (status != OXI_AUTH_VERIFY_STATUS_BUFFER_TOO_SMALL || written != expected_length) {
        fail("wrong size", name);
    }
    memset(out, 0xCC, sizeof(out));
    status = oxi_auth_verify_v1_verify(handle, token, length, out, expected_length - 1, &written);
    if (status != OXI_AUTH_VERIFY_STATUS_BUFFER_TOO_SMALL || written != expected_length) {
        fail("wrong size for a short buffer", name);
    }
    for (size_t i = 0; i < expected_length; ++i) {
        if (out[i] != 0xCC) {
            fail("a short buffer was changed", name);
        }
    }
    free(token);
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: %s <live directory> <shared library>\n", argv[0]);
        return 2;
    }
    if (oxi_auth_verify_v1_abi_version() != OXI_AUTH_VERIFY_V1_ABI_VERSION) {
        fail("wrong ABI version", argv[2]);
    }
    if (nddev_auth_v1_abi_version() != NDDEV_AUTH_V1_ABI_VERSION ||
        strcmp(nddev_auth_v1_reason_name(NDDEV_AUTH_REASON_CNF_INVALID), "cnf_invalid") != 0) {
        fail("deprecated nddev_auth.h compatibility mismatch", argv[2]);
    }
    test_dynamic_load(argv[2]);

    char *policy_text = read_live_file(argv[1], "policies.tsv");
    char *token_text = read_live_file(argv[1], "tokens.tsv");
    size_t policy_lines = open_policies(policy_text);

    char *person = find_line(token_text, "person");
    size_t tokens = 0;
    for (char *rest = token_text; *rest != '\0'; ++tokens) {
        check_token(cut(&rest, '\n'));
    }
    if (tokens < 300) {
        fail("the set is not complete", argv[1]);
    }

    /* Several threads verify while the handle is closed. */
    {
        (void)next_field(&person);
        uint64_t handle = find_policy(next_field(&person));
        (void)next_field(&person);
        size_t tlen = 0;
        uint8_t *tok = unhex(next_field(&person), &tlen);
        worker_ctx_t ctxs[6];
#ifdef _WIN32
        HANDLE threads[6];
        for (int i = 0; i < 6; ++i) {
            ctxs[i] = (worker_ctx_t){ handle, tok, tlen, 0 };
            threads[i] = CreateThread(NULL, 0, concurrent_worker, &ctxs[i], 0, NULL);
            assert(threads[i] != NULL);
        }
        Sleep(2);
        assert(oxi_auth_verify_v1_close(handle) == OXI_AUTH_VERIFY_STATUS_OK);
        WaitForMultipleObjects(6, threads, TRUE, INFINITE);
        for (int i = 0; i < 6; ++i) {
            CloseHandle(threads[i]);
        }
#else
        pthread_t threads[6];
        for (int i = 0; i < 6; ++i) {
            ctxs[i] = (worker_ctx_t){ handle, tok, tlen, 0 };
            assert(pthread_create(&threads[i], NULL, concurrent_worker, &ctxs[i]) == 0);
        }
        struct timespec ts = { .tv_sec = 0, .tv_nsec = 2000000L };
        nanosleep(&ts, NULL);
        assert(oxi_auth_verify_v1_close(handle) == OXI_AUTH_VERIFY_STATUS_OK);
        for (int i = 0; i < 6; ++i) {
            assert(pthread_join(threads[i], NULL) == 0);
        }
#endif
        for (size_t i = 0; i < policy_count; ++i) {
            int32_t expected = policies[i].handle == handle ? OXI_AUTH_VERIFY_STATUS_INVALID_HANDLE
                                                           : OXI_AUTH_VERIFY_STATUS_OK;
            if (oxi_auth_verify_v1_close(policies[i].handle) != expected) {
                fail("wrong status of close", policies[i].name);
            }
        }
        free(tok);
    }

    free(policy_text);
    free(token_text);
    printf("C23 binding test passed: %zu policies, %zu tokens, dynamic loading, threads\n",
           policy_lines, tokens);
    return 0;
}
