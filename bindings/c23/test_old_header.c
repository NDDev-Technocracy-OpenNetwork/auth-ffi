/* What a program sees that was written for release 0.1: it is compiled with the header of
 * that release and runs with the current library. Usage: test_old_header <live directory> */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "compat/nddev_auth_0_1.h"
#include "test_files.h"

#define CHECK(condition)                                                        \
    do {                                                                        \
        if (!(condition)) {                                                     \
            fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition);     \
            exit(1);                                                            \
        }                                                                       \
    } while (0)

int main(int argc, char **argv) {
    CHECK(argc == 2);

    /* 1. A program that compares the whole version learns that the library is different. One
     *    that compares the major version may go on. */
    uint32_t version = nddev_auth_v1_abi_version();
    CHECK(version != NDDEV_AUTH_V1_ABI_VERSION);
    CHECK(version >> 16 == NDDEV_AUTH_V1_ABI_VERSION >> 16);

    char *policies = read_live_file(argv[1], "policies.tsv");
    char *tokens = read_live_file(argv[1], "tokens.tsv");
    char *policy = find_line(policies, "default");
    (void)next_field(&policy);
    (void)next_field(&policy);

    /* 2. Its policy is refused. It does not list the kinds of principals. */
    char *old_policy = find_line(policies, "old_policy");
    (void)next_field(&old_policy);
    (void)next_field(&old_policy);
    uint64_t handle = 99;
    int32_t status = nddev_auth_v1_open((const uint8_t *)old_policy, strlen(old_policy), &handle);
    CHECK(status == NDDEV_AUTH_STATUS_INVALID_ARGUMENT && handle == 0);

    /* 3. A policy that requires an organization in the old way is refused too, even if the
     *    rest of it is new. The check is never dropped silently. */
    char *old_tenant = find_line(policies, "old_required_tenant");
    (void)next_field(&old_tenant);
    (void)next_field(&old_tenant);
    status = nddev_auth_v1_open((const uint8_t *)old_tenant, strlen(old_tenant), &handle);
    CHECK(status == NDDEV_AUTH_STATUS_INVALID_ARGUMENT && handle == 0);

    /* 4. With a new policy the old header keeps working. The answer has a new version. */
    CHECK(nddev_auth_v1_open((const uint8_t *)policy, strlen(policy), &handle) == NDDEV_AUTH_STATUS_OK);
    char *line = find_line(tokens, "person");
    for (int skipped = 0; skipped < 3; ++skipped) {
        (void)next_field(&line);
    }
    size_t length = 0;
    uint8_t *token = unhex(next_field(&line), &length);
    static uint8_t out[NDDEV_AUTH_V1_MAX_OUTPUT_BYTES + 1];
    size_t written = 0;
    status = nddev_auth_v1_verify(handle, token, length, out, sizeof(out) - 1, &written);
    CHECK(status == NDDEV_AUTH_STATUS_OK && written > 0);
    CHECK(strncmp((const char *)out, "{\"schema_version\":3,", 20) == 0);
    CHECK(nddev_auth_v1_refresh(handle) == NDDEV_AUTH_STATUS_OK);
    CHECK(nddev_auth_v1_close(handle) == NDDEV_AUTH_STATUS_OK);

    free(token);
    free(tokens);
    free(policies);
    printf("Old header test passed: version %#x instead of %#x, old policies refused, answer version 3\n",
           (unsigned)version, (unsigned)NDDEV_AUTH_V1_ABI_VERSION);
    return 0;
}
