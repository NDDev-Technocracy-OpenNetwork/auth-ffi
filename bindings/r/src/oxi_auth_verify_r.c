/* SPDX-License-Identifier: Apache-2.0 */
#define R_NO_REMAP
#include <R.h>
#include <Rinternals.h>
#include <R_ext/Rdynload.h>

#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "oxi_auth_verify.h"

typedef struct {
    uint64_t handle;
} oxi_auth_verify_r_box_t;

static SEXP oxi_auth_verify_tag(void) {
    return Rf_install("oxi_auth_verify_v1_handle");
}

static void oxi_auth_verify_r_close_box(SEXP ext) {
    if (TYPEOF(ext) != EXTPTRSXP) {
        return;
    }
    oxi_auth_verify_r_box_t *box = (oxi_auth_verify_r_box_t *)R_ExternalPtrAddr(ext);
    if (box != NULL) {
        if (box->handle != 0) {
            uint64_t h = box->handle;
            box->handle = 0;
            (void)oxi_auth_verify_v1_close(h);
        }
        free(box);
        R_ClearExternalPtr(ext);
    }
}

static oxi_auth_verify_r_box_t *extract_box(SEXP ext) {
    if (TYPEOF(ext) != EXTPTRSXP || R_ExternalPtrTag(ext) != oxi_auth_verify_tag()) {
        Rf_error("expected a valid oxi_auth_verify_v1_handle external pointer");
    }
    return (oxi_auth_verify_r_box_t *)R_ExternalPtrAddr(ext);
}

/* Returns 0 for an empty vector. For a token that is fine: the library refuses it. */
static int checked_raw_len(SEXP raw_vec, const uint8_t **out_ptr, size_t *out_len) {
    if (TYPEOF(raw_vec) != RAWSXP) {
        return 0;
    }
    R_xlen_t rlen = XLENGTH(raw_vec);
    if (rlen <= 0 || (uint64_t)rlen > (uint64_t)SIZE_MAX) {
        return 0;
    }
    *out_ptr = (const uint8_t *)RAW(raw_vec);
    *out_len = (size_t)rlen;
    return 1;
}

static SEXP r_oxi_auth_verify_abi_version(void) {
    uint32_t ver = oxi_auth_verify_v1_abi_version();
    return Rf_ScalarInteger((int)ver);
}

static SEXP r_oxi_auth_verify_open(SEXP policy_raw) {
    const uint8_t *policy_ptr = NULL;
    size_t policy_len = 0;
    if (!checked_raw_len(policy_raw, &policy_ptr, &policy_len)) {
        Rf_error("policy must be a non-empty raw vector");
    }

    uint64_t handle = 0;
    int32_t status = oxi_auth_verify_v1_open(policy_ptr, policy_len, &handle);
    if (status != OXI_AUTH_VERIFY_STATUS_OK || handle == 0) {
        Rf_error("oxi_auth_verify_v1_open failed with status %d", (int)status);
    }

    oxi_auth_verify_r_box_t *box =
        (oxi_auth_verify_r_box_t *)malloc(sizeof(oxi_auth_verify_r_box_t));
    if (box == NULL) {
        (void)oxi_auth_verify_v1_close(handle);
        Rf_error("out of memory allocating verifier handle wrapper");
    }
    box->handle = handle;

    SEXP ext = PROTECT(R_MakeExternalPtr(box, oxi_auth_verify_tag(), R_NilValue));
    R_RegisterCFinalizerEx(ext, oxi_auth_verify_r_close_box, TRUE);
    UNPROTECT(1);
    return ext;
}

static SEXP r_oxi_auth_verify_refresh(SEXP ext) {
    oxi_auth_verify_r_box_t *box = extract_box(ext);
    if (box == NULL || box->handle == 0) {
        return Rf_ScalarInteger(OXI_AUTH_VERIFY_STATUS_INVALID_HANDLE);
    }
    int32_t status = oxi_auth_verify_v1_refresh(box->handle);
    return Rf_ScalarInteger((int)status);
}

static SEXP r_oxi_auth_verify_verify(SEXP ext, SEXP jwt_raw) {
    oxi_auth_verify_r_box_t *box = extract_box(ext);
    const uint8_t *jwt_ptr = NULL;
    size_t jwt_len = 0;
    if (TYPEOF(jwt_raw) != RAWSXP) {
        Rf_error("jwt must be a raw vector");
    }
    (void)checked_raw_len(jwt_raw, &jwt_ptr, &jwt_len);

    int32_t status = OXI_AUTH_VERIFY_STATUS_INVALID_HANDLE;
    uint8_t stack_buf[OXI_AUTH_VERIFY_V1_MAX_OUTPUT_BYTES];
    size_t written = 0;
    int32_t reason = 0;

    if (box != NULL && box->handle != 0) {
        status = oxi_auth_verify_v1_verify_with_reason(
            box->handle,
            jwt_ptr,
            jwt_len,
            stack_buf,
            sizeof(stack_buf),
            &written,
            &reason);
    }

    SEXP result = PROTECT(Rf_allocVector(VECSXP, 3));
    SEXP names = PROTECT(Rf_allocVector(STRSXP, 3));
    SET_STRING_ELT(names, 0, Rf_mkChar("status"));
    SET_STRING_ELT(names, 1, Rf_mkChar("claims"));
    SET_STRING_ELT(names, 2, Rf_mkChar("reason"));
    Rf_setAttrib(result, R_NamesSymbol, names);

    SET_VECTOR_ELT(result, 0, Rf_ScalarInteger((int)status));
    if (status == OXI_AUTH_VERIFY_STATUS_OK && written <= sizeof(stack_buf)) {
        SEXP out_raw = PROTECT(Rf_allocVector(RAWSXP, (R_xlen_t)written));
        if (written > 0) {
            memcpy(RAW(out_raw), stack_buf, written);
        }
        SET_VECTOR_ELT(result, 1, out_raw);
        UNPROTECT(1);
    } else {
        SET_VECTOR_ELT(result, 1, R_NilValue);
    }
    if (reason != 0) {
        SET_VECTOR_ELT(result, 2, Rf_mkString(oxi_auth_verify_v1_reason_name(reason)));
    }

    UNPROTECT(2);
    return result;
}

static SEXP r_oxi_auth_verify_close(SEXP ext) {
    oxi_auth_verify_r_box_t *box = extract_box(ext);
    if (box == NULL || box->handle == 0) {
        return Rf_ScalarInteger(OXI_AUTH_VERIFY_STATUS_INVALID_HANDLE);
    }
    uint64_t h = box->handle;
    box->handle = 0;
    int32_t status = oxi_auth_verify_v1_close(h);
    free(box);
    R_ClearExternalPtr(ext);
    return Rf_ScalarInteger((int)status);
}

static const R_CallMethodDef CallEntries[] = {
    {"r_oxi_auth_verify_abi_version", (DL_FUNC)&r_oxi_auth_verify_abi_version, 0},
    {"r_oxi_auth_verify_open",        (DL_FUNC)&r_oxi_auth_verify_open,        1},
    {"r_oxi_auth_verify_refresh",     (DL_FUNC)&r_oxi_auth_verify_refresh,     1},
    {"r_oxi_auth_verify_verify",      (DL_FUNC)&r_oxi_auth_verify_verify,      2},
    {"r_oxi_auth_verify_close",       (DL_FUNC)&r_oxi_auth_verify_close,       1},
    {NULL, NULL, 0}
};

void R_init_oxiauthverify(DllInfo *dll) {
    R_registerRoutines(dll, NULL, CallEntries, NULL, NULL);
    R_useDynamicSymbols(dll, FALSE);
    R_forceSymbols(dll, TRUE);
}
