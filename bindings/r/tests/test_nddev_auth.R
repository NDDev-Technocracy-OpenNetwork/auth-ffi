# SPDX-License-Identifier: Apache-2.0
# Usage: Rscript bindings/r/tests/test_nddev_auth.R <jwks_primary.json> <live_vectors.json>

args <- commandArgs(trailingOnly = TRUE)
if (length(args) < 2L) {
  stop("usage: test_nddev_auth.R <jwks_primary.json> <live_vectors.json>")
}

library(nddevauth)

stopifnot(nddev_auth_abi_version() == 65536L)

jwks_txt <- paste(readLines(args[[1L]], warn = FALSE), collapse = "\n")
vectors_txt <- paste(readLines(args[[2L]], warn = FALSE), collapse = "\n")

extract_token <- function(json_text, name) {
  pattern <- sprintf('"name":\\s*"%s"[\\s\\S]*?"token":\\s*"([^"]+)"', name)
  m <- regexec(pattern, json_text, perl = TRUE)
  parts <- regmatches(json_text, m)[[1L]]
  if (length(parts) < 2L) stop(paste("vector not found:", name))
  parts[[2L]]
}

policy_json <- sprintf(
  '{"issuer":"https://issuer.example.test","audience":"https://api.example.test","clock_skew_secs":30,"max_token_lifetime_secs":3600,"static_jwks":%s}',
  jwks_txt
)

h <- nddev_auth_open(policy_json)
stopifnot(nddev_auth_refresh(h) == 0L)

# Positive vector including UTF-8 subject
tok_full <- extract_token(vectors_txt, "valid_primary_full_claims")
res_ok <- nddev_auth_verify(h, tok_full)
stopifnot(res_ok$status == 0L)
claims_txt <- rawToChar(res_ok$claims)
Encoding(claims_txt) <- "UTF-8"
stopifnot(grepl('"schema_version":1', claims_txt, fixed = TRUE))
stopifnot(grepl('"tenant":"tenant-alpha"', claims_txt, fixed = TRUE))
stopifnot(grepl('"sub":"user-\u00fc\u00f1\u00ee\u00e7\u00f8d\u00e9"', claims_txt, fixed = TRUE))

# Negative vectors
for (neg in c(
  "invalid_expired",
  "invalid_future_nbf",
  "invalid_wrong_issuer",
  "invalid_wrong_typ_jwt",
  "invalid_duplicate_header_json_key",
  "invalid_jwk_header_injection",
  "invalid_unknown_kid",
  "invalid_id_token_substitution_nonce"
)) {
  tok_bad <- extract_token(vectors_txt, neg)
  res_bad <- nddev_auth_verify(h, tok_bad)
  stopifnot(res_bad$status == 4L)
  stopifnot(is.null(res_bad$claims))
}

# Explicit drain and repeated close check
stopifnot(nddev_auth_close(h) == 0L)
stopifnot(nddev_auth_close(h) == 2L)

cat("R binding test passed (registered symbols + EXTPTRSXP uint64 + positive/negative vectors + explicit close)\n")
