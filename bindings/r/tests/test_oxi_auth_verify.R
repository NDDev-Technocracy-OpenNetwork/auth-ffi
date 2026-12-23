# SPDX-License-Identifier: Apache-2.0
# Usage: Rscript bindings/r/tests/test_oxi_auth_verify.R <live directory>

args <- commandArgs(trailingOnly = TRUE)
if (length(args) != 1L) {
  stop("usage: test_oxi_auth_verify.R <live directory>")
}

library(oxiauthverify)

stopifnot(oxi_auth_verify_abi_version() == 65538L)
stopifnot(nddev_auth_abi_version() == 65538L)

# Lines with tabs, written by `auth-vectors --live`. Empty fields are kept.
read_lines <- function(name) {
  lines <- readLines(file.path(args[[1L]], name), warn = FALSE, encoding = "UTF-8")
  strsplit(paste0(lines, "\t."), "\t", fixed = TRUE)
}

unhex <- function(text) {
  if (nchar(text) == 0L) return(raw(0L))
  first <- seq(1L, nchar(text), by = 2L)
  as.raw(strtoi(substring(text, first, first + 1L), 16L))
}

handles <- list()
for (line in read_lines("policies.tsv")) {
  handle <- tryCatch(oxi_auth_verify_open(line[[3L]]), error = function(e) conditionMessage(e))
  if (line[[2L]] == "opens") {
    if (is.character(handle)) stop(line[[1L]], ": ", handle)
    handles[[line[[1L]]]] <- handle
  } else if (!identical(handle, "oxi_auth_verify_v1_open failed with status 1")) {
    stop("bad policy was opened: ", line[[1L]])
  }
}

tokens <- read_lines("tokens.tsv")
stopifnot(length(tokens) > 300L)
for (line in tokens) {
  answer <- oxi_auth_verify_verify(handles[[line[[2L]]]], unhex(line[[4L]]))
  expected <- if (line[[3L]] == "accepted") {
    list(status = 0L, claims = charToRaw(line[[5L]]), reason = NULL)
  } else {
    list(status = 4L, claims = NULL, reason = line[[3L]])
  }
  if (!identical(answer, expected)) {
    stop(line[[1L]], ": status ", answer$status, ", reason ", answer$reason)
  }
}

for (handle in handles) {
  stopifnot(oxi_auth_verify_refresh(handle) == 0L)
  stopifnot(oxi_auth_verify_close(handle) == 0L)
  stopifnot(oxi_auth_verify_close(handle) == 2L)
}

cat("R binding test passed:", length(tokens), "tokens\n")
