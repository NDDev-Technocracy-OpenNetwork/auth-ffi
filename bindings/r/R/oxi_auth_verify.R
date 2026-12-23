# SPDX-License-Identifier: Apache-2.0

#' Return the underlying C ABI version (65538 for 1.2).
#' @export
oxi_auth_verify_abi_version <- function() {
  .Call(C_r_oxi_auth_verify_abi_version)
}

#' Open a verifier handle from UTF-8 policy JSON bytes (raw or character(1)).
#' @export
oxi_auth_verify_open <- function(policy) {
  raw_policy <- if (is.raw(policy)) policy else charToRaw(enc2utf8(as.character(policy)[1L]))
  .Call(C_r_oxi_auth_verify_open, raw_policy)
}

#' Enqueue a non-blocking coalesced JWKS refresh.
#' @export
oxi_auth_verify_refresh <- function(handle) {
  .Call(C_r_oxi_auth_verify_refresh, handle)
}

#' Check an access token with the keys that are already loaded.
#'
#' Returns list(status = integer(1), claims = raw() or NULL, reason = character(1) or NULL).
#' `claims` is the answer as JSON: who is calling, not what the caller may do.
#' `reason` says why the token was refused. It is for your log. Never show it to the sender.
#' @export
oxi_auth_verify_verify <- function(handle, jwt) {
  raw_jwt <- if (is.raw(jwt)) jwt else charToRaw(enc2utf8(as.character(jwt)[1L]))
  .Call(C_r_oxi_auth_verify_verify, handle, raw_jwt)
}

#' Explicitly close and drain a verifier handle before dyn.unload().
#' @export
oxi_auth_verify_close <- function(handle) {
  .Call(C_r_oxi_auth_verify_close, handle)
}

# Deprecated 0.3.0 aliases (planned removal in 1.0.0).

#' @export
nddev_auth_abi_version <- oxi_auth_verify_abi_version

#' @export
nddev_auth_open <- oxi_auth_verify_open

#' @export
nddev_auth_refresh <- oxi_auth_verify_refresh

#' @export
nddev_auth_verify <- oxi_auth_verify_verify

#' @export
nddev_auth_close <- oxi_auth_verify_close
