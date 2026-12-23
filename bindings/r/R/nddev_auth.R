# SPDX-License-Identifier: Apache-2.0

#' Return the underlying C ABI version (65538 for 1.2).
#' @export
nddev_auth_abi_version <- function() {
  .Call(C_r_nddev_auth_abi_version)
}

#' Open a verifier handle from UTF-8 policy JSON bytes (raw or character(1)).
#' @export
nddev_auth_open <- function(policy) {
  raw_policy <- if (is.raw(policy)) policy else charToRaw(enc2utf8(as.character(policy)[1L]))
  .Call(C_r_nddev_auth_open, raw_policy)
}

#' Enqueue a non-blocking coalesced JWKS refresh.
#' @export
nddev_auth_refresh <- function(handle) {
  .Call(C_r_nddev_auth_refresh, handle)
}

#' Check an access token with the keys that are already loaded.
#'
#' Returns list(status = integer(1), claims = raw() or NULL, reason = character(1) or NULL).
#' `claims` is the answer as JSON: who is calling, not what the caller may do.
#' `reason` says why the token was refused. It is for your log. Never show it to the sender.
#' @export
nddev_auth_verify <- function(handle, jwt) {
  raw_jwt <- if (is.raw(jwt)) jwt else charToRaw(enc2utf8(as.character(jwt)[1L]))
  .Call(C_r_nddev_auth_verify, handle, raw_jwt)
}

#' Explicitly close and drain a verifier handle before dyn.unload().
#' @export
nddev_auth_close <- function(handle) {
  .Call(C_r_nddev_auth_close, handle)
}
