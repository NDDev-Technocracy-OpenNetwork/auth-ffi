# SPDX-License-Identifier: Apache-2.0 OR MIT

#' Return the underlying C ABI version (0x00010000).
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

#' Verify a compact Ed25519 at+jwt token locally.
#' Returns list(status = integer(1), claims = raw() or NULL).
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
