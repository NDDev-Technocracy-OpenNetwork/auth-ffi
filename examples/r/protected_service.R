#!/usr/bin/env Rscript
# SPDX-License-Identifier: Apache-2.0
#
# Compact base-R HTTP/1.1 service protected by oxiauthverify (zero CRAN packages).
#
# Environment variables:
#   PORT           TCP port on 127.0.0.1:$PORT (default: 8080)
#   AUTH_ISSUER    Expected token issuer (iss)
#   AUTH_AUDIENCE  Expected token audience (aud)
#   AUTH_JWKS_URL  HTTPS TLS 1.3 JWKS URL
#   AUTH_CA_CERT   Optional path to trusted root CA PEM file
#   AUTH_ME_URL    Optional GET URL for live session revocation checks

suppressPackageStartupMessages(library(oxiauthverify))

OXI_STATUS_OK <- 0L
OXI_STATUS_KEYSET_UNAVAILABLE <- 3L
OXI_STATUS_INVALID_TOKEN <- 4L

log_err <- function(...) {
  cat(sprintf("%s\n", paste0(..., collapse = "")), file = stderr())
  flush(stderr())
}

require_env <- function(name) {
  val <- Sys.getenv(name, unset = "")
  if (!nzchar(val)) {
    stop(sprintf("required environment variable %s is not set", name), call. = FALSE)
  }
  val
}

parse_port <- function(raw_port) {
  if (!nzchar(raw_port)) return(8080L)
  if (!grepl("^[0-9]+$", raw_port)) {
    stop(sprintf("PORT must be an integer between 1 and 65535, got: %s", raw_port), call. = FALSE)
  }
  port <- suppressWarnings(as.integer(raw_port))
  if (is.na(port) || port < 1L || port > 65535L) {
    stop(sprintf("PORT must be an integer between 1 and 65535, got: %s", raw_port), call. = FALSE)
  }
  port
}

read_utf8_file <- function(path) {
  if (!file.exists(path)) {
    stop(sprintf("AUTH_CA_CERT file not found: %s", path), call. = FALSE)
  }
  sz <- file.info(path)$size
  if (is.na(sz) || sz <= 0) {
    stop(sprintf("AUTH_CA_CERT file is empty: %s", path), call. = FALSE)
  }
  raw_bytes <- readBin(path, what = "raw", n = as.integer(sz))
  if (any(raw_bytes == as.raw(0L))) {
    stop(sprintf("AUTH_CA_CERT contains NUL bytes: %s", path), call. = FALSE)
  }
  txt <- rawToChar(raw_bytes)
  Encoding(txt) <- "UTF-8"
  txt
}

json_quote <- function(x) {
  s <- enc2utf8(as.character(x)[[1L]])
  s <- gsub("\\", "\\\\", s, fixed = TRUE)
  s <- gsub("\"", "\\\"", s, fixed = TRUE)
  s <- gsub("\b", "\\b", s, fixed = TRUE)
  s <- gsub("\f", "\\f", s, fixed = TRUE)
  s <- gsub("\n", "\\n", s, fixed = TRUE)
  s <- gsub("\r", "\\r", s, fixed = TRUE)
  s <- gsub("\t", "\\t", s, fixed = TRUE)
  for (code in c(1L:7L, 11L, 14L:31L)) {
    ch <- intToUtf8(code)
    if (grepl(ch, s, fixed = TRUE)) {
      s <- gsub(ch, sprintf("\\u%04x", code), s, fixed = TRUE)
    }
  }
  paste0("\"", s, "\"")
}

json_string_or_null <- function(x) {
  if (is.null(x) || length(x) == 0L || is.na(x[[1L]])) {
    "null"
  } else {
    json_quote(x[[1L]])
  }
}

# Minimal RFC 8259 JSON parser in pure base R.
parse_json <- function(text) {
  text <- enc2utf8(text)
  chars <- strsplit(text, "", fixed = TRUE)[[1L]]
  n <- length(chars)
  st <- new.env(parent = emptyenv())
  st$pos <- 1L

  skip_ws <- function() {
    while (st$pos <= n && chars[[st$pos]] %in% c(" ", "\t", "\r", "\n")) {
      st$pos <- st$pos + 1L
    }
  }

  expect_char <- function(expected) {
    if (st$pos > n || chars[[st$pos]] != expected) {
      stop(sprintf("JSON syntax error: expected '%s' at position %d", expected, st$pos), call. = FALSE)
    }
    st$pos <- st$pos + 1L
  }

  parse_hex4 <- function() {
    if (st$pos + 3L > n) {
      stop("JSON syntax error: truncated \\u escape", call. = FALSE)
    }
    hex <- paste0(chars[st$pos:(st$pos + 3L)], collapse = "")
    if (!grepl("^[0-9A-Fa-f]{4}$", hex)) {
      stop("JSON syntax error: invalid \\u escape", call. = FALSE)
    }
    st$pos <- st$pos + 4L
    strtoi(hex, 16L)
  }

  parse_string <- function() {
    expect_char("\"")
    parts <- character(0L)
    start <- st$pos
    while (st$pos <= n) {
      ch <- chars[[st$pos]]
      if (ch == "\"") {
        if (st$pos > start) {
          parts <- c(parts, paste0(chars[start:(st$pos - 1L)], collapse = ""))
        }
        st$pos <- st$pos + 1L
        return(paste0(parts, collapse = ""))
      }
      if (ch == "\\") {
        if (st$pos > start) {
          parts <- c(parts, paste0(chars[start:(st$pos - 1L)], collapse = ""))
        }
        st$pos <- st$pos + 1L
        if (st$pos > n) stop("JSON syntax error: unterminated escape", call. = FALSE)
        esc <- chars[[st$pos]]
        st$pos <- st$pos + 1L
        decoded <- switch(
          esc,
          "\"" = "\"",
          "\\" = "\\",
          "/" = "/",
          "b" = "\b",
          "f" = "\f",
          "n" = "\n",
          "r" = "\r",
          "t" = "\t",
          "u" = {
            cp <- parse_hex4()
            if (cp >= 0xD800L && cp <= 0xDBFFL) {
              if (st$pos + 1L > n || chars[[st$pos]] != "\\" || chars[[st$pos + 1L]] != "u") {
                stop("JSON syntax error: unpaired high surrogate", call. = FALSE)
              }
              st$pos <- st$pos + 2L
              low <- parse_hex4()
              if (low < 0xDC00L || low > 0xDFFFL) {
                stop("JSON syntax error: invalid low surrogate", call. = FALSE)
              }
              cp <- 0x10000L + (cp - 0xD800L) * 1024L + (low - 0xDC00L)
            }
            intToUtf8(cp)
          },
          stop(sprintf("JSON syntax error: invalid escape \\%s", esc), call. = FALSE)
        )
        parts <- c(parts, decoded)
        start <- st$pos
      } else {
        st$pos <- st$pos + 1L
      }
    }
    stop("JSON syntax error: unterminated string", call. = FALSE)
  }

  parse_number <- function() {
    start <- st$pos
    if (st$pos <= n && chars[[st$pos]] == "-") st$pos <- st$pos + 1L
    while (st$pos <= n && grepl("^[0-9.eE+-]$", chars[[st$pos]])) {
      st$pos <- st$pos + 1L
    }
    num_str <- paste0(chars[start:(st$pos - 1L)], collapse = "")
    val <- suppressWarnings(as.numeric(num_str))
    if (is.na(val)) stop("JSON syntax error: invalid number", call. = FALSE)
    val
  }

  parse_array <- function() {
    expect_char("[")
    skip_ws()
    out <- list()
    if (st$pos <= n && chars[[st$pos]] == "]") {
      st$pos <- st$pos + 1L
      return(out)
    }
    idx <- 1L
    repeat {
      val <- parse_value()
      out[idx] <- list(val)
      idx <- idx + 1L
      skip_ws()
      if (st$pos <= n && chars[[st$pos]] == ",") {
        st$pos <- st$pos + 1L
        skip_ws()
      } else {
        expect_char("]")
        return(out)
      }
    }
  }

  parse_object <- function() {
    expect_char("{")
    skip_ws()
    out <- list()
    if (st$pos <= n && chars[[st$pos]] == "}") {
      st$pos <- st$pos + 1L
      return(out)
    }
    repeat {
      skip_ws()
      key <- parse_string()
      skip_ws()
      expect_char(":")
      val <- parse_value()
      out[key] <- list(val)
      skip_ws()
      if (st$pos <= n && chars[[st$pos]] == ",") {
        st$pos <- st$pos + 1L
        skip_ws()
      } else {
        expect_char("}")
        return(out)
      }
    }
  }

  parse_literal <- function(lit, value) {
    len <- nchar(lit)
    if (st$pos + len - 1L > n || paste0(chars[st$pos:(st$pos + len - 1L)], collapse = "") != lit) {
      stop(sprintf("JSON syntax error: expected %s", lit), call. = FALSE)
    }
    st$pos <- st$pos + len
    value
  }

  parse_value <- function() {
    skip_ws()
    if (st$pos > n) stop("JSON syntax error: unexpected end of input", call. = FALSE)
    ch <- chars[[st$pos]]
    if (ch == "{") return(parse_object())
    if (ch == "[") return(parse_array())
    if (ch == "\"") return(parse_string())
    if (ch == "t") return(parse_literal("true", TRUE))
    if (ch == "f") return(parse_literal("false", FALSE))
    if (ch == "n") return(parse_literal("null", NULL))
    if (ch == "-" || grepl("^[0-9]$", ch)) return(parse_number())
    stop(sprintf("JSON syntax error: unexpected '%s' at position %d", ch, st$pos), call. = FALSE)
  }

  val <- parse_value()
  skip_ws()
  if (st$pos <= n) stop("JSON syntax error: trailing characters", call. = FALSE)
  val
}

open_https_verifier <- function(issuer, audience, jwks_url, ca_cert_path = "") {
  fields <- c(
    sprintf("\"issuer\":%s", json_quote(issuer)),
    sprintf("\"audience\":%s", json_quote(audience)),
    "\"allowed_principal_kinds\":[\"interactive\",\"service\"]",
    sprintf("\"jwks_uri\":%s", json_quote(jwks_url))
  )
  if (nzchar(ca_cert_path)) {
    ca_pem <- read_utf8_file(ca_cert_path)
    fields <- c(fields, sprintf("\"tls_ca_pem\":%s", json_quote(ca_pem)))
  }
  policy_json <- paste0("{", paste0(fields, collapse = ","), "}")
  oxi_auth_verify_open(policy_json)
}

new_refresh_limiter <- function(capacity = 5.0, refill_interval_sec = 5.0) {
  env <- new.env(parent = emptyenv())
  env$capacity <- capacity
  env$tokens <- capacity
  env$refill_interval_sec <- refill_interval_sec
  env$last_refill <- proc.time()[["elapsed"]]
  env
}

consume_refresh_token <- function(limiter) {
  now <- proc.time()[["elapsed"]]
  elapsed <- max(0.0, now - limiter$last_refill)
  if (elapsed > 0.0) {
    limiter$tokens <- min(limiter$capacity, limiter$tokens + elapsed / limiter$refill_interval_sec)
    limiter$last_refill <- now
  }
  if (limiter$tokens >= 1.0) {
    limiter$tokens <- limiter$tokens - 1.0
    TRUE
  } else {
    FALSE
  }
}

verify_token_with_refresh <- function(verifier, token, limiter) {
  res <- oxi_auth_verify_verify(verifier, token)

  # Cold start: wait briefly for the initial background JWKS download.
  if (identical(res$status, OXI_STATUS_KEYSET_UNAVAILABLE)) {
    for (delay in c(0.02, 0.03, 0.05, 0.1, 0.15, 0.25, 0.4, 0.5, 0.5, 0.5)) {
      Sys.sleep(delay)
      res <- oxi_auth_verify_verify(verifier, token)
      if (!identical(res$status, OXI_STATUS_KEYSET_UNAVAILABLE)) break
    }
  }

  # Hot key rotation: when an unknown kid appears, trigger a rate-limited background
  # JWKS refresh and retry briefly so rotated keys succeed without a service restart.
  if (identical(res$status, OXI_STATUS_INVALID_TOKEN) && identical(res$reason, "key_unknown")) {
    if (consume_refresh_token(limiter)) {
      oxi_auth_verify_refresh(verifier)
      for (delay in c(0.02, 0.03, 0.05, 0.1, 0.15, 0.2, 0.2, 0.25)) {
        Sys.sleep(delay)
        res <- oxi_auth_verify_verify(verifier, token)
        if (!identical(res$status, OXI_STATUS_INVALID_TOKEN) ||
            !identical(res$reason, "key_unknown")) {
          break
        }
      }
    }
  }

  res
}

check_session_active <- function(me_url, token, ca_cert_path = "") {
  # Token already passed local JWT validation (base64url + dots), check defensively anyway.
  if (!grepl("^[A-Za-z0-9._-]+$", token)) {
    return("revoked")
  }
  args <- c(
    "-sS",
    "--output", "/dev/null",
    "--write-out", "%{http_code}",
    "--connect-timeout", "3",
    "--max-time", "5",
    "--max-redirs", "0",
    "--noproxy", "127.0.0.1,localhost",
    "--config", "-"
  )
  if (grepl("^https://", me_url)) {
    args <- c(args, "--tlsv1.3")
    if (nzchar(ca_cert_path)) {
      args <- c(args, "--cacert", ca_cert_path)
    }
  }
  args <- c(args, "--", me_url)

  # Pass the Bearer token via stdin config so it never appears in process argv.
  cfg_line <- sprintf("header = \"Authorization: Bearer %s\"", token)
  out <- suppressWarnings(
    system2("curl", args = args, input = cfg_line, stdout = TRUE, stderr = TRUE)
  )
  exit_code <- attr(out, "status")
  if (!is.null(exit_code) && exit_code != 0L) {
    log_err("revocation check transport error: ", paste0(out, collapse = " "))
    return("unavailable")
  }
  code_str <- trimws(paste0(out, collapse = ""))
  code <- suppressWarnings(as.integer(code_str))
  if (identical(code, 200L)) return("active")
  if (code %in% c(401L, 403L)) return("revoked")
  log_err("revocation check unexpected HTTP status: ", code_str)
  "unavailable"
}

find_raw_pattern <- function(buf, pat) {
  n <- length(buf)
  m <- length(pat)
  if (n < m) return(0L)
  hits <- which(buf[seq_len(n - m + 1L)] == pat[[1L]])
  for (h in hits) {
    if (all(buf[h:(h + m - 1L)] == pat)) return(h)
  }
  0L
}

read_http_request <- function(con, max_bytes = 65536L, timeout_sec = 5.0) {
  buf <- raw(0L)
  deadline <- proc.time()[["elapsed"]] + timeout_sec
  sep_crlf <- charToRaw("\r\n\r\n")
  sep_lf <- charToRaw("\n\n")

  repeat {
    remaining <- deadline - proc.time()[["elapsed"]]
    if (remaining <= 0.0) break
    ready <- tryCatch(socketSelect(list(con), write = FALSE, timeout = remaining), error = function(e) FALSE)
    if (!isTRUE(ready)) break
    chunk <- tryCatch(readBin(con, what = "raw", n = 8192L), error = function(e) raw(0L))
    if (length(chunk) == 0L) break
    buf <- c(buf, chunk)
    if (length(buf) > max_bytes) {
      return(list(error = "request_too_large"))
    }
    if (find_raw_pattern(buf, sep_crlf) > 0L || find_raw_pattern(buf, sep_lf) > 0L) {
      break
    }
  }

  if (length(buf) == 0L) return(NULL)

  idx <- find_raw_pattern(buf, sep_crlf)
  if (idx > 0L) {
    hdr_raw <- buf[seq_len(idx - 1L)]
  } else {
    idx2 <- find_raw_pattern(buf, sep_lf)
    hdr_raw <- if (idx2 > 0L) buf[seq_len(idx2 - 1L)] else buf
  }
  if (length(hdr_raw) == 0L || any(hdr_raw == as.raw(0L))) {
    return(list(error = "malformed_request"))
  }

  hdr_text <- rawToChar(hdr_raw)
  Encoding(hdr_text) <- "UTF-8"
  lines <- strsplit(hdr_text, "\r?\n", perl = TRUE)[[1L]]
  if (length(lines) < 1L || !nzchar(lines[[1L]])) {
    return(list(error = "malformed_request"))
  }

  req_parts <- strsplit(lines[[1L]], "[ \t]+", perl = TRUE)[[1L]]
  if (length(req_parts) < 2L) {
    return(list(error = "malformed_request"))
  }

  method <- req_parts[[1L]]
  path <- sub("\\?.*$", "", req_parts[[2L]], perl = TRUE)
  headers <- list()
  if (length(lines) >= 2L) {
    for (line in lines[-1L]) {
      if (!nzchar(line)) break
      colon <- regexpr(":", line, fixed = TRUE)[[1L]]
      if (colon > 1L) {
        k <- tolower(trimws(substr(line, 1L, colon - 1L)))
        v <- trimws(substr(line, colon + 1L, nchar(line)))
        if (is.null(headers[[k]])) {
          headers[[k]] <- v
        } else {
          headers[[k]] <- c(headers[[k]], v)
        }
      }
    }
  }

  list(method = method, path = path, headers = headers)
}

extract_bearer_token <- function(headers) {
  auth <- headers[["authorization"]]
  if (is.null(auth) || length(auth) != 1L) return(NULL)
  m <- regexec("^[Bb][Ee][Aa][Rr][Ee][Rr][ \t]+([^ \t\r\n]+)$", auth, perl = TRUE)
  parts <- regmatches(auth, m)[[1L]]
  if (length(parts) != 2L || !nzchar(parts[[2L]])) return(NULL)
  parts[[2L]]
}

write_http_response <- function(con, status_code, status_text, content_type, body) {
  body_raw <- if (is.raw(body)) body else charToRaw(enc2utf8(as.character(body)[[1L]]))
  header <- sprintf(
    "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %d\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
    as.integer(status_code), status_text, content_type, length(body_raw)
  )
  resp_raw <- c(charToRaw(header), body_raw)
  ready <- tryCatch(socketSelect(list(con), write = TRUE, timeout = 5.0), error = function(e) FALSE)
  if (isTRUE(ready)) {
    tryCatch(writeBin(resp_raw, con), error = function(e) NULL)
  }
}

write_json_error <- function(con, status_code, status_text, code) {
  body <- sprintf("{\"error\":%s}", json_quote(code))
  write_http_response(con, status_code, status_text, "application/json", body)
}

handle_connection <- function(con, verifier, limiter, me_url, ca_cert_path) {
  on.exit(tryCatch(close(con), error = function(e) NULL), add = TRUE)

  req <- read_http_request(con)
  if (is.null(req)) return(invisible(NULL))
  if (!is.null(req$error)) {
    write_json_error(con, 400L, "Bad Request", req$error)
    return(invisible(NULL))
  }

  if (req$path == "/healthz") {
    if (req$method != "GET") {
      write_json_error(con, 405L, "Method Not Allowed", "method_not_allowed")
      return(invisible(NULL))
    }
    write_http_response(con, 200L, "OK", "text/plain; charset=utf-8", "ok")
    return(invisible(NULL))
  }

  if (req$path == "/protected") {
    if (req$method != "GET") {
      write_json_error(con, 405L, "Method Not Allowed", "method_not_allowed")
      return(invisible(NULL))
    }

    token <- extract_bearer_token(req$headers)
    if (is.null(token)) {
      write_json_error(con, 401L, "Unauthorized", "missing_token")
      return(invisible(NULL))
    }

    res <- verify_token_with_refresh(verifier, token, limiter)
    if (identical(res$status, OXI_STATUS_KEYSET_UNAVAILABLE)) {
      log_err("verification unavailable: keyset_unavailable")
      write_json_error(con, 503L, "Service Unavailable", "keys_unavailable")
      return(invisible(NULL))
    }
    if (!identical(res$status, OXI_STATUS_OK) || is.null(res$claims)) {
      reason_log <- if (is.null(res$reason)) "unknown" else res$reason
      log_err("token refused: status=", res$status, " reason=", reason_log)
      write_json_error(con, 401L, "Unauthorized", "invalid_token")
      return(invisible(NULL))
    }

    if (nzchar(me_url)) {
      session_state <- check_session_active(me_url, token, ca_cert_path)
      if (identical(session_state, "revoked")) {
        log_err("session revoked according to AUTH_ME_URL")
        write_json_error(con, 401L, "Unauthorized", "session_revoked")
        return(invisible(NULL))
      }
      if (!identical(session_state, "active")) {
        write_json_error(con, 503L, "Service Unavailable", "revocation_check_unavailable")
        return(invisible(NULL))
      }
    }

    claims_text <- rawToChar(res$claims)
    Encoding(claims_text) <- "UTF-8"
    claims <- tryCatch(parse_json(claims_text), error = function(e) NULL)
    if (is.null(claims) || is.null(claims[["sub"]]) ||
        is.null(claims[["tenant_id"]]) || is.null(claims[["principal_kind"]])) {
      log_err("internal error: failed to parse verified claims")
      write_json_error(con, 500L, "Internal Server Error", "internal_error")
      return(invisible(NULL))
    }

    body <- sprintf(
      "{\"sub\":%s,\"tenant_id\":%s,\"place_id\":%s,\"principal_kind\":%s}",
      json_quote(claims[["sub"]]),
      json_quote(claims[["tenant_id"]]),
      json_string_or_null(claims[["place_id"]]),
      json_quote(claims[["principal_kind"]])
    )
    write_http_response(con, 200L, "OK", "application/json", body)
    return(invisible(NULL))
  }

  write_json_error(con, 404L, "Not Found", "not_found")
  invisible(NULL)
}

main <- function() {
  port <- parse_port(Sys.getenv("PORT", unset = "8080"))
  issuer <- require_env("AUTH_ISSUER")
  audience <- require_env("AUTH_AUDIENCE")
  jwks_url <- require_env("AUTH_JWKS_URL")
  ca_cert_path <- Sys.getenv("AUTH_CA_CERT", unset = "")
  me_url <- Sys.getenv("AUTH_ME_URL", unset = "")

  if (nzchar(me_url)) {
    if (!grepl("^https?://[^ \t\r\n]+$", me_url)) {
      stop("AUTH_ME_URL must be a valid http:// or https:// URL", call. = FALSE)
    }
    if (!nzchar(Sys.which("curl"))) {
      stop("AUTH_ME_URL requires 'curl' on PATH", call. = FALSE)
    }
  }

  verifier <- open_https_verifier(issuer, audience, jwks_url, ca_cert_path)
  on.exit(tryCatch(oxi_auth_verify_close(verifier), error = function(e) NULL), add = TRUE)

  srv <- serverSocket(port)
  on.exit(tryCatch(close(srv), error = function(e) NULL), add = TRUE)

  limiter <- new_refresh_limiter()
  cat(sprintf("listening on http://127.0.0.1:%d (abi=%d)\n", port, oxi_auth_verify_abi_version()))
  flush.console()

  repeat {
    ready <- tryCatch(socketSelect(list(srv), write = FALSE, timeout = 1.0), error = function(e) FALSE)
    if (!isTRUE(ready)) next
    con <- tryCatch(
      socketAccept(srv, blocking = FALSE, open = "r+b", timeout = 5L),
      error = function(e) NULL
    )
    if (is.null(con)) next
    tryCatch(
      handle_connection(con, verifier, limiter, me_url, ca_cert_path),
      error = function(e) {
        log_err("request handler error: ", conditionMessage(e))
        tryCatch(close(con), error = function(e2) NULL)
      }
    )
  }
}

main()
