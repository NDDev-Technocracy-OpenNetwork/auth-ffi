# SPDX-License-Identifier: Apache-2.0 OR MIT
"""
Conformance smoke test for the Mojo 1.2/1.3 `AuthVerifier` binding.

Usage:
  mojo run -I bindings/mojo bindings/mojo/test_nddev_auth.mojo \
      dist/lib/libnddev_auth_verify.so.1 \
      vectors/v1/jwks_primary.json \
      /tmp/live_vectors.json
"""

from std.sys import argv
from nddev_auth import (
    AuthVerifier,
    NDDEV_AUTH_STATUS_INVALID_HANDLE,
    NDDEV_AUTH_STATUS_INVALID_TOKEN,
    NDDEV_AUTH_STATUS_OK,
    NDDEV_AUTH_V1_ABI_VERSION,
)


fn read_text(path: String) raises -> String:
    with open(path, "r") as f:
        return f.read()


fn extract_token(json_text: String, vector_name: String) raises -> String:
    var needle = '"name": "' + vector_name + '"'
    var pos = json_text.find(needle)
    if pos < 0:
        raise Error("vector not found: " + vector_name)
    var tok_key = '"token": "'
    var tok_pos = json_text.find(tok_key, pos)
    if tok_pos < 0:
        raise Error("token field missing for: " + vector_name)
    var start = tok_pos + len(tok_key)
    var end = json_text.find('"', start)
    if end < 0:
        raise Error("unterminated token string for: " + vector_name)
    return String(json_text[start:end])


fn main() raises:
    var args = argv()
    if len(args) < 4:
        raise Error(
            "usage: test_nddev_auth.mojo <lib_path> <jwks_primary.json> <live_vectors.json>"
        )

    var lib_path = String(args[1])
    var jwks_json = read_text(String(args[2]))
    var vectors_json = read_text(String(args[3]))

    var policy_json = (
        '{"issuer":"https://issuer.example.test",'
        '"audience":"https://api.example.test",'
        '"clock_skew_secs":30,'
        '"max_token_lifetime_secs":3600,'
        '"static_jwks":'
        + jwks_json
        + "}"
    )

    var verifier = AuthVerifier(lib_path, policy_json)
    if verifier.abi_version() != NDDEV_AUTH_V1_ABI_VERSION:
        raise Error("ABI version mismatch")
    if verifier.refresh() != NDDEV_AUTH_STATUS_OK:
        raise Error("refresh failed")

    # Positive vector with UTF-8 subject (verifies byte-length handling)
    var tok_full = extract_token(vectors_json, "valid_primary_full_claims")
    var res_ok = verifier.verify(tok_full)
    if res_ok.status != NDDEV_AUTH_STATUS_OK:
        raise Error("expected OK for valid_primary_full_claims, got " + String(res_ok.status))
    if res_ok.claims_utf8.find('"schema_version":1') < 0:
        raise Error("missing schema_version in verified claims")
    if res_ok.claims_utf8.find('"tenant":"tenant-alpha"') < 0:
        raise Error("missing tenant in verified claims")

    # Negative vectors
    var negatives = List[String](
        "invalid_expired",
        "invalid_future_nbf",
        "invalid_wrong_issuer",
        "invalid_wrong_typ_jwt",
        "invalid_duplicate_header_json_key",
        "invalid_jwk_header_injection",
        "invalid_unknown_kid",
        "invalid_id_token_substitution_nonce",
    )
    for i in range(len(negatives)):
        var bad_tok = extract_token(vectors_json, negatives[i])
        var res_bad = verifier.verify(bad_tok)
        if res_bad.status != NDDEV_AUTH_STATUS_INVALID_TOKEN:
            raise Error(
                "expected INVALID_TOKEN for "
                + negatives[i]
                + ", got "
                + String(res_bad.status)
            )

    # Explicit shutdown & repeated close check
    if verifier.close() != NDDEV_AUTH_STATUS_OK:
        raise Error("close failed")
    if verifier.close() != NDDEV_AUTH_STATUS_INVALID_HANDLE:
        raise Error("repeated close must return INVALID_HANDLE")

    print("Mojo binding test passed (OwnedDLHandle + UTF-8 claims + positive/negative vectors + close)")
