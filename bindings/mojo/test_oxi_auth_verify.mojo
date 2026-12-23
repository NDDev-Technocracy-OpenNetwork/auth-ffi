# SPDX-License-Identifier: Apache-2.0
"""
Test of the Mojo 1.3 `AuthVerifier` binding with the whole set of test tokens.

Usage:
  mojo run -I bindings/mojo bindings/mojo/test_oxi_auth_verify.mojo \
      dist/lib/liboxi_auth_verify.so.1 <live directory>
"""

from std.sys import argv
from oxi_auth_verify import (
    AuthVerifier,
    OXI_AUTH_VERIFY_STATUS_INVALID_HANDLE,
    OXI_AUTH_VERIFY_STATUS_INVALID_TOKEN,
    OXI_AUTH_VERIFY_STATUS_KEYSET_UNAVAILABLE,
    OXI_AUTH_VERIFY_STATUS_OK,
    OXI_AUTH_VERIFY_V1_ABI_VERSION,
    build_https_policy,
)


def read_text(path: String) raises -> String:
    with open(path, "r") as f:
        return f.read()


def unhex(text: String) raises -> String:
    var digits = text.as_bytes()
    var out = List[UInt8](capacity=len(digits) // 2)
    for i in range(0, len(digits), 2):
        out.append(digit(digits[i]) * 16 + digit(digits[i + 1]))
    return String(from_utf8=out)


def digit(c: UInt8) -> UInt8:
    return c - 48 if c < 58 else c - 87


def main() raises:
    var args = argv()
    if len(args) != 3:
        raise Error(
            "usage: test_oxi_auth_verify.mojo <library> <live directory>"
        )
    var lib_path = String(args[1])
    var policies = read_text(String(args[2]) + "/policies.tsv")
    var tokens = read_text(String(args[2]) + "/tokens.tsv").split("\n")

    # Every good policy opens and gives the expected answer for each of its tokens.
    var count = 0
    var refused = 0
    for policy_line in policies.split("\n"):
        var policy = policy_line.split("\t")
        if len(policy) != 3:
            continue
        var policy_name = String(policy[0])
        if policy[1] != "opens":
            var opened = True
            try:
                var bad = AuthVerifier(lib_path, String(policy[2]))
                _ = bad.close()
            except:
                opened = False
            if opened:
                raise Error("bad policy was opened: " + policy_name)
            refused += 1
            continue

        var verifier = AuthVerifier(lib_path, String(policy[2]))
        if verifier.abi_version() != OXI_AUTH_VERIFY_V1_ABI_VERSION:
            raise Error("ABI version mismatch")
        if verifier.refresh() != OXI_AUTH_VERIFY_STATUS_OK:
            raise Error("refresh failed")
        for token_line in tokens:
            var token = token_line.split("\t")
            if len(token) != 5 or token[1] != policy_name:
                continue
            var name = String(token[0])
            var outcome = String(token[2])
            var result = verifier.verify(unhex(String(token[3])))
            if outcome == "accepted":
                if result.status != OXI_AUTH_VERIFY_STATUS_OK:
                    raise Error("not accepted: " + name + ", " + result.reason)
                if result.claims_utf8 != token[4]:
                    raise Error("wrong answer: " + name)
            elif (
                result.status != OXI_AUTH_VERIFY_STATUS_INVALID_TOKEN
                or result.reason != outcome
            ):
                raise Error("wrong refusal: " + name + ", " + result.reason)
            count += 1

        if verifier.close() != OXI_AUTH_VERIFY_STATUS_OK:
            raise Error("close failed")
        if verifier.close() != OXI_AUTH_VERIFY_STATUS_INVALID_HANDLE:
            raise Error("repeated close must return INVALID_HANDLE")

    if count < 300 or refused < 60:
        raise Error("the set is not complete")

    # Verify HTTPS policy builder and open_https validation (non-HTTPS URI and bad PEM rejected).
    var kinds = List[String]()
    kinds.append("interactive")
    kinds.append("service")
    var built = build_https_policy(
        issuer="https://issuer.example",
        audience="https://api.example",
        jwks_uri="https://issuer.example/jwks.json",
        allowed_principal_kinds=kinds,
        tls_ca_pem="-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n",
    )
    if not built.find('"jwks_uri":"https://issuer.example/jwks.json"'):
        raise Error("build_https_policy missing jwks_uri")
    if not built.find("\\nTEST\\n"):
        raise Error("build_https_policy failed to escape PEM newlines")

    var bad_scheme_opened = True
    try:
        var v = AuthVerifier.open_https(
            lib_path=lib_path,
            issuer="https://issuer.example",
            audience="https://api.example",
            jwks_uri="http://issuer.example/jwks.json",
            allowed_principal_kinds=kinds,
        )
        _ = v.close()
    except:
        bad_scheme_opened = False
    if bad_scheme_opened:
        raise Error("open_https must reject plain http:// jwks_uri")

    var bad_pem_opened = True
    try:
        var v = AuthVerifier.open_https(
            lib_path=lib_path,
            issuer="https://issuer.example",
            audience="https://api.example",
            jwks_uri="https://127.0.0.1:1/jwks.json",
            allowed_principal_kinds=kinds,
            tls_ca_pem="not-a-certificate",
        )
        _ = v.close()
    except:
        bad_pem_opened = False
    if bad_pem_opened:
        raise Error("open_https must reject invalid tls_ca_pem")

    # Valid HTTPS verifier opens cleanly and reports KEYSET_UNAVAILABLE before any JWKS is loaded.
    var https_v = AuthVerifier.open_https(
        lib_path=lib_path,
        issuer="https://issuer.example",
        audience="https://api.example",
        jwks_uri="https://127.0.0.1:1/jwks.json",
        allowed_principal_kinds=kinds,
    )
    var cold_res = https_v.verify("not.a.jwt")
    if cold_res.status != OXI_AUTH_VERIFY_STATUS_KEYSET_UNAVAILABLE:
        raise Error(
            "expected KEYSET_UNAVAILABLE for cold HTTPS verifier, got "
            + String(cold_res.status)
        )
    if https_v.close() != OXI_AUTH_VERIFY_STATUS_OK:
        raise Error("https verifier close failed")

    print(
        "Mojo binding test passed:",
        count,
        "tokens,",
        refused,
        "bad policies, HTTPS verifier checks",
    )
