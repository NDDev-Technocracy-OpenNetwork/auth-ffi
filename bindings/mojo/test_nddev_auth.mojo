# SPDX-License-Identifier: Apache-2.0
"""
Test of the Mojo 1.3 `AuthVerifier` binding with the whole set of test tokens.

Usage:
  mojo run -I bindings/mojo bindings/mojo/test_nddev_auth.mojo \
      dist/lib/libnddev_auth_verify.so.1 <live directory>
"""

from std.sys import argv
from nddev_auth import (
    AuthVerifier,
    NDDEV_AUTH_STATUS_INVALID_HANDLE,
    NDDEV_AUTH_STATUS_INVALID_TOKEN,
    NDDEV_AUTH_STATUS_OK,
    NDDEV_AUTH_V1_ABI_VERSION,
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
        raise Error("usage: test_nddev_auth.mojo <library> <live directory>")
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
        if verifier.abi_version() != NDDEV_AUTH_V1_ABI_VERSION:
            raise Error("ABI version mismatch")
        if verifier.refresh() != NDDEV_AUTH_STATUS_OK:
            raise Error("refresh failed")
        for token_line in tokens:
            var token = token_line.split("\t")
            if len(token) != 5 or token[1] != policy_name:
                continue
            var name = String(token[0])
            var outcome = String(token[2])
            var result = verifier.verify(unhex(String(token[3])))
            if outcome == "accepted":
                if result.status != NDDEV_AUTH_STATUS_OK:
                    raise Error("not accepted: " + name + ", " + result.reason)
                if result.claims_utf8 != token[4]:
                    raise Error("wrong answer: " + name)
            elif (
                result.status != NDDEV_AUTH_STATUS_INVALID_TOKEN
                or result.reason != outcome
            ):
                raise Error("wrong refusal: " + name + ", " + result.reason)
            count += 1

        if verifier.close() != NDDEV_AUTH_STATUS_OK:
            raise Error("close failed")
        if verifier.close() != NDDEV_AUTH_STATUS_INVALID_HANDLE:
            raise Error("repeated close must return INVALID_HANDLE")

    if count < 300 or refused < 60:
        raise Error("the set is not complete")
    print("Mojo binding test passed:", count, "tokens,", refused, "bad policies")
