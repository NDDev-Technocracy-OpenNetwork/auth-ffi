#!/usr/bin/env bash
# The tests can switch off single rules of the verifier (crates/auth-rule-switch). This proves
# that nothing of it gets into the published crates or into the library.
# Needs a release build of oxi-auth-ffi. Usage: check-no-rule-switch.sh <library file>
set -euo pipefail

library="$1"
cd "$(dirname "${BASH_SOURCE[0]}")/.."
if [ ! -s "${library}" ]; then
  echo "ERROR: there is no library ${library}" >&2
  exit 1
fi
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
name='auth.rule.switch|switch_off'

version="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n 1)"
cargo package -p oxi-auth-verify-core -p oxi-auth-verify -p nddev-auth-verifier-core --locked --allow-dirty --no-verify --target-dir "${work}/target"
mkdir "${work}/core" "${work}/verifier" "${work}/compat"
tar -xzf "${work}/target/package/oxi-auth-verify-core-${version}.crate" -C "${work}/core" --strip-components=1
tar -xzf "${work}/target/package/oxi-auth-verify-${version}.crate" -C "${work}/verifier" --strip-components=1
tar -xzf "${work}/target/package/nddev-auth-verifier-core-${version}.crate" -C "${work}/compat" --strip-components=1
cmp "${work}/core/src/refuse.rs" crates/auth-verifier-core/src/refuse.rs
cmp "${work}/compat/src/lib.rs" crates/auth-verifier-core-compat/src/lib.rs
if grep -rEl "${name}" "${work}/core" "${work}/verifier" "${work}/compat"; then
  echo "ERROR: a published crate mentions the rule switch" >&2
  exit 1
fi
if grep -aEq "${name}" "${library}"; then
  echo "ERROR: ${library} contains the rule switch" >&2
  exit 1
fi

# The search itself works: the test program does contain the switch.
test_program="$(cargo test -p auth-rule-switch --locked --no-run --message-format=json |
  sed -n 's/.*"executable":"\([^"]*\)".*/\1/p' | tail -n 1)"
grep -aEq "${name}" "${test_program}"
echo "No rule switch in the crates or in ${library}"
