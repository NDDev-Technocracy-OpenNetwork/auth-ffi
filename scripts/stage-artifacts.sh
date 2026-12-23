#!/usr/bin/env bash
set -euo pipefail

PROFILE="${1:-debug}"
OUT_DIR="${2:-dist}"

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET_DIR="${CARGO_TARGET_DIR:-${ROOT_DIR}/target}/${PROFILE}"
LIB_DIR="${OUT_DIR}/lib"
INC_DIR="${OUT_DIR}/include"
MOJO_DIR="${OUT_DIR}/mojo"

mkdir -p "${LIB_DIR}" "${INC_DIR}" "${MOJO_DIR}"
cp "${ROOT_DIR}/include/nddev_auth.h" "${INC_DIR}/nddev_auth.h"
cp "${ROOT_DIR}/bindings/cpp23/include/nddev_auth.hpp" "${INC_DIR}/nddev_auth.hpp"
cp "${ROOT_DIR}/bindings/mojo/nddev_auth.mojo" "${MOJO_DIR}/nddev_auth.mojo"

case "$(uname -s)" in
  Linux*)
    cp "${TARGET_DIR}/libnddev_auth_verify.so" "${LIB_DIR}/libnddev_auth_verify.so.1"
    ln -sf "libnddev_auth_verify.so.1" "${LIB_DIR}/libnddev_auth_verify.so"
    ;;
  Darwin*)
    cp "${TARGET_DIR}/libnddev_auth_verify.dylib" "${LIB_DIR}/libnddev_auth_verify.1.dylib"
    ln -sf "libnddev_auth_verify.1.dylib" "${LIB_DIR}/libnddev_auth_verify.dylib"
    ;;
  MINGW*|MSYS*|CYGWIN*)
    cp "${TARGET_DIR}/nddev_auth_verify.dll" "${LIB_DIR}/nddev_auth_verify.dll"
    if [ -f "${TARGET_DIR}/nddev_auth_verify.dll.lib" ]; then
      cp "${TARGET_DIR}/nddev_auth_verify.dll.lib" "${LIB_DIR}/nddev_auth_verify.dll.lib"
    fi
    ;;
  *)
    echo "Unsupported host OS: $(uname -s)" >&2
    exit 1
    ;;
esac

echo "Staged artifacts in ${OUT_DIR}"
