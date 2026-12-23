# Needs `dart` on PATH and a staged ../../dist.
ROOT := $(abspath ../..)
ifeq ($(shell uname -s),Darwin)
  LIB_FILE ?= $(ROOT)/dist/lib/liboxi_auth_verify.1.dylib
else
  LIB_FILE ?= $(ROOT)/dist/lib/liboxi_auth_verify.so.1
endif

.PHONY: packages lint test run

packages:
	dart pub get --enforce-lockfile

lint: packages
	dart format --output none --set-exit-if-changed .
	dart analyze --fatal-infos

test: packages
	OXI_AUTH_VERIFY_LIB=$(LIB_FILE) dart test

run: packages
	OXI_AUTH_VERIFY_LIB=$(LIB_FILE) dart run bin/protected_service.dart
