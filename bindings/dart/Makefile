# Needs `dart` on PATH and a staged ../../dist.
ROOT := $(abspath ../..)
AUTH_VECTORS_BIN ?= cargo run --manifest-path $(ROOT)/Cargo.toml --locked -p auth-vectors --
ifeq ($(shell uname -s),Darwin)
  LIB_FILE ?= $(ROOT)/dist/lib/liboxi_auth_verify.1.dylib
else
  LIB_FILE ?= $(ROOT)/dist/lib/liboxi_auth_verify.so.1
endif

.PHONY: packages lint test damaged benchmark clean

packages:
	dart pub get --enforce-lockfile

lint: packages
	dart format --output none --set-exit-if-changed .
	dart analyze --fatal-infos

# Some of the tokens expire after a minute, so this comes right before a test.
live:
	$(AUTH_VECTORS_BIN) --live live

test: clean packages live
	OXI_AUTH_VERIFY_LIB=$(LIB_FILE) OXI_AUTH_LIVE=live dart test
	rm -rf live

# The tests themselves work: with one wrong answer in the set they fail.
damaged: clean packages live
	sed -i.bak '/^person\t/s/"sub":"6f1c/"sub":"7f1c/' live/tokens.tsv
	! cmp -s live/tokens.tsv live/tokens.tsv.bak
	! OXI_AUTH_VERIFY_LIB=$(LIB_FILE) OXI_AUTH_LIVE=live dart test test/vectors_test.dart --name 'every token gives' > live/output.txt
	grep 'person: got accepted' live/output.txt | cut -c 1-160
	test "$$(grep -c ': got ' live/output.txt)" = 1
	rm -rf live

benchmark: clean packages live
	dart run benchmark/verify.dart $(LIB_FILE) live
	rm -rf live

clean:
	rm -rf live
