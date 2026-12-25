# Needs `mojo` on PATH and a staged ../../dist.
ROOT := ../..
LIB_FILE ?= $(abspath $(ROOT)/dist/lib/liboxi_auth_verify.so.1)
AUTH_VECTORS_BIN ?= cargo run --manifest-path $(ROOT)/Cargo.toml --locked -p auth-vectors --

.PHONY: test clean

test:
	$(AUTH_VECTORS_BIN) --live live
	mojo run -I . test_oxi_auth_verify.mojo $(LIB_FILE) live
	rm -rf live

clean:
	rm -rf live
