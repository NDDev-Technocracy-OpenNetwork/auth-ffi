# Needs `mojo` on PATH and a staged ../../dist.
ROOT := ../..
LIB_FILE ?= $(abspath $(ROOT)/dist/lib/libnddev_auth_verify.so.1)

.PHONY: test clean

test:
	cargo run --manifest-path $(ROOT)/Cargo.toml --locked -p nddev-auth-verifier-core --example generate_vectors -- --live live_vectors.json
	mojo run -I . test_nddev_auth.mojo $(LIB_FILE) $(ROOT)/vectors/v1/jwks_primary.json live_vectors.json
	rm -f live_vectors.json

clean:
	rm -f live_vectors.json
