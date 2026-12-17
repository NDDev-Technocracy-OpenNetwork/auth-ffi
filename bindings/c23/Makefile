CC ?= gcc
ROOT := ../..
DIST_DIR ?= $(ROOT)/dist
C23_FLAG := $(shell $(CC) -std=c23 -x c -E - </dev/null >/dev/null 2>&1 && echo -std=c23 || echo -std=c2x)
CFLAGS := $(C23_FLAG) -Wall -Wextra -Werror -pedantic -O2 -I$(DIST_DIR)/include
UNAME_S := $(shell uname -s)

ifeq ($(UNAME_S),Darwin)
  LDFLAGS := -L$(DIST_DIR)/lib -lnddev_auth_verify -Wl,-rpath,$(abspath $(DIST_DIR)/lib) -lpthread
  LIB_FILE := $(abspath $(DIST_DIR)/lib/libnddev_auth_verify.1.dylib)
else
  LDFLAGS := -L$(DIST_DIR)/lib -lnddev_auth_verify -Wl,-rpath,$(abspath $(DIST_DIR)/lib) -lpthread -ldl
  LIB_FILE := $(abspath $(DIST_DIR)/lib/libnddev_auth_verify.so.1)
endif

.PHONY: all test clean

all: test_nddev_auth

test_nddev_auth: test_nddev_auth.c $(DIST_DIR)/include/nddev_auth.h
	$(CC) $(CFLAGS) test_nddev_auth.c -o $@ $(LDFLAGS)

test: test_nddev_auth
	cargo run --manifest-path $(ROOT)/Cargo.toml -p nddev-auth-verifier-core --example generate_vectors -- --live live_vectors.json
	./test_nddev_auth $(ROOT)/vectors/v1/jwks_primary.json $(ROOT)/vectors/v1/jwks_rotated.json live_vectors.json $(LIB_FILE)
	rm -f live_vectors.json

clean:
	rm -f test_nddev_auth live_vectors.json
