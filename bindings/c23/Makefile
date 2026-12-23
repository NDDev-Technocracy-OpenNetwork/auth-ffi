CC ?= gcc
ROOT := ../..
DIST_DIR ?= $(ROOT)/dist
C23_FLAG := $(shell $(CC) -std=c23 -x c -E - </dev/null >/dev/null 2>&1 && echo -std=c23 || echo -std=c2x)
CFLAGS := $(C23_FLAG) -Wall -Wextra -Werror -pedantic -O2 -I$(DIST_DIR)/include
UNAME_S := $(shell uname -s)

ifeq ($(UNAME_S),Darwin)
  LDFLAGS := -L$(DIST_DIR)/lib -loxi_auth_verify -Wl,-rpath,$(abspath $(DIST_DIR)/lib) -lpthread
  LIB_FILE := $(abspath $(DIST_DIR)/lib/liboxi_auth_verify.1.dylib)
else
  LDFLAGS := -L$(DIST_DIR)/lib -loxi_auth_verify -Wl,-rpath,$(abspath $(DIST_DIR)/lib) -lpthread -ldl
  LIB_FILE := $(abspath $(DIST_DIR)/lib/liboxi_auth_verify.so.1)
endif

.PHONY: all test clean

all: test_oxi_auth_verify test_old_header

test_oxi_auth_verify: test_oxi_auth_verify.c test_files.h $(DIST_DIR)/include/oxi_auth_verify.h $(DIST_DIR)/include/nddev_auth.h
	$(CC) $(CFLAGS) test_oxi_auth_verify.c -o $@ $(LDFLAGS)

# Compiled with the header of release 0.1, linked with the current library.
test_old_header: test_old_header.c test_files.h compat/nddev_auth_0_1.h
	$(CC) $(CFLAGS) test_old_header.c -o $@ $(LDFLAGS)

test: all
	cargo run --manifest-path $(ROOT)/Cargo.toml --locked -p auth-vectors -- --live live
	./test_oxi_auth_verify live $(LIB_FILE)
	./test_old_header live
	rm -rf live

clean:
	rm -rf test_oxi_auth_verify test_old_header live
