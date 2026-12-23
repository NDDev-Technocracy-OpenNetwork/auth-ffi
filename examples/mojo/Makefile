# Needs `mojo` and `python3` on PATH and a staged ../../dist (via `./scripts/stage-artifacts.sh`).
ROOT := $(abspath ../..)
DIST_DIR ?= $(ROOT)/dist
MOJO_IMPORT_DIR ?= $(DIST_DIR)/mojo
ifeq ($(shell uname -s),Darwin)
  LIB_FILE ?= $(DIST_DIR)/lib/libnddev_auth_verify.1.dylib
else
  LIB_FILE ?= $(DIST_DIR)/lib/libnddev_auth_verify.so.1
endif

.PHONY: run test clean

run:
	NDDEV_AUTH_LIBRARY=$(LIB_FILE) mojo run -I $(MOJO_IMPORT_DIR) protected_service.mojo

test:
	python3 test_protected_service.py --mojo-dir $(MOJO_IMPORT_DIR) --lib $(LIB_FILE)

clean:
	rm -rf __pycache__
