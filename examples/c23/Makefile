CC ?= gcc
ROOT := ../..
DIST_DIR ?= $(ROOT)/dist
C23_FLAG := $(shell $(CC) -std=c23 -x c -E - </dev/null >/dev/null 2>&1 && echo -std=c23 || echo -std=c2x)
CFLAGS := $(C23_FLAG) -Wall -Wextra -Werror -pedantic -O2 -I$(DIST_DIR)/include
LDFLAGS := -L$(DIST_DIR)/lib -loxi_auth_verify -Wl,-rpath,$(abspath $(DIST_DIR)/lib) -lpthread

.PHONY: all test clean

all: protected_service

protected_service: protected_service.c $(DIST_DIR)/include/oxi_auth_verify.h
	$(CC) $(CFLAGS) protected_service.c -o $@ $(LDFLAGS)

test: protected_service
	../test-service.sh ./protected_service

clean:
	rm -f protected_service
