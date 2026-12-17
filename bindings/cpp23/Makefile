CXX ?= g++
ROOT := ../..
DIST_DIR ?= $(ROOT)/dist
CXXFLAGS := -std=c++23 -Wall -Wextra -Werror -O2 -Iinclude -I$(DIST_DIR)/include
LDFLAGS := -L$(DIST_DIR)/lib -lnddev_auth_verify -Wl,-rpath,$(abspath $(DIST_DIR)/lib) -lpthread

.PHONY: all test clean

all: test_nddev_auth

test_nddev_auth: test_nddev_auth.cpp include/nddev_auth.hpp $(DIST_DIR)/include/nddev_auth.h
	$(CXX) $(CXXFLAGS) test_nddev_auth.cpp -o $@ $(LDFLAGS)

test: test_nddev_auth
	cargo run --manifest-path $(ROOT)/Cargo.toml -p nddev-auth-verifier-core --example generate_vectors -- --live live_vectors.json
	./test_nddev_auth $(ROOT)/vectors/v1/jwks_primary.json $(ROOT)/vectors/v1/jwks_rotated.json live_vectors.json
	rm -f live_vectors.json

clean:
	rm -f test_nddev_auth live_vectors.json
