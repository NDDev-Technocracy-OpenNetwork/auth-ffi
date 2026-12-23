CXX ?= g++
ROOT := ../..
DIST_DIR ?= $(ROOT)/dist
CXXFLAGS := -std=c++23 -Wall -Wextra -Werror -O2 -Iinclude -I$(DIST_DIR)/include
LDFLAGS := -L$(DIST_DIR)/lib -loxi_auth_verify -Wl,-rpath,$(abspath $(DIST_DIR)/lib) -lpthread

.PHONY: all test clean

all: test_oxi_auth_verify

test_oxi_auth_verify: test_oxi_auth_verify.cpp include/oxi_auth_verify.hpp include/nddev_auth.hpp $(DIST_DIR)/include/oxi_auth_verify.h $(DIST_DIR)/include/nddev_auth.h
	$(CXX) $(CXXFLAGS) test_oxi_auth_verify.cpp -o $@ $(LDFLAGS)

test: test_oxi_auth_verify
	cargo run --manifest-path $(ROOT)/Cargo.toml --locked -p auth-vectors -- --live live
	./test_oxi_auth_verify live
	rm -rf live

clean:
	rm -rf test_oxi_auth_verify live
