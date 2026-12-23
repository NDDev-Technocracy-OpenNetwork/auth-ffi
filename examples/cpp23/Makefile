CXX ?= g++
ROOT := ../..
DIST_DIR ?= $(ROOT)/dist
CXXFLAGS := -std=c++23 -Wall -Wextra -Werror -O2 -I$(DIST_DIR)/include
LDFLAGS := -L$(DIST_DIR)/lib -lnddev_auth_verify -Wl,-rpath,$(abspath $(DIST_DIR)/lib) -lpthread

.PHONY: all test clean

all: protected_service

protected_service: protected_service.cpp $(DIST_DIR)/include/nddev_auth.hpp $(DIST_DIR)/include/nddev_auth.h
	$(CXX) $(CXXFLAGS) protected_service.cpp -o $@ $(LDFLAGS)

test: protected_service
	../test-service.sh ./protected_service

clean:
	rm -f protected_service
