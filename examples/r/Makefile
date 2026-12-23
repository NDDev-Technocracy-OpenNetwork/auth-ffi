# Builds and tests the base-R protected service example against a local TLS 1.3
# JWKS and session-revocation server. Needs `R`, `python3`, `openssl`, `curl`,
# and a staged ../../dist directory.
ROOT := $(abspath ../..)
WORK := $(ROOT)/target/r-example
RLIB := $(WORK)/lib

.PHONY: install run test clean

install:
	mkdir -p $(RLIB)
	OXI_AUTH_VERIFY_PREFIX=$(ROOT)/dist R CMD INSTALL --preclean --clean --library=$(RLIB) $(ROOT)/bindings/r

run: install
	R_LIBS=$(RLIB)$(if $(R_LIBS),:$(R_LIBS),) exec Rscript $(CURDIR)/protected_service.R

test: install
	R_LIBS=$(RLIB)$(if $(R_LIBS),:$(R_LIBS),) python3 $(CURDIR)/test_protected_service.py

clean:
	rm -rf $(WORK)
