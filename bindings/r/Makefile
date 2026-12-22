# Installs the package from the source directory and from a built tarball, then runs the
# binding test against each installed copy. Needs `R` on PATH and a staged ../../dist.
ROOT := $(abspath ../..)
WORK := $(ROOT)/target/r-binding
JWKS := $(ROOT)/vectors/v1/jwks_primary.json
LIVE := $(WORK)/live_vectors.json
TARBALL = $(WORK)/nddevauth_*.tar.gz

# $(call expect_prefix_error,<command>): the install must stop and name the variable.
expect_prefix_error = if $(1) >$(WORK)/error.log 2>&1; then \
	  echo "ERROR: install succeeded without a valid NDDEV_AUTH_PREFIX" >&2; exit 1; fi; \
	grep -m 1 'has no include/nddev_auth.h; set it to the absolute path' $(WORK)/error.log || \
	  { cat $(WORK)/error.log >&2; exit 1; }

.PHONY: test clean

test: clean
	mkdir -p $(WORK)/from-dir $(WORK)/from-tarball $(WORK)/rejected
	env -u NDDEV_AUTH_PREFIX R CMD INSTALL --preclean --clean --library=$(WORK)/from-dir .
	cd $(WORK) && R CMD build $(CURDIR)
	NDDEV_AUTH_PREFIX=$(ROOT)/dist R CMD INSTALL --library=$(WORK)/from-tarball $(TARBALL)
	@$(call expect_prefix_error,env -u NDDEV_AUTH_PREFIX R CMD INSTALL --library=$(WORK)/rejected $(TARBALL))
	@$(call expect_prefix_error,NDDEV_AUTH_PREFIX=$(WORK) R CMD INSTALL --preclean --library=$(WORK)/rejected .)
	cargo run --manifest-path $(ROOT)/Cargo.toml --locked -p nddev-auth-verifier-core --example generate_vectors -- --live $(LIVE)
	cd $(WORK) && R_LIBS=$(WORK)/from-dir Rscript $(CURDIR)/tests/test_nddev_auth.R $(JWKS) $(LIVE)
	cd $(WORK) && R_LIBS=$(WORK)/from-tarball Rscript $(CURDIR)/tests/test_nddev_auth.R $(JWKS) $(LIVE)

clean:
	rm -rf $(WORK)
