# Installs the package from the source directory and from a built tarball, then runs the
# binding test against each installed copy. Needs `R` on PATH and a staged ../../dist.
ROOT := $(abspath ../..)
WORK := $(ROOT)/target/r-binding
LIVE := $(WORK)/live
TARBALL = $(WORK)/oxiauthverify_*.tar.gz
AUTH_VECTORS_BIN ?= cargo run --manifest-path $(ROOT)/Cargo.toml --locked -p auth-vectors --

# $(call expect_prefix_error,<command>): the install must stop and name the variable.
expect_prefix_error = if $(1) >$(WORK)/error.log 2>&1; then \
	  echo "ERROR: install succeeded without a valid OXI_AUTH_VERIFY_PREFIX" >&2; exit 1; fi; \
	grep -m 1 'has no include/oxi_auth_verify.h; set it to the absolute path' $(WORK)/error.log || \
	  { cat $(WORK)/error.log >&2; exit 1; }

.PHONY: test clean

test: clean
	mkdir -p $(WORK)/from-dir $(WORK)/from-tarball $(WORK)/rejected
	env -u OXI_AUTH_VERIFY_PREFIX -u NDDEV_AUTH_PREFIX R CMD INSTALL --preclean --clean --library=$(WORK)/from-dir .
	cd $(WORK) && R CMD build $(CURDIR)
	OXI_AUTH_VERIFY_PREFIX=$(ROOT)/dist R CMD INSTALL --library=$(WORK)/from-tarball $(TARBALL)
	@$(call expect_prefix_error,env -u OXI_AUTH_VERIFY_PREFIX -u NDDEV_AUTH_PREFIX R CMD INSTALL --library=$(WORK)/rejected $(TARBALL))
	@$(call expect_prefix_error,OXI_AUTH_VERIFY_PREFIX=$(WORK) R CMD INSTALL --preclean --library=$(WORK)/rejected .)
	$(AUTH_VECTORS_BIN) --live $(LIVE)
	cd $(WORK) && R_LIBS=$(WORK)/from-dir Rscript $(CURDIR)/tests/test_oxi_auth_verify.R $(LIVE)
	cd $(WORK) && R_LIBS=$(WORK)/from-tarball Rscript $(CURDIR)/tests/test_oxi_auth_verify.R $(LIVE)

clean:
	rm -rf $(WORK)
