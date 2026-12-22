export TMPDIR := $(CURDIR)/.work/tmp
XSH ?= sh bootstrap/buildlib-tasks
XSHT ?= sh bootstrap/xsht
TARGET ?= aarch64-apple-darwin
JOBS ?= 10
CC_CACHE ?= none

.PHONY: test coverage controller-test build verify package repro fetch doctor clean lint setup bench bench-check bench-list

fetch:
	mkdir -p "$(TMPDIR)"
	$(XSH) build.xsh fetch --target $(TARGET)

doctor:
	mkdir -p "$(TMPDIR)"
	$(XSH) build.xsh doctor --target $(TARGET)

build: fetch
	mkdir -p "$(TMPDIR)"
	$(XSH) build.xsh build --target $(TARGET) --jobs $(JOBS) --cc-cache $(CC_CACHE)
	$(XSH) build.xsh package --target $(TARGET)

package:
	mkdir -p "$(TMPDIR)"
	$(XSH) build.xsh package --target $(TARGET)

verify:
	mkdir -p "$(TMPDIR)"
	$(XSH) build.xsh qualify --target $(TARGET)
	$(XSH) build.xsh check-budgets --target $(TARGET)

repro:
	mkdir -p "$(TMPDIR)"
	$(XSH) build.xsh reproduce --target $(TARGET) --jobs $(JOBS)

controller-test: test

setup:
	sh scripts/setup-dev

clean:
	@for artifact in ./build ./dist ./.work/benchmark ./.ruff_cache; do \
	  if test -L "$$artifact" || { test -e "$$artifact" && ! test -d "$$artifact"; }; then \
	    printf '%s\n' "make clean: $$artifact must be a local build directory" >&2; exit 1; \
	  fi; \
	done
	rm -rf -- ./build ./dist ./.work/benchmark ./.ruff_cache

lint:
	mkdir -p "$(TMPDIR)"
	$(XSHT) check build.xsh scripts tests .github/workflows/scripts

test:
	mkdir -p "$(TMPDIR)"
	$(XSHT) test

coverage:
	mkdir -p "$(TMPDIR)/coverage"
	$(XSHT) test --cov --cov-json "$(TMPDIR)/coverage/coverage.json"

bench:
	mkdir -p "$(TMPDIR)"
	$(XSH) build.xsh bench run $(BENCH_ARGS)

bench-check:
	mkdir -p "$(TMPDIR)"
	$(XSH) build.xsh bench check $(BENCH_ARGS)

bench-list:
	mkdir -p "$(TMPDIR)"
	$(XSH) build.xsh bench list
