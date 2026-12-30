SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.DEFAULT_GOAL := check

export V_C_ERROR_BUG_REPORT_DISABLED := 1

lock = $(shell awk -F' = ' -v k='$(1)' '$$1 == k { gsub(/^"|"$$/, "", $$2); print $$2 }' toolchain.lock)
UNAME_S := $(shell uname -s)
UNAME_M := $(shell uname -m)
DETECTED_OS := $(if $(filter Linux,$(UNAME_S)),linux,$(if $(filter Darwin,$(UNAME_S)),macos,))
DETECTED_ARCH := $(if $(filter x86_64 amd64,$(UNAME_M)),x64,$(if $(filter aarch64 arm64,$(UNAME_M)),arm64,))
PLATFORM ?= $(if $(and $(DETECTED_OS),$(DETECTED_ARCH)),$(DETECTED_OS)-$(DETECTED_ARCH),)
SHA256_CMD := $(if $(shell sha256sum --version 2>/dev/null | grep GNU),sha256sum,shasum -a 256)
V ?= $(or $(wildcard .toolchain/v/v),$(shell command -v v))
DRIFT ?= $(shell command -v drift)
PREFIX ?= $(HOME)/.local
VERSION := $(shell sed -n "s/^[[:space:]]*version: '\(.*\)'$$/\1/p" v.mod)
EPOCH := $(shell git log -1 --format=%ct 2>/dev/null || date +%s)
DIRS := cmd vlint
PROD ?=
MODE := $(if $(PROD),prod,dev)
FLAT_DIR := $(CURDIR)/.build/v053
V_PATH := -path '$(FLAT_DIR)|@vlib|@vmodules' -cflags '-I$(CURDIR)/scripts'
V_SOURCES := $(shell find $(DIRS) \( -type d -o -name '*.v' \))
BUILD_PIN := $(if $(and $(V),$(filter file,$(origin V))),,pin)

.PHONY: toolchain pin build install test test-unit test-ci fmt vet sanitize lsan tsan fuzz drift-check drift-gate \
	self-lint bridge-provenance check package clean bench

toolchain:
	@test -n '$(call lock,$(PLATFORM).url)' || { echo 'unsupported platform "$(PLATFORM)" in toolchain.lock' >&2; exit 2; }
	@rm -rf .toolchain/v && mkdir -p .toolchain
	@curl -fsSL -o .toolchain/v.zip '$(call lock,$(PLATFORM).url)'
	@printf '%s  %s\n' '$(call lock,$(PLATFORM).archive_sha256)' '.toolchain/v.zip' | $(SHA256_CMD) -c >/dev/null
	@if [ '$(UNAME_S)' = Darwin ]; then ditto -xk .toolchain/v.zip .toolchain; else unzip -q .toolchain/v.zip -d .toolchain; fi
	@rm -f .toolchain/v.zip .toolchain/v/AGENTS.md
	@$(MAKE) --no-print-directory pin V=.toolchain/v/v

pin:
	@test -n '$(V)' || { echo 'no V: run make toolchain or pass V=/path/to/v' >&2; exit 2; }
	@test -n '$(call lock,$(PLATFORM).binary_sha256)' || { echo 'unsupported platform "$(PLATFORM)" in toolchain.lock' >&2; exit 2; }
	@test "$$('$(V)' version)" = '$(call lock,version_line)' || { echo '$(V) is not $(call lock,version_line)' >&2; exit 2; }
	@printf '%s  %s\n' '$(call lock,$(PLATFORM).binary_sha256)' '$(V)' | $(SHA256_CMD) -c >/dev/null || { echo '$(V): sha256 differs from toolchain.lock ($(PLATFORM))' >&2; exit 2; }

$(FLAT_DIR)/ready: scripts/prepare-flat.sh $(wildcard scripts/v053-*) toolchain.lock $(wildcard $(V))
	@$(MAKE) --no-print-directory pin
	bash scripts/prepare-flat.sh '$(V)' '$(FLAT_DIR)'
	touch '$@'

.build/vlint.prod: MODE_FLAGS := -prod -cflags -ffp-contract=off -cflags -fno-lto
.build/vlint.dev .build/vlint.prod: v.mod toolchain.lock Makefile $(V_SOURCES) $(FLAT_DIR)/ready | $(BUILD_PIN)
	'$(V)' $(V_PATH) -W $(MODE_FLAGS) -gc none -o '$@.tmp' cmd/vlint
	mv -f '$@.tmp' '$@'

build: .build/vlint.mode

.PHONY: force-mode
.build/vlint.mode: .build/vlint.$(MODE) force-mode
	@if [[ ! .build/vlint -ef '$<' || ! -f '$@' || $$(< '$@') != '$(MODE)' ]]; then \
		ln -f '$<' .build/vlint; \
		printf '%s\n' '$(MODE)' > '$@'; \
	fi

install: .build/vlint.prod
	@mkdir -p .build '$(PREFIX)/bin'
	cp '$<' .build/vlint.install.tmp
	mv -f .build/vlint.install.tmp '$(PREFIX)/bin/vlint'
	@echo 'installed: $(PREFIX)/bin/vlint'

package: .build/vlint.prod
	scripts/package.sh '$(VERSION)' '$(EPOCH)' .build/dist .build/vlint.prod '$(PLATFORM)'

clean:
	rm -rf .build

fmt: pin
	'$(V)' fmt -verify $(DIRS)

vet: pin
	@out=$$('$(V)' vet $(DIRS) 2>&1); \
	if [ -n "$$out" ]; then echo "$$out" >&2; exit 1; fi

test-unit: pin $(FLAT_DIR)/ready
	VJOBS=1 '$(V)' $(V_PATH) -W -gc none test \
		cmd/vlint/main_test.v \
		vlint/config/anticollision_invariants_test.v \
		vlint/engine/lifetime_test.v \
		vlint/engine/trace_lifetime_test.v \
		vlint/rules/build_source_rules_test.v \
		vlint/rules/ffi_io_rules_test.v \
		vlint/rules/memory_alloc_rules_test.v
	VJOBS=1 VMODULES="$(CURDIR)/bridges" '$(V)' -W -gc none test bridges/drift_v/drift_checks_test.v

# Full V test suite using DRIFT Free/Core (`drift show` + `drift check`, no Enterprise mutants).
test-ci: pin $(FLAT_DIR)/ready
	@test -n '$(DRIFT)' || { echo 'no drift: install DRIFT or pass DRIFT=/path/to/drift' >&2; exit 2; }
	@'$(DRIFT)' version --json | python3 -c 'import json, sys; d = json.load(sys.stdin); assert "core_free" in d.get("capabilities", []), f"missing core_free capability: {d}"'
	'$(DRIFT)' check .drift/contracts
	@rm -rf .build/ci-resolved .build/ci-events
	@mkdir -p .build/ci-resolved .build/ci-events
	'$(DRIFT)' show .drift/contracts --as json --out .build/ci-resolved >/dev/null
	VJOBS=1 VMODULES="$(CURDIR)/bridges" DRIFT_CLI='$(DRIFT)' DRIFT_RESOLVED=.build/ci-resolved DRIFT_EVENTS=.build/ci-events \
		'$(V)' $(V_PATH) -W -gc none test vlint cmd
	VJOBS=1 VMODULES="$(CURDIR)/bridges" '$(V)' -W -gc none test bridges/drift_v/drift_checks_test.v

test: pin $(FLAT_DIR)/ready
	@rm -rf .build/events .build/mut-events
	@mkdir -p .build/resolved .build/events .build/mut-events
	'$(DRIFT)' show .drift/contracts --as json --out .build/resolved >/dev/null
	'$(DRIFT)' mutants .drift/contracts --out .build/mutants.json >/dev/null
	VJOBS=1 VMODULES="$(CURDIR)/bridges" DRIFT_CLI='$(DRIFT)' DRIFT_RESOLVED=.build/resolved DRIFT_EVENTS=.build/events \
		DRIFT_MUTANTS=.build/mutants.json DRIFT_MUTATION_EVENTS=.build/mut-events \
		'$(V)' $(V_PATH) -W -gc none test vlint cmd

sanitize: pin $(FLAT_DIR)/ready
	@mkdir -p .build/sanitize-resolved .build/sanitize-events
	'$(DRIFT)' show .drift/contracts --as json --out .build/sanitize-resolved >/dev/null
	ASAN_OPTIONS="$${ASAN_OPTIONS:-detect_leaks=0:halt_on_error=1}" UBSAN_OPTIONS="$${UBSAN_OPTIONS:-halt_on_error=1}" \
		VJOBS="$${VJOBS:-2}" VMODULES="$(CURDIR)/bridges" DRIFT_CLI='$(DRIFT)' \
		DRIFT_RESOLVED=.build/sanitize-resolved DRIFT_EVENTS=.build/sanitize-events \
		'$(V)' $(V_PATH) -nocache -gc none -cc gcc -cflags -O0 -cflags -fsanitize=address,undefined \
		test vlint cmd

lsan: pin $(FLAT_DIR)/ready
	for test in vlint/engine/*lifetime_test.v; do \
		bin=".build/vlint-lsan-$$(basename "$$test" _test.v)"; \
		'$(V)' $(V_PATH) -nocache -skip-running -gc none -cc gcc -cflags -O0 -cflags -fsanitize=address,leak,undefined \
			-o "$$bin" "$$test"; \
		VJOBS=4 ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 LSAN_OPTIONS=exitcode=23:suppressions=scripts/v053-lsan.supp \
			UBSAN_OPTIONS=halt_on_error=1 "$$bin"; \
	done
	'$(V)' $(V_PATH) -nocache -gc none -cc gcc -cflags -O0 -cflags -fsanitize=address,leak,undefined \
		-o .build/vlint-lsan cmd/vlint
	VJOBS=4 ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 LSAN_OPTIONS=exitcode=23:suppressions=scripts/v053-lsan.supp \
		UBSAN_OPTIONS=halt_on_error=1 .build/vlint-lsan --config vlint.toml --format sarif . >/dev/null
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 LSAN_OPTIONS=exitcode=23:suppressions=scripts/v053-lsan.supp \
		UBSAN_OPTIONS=halt_on_error=1 .build/vlint-lsan check-config --config vlint.toml . >/dev/null
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 LSAN_OPTIONS=exitcode=23:suppressions=scripts/v053-lsan.supp \
		UBSAN_OPTIONS=halt_on_error=1 .build/vlint-lsan --list-rules --markdown >/dev/null

tsan: pin $(FLAT_DIR)/ready
	@run_tsan() { \
		if command -v setarch >/dev/null 2>&1; then \
			VJOBS=4 TSAN_OPTIONS=halt_on_error=1:exitcode=66 setarch "$$(uname -m)" -R "$$@"; \
		else \
			VJOBS=4 TSAN_OPTIONS=halt_on_error=1:exitcode=66 "$$@"; \
		fi; \
	}; \
	for test in vlint/engine/*lifetime_test.v; do \
		bin=".build/vlint-tsan-$$(basename "$$test" _test.v)"; \
		'$(V)' $(V_PATH) -nocache -skip-running -gc none -cc gcc -cflags -O0 -cflags -fsanitize=thread \
			-o "$$bin" "$$test"; \
		run_tsan "$$bin"; \
	done; \
	'$(V)' $(V_PATH) -nocache -gc none -cc gcc -cflags -O0 -cflags -fsanitize=thread \
		-o .build/vlint-tsan cmd/vlint; \
	run_tsan .build/vlint-tsan --config vlint.toml .

fuzz: pin $(FLAT_DIR)/ready
	'$(V)' $(V_PATH) -nocache -skip-running -gc none -cc gcc -cflags -O0 -cflags -fsanitize=address,leak,undefined \
		-o .build/vlint-fuzz vlint/engine/fuzz_test.v
	FUZZ_ITERS="$${FUZZ_ITERS:-300}" FUZZ_SEED="$${FUZZ_SEED:-0x564c494e54}" VJOBS=4 \
		ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 LSAN_OPTIONS=exitcode=23:suppressions=scripts/v053-lsan.supp \
		UBSAN_OPTIONS=halt_on_error=1 .build/vlint-fuzz

drift-check:
	'$(DRIFT)' check .drift/contracts
	'$(DRIFT)' sweep check .drift/contracts --root . --flow

drift-gate: test
	'$(DRIFT)' gate .drift/contracts --events .build/events \
		--mutants .build/mutants.json --mutation-events .build/mut-events --explain

self-lint: build
	.build/vlint --config vlint.toml .

# Extra scripts/bench.sh flags, e.g. BENCH_ARGS='--runs 20 --baseline .build/bench-base.json'.
BENCH_ARGS ?=

bench:
	@$(MAKE) --no-print-directory build PROD=1
	scripts/bench.sh --json .build/bench.json $(BENCH_ARGS)

bridge-provenance:
	$(SHA256_CMD) -c bridges/drift_v/PROVENANCE.sha256 >/dev/null

check: fmt vet drift-check drift-gate self-lint bridge-provenance
