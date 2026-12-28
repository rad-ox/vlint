# vlint

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![V 0.5.3](https://img.shields.io/badge/V-0.5.3-5d87bf.svg)
[![95 rules](https://img.shields.io/badge/rules-95-2ea44f.svg)](#rule-catalogue)
[![GitHub Sponsors](https://img.shields.io/badge/Sponsor-rad--ox-ea4aaa?logo=githubsponsors)](https://github.com/sponsors/rad-ox)

Static AST and policy linter for V repositories, written in zero-dependency V (`-gc none`). Missing or invalid project policy fails closed.

- **95 rules:** 59 GC-independent (C FFI, portability, build recipes, correctness, performance) and 36 `-gc none` manual-memory rules (leaks, UAF, ownership, compiler/vlib version-pinned hazards).
- **Explicit policy (`vlint.toml`):** selects files, severities, compiler profile, overrides, and multi-profile matrices; no hidden fallback defaults.
- **Full-branch AST:** uses V 0.5.3's `v.flat` parser with `$if` branches preserved and per-file arena reclamation.

![vlint --trace output](docs/assets/trace-demo.svg)

## Quickstart

Build and install from source on Linux x86-64 (or download a release archive from [GitHub Releases](https://github.com/rad-ox/vlint/releases)):

```sh
git clone https://github.com/rad-ox/vlint.git && cd vlint
make toolchain && make build PROD=1 && make install
```

`make toolchain` downloads and verifies the pinned V compiler (`toolchain.lock`). `make install` installs `.build/vlint.prod` to `$PREFIX/bin` (`$HOME/.local/bin` by default).

In any V project:

```sh
vlint init --template gc-default-v053   # or gc-none-v053 / minimal
vlint check-config
vlint .
vlint explain ffi-tos-c-call-hazard
```

## CLI Reference

```text
vlint [options] [root_dir]
vlint check-config [--config <vlint.toml>] [root_dir]
vlint explain-path [--config <vlint.toml>] <rel_path> [root_dir]
vlint explain <rule-id>
vlint init --template <name> [--out <vlint.toml>]
vlint v-diff [--config <vlint.toml>] [--format text|json] <from> <to> [root_dir]
vlint fix (--diff|--apply) [--config <vlint.toml>] [--format text|json] [--jobs <N>] [root_dir]
vlint fix --diff --stdin-path <file> [root_dir]
vlint --list-rules [--verbose|-v|--markdown]
vlint --version|-V | --help|-h
```

| Flag | Purpose |
| --- | --- |
| `--config <path>` | Override `<root_dir>/vlint.toml`. |
| `--format text\|json\|github\|sarif` | Output format (`text` default, JSON, GitHub annotations, SARIF 2.1.0). |
| `--summary` | Aggregate counts by rule and severity (`text` or `json`). |
| `--files <p1,p2,...>` / `--files-from <path\|->` (`--null`, `-0`) | Lint specific files with same-directory context (use full-tree lint in CI). |
| `--stdin-path <file>` | Lint an unsaved buffer from stdin in place of `<file>`, reading sibling V and build files from disk. |
| `--jobs <N>` | Cap parallel worker shards. |
| `--trace` | Attach causal reasons and related locations (5 rules) plus build-file `trace_limits`. |
| `--compare-to <base_dir>` | Lint `base_dir` and `root_dir` together and report only `new`, `policy`, or `uncertain` findings. |
| `--matrix` | Lint every `[[matrix]]` entry in one pass and merge findings with `profiles` / `not_checked`. |
| `--check-suppressions` | Fail on stale `// vlint:allow(<rule>): <reason>` directives. |
| `--fail-on-warn` | Exit `1` on residual warnings (severities in reports stay unchanged). |
| `--baseline` / `--write-baseline` / `--check-baseline` / `--prune-baseline` | JSONL baseline ratchet and maintenance. |

**Exit codes:** `0` clean lint or successful maintenance · `1` error findings (or warnings with `--fail-on-warn`), stale baseline, or zero `check-config` matches · `2` operational/integrity failure (`VL-E001` missing policy, `VL-E002` unknown rule, `VL-E003` invalid args/policy/input, `VL-E004` unreadable input, `VL-E005` baseline failure, `VL-E006` `VL000` parse/directive error stopping `--compare-to`, `VL-E007` `vlint fix` safety refusal).

## Key Workflows

### Policy (`vlint.toml`)

See [`vlint.toml`](vlint.toml) for a complete example. Required keys: `version = 2`, `[profile].gc_none`, nonempty `[paths].include`, and at least one rule table (`[rules.build]`, `[rules.ffi]`, `[rules.memory]`, or flat `[rules]`). Unlisted rules default to `off`.

```toml
version = 2

[profile]
gc_none = true
v_version = "0.5.3"   # exact version or inclusive range, e.g. ">=0.5.3", "0.5.2..0.5.3"

[paths]
include = ["**/*.v"]
build_files = ["Makefile"]

[rules.build]
build-fast-math-fp-conflict = "error"

[rules.ffi]
ffi-tos-c-call-hazard = "error"

[rules.memory]
mem-loop-alloc = "warn"

[[override]]
glob = "**/*_test.v"
rules = { mem-loop-alloc = "off" }
```

Optional `[profile]` fields: `prod`, `banned_io_globs`, `monolith_main_max_files`, `monolith_main_max_imports`, `vlib_c_symbols`, `owned_string_slice_ctors`, `non_owning_string_sinks`, and `nonowning_containers`. Inline exceptions require a reason on the finding line or the line directly above: `// vlint:allow(mem-loop-alloc): bounded cold path`.

### Tracing (`--trace`)

`--trace` explains why a finding fired without changing findings, fingerprints, or exit codes. It emits `reason` and `related` in JSON/text, `relatedLocations` / `codeFlows` in SARIF, and `trace_limits` for unexpanded make functions or external scripts:

| Rule | Reason | Related locations |
| --- | --- | --- |
| `build-prod-assert-hazard` | `build-file` / `profile-prod` | `-prod` flag line (`flag`) and recipe using the variable (`recipe`). |
| `mem-push-free-uaf` | `owned-copy` / `unknown-origin` | Ordered copy (`origin`), stores (`retained`), and free (SARIF `codeFlows`). |
| `mem-borrowed-slice-uaf` | `borrowed-slice` | Ordered borrow/shallow-clone sites (`origin`). |
| `mem-elem-deep-free-uaf` | `elem-deep-free` | Ordered loop element free (`element-free`) → slice free (SARIF `codeFlows`). |
| `ffi-tos-c-call-hazard` | `tos-view` | View creation statement (`origin`; omitted for inline `tos(...)`). |

### PR Comparison (`--compare-to`)

`vlint --compare-to <base_dir> [root_dir]` lints both trees with one binary and reports only findings introduced by the change (`status`: `new` with `causes: ["build"|"code"]`, `policy`, or `uncertain`) while keeping `existing`, `resolved`, and `hidden` in summary counts. Build-file regressions anchor on the modified build line with affected V lines as `related`.

### Multi-Profile Matrix (`--matrix`) & V Upgrades (`v-diff`)

Declare `[[matrix]]` tables (`name` plus overrides of `gc_none`, `v_version`, `prod`) and run `vlint --matrix .` to lint all variants in a single read, merging findings with `profiles` and `not_checked`. Before upgrading V, run `vlint v-diff 0.5.3 0.5.4` to list rules that stop or start applying (check linked upstream issues before removing workarounds).

### Safe Fixes (`vlint fix`)

```sh
vlint fix --diff .                                       # preview unified diff + suggestions
vlint fix --apply .                                      # apply automatic fixes only (atomic write)
vlint fix --diff --stdin-path src/main.v --format json . < buffer.v
```

- **Automatic (written by `--apply`):** removes standalone stale `// vlint:allow(<rule>): <reason>` lines verified unused across `[profile]` and every `[[matrix]]` entry (including after bodyless `fn C.*` declarations). Refuses symlinks, concurrent external edits, or any edit that introduces new diagnostics (`VL-E007`).
- **Suggestions (previewed only, never written):** `cap` → `len` for `mem-copy-zero-len-bug`, and removing redundant `.clone()` for `mem-range-clone-leak` and `mem-map-key-clone-leak`.

### Baseline Ratchet, Pre-Commit & CI

- **Baseline:** `--write-baseline <file.jsonl>` to record debt, `[baseline].path` to ratchet in CI, `--check-baseline` to catch stale entries, `--prune-baseline` to shrink it.
- **Pre-commit:** `install -m 755 scripts/pre-commit-vlint.sh .git/hooks/pre-commit` (lints exact staged index bytes).
- **GitHub Actions (SARIF):** run `.build/vlint --format sarif . > vlint.sarif` (exit `<= 1` uploads via `github/codeql-action/upload-sarif`, preserving the lint step's exit code). On `pull_request`, check out `HEAD^1` into `$RUNNER_TEMP/base` and pass `--compare-to "$RUNNER_TEMP/base"` with a separate SARIF `category`.

## Development, Sanitizers & Benchmarks

| Target | Purpose |
| --- | --- |
| `make toolchain` / `make build PROD=1` | Install pinned V 0.5.3 toolchain / build release binary `.build/vlint.prod`. |
| `make fmt` / `make vet` / `make self-lint` | Format check, zero-output vet, and self-lint against `vlint.toml`. |
| `make test-unit` / `make test-ci` | Standalone unit tests / full suite with DRIFT Free (`drift show` + `drift check`). |
| `make check` | Full DRIFT Enterprise contract + mutation gate (`fmt`, `vet`, `drift-check`, `drift-gate`, `self-lint`, `bridge-provenance`). |
| `make lsan` | ASan + LSan + UBSan on lifetime suites (all 95 rules, `--trace`, `--matrix`, `fix`) and the CLI binary. |
| `make tsan` | ThreadSanitizer on parallel engine shards and full-repo CLI execution. |
| `make fuzz` | Seeded ASan + LSan + UBSan fuzzer (`FUZZ_SEED`, `FUZZ_ITERS`) over TOML/globs, engine, `fix`, and serial/parallel determinism. |
| `make bench` | Cold/warm `p50`/`p95`/RSS benchmark (`scripts/bench.sh`) on `full_tree`, `stdin_path`, and `compare_large_build` (supports `--json` and `--baseline` regression gating). |
| `scripts/ab_corpus.sh` | A/B comparison across pinned V repositories (`scripts/ab_corpus_manifest.txt`), with `--runs N` and `--summary-json`. |

See [CONTRIBUTING.md](CONTRIBUTING.md) for architecture, rule naming rules, and the zero-collision authoring recipe.

## Rule Catalogue

Generated by `vlint --list-rules --markdown`. Use `vlint explain <rule-id>` for rationale, version applicability, and fix hints.

| Rule | Category | Family | Impact | Risk | Contract | Origin | Upstream issue |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `build-comptime-guard-mismatch` | `build` | `build` | `correctness` | `high` | `vlint-rules-build` | `code_invariant` | - |
| `build-fast-math-fp-conflict` | `build` | `build` | `correctness` | `high` | `vlint-rules-build` | `code_invariant` | - |
| `build-monolith-main-perf` | `build` | `build` | `performance` | `medium` | `vlint-rules-build` | `code_invariant` | - |
| `build-os-suffix-hazard` | `build` | `build_platform` | `portability` | `medium` | `vlint-rules-build-platform` | `code_invariant` | - |
| `build-prod-assert-hazard` | `build` | `build` | `correctness` | `high` | `vlint-rules-build` | `code_invariant` | - |
| `build-prod-fp-contract-hazard` | `build` | `build` | `correctness` | `high` | `vlint-rules-build` | `code_invariant` | - |
| `build-prod-lto-perf` | `build` | `build` | `performance` | `medium` | `vlint-rules-build` | `compiler_bug` | https://github.com/vlang/v/issues/34194 |
| `build-submodule-vlib-conflict` | `build` | `build_shadow` | `portability` | `high` | `vlint-rules-build-shadow` | `code_invariant` | - |
| `build-sum-alias-hazard` | `build` | `build` | `correctness` | `high` | `vlint-rules-build` | `compiler_bug` | - |
| `build-test-global-hazard` | `build` | `build` | `correctness` | `medium` | `vlint-rules-build` | `code_invariant` | - |
| `build-vet-stdout-unchecked` | `build` | `build` | `correctness` | `high` | `vlint-rules-build` | `code_invariant` | - |
| `ffi-aligned-alloc-hazard` | `ffi` | `ffi` | `portability` | `high` | `vlint-rules-ffi` | `code_invariant` | - |
| `ffi-banned-io-hazard` | `ffi` | `ffi` | `safety` | `medium` | `vlint-rules-ffi` | `code_invariant` | - |
| `ffi-c-flag-hazard` | `ffi` | `ffi` | `portability` | `high` | `vlint-rules-ffi` | `code_invariant` | - |
| `ffi-c-fn-vlib-conflict` | `ffi` | `ffi` | `correctness` | `high` | `vlint-rules-ffi` | `code_invariant` | - |
| `ffi-const-align-abi` | `ffi` | `ffi` | `safety` | `critical` | `vlint-rules-ffi` | `code_invariant` | - |
| `ffi-div64-hi-unchecked` | `ffi` | `ffi_numeric` | `safety` | `high` | `vlint-rules-ffi-numeric` | `code_invariant` | - |
| `ffi-float-cast-unchecked` | `ffi` | `ffi` | `safety` | `high` | `vlint-rules-ffi` | `code_invariant` | - |
| `ffi-float-product-sign-bug` | `ffi` | `ffi_numeric` | `correctness` | `medium` | `vlint-rules-ffi-numeric` | `code_invariant` | - |
| `ffi-int-ptr-abi` | `ffi` | `ffi` | `safety` | `critical` | `vlint-rules-ffi` | `code_invariant` | - |
| `ffi-isa-header-hazard` | `ffi` | `ffi` | `portability` | `critical` | `vlint-rules-ffi` | `code_invariant` | - |
| `ffi-libc-v-free-mismatch` | `ffi` | `ffi` | `safety` | `high` | `vlint-rules-ffi` | `code_invariant` | - |
| `ffi-local-header-hazard` | `ffi` | `ffi_numeric` | `portability` | `high` | `vlint-rules-ffi-numeric` | `code_invariant` | - |
| `ffi-open-creat-hazard` | `ffi` | `ffi` | `safety` | `medium` | `vlint-rules-ffi` | `code_invariant` | - |
| `ffi-open-missing-cloexec` | `ffi` | `ffi` | `safety` | `high` | `vlint-rules-ffi` | `code_invariant` | - |
| `ffi-open-missing-nofollow` | `ffi` | `ffi` | `safety` | `medium` | `vlint-rules-ffi` | `code_invariant` | - |
| `ffi-tos-c-call-hazard` | `ffi` | `ffi` | `safety` | `critical` | `vlint-rules-ffi` | `code_invariant` | - |
| `ffi-win-macro-conflict` | `ffi` | `ffi_portability` | `portability` | `high` | `vlint-rules-ffi-portability` | `compiler_bug` | https://github.com/vlang/v/issues/33856 |
| `ffi-win-proto-conflict` | `ffi` | `ffi_portability` | `portability` | `high` | `vlint-rules-ffi-portability` | `compiler_bug` | https://github.com/vlang/v/issues/33872 |
| `mem-anon-slice-arg-leak` | `memory` | `memory_kernels` | `correctness` | `high` | `vlint-rules-memory-kernels` | `code_invariant` | - |
| `mem-append-uncapped-alloc` | `memory` | `memory_core` | `performance` | `high` | `vlint-rules-memory-core` | `code_invariant` | - |
| `mem-arena-protocol-hazard` | `memory` | `memory_hardware` | `safety` | `critical` | `vlint-rules-memory-hardware` | `code_invariant` | - |
| `mem-arena-reset-uaf` | `memory` | `memory_hardware` | `safety` | `critical` | `vlint-rules-memory-hardware` | `code_invariant` | - |
| `mem-borrowed-slice-uaf` | `memory` | `memory_lifetime` | `safety` | `critical` | `vlint-rules-memory-lifetime` | `code_invariant` | - |
| `mem-builder-buf-leak` | `memory` | `memory_alloc` | `correctness` | `high` | `vlint-rules-memory-alloc` | `code_invariant` | - |
| `mem-builder-str-leak` | `memory` | `memory_alloc` | `correctness` | `medium` | `vlint-rules-memory-alloc` | `code_invariant` | - |
| `mem-bytestr-buf-leak` | `memory` | `memory_alloc` | `correctness` | `high` | `vlint-rules-memory-alloc` | `code_invariant` | - |
| `mem-chained-array-alloc` | `memory` | `memory_alloc` | `performance` | `medium` | `vlint-rules-memory-alloc` | `code_invariant` | - |
| `mem-conditional-map-destroy-leak` | `memory` | `memory_collections` | `correctness` | `high` | `vlint-rules-memory-collections` | `code_invariant` | - |
| `mem-const-cap-grow-leak` | `memory` | `memory_core` | `correctness` | `medium` | `vlint-rules-memory-core` | `code_invariant` | - |
| `mem-copy-zero-len-bug` | `memory` | `memory_alloc` | `correctness` | `high` | `vlint-rules-memory-alloc` | `code_invariant` | - |
| `mem-direct-array-oob` | `memory` | `memory_hardware` | `safety` | `critical` | `vlint-rules-memory-hardware` | `code_invariant` | - |
| `mem-double-map-perf` | `memory` | `memory_alloc` | `performance` | `medium` | `vlint-rules-memory-alloc` | `code_invariant` | - |
| `mem-elem-deep-free-uaf` | `memory` | `memory_lifetime` | `safety` | `critical` | `vlint-rules-memory-lifetime` | `code_invariant` | - |
| `mem-error-return-leak` | `memory` | `memory_kernels` | `correctness` | `high` | `vlint-rules-memory-kernels` | `code_invariant` | - |
| `mem-fixed-array-slice-leak` | `memory` | `memory_kernels` | `correctness` | `high` | `vlint-rules-memory-kernels` | `compiler_bug` | https://github.com/vlang/v/issues/35421 |
| `mem-for-sorted-alloc` | `memory` | `memory_alloc` | `performance` | `medium` | `vlint-rules-memory-alloc` | `code_invariant` | - |
| `mem-generic-fixed-array-leak` | `memory` | `memory_collections` | `correctness` | `high` | `vlint-rules-memory-collections` | `compiler_bug` | https://github.com/vlang/v/issues/33697 |
| `mem-interface-box-leak` | `memory` | `memory_tasks` | `correctness` | `high` | `vlint-rules-memory-tasks` | `compiler_bug` | https://github.com/vlang/v/issues/33855 |
| `mem-interp-sink-leak` | `memory` | `memory_alloc` | `correctness` | `medium` | `vlint-rules-memory-alloc` | `code_invariant` | - |
| `mem-into-direct-alloc` | `memory` | `memory_alloc` | `performance` | `medium` | `vlint-rules-memory-alloc` | `code_invariant` | - |
| `mem-io-break-hazard` | `memory` | `memory_tasks` | `correctness` | `medium` | `vlint-rules-memory-tasks` | `vlib_bug` | https://github.com/vlang/v/issues/33857 |
| `mem-iterator-receiver-leak` | `memory` | `memory_collections` | `correctness` | `medium` | `vlint-rules-memory-collections` | `code_invariant` | - |
| `mem-linear-slice-perf` | `memory` | `memory_alloc` | `performance` | `medium` | `vlint-rules-memory-alloc` | `code_invariant` | - |
| `mem-loop-alloc` | `memory` | `memory_core` | `performance` | `high` | `vlint-rules-memory-core` | `code_invariant` | - |
| `mem-loop-case-alloc` | `memory` | `memory_alloc` | `performance` | `medium` | `vlint-rules-memory-alloc` | `code_invariant` | - |
| `mem-loop-clone-alloc` | `memory` | `memory_core` | `performance` | `high` | `vlint-rules-memory-core` | `code_invariant` | - |
| `mem-loop-concat-alloc` | `memory` | `memory_alloc` | `performance` | `medium` | `vlint-rules-memory-alloc` | `code_invariant` | - |
| `mem-loop-defer-hazard` | `memory` | `memory_alloc` | `safety` | `high` | `vlint-rules-memory-alloc` | `compiler_bug` | - |
| `mem-loop-invariant-alloc` | `memory` | `memory_alloc` | `performance` | `medium` | `vlint-rules-memory-alloc` | `code_invariant` | - |
| `mem-loop-runes-alloc` | `memory` | `memory_alloc` | `performance` | `medium` | `vlint-rules-memory-alloc` | `code_invariant` | - |
| `mem-map-delete-exit-leak` | `memory` | `memory_collections` | `correctness` | `high` | `vlint-rules-memory-collections` | `compiler_bug` | https://github.com/vlang/v/issues/35687 |
| `mem-map-key-clone-leak` | `memory` | `memory_alloc` | `correctness` | `high` | `vlint-rules-memory-alloc` | `code_invariant` | - |
| `mem-map-keys-alloc` | `memory` | `memory_alloc` | `performance` | `medium` | `vlint-rules-memory-alloc` | `code_invariant` | - |
| `mem-map-values-alloc` | `memory` | `memory_alloc` | `performance` | `medium` | `vlint-rules-memory-alloc` | `code_invariant` | - |
| `mem-narrow-result-leak` | `memory` | `memory_collections` | `correctness` | `medium` | `vlint-rules-memory-collections` | `compiler_bug` | https://github.com/vlang/v/issues/33658 |
| `mem-nonowning-container-leak` | `memory` | `memory_collections` | `correctness` | `high` | `vlint-rules-memory-collections` | `code_invariant` | - |
| `mem-noscan-generic-hazard` | `memory` | `memory_kernels` | `safety` | `high` | `vlint-rules-memory-kernels` | `code_invariant` | - |
| `mem-or-discard-codegen-bug` | `memory` | `memory_collections` | `correctness` | `high` | `vlint-rules-memory-collections` | `compiler_bug` | https://github.com/vlang/v/issues/33698 |
| `mem-or-err-leak` | `memory` | `memory_core` | `correctness` | `high` | `vlint-rules-memory-core` | `code_invariant` | - |
| `mem-posix-stat-leak` | `memory` | `memory_core` | `correctness` | `medium` | `vlint-rules-memory-core` | `compiler_bug` | https://github.com/vlang/v/issues/33522 |
| `mem-probe-loop-hazard` | `memory` | `memory_collections` | `correctness` | `medium` | `vlint-rules-memory-collections` | `code_invariant` | - |
| `mem-push-free-uaf` | `memory` | `memory_lifetime` | `safety` | `critical` | `vlint-rules-memory-lifetime` | `code_invariant` | - |
| `mem-range-affix-alloc` | `memory` | `memory_alloc` | `performance` | `high` | `vlint-rules-memory-alloc` | `code_invariant` | - |
| `mem-range-clone-leak` | `memory` | `memory_alloc` | `correctness` | `high` | `vlint-rules-memory-alloc` | `code_invariant` | - |
| `mem-range-probe-alloc` | `memory` | `memory_alloc` | `performance` | `high` | `vlint-rules-memory-alloc` | `code_invariant` | - |
| `mem-range-result-leak` | `memory` | `memory_alloc` | `correctness` | `high` | `vlint-rules-memory-alloc` | `code_invariant` | - |
| `mem-result-ierror-hazard` | `memory` | `memory_tasks` | `correctness` | `high` | `vlint-rules-memory-tasks` | `code_invariant` | - |
| `mem-signed-add-overflow` | `memory` | `memory_kernels` | `safety` | `high` | `vlint-rules-memory-kernels` | `code_invariant` | - |
| `mem-slice-delete-zero-perf` | `memory` | `memory_alloc` | `performance` | `medium` | `vlint-rules-memory-alloc` | `code_invariant` | - |
| `mem-sort-join-alloc` | `memory` | `memory_alloc` | `performance` | `medium` | `vlint-rules-memory-alloc` | `code_invariant` | - |
| `mem-spawn-stack-addr-leak` | `memory` | `memory_tasks` | `correctness` | `high` | `vlint-rules-memory-tasks` | `compiler_bug` | https://github.com/vlang/v/issues/35004 |
| `mem-split-index-alloc` | `memory` | `memory_alloc` | `performance` | `medium` | `vlint-rules-memory-alloc` | `code_invariant` | - |
| `mem-string-bytes-alloc` | `memory` | `memory_alloc` | `performance` | `medium` | `vlint-rules-memory-alloc` | `code_invariant` | - |
| `mem-struct-ptr-eq-hazard` | `memory` | `memory_tasks` | `safety` | `critical` | `vlint-rules-memory-tasks` | `compiler_bug` | https://github.com/vlang/v/issues/33854 |
| `mem-struct-reset-map-leak` | `memory` | `memory_collections` | `correctness` | `high` | `vlint-rules-memory-collections` | `code_invariant` | - |
| `mem-to-wide-buf-leak` | `memory` | `memory_core` | `correctness` | `high` | `vlint-rules-memory-core` | `code_invariant` | - |
| `mem-typed-array-uaf` | `memory` | `memory_alloc` | `safety` | `critical` | `vlint-rules-memory-alloc` | `code_invariant` | - |
| `mem-uninit-voidptr-hazard` | `memory` | `memory_tasks` | `correctness` | `medium` | `vlint-rules-memory-tasks` | `code_invariant` | - |
| `mem-unsafe-mut-alias-hazard` | `memory` | `memory_lifetime` | `safety` | `high` | `vlint-rules-memory-lifetime` | `code_invariant` | - |
| `mem-unsigned-add-overflow` | `memory` | `memory_collections` | `safety` | `high` | `vlint-rules-memory-collections` | `code_invariant` | - |
| `mem-unsigned-mul-overflow` | `memory` | `memory_collections` | `safety` | `high` | `vlint-rules-memory-collections` | `code_invariant` | - |
| `mem-vcalloc-unchecked` | `memory` | `memory_collections` | `safety` | `high` | `vlint-rules-memory-collections` | `code_invariant` | - |
| `mem-view-owner-free-uaf` | `memory` | `memory_hardware` | `safety` | `critical` | `vlint-rules-memory-hardware` | `code_invariant` | - |
| `mem-vlib-log-leak` | `memory` | `memory_tasks` | `correctness` | `high` | `vlint-rules-memory-tasks` | `vlib_bug` | https://github.com/vlang/v/issues/33871 |
