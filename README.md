# vlint

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![V 0.5.3](https://img.shields.io/badge/V-0.5.3-5d87bf.svg)
[![GitHub Sponsors](https://img.shields.io/badge/Sponsor-rad--ox-ea4aaa?logo=githubsponsors)](https://github.com/sponsors/rad-ox)

Static AST and policy linter for V repositories, written in zero-dependency V (`-gc none`). Missing or invalid project policy fails closed.

Covers C FFI, portability, build recipes, correctness, and performance under default GC, plus manual-memory ownership, UAF, leak, and version-pinned compiler/vlib hazards when `[profile] gc_none = true`.

![vlint --trace output](.github/assets/trace-demo.svg)

## Quickstart

Download a release archive (`linux-x64`, `linux-arm64`, `macos-arm64`) from [GitHub Releases](https://github.com/rad-ox/vlint/releases), or build from source (Linux x64/arm64, macOS arm64/x64):

```sh
git clone https://github.com/rad-ox/vlint.git && cd vlint
make toolchain && make build PROD=1 && make install
```

In your V project:

```sh
vlint init --template gc-default-v053   # or gc-none-v053 / minimal
vlint check-config
vlint .
```

## Commands

Run `vlint --help` for the full option list and `vlint explain <rule-id>` for offline rule documentation.

```sh
vlint .                                       # lint repository (text, json, github, sarif)
vlint --trace .                               # attach causal reasons, related lines, and codeFlows
vlint --compare-to <base_dir> .               # PR diff: report only new, policy, or uncertain findings
vlint --matrix .                              # lint all [[matrix]] profile variants in one pass
vlint --stdin-path src/main.v --format json . # lint unsaved editor buffer with disk context
vlint fix --diff . | vlint fix --apply .      # preview suggestions / remove stale vlint:allow lines
vlint v-diff <from> <to>                      # list rules that start or stop applying between V versions
vlint check-config | explain-path <path>      # validate policy and inspect path/override resolution
```

**Exit codes:** `0` clean lint or maintenance · `1` error findings (or warnings with `--fail-on-warn`), stale baseline, or zero `check-config` matches · `2` operational/integrity failure (`VL-E001`–`VL-E007`).

## Policy & Workflows

Policy lives in `vlint.toml` (`version = 2`, explicit `[profile]`, `[paths]`, and `[rules.*]`; unlisted rules default to `off`). See [`vlint.toml`](vlint.toml) for a complete example:

```toml
version = 2

[profile]
gc_none = true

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

- **Inline suppressions:** `// vlint:allow(<rule-id>): <reason>` on the diagnostic line or the line above (`--check-suppressions` catches stale ones; `vlint fix --apply` removes standalone stale directives).
- **Baseline ratchet:** `--write-baseline`, `[baseline].path`, `--check-baseline`, and `--prune-baseline`.
- **Pre-commit & CI:** install `scripts/pre-commit-vlint.sh` as `.git/hooks/pre-commit`, or upload `--format sarif` (and `--compare-to` on pull requests) in GitHub Actions.

<details>
<summary>GitHub Actions SARIF workflow example</summary>

```yaml
name: vlint
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  lint:
    runs-on: ubuntu-26.04
    env:
      VLINT_VERSION: 0.5.4
    steps:
      - uses: actions/checkout@v4
      - name: Install vlint
        run: |
          base="https://github.com/rad-ox/vlint/releases/download/v${VLINT_VERSION}"
          pkg="vlint-${VLINT_VERSION}-linux-x64.tar.gz"
          curl -fsSL -o "${RUNNER_TEMP}/${pkg}" "${base}/${pkg}"
          curl -fsSL -o "${RUNNER_TEMP}/SHA256SUMS" "${base}/SHA256SUMS"
          (cd "${RUNNER_TEMP}" && grep "  ${pkg}\$" SHA256SUMS | sha256sum --strict -c -)
          tar -xzf "${RUNNER_TEMP}/${pkg}" -C "${RUNNER_TEMP}" --strip-components=2 "vlint-${VLINT_VERSION}-linux-x64/bin/vlint"
          chmod 755 "${RUNNER_TEMP}/vlint"
      - name: Run vlint
        run: "${RUNNER_TEMP}/vlint" --format sarif . > "${RUNNER_TEMP}/vlint.sarif"
      - name: Upload SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: ${{ runner.temp }}/vlint.sarif
```

</details>

## Development

Key `Makefile` targets: `make fmt`, `make vet`, `make self-lint`, `make test-unit`, `make test-ci`, `make check` (DRIFT gate), `make lsan`, `make tsan`, `make fuzz`, `make bench`, and `scripts/ab_corpus.sh`. See [CONTRIBUTING.md](.github/CONTRIBUTING.md) for architecture and rule authoring.

## Rule Catalogue

`mem-interface-close-leak` warns only when the project targets exactly V 0.5.3 with `gc_none = true`. It flags local non-generic interface `close()` declarations and `.close()` calls on visibly by-value receivers: typed parameters or explicit interface conversions for same-file interfaces and known vlib interfaces such as `net.Connection`, `pool.ConnectionPoolable`, and `db.Driver`. It skips concrete types, pointer or `mut` parameters, `mut` captures, and receivers that may be smart-cast. It does not infer types from factory calls or resolve arbitrary imports. The DRIFT contract binding is pending owner approval.

<details>
<summary>Expand full rule catalogue (generated by <code>vlint --list-rules --markdown</code>)</summary>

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
| `build-unsafe-call-hazard` | `build` | `build` | `safety` | `high` | `vlint-rules-build` | `code_invariant` | - |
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
| `mem-concurrent-slice-hazard` | `memory` | `memory_tasks` | `safety` | `high` | `vlint-rules-memory-tasks` | `vlib_bug` | - |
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
| `mem-hidden-memdup-leak` | `memory` | `memory_tasks` | `correctness` | `high` | `vlint-rules-memory-tasks` | `compiler_bug` | https://github.com/vlang/v/issues/35499 |
| `mem-interface-box-leak` | `memory` | `memory_tasks` | `correctness` | `high` | `vlint-rules-memory-tasks` | `compiler_bug` | https://github.com/vlang/v/issues/33855 |
| `mem-interface-close-leak` | `memory` | `memory_tasks` | `correctness` | `high` | `pending owner approval` | `compiler_bug` | - |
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
| `mem-vlib-os-list-leak` | `memory` | `memory_tasks` | `correctness` | `high` | `vlint-rules-memory-tasks` | `vlib_bug` | https://github.com/vlang/v/issues/38712 |

</details>
