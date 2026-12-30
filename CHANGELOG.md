# Changelog

User-visible changes, newest release first.

## 0.5.4 — 2026-12-30

- Add `mem-vlib-os-list-leak` (`memory_tasks`, V 0.5.3, `-gc none`; 96 rules; `vlang/v#38712`): `os.read_lines` leaks its 128 KiB read buffer and superseded line arrays, and `os.walk_ext` leaks listings and intermediate paths, even when the caller frees the result. Template severity is `warn`; an explicit policy must list the rule to enable it.
- Fix a false positive in `mem-error-return-leak`: a rollback that delegates to a `free_*` / `destroy_*` helper, called as a statement with the allocation as a direct argument, now counts as a release. A helper with such a name that frees only part of its argument is not detected.
- Multi-platform pinned toolchains (`linux-x64`, `linux-arm64`, `macos-arm64`, `macos-x64`), portable deterministic packaging (`scripts/package.sh` + `scripts/prepare-flat.sh`), and parallel release binaries for `linux-x64`, `linux-arm64`, and `macos-arm64`.
- README: document multi-platform releases and add a ready-to-use GitHub Actions SARIF workflow example.

## 0.5.3 — 2026-12-27

No new rules (95). Ordinary lint output, exit codes, and baseline files are unchanged.

- Speed up `--compare-to` on large build files with hundreds of `-prod` / `-ffast-math` recipes, shared variable chains, and target-scoped overrides: replace repeated full-file rescans with a shared indexed build-flag reader in `vlint/rules/` and a single reach graph in `compare.v`, cutting 300–400 recipe comparison runs from multi-second / >10s down to ~0.04–0.5s with byte-identical output and ~11x lower peak RSS.
- Extend `--trace` from 3 to 5 rules: add borrow-origin locations (`role: "origin"`) for `mem-borrowed-slice-uaf` and ordered element-free code flows (`role: "element-free"`, SARIF `codeFlows`) for `mem-elem-deep-free-uaf`.
- Extend `vlint fix`:
  - Remove stale standalone `// vlint:allow(...)` directives directly following bodyless `fn C.*` declarations by scanning real comments via `v.scanner`.
  - Add non-applying `.clone()` removal suggestions (`FixMode.suggestion`) for `mem-range-clone-leak` and `mem-map-key-clone-leak`.
- Add `make bench` (`scripts/bench.sh`: cold/warm `p50`/`p95`/RSS over `full_tree`, `stdin_path`, and `compare_large_build` with `--baseline` regression gating) and `--summary-json` in `scripts/ab_corpus.sh`.
- Rewrite `README.md` to be concise and aligned with `v0.5.3`.

## 0.5.2 — 2026-12-25

- Add `mem-const-cap-grow-leak` (`memory_core`, all V versions, `-gc none`): a slice initialized with a constant `cap:` and appended with `<<` in a loop without `flags.set(.noslices)` leaks every superseded backing array when it grows past `cap`. Because an outer caller-owned arena cannot be seen locally, the rule is `off` in templates; enable it in `[rules.memory]` for non-arena `-gc none` codebases.
- Fix `-gc none` leaks and inline-table ownership bugs in `vlint/config/toml.v`: set `.noslices` on growing parser slices (`rules_raw`, `raw_overrides`, `items`, `tbl`, `parts`) and fix `ok` placement in inline-table parsing so malformed inline tables do not leak and empty `rules = {}` tables are not freed prematurely.
- Hardening & CI: add `make tsan` (ThreadSanitizer on parallel engine shards and CLI), expand `make lsan` (all rules, `--trace`, `--matrix`, `fix`, full policy parsing, and CLI binary), and add `make fuzz` (seeded ASan+LSan+UBSan fuzzer on config, engine, fix, and serial/parallel determinism).

## 0.5.1 — 2026-12-25

- Add `mem-probe-loop-hazard` (`memory_collections`, all V versions, GC or `-gc none`): a `for {}` or `for cond {}` loop that advances an index with `(i + step) & mask` or `(i + step) % n`, reads an array element with it, and has no bound on the slots visited never ends when the table is full and the key is absent. A load factor guaranteed elsewhere cannot be seen, so the rule is `off` in templates; enable it in `[rules.memory]`.
- Add `mem-interp-sink-leak` (`memory_alloc`, all V versions, `-gc none`): a string interpolation passed directly to builtin `print`, `println`, `eprint`, or `eprintln` outside loops leaks its temporary string under `-gc none`. Template severity is `off` (project opt-in); bind the string to a local and free it, or print the parts separately.

## 0.5.0 — 2026-12-22

No new rules (92). Ordinary lint output, exit codes, and baseline files are unchanged.

- Add `vlint fix`. `--diff` previews and never writes; `--apply` writes automatic fixes only.
  - The only automatic fix deletes a line that holds nothing but a `vlint:allow` directive that is stale in `[profile]` and in every `[[matrix]]` entry.
  - For `mem-copy-zero-len-bug`, replacing `cap` with `len` is a suggestion and is never applied.
  - The result is linted in memory before anything is written. Files are replaced atomically and keep their permissions and line endings. An input that does not parse or changed since it was linted fails with the new code `VL-E007` and exit `2`.
- Add `[[matrix]]` policy entries (`gc_none`, `v_version`, `prod`) and `--matrix`: each finding is reported once, with the entries that show it and the entries where its rule was not checked.
- Add `--stdin-path <file>`: lint an unsaved editor buffer read from stdin, with context from disk.
- Add `vlint v-diff <from> <to>`: list the enabled rules that stop or start applying between two V versions, with their upstream issues.
- Fix per-rule totals in `scripts/ab_corpus.sh` with a single run: a rule reported as both `warn` and `error` lost one of its counts and could hide a regression in the summary.
- README: document the three rules that `--trace` explains and correct the count of `-gc none` rules.

Known limits: `vlint fix` keeps a stale directive that directly follows a C function declaration without a body. `--compare-to` can take tens of seconds on a build file with hundreds of `-prod` lines or variable references that all change at once.

## 0.4.1 — 2026-12-22

- Add `mem-map-delete-exit-leak` (`memory_collections`, V 0.5.3 `-gc none`, `compiler_bug`, `error`, [vlang/v#35687](https://github.com/vlang/v/issues/35687)): when a `for k, v in m` body deletes from `m`, V iterates over a copy of the map and frees it only after the loop. The rule flags each `return`, `!`/`?` propagation, and labelled jump that leaves the loop and leaks the copy.
- Fix a `mem-push-free-uaf` false positive on an immutable `item := flag.str()`: `bool.str()` returns a literal, so freeing it is a no-op. `mut` bindings are still reported.
- Correct the advice of `mem-map-keys-alloc`: iterating a map directly clones each string key, so without GC each key must be released with `unsafe { k.free() }` unless an arena owns it.
- Tests: the `--compare-to` time limit no longer fails on loaded machines.

## 0.4.0 — 2026-12-22

No new rules (91). Without the new flags, text, JSON, SARIF, and GitHub output, exit codes, and baseline files are unchanged.

- Fix a panic on build files with CRLF line endings and a blank line when `build-fast-math-fp-conflict` or `build-prod-lto-perf` is enabled (both are in the `gc-none-v053` template). vlint exited with `1` and no report, which CI could mistake for lint findings.
- Add `--trace`: findings carry a `reason` and related locations in text, JSON, SARIF (`relatedLocations`, and `codeFlows` for ordered steps), and GitHub output.
  - `build-prod-assert-hazard` points to the build line that sets `-prod` and to the recipe that takes it from a variable.
  - `mem-push-free-uaf` lists the copy, each store, and the free in source order, or reports `unknown-origin`.
  - `ffi-tos-c-call-hazard` points to the statement that created the view.
  - `trace_limits` names what the analysis could not resolve: make functions that mention `-prod`, and recipes that name a `.sh` or `.vsh` script.
- Add `--compare-to <base_dir>`: lint two checkouts with the same binary and report only what the change introduces.
  - New findings state their cause (`code`, `build`, or both). Findings caused by a build change are grouped on the build line, so they appear in a pull request diff.
  - Effects of policy or suppression changes are reported as `policy` and do not fail the comparison. Existing, resolved, and hidden findings appear only in the counts.
  - An unparseable tree on either side fails with the new error code `VL-E006` and exit `2`.
- Corpus harness: add a manifest pinned to commit SHAs, `--runs <N>` with p50/p95 and peak RSS, and a list of the findings that changed between two binaries.
- `make lsan` now runs every `vlint/engine/*lifetime_test.v`.

Known limits: the `external-script` note is missing for a lone brace inside a make function in an inline recipe header, and for `.RECIPEPREFIX` reset before the first target. When a recipe line prints `-prod` before running `v -prod`, `--compare-to` can report the column of the printed text.

## 0.3.11 — 2026-12-21

- Fix heap-use-after-free in `build_platform_rules_test.v` and `build_vlib_shadow_rules_test.v` where capturing closures passed to `drift_v.run_drift_case` were allocated after `scratch.push()`, causing `closure_live_set` entries to be freed with the local scratch arena (`mremap_chunk(): invalid pointer` on glibc/Ubuntu 24.04).

## 0.3.10 — 2026-12-21

- Fix `.prefix_expr` AST traversal bug where `.prefix_expr` was grouped with `.expr_stmt`/`.return_stmt` visiting `raw.expr` instead of `raw.right`: fixed `check_narrow_result_leak_node` (`mem-narrow-result-leak`, including negated propagation `!narrow_fn()!`), `tasks_classify_ptr_operand`, `check_struct_ptr_eq_node`, `check_iface_box_node`, and `check_io_break_node`, with regression tests.
- Add `build-prod-assert-hazard` (`build`, `code_invariant`, `warn`): flags `assert` statements in non-test files when `[profile].prod = true` or a policy build file invokes `v -prod` (comment-stripped exact flag parsing, also loaded as context in `--files` mode).
- Add `build-sum-alias-hazard` (`build`, `0.5.3`, `compiler_bug`, `error`): extends `prepare.v` with an intra-root `TypeAliases` index (preserving builtins unprefixed and resolving import aliases) and flags sum-type declarations with alias-equivalent variants as well as `is AliasVariant` expressions on colliding aliased variants.
- Add `build-test-global-hazard` (`build`, `code_invariant`, opt-in) and `build-monolith-main-perf` (`build`, `code_invariant`, opt-in via `[profile].monolith_main_max_files` / `monolith_main_max_imports`): flag process-global mutations (`os.chdir`/`os.setenv`/`os.unsetenv`) in `*_test.v` files and monolithic `module main` directories that force white-box tests to recompile oversized closures.
- Add Safe I/O FFI rules (`ffi`, `code_invariant`): `ffi-open-missing-cloexec` (`error`), `ffi-open-missing-nofollow` (`warn`, non-literal paths), `ffi-open-creat-hazard` (`warn`, `O_CREAT` without `O_EXCL`), and `ffi-banned-io-hazard` (`warn`, configurable `[profile].banned_io_globs` for `os.read_file`, `os.read_bytes`, `os.read_lines`, `os.open`, `os.create`, `os.open_file`, `os.open_append`, `os.cp`, `os.mv`, `os.truncate`, `os.write_file*`, including selective `import os { ... }` and `check-config` warning when enabled with empty globs); supports `C.open`, `C.open64`, `C.openat`, `C.creat`, lowercase `fcntl.o_*` flags, local/const flag resolution, and `unknown` tracking to suppress false positives; adds `'cloexec'` and `'nofollow'` to `rule_defect_suffixes`.
- Populate `vlib_c_symbols` in `vlint init` policy templates and `vlint.toml` with the POSIX symbols declared in `vlib/builtin` (`open`, `read`, `write`, `close`, `lstat`, `stat`, `rename`, `mkdir`, `rmdir`, `fcntl`, `dup2`, `pipe`).
- Add `mem-into-direct-alloc` (`memory_alloc`, `code_invariant`, `warn`): reuses the `mem-loop-*` allocation classifiers to flag direct heap allocations (non-zero `[]T{len:/cap:}`, dynamic array literals, `.clone()` on allocating receiver types, string concatenation/interpolation, allocating methods, including inside struct-init fields) inside `*_into` functions.
- Performance & `-gc none` hardening: add file-level sharding for large-directory repositories (`StorageProgram.clone_for_lint`), bounded full-tree `FlatAst` and `MemFlatTree` caching, O(1) per-file `Policy.bind_file` rule resolution, parallel inline-suppression scanning, reusable per-shard scratch arenas, O(P·S) memoized `match_glob`, and batched `git cat-file --batch` snapshot restoration in `scripts/pre-commit-vlint.sh`.
- Fix `-gc none` memory leaks in `format_text`, `build_summary_rows`, `format_github`, `format_json`, `format_summary_text`, `format_summary_json`, and `format_baseline_jsonl` (verified under ASan/LSan/UBSan via expanded `lifetime_test.v`), and add parser robustness tests for TOML, JSONL baseline, and Makefile parsers.
- Expand CI and release workflows to run all 23 V test files (`make test-ci` using pinned DRIFT Free v0.17.0 `drift show` + `drift check`), enforce `v.mod` ↔ `config.vlint_version` parity, remove remaining `-W` notices on `vlint/` and `cmd/`, and split large engine/config/rule modules into focused files.

## 0.3.9 — 2026-12-21

- Extend `mem-fixed-array-slice-leak` (`memory_kernels`, `-gc none`, `compiler_bug`, `error`, [vlang/v#35421](https://github.com/vlang/v/issues/35421)) to flag all fixed-size array slices (`arr[..]`, `arr[a..b]`) across bindings, assignments, `return`, struct fields, `for ... in`, and anonymous call arguments, and fix its diagnostic hint to recommend a borrowed view (`.nofree | .nogrow`), explicit copy into `[]T{len: n}`, or passing by value instead of binding and calling `.free()` (which is a no-op because `.is_slice` is set).
- Add `mem-nonowning-container-leak` (`memory_collections`, `-gc none`, `code_invariant`, `error`) with explicit `[profile].nonowning_containers` policy configuration (including `vlint init` template support and strict `check-config` validation): flags instantiations of configured non-owning generic containers and constructors with heap-owning type arguments (`string`, `[]T`, `map[K]V`, or structs in the lint root directly/transitively containing heap fields or defining `destroy()`/`free()`/`close()`), while staying silent on POD types, unresolvable external types, and empty policy lists.
- Improve `mem-or-err-leak` precision by accepting direct outer-variable ownership transfers (`failure = err`, `state.err = err`) inside `or {}` blocks while continuing to flag blank discards (`_ = err`), locals declared inside the `or {}` block, and non-transfer expressions (`err.msg()`, `wrap(err)`).
- Evaluate and defer optional `mem-sumtype-alias-is-hazard`: parser-only `v.flat` ASTs lack full expression typing to distinguish `x` of an aliased sum type from unrelated sum types containing `Base` without false positives, and V 0.5.3 returned `true` for `s is Base` on `type Alias = Base; type Sum = Base | Alias` in our probe.

## 0.3.8 — 2026-12-21

- Add `ffi-libc-v-free-mismatch` (`ffi`, `code_invariant`, `error`): detects libc-allocated pointers (`C.malloc`, `C.calloc`, `C.realloc`, `C.aligned_alloc`, `C.strdup`, `C.strndup`, `C.realpath(..., nil)`) released via V's `free()`/`builtin.free()` or returned directly as owned V strings via `tos()` instead of `C.free()` + `tos_clone()`.
- Add `mem-struct-reset-map-leak` (`memory_collections`, `-gc none`, `code_invariant`, `error`): detects `receiver = StructType{}` / `*receiver = StructType{}` resets inside `destroy`/`free`/`close` methods when `StructType` directly or transitively embeds a by-value `map[K]V` field (intra-module or cross-module), which re-allocates 160 B per map via `new_map()` under `-gc none`.
- Add `mem-conditional-map-destroy-leak` (`memory_collections`, `-gc none`, `code_invariant`, `error`): detects `destroy`/`free`/`close` methods that guard `.free()`/`.destroy()`/`.close()` of a direct by-value `map[K]V` or map-bearing struct field behind a condition skipped on default-initialized instances (e.g., `if s.has_font`, `if !s.configured { return }`, `if s.m.len > 0`), while allowing idempotent guards (`if s.destroyed { return }`, `if !s.destroyed`), nullable-pointer indirections (`if s.inner != unsafe { nil }`), and explicit `= true` defaults.
- Document `mem-or-err-leak` boundary: unnamed-`err` `or { continue }` / `or { return }` / `or { break }` blocks remain intentionally excluded because parser-only `v.flat` ASTs cannot disambiguate Option (`?T`) from Result (`!T`) on external calls or distinguish static/sentinel `IError` returns without false positives.

## 0.3.7 — 2026-12-19

- Add `mem-range-clone-leak` (`memory_alloc`, `code_invariant`, `error`): detects `.clone()` chained directly on a string range slice (`s[a..b].clone()`), which allocates a second copy and leaks the intermediate slice under `-gc none` while allowing array range clones (`arr[a..b].clone()`).
- Add `mem-map-key-clone-leak` (`memory_alloc`, `code_invariant`, `error`): detects `.clone()` passed as a map key (`m[k.clone()] = v`, `m[k.clone()]`, `k.clone() in m`), which leaks the temporary clone because `map_set` clones keys internally and lookups never take ownership.

## 0.3.6

- Add `mem-spawn-stack-addr-leak` (`memory_tasks`, V 0.5.3 `-gc none`, `compiler_bug`): detects stack-local addresses (`&local`, `voidptr(&local)`, `mut local`, or local slices/aggregates holding `&local`) flowing into `spawn` / `go` arguments where V 0.5.3 `mark_spawn_argument_address_escapes` silently heap-promotes the local via `memdup` without a matching `free` ([vlang/v#35004](https://github.com/vlang/v/issues/35004)).
- Add `mem-uninit-voidptr-hazard` (`memory_tasks`, `code_invariant`, `warn`): detects `[]Struct{len: ...}` allocations without `init:` when `Struct` declares a `voidptr` field with no default value.
## 0.3.5 — 2026-12-17

- Extend `build-comptime-guard-mismatch` to check `_d_` / `_notd_` compile-time flag files (`vlint/rules/build_rules.v`).
- Add `build-prod-lto-perf` (`[rules.build]`) to detect `-prod` monolithic builds missing `-fno-lto` (`vlang/v#34194`).
- Add `mem-unsafe-mut-alias-hazard` (`[rules.memory]`) to detect `&mut` pointer aliasing hazards across `unsafe` / `spawn` boundaries.
- Handle quoted environment variable assignments in `build_compiler_args`.

## 0.3.4 — 2026-12-12

- Add opt-in CLI flag `--fail-on-warn` to exit `1` when residual warnings remain after baseline and inline suppressions, uniformly across `text`, `json`, `github`, and `sarif` outputs without altering reported severities.
- Extend `mem-generic-fixed-array-leak` (`vlang/v#33697`) to traverse intra-module by-value struct fields transitively across files in the same module (stopping on cycles, pointers `&T`, slices `[]T`, and unknown/cross-module types), keeping the exact V 0.5.3 and `gc_none = true` gates.

## 0.3.3 — 2026-12-12

- Add `mem-fixed-array-slice-leak` and `mem-noscan-generic-hazard` in `memory_kernels`, `mem-unsigned-mul-overflow` in `memory_collections`, and `mem-result-ierror-hazard` in `memory_tasks`.
- Extend `mem-narrow-result-leak` (`vlang/v#33658`) to recognize local variables cleaned up via direct `.destroy()` / `.close()` calls in addition to `defer` cleanup.

## 0.3.2 — 2026-12-11

- Add `ffi-win-proto-conflict` (`vlang/v#33872`) in `ffi_portability` to flag `fn C.*` declarations of Win32 `<windows.h>` APIs omitted from V 0.5.3 `c_winapi_extern_symbols`.
- Add `mem-vlib-log-leak` (`vlang/v#33871`) in `memory_tasks` to flag `import log` under V 0.5.3 `-gc none`, where `Log.free()` and `log.init()` leak the 24-byte boxed `output_stream` (`os.File`).
- Extend `mem-posix-stat-leak` (`vlang/v#33522`) to flag transitive POSIX `vlib/os` wrappers (`os.is_dir`, `os.is_file`, `os.is_link`, `os.file_size`, `os.mkdir_all`, `os.rmdir_all`, `os.walk*`, `os.mmap_open`, etc.), and replace `vlint`'s own POSIX `os.is_file`/`os.is_dir` calls with explicitly owned `C.stat` helpers (`vlint/config/fs_probe.v`).

## 0.3.1 — 2026-12-11

- Add `mem-struct-ptr-eq-hazard` (`vlang/v#33854`), `mem-interface-box-leak` (`vlang/v#33855`), `mem-io-break-hazard` (`vlang/v#33857`), `ffi-win-macro-conflict` (`vlang/v#33856`), and `build-os-suffix-hazard` across new `memory_tasks`, `ffi_portability`, and `build_platform` rule families.
- Replace internal `&MemFlatNode` pointer equality checks in `vlint/rules/memory_rules.v` and `vlint/rules/memory_lifetime_rules.v` with `voidptr(...)` identity comparisons to avoid V 0.5.3 deep struct copies.

## 0.3.0 — 2026-12-11

- **Breaking: anti-collision rule overhaul.** Policy now requires `version = 2`
  and `vlint init` emits category tables `[rules.build]`, `[rules.ffi]`, and
  `[rules.memory]`. All 61 rules in the `VL001`–`VL062` range now have
  machine-enforced semantic IDs of the form
  `<category>-<subject>[-<qualifier>]-<defect>`. Update policies, overrides,
  inline suppressions, and baselines; legacy IDs are not aliases.
- Partition catalogue entries, tests, and DRIFT contracts by rule family.
  Engine rule dispatch and preparation now use rule metadata, so adding a rule
  to an existing family does not require changes to shared dispatch code.
- Add `mem-to-wide-buf-leak` for leaked `string.to_wide()` buffers and free both buffers in the Windows baseline rename.
- Add opt-in `mem-posix-stat-leak` for the libc `stat`/`lstat` heap promotion in V 0.5.3 under `-gc none`.
- Use explicitly owned libc stat buffers when classifying linter inputs under the pinned compiler.
- Add `ffi-aligned-alloc-hazard` for C11 aligned size and allocator/deallocator mismatches; extend `ffi-const-align-abi` to check `_aligned_malloc` alignment.
- Add `mem-anon-slice-arg-leak`, `mem-error-return-leak`, and `mem-signed-add-overflow`, and add rollback `defer` cleanup in `cmd/vlint/main.v` and `vlint/config/config.v` plus remaining-length bounds in `vlint/rules/build_rules.v`.
- Add `ffi-float-product-sign-bug`, `ffi-div64-hi-unchecked`, and `ffi-local-header-hazard` (for unguarded ISA intrinsics and Win32 Vista+/Win7+ APIs unsupported by bundled `tcc`).
- Add `build-submodule-vlib-conflict` to flag bare `vlib` imports shadowed by top-level submodule directories.
- Add `mem-generic-fixed-array-leak` (`vlang/v#33697`), `mem-iterator-receiver-leak`, `mem-narrow-result-leak` (`vlang/v#33658`), `mem-or-discard-codegen-bug` (`vlang/v#33698`), `mem-vcalloc-unchecked`, and `mem-unsigned-add-overflow`, and recognize `destroy_error(err)` as valid `IError` disposal in `mem-or-err-leak`.
- Publish the verified Linux x64 archive and `SHA256SUMS` automatically from release tags.

## 0.2.1 — 2026-12-08

- Add `RuleOrigin` (`code_invariant`, `compiler_bug`, `vlib_bug`) and optional `upstream_issue` metadata to `RuleMeta`, marking `VL020` as `compiler_bug`.
- Surface origin and upstream issue metadata in `explain`, `--list-rules --verbose`, `--list-rules --markdown`, and optional SARIF rule properties.
- Generalize `RuleMeta.version_range()` to parse any supported V version range (`<=`, `>=`, exact, and `a..b`) rather than only `>=`.
- Keep builder headers on the stack under V 0.5.3 `-gc none` when rendering rule listings and SARIF reports.

## 0.2.0 — 2026-12-08

Initial open-source release under the MIT License.

- Use the V 0.5.3 `v.flat` AST frontend with all compile-time branches preserved and per-file arenas under `-gc none`.
- Load explicit TOML policy in pure V, fail closed on invalid policy, and gate rule applicability by target V version or range.
- Provide 45 active rules (`VL001`–`VL046`, with `VL011` retired) for memory, lifetimes, allocations, hardware and ISA hazards, C FFI, and build hardening.
- Add `explain`, `explain-path`, `check-config`, `init --template`, and `--list-rules` for policy setup and inspection.
- Ratchet baseline debt with write, check, and prune commands; audit stale inline suppressions with `--check-suppressions`.
- Emit `text`, `json`, `github`, and `sarif` output.
- Provide the staged-index pre-commit hook and an external A/B corpus harness for comparing rule precision and runtime.
- Package Linux x64 releases deterministically with `scripts/package.sh` and `SHA256SUMS`.
