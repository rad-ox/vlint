# Changelog

User-visible changes, newest release first.

## [Unreleased]

- Add `VL047` for leaked `string.to_wide()` buffers and free both buffers in the Windows baseline rename.
- Add opt-in `VL048` for the libc `stat`/`lstat` heap promotion in V 0.5.3 under `-gc none`.
- Use explicitly owned libc stat buffers when classifying linter inputs under the pinned compiler.
- Add `VL049` for C11 aligned size and allocator/deallocator mismatches; extend `VL043` to check `_aligned_malloc` alignment.
- Add `VL050` (`anon-slice-arg-leak`), `VL051` (`owned-alloc-leak-on-error-return`), and `VL052` (`signed-int-add-bounds-overflow`) under memory rules, and add rollback `defer` cleanup in `cmd/vlint/main.v` and `vlint/config/config.v` plus remaining-length bounds in `vlint/rules/build_rules.v`.
- Add `VL053` (`float-product-sign-check`), `VL054` (`unchecked-div64-hi`), and `VL055` (`local-c-header-portability-hazard` for unguarded ISA intrinsics and Win32 Vista+/Win7+ APIs unsupported by bundled `tcc`) under FFI rules.
- Add `VL056` (`submodule-shadows-vlib`) under build rules to flag bare `vlib` imports shadowed by top-level submodule directories.
- Add `VL057` (`generic-fixed-array-memdup`, `vlang/v#33697`), `VL058` (`iterator-captures-receiver-ref`), `VL059` (`narrow-result-unwrap-with-owned-locals`, `vlang/v#33658`), `VL060` (`or-block-discard-void-codegen`, `vlang/v#33698`), `VL061` (`unchecked-vcalloc-alloc`), and `VL062` (`unsigned-ceiling-add-overflow`) under memory rules, and recognize `destroy_error(err)` as valid `IError` disposal in `VL006`.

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
