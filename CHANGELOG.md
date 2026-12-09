# Changelog

User-visible changes, newest release first.

## [Unreleased]

- Add `VL047` for leaked `string.to_wide()` buffers and free both buffers in the Windows baseline rename.
- Add opt-in `VL048` for the libc `stat`/`lstat` heap promotion in V 0.5.3 under `-gc none`.
- Use explicitly owned libc stat buffers when classifying linter inputs under the pinned compiler.
- Add `VL049` for C11 aligned size and allocator/deallocator mismatches; extend `VL043` to check `_aligned_malloc` alignment.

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
