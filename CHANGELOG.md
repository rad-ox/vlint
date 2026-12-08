# Changelog

User-visible changes, newest release first.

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
