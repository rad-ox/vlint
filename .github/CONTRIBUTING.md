# Contributing to vlint

Bug fixes, rule improvements, tests, and documentation are welcome. For bug
reports or proposals, use the [issue tracker](https://github.com/rad-ox/vlint/issues).
Keep pull requests focused and include what changed, why, and which checks you
ran. Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## Repository Layout

| Path | Responsibility |
| --- | --- |
| [`cmd/vlint`](../cmd/vlint/main.v) | CLI entry point, argument handling, and command dispatch |
| [`vlint/config`](../vlint/config/config.v) | TOML policy, compiler profiles, and rule catalogue |
| [`vlint/engine`](../vlint/engine/engine.v) | Input selection, AST traversal, baseline and suppression handling, and formatters |
| [`vlint/rules`](../vlint/rules/memory_rules.v) | Rule implementations and tests |
| [`scripts/`](../scripts/prepare-flat.sh) | Toolchain preparation, pre-commit hook, corpus comparison, and release packaging |
| [`.drift/`](../.drift/config.toml) | DRIFT area configuration, profiles, and behaviour contracts |
| [`bridges/drift_v/`](../bridges/drift_v/PROVENANCE.sha256) | Vendored MIT DRIFT V test bridge and provenance manifest |

## Local Validation

### Standard (no DRIFT CLI required)

Run these checks explicitly: bare `make` defaults to `make check`, which
requires DRIFT. Pinned toolchains support `linux-x64`, `linux-arm64`,
`macos-arm64`, and `macos-x64`; releases publish `linux-x64`, `linux-arm64`,
and `macos-arm64`.

```sh
make toolchain
make fmt
make vet
make test-unit
make build PROD=1
make self-lint
make lsan
make tsan
make fuzz
make bridge-provenance
make package
(cd .build/dist && sha256sum -c SHA256SUMS)
```

`make self-lint` uses a development build by default. To self-lint with the
release build, use `make self-lint PROD=1`.

### Full contract-gated suite (requires DRIFT)

Install the [DRIFT Enterprise CLI](https://github.com/rad-ox/drift) on `PATH`, or pass
`DRIFT=/path/to/drift` to `make`. In addition to the standard checks, run:

```sh
make check
make sanitize
```

`make check` runs contract checks and the gate with test and mutation evidence,
along with formatting, vet, self-lint, and bridge provenance checks.
`make sanitize` exercises the broader suite with address and undefined-behaviour
sanitizers. To opt in to the merge driver selected for DRIFT TOML files in
[`.gitattributes`](../.gitattributes), configure it in your clone:

```sh
git config merge.drift.driver "drift merge %O %A %B"
```

## Engineering Standards

- Keep the shipping CLI free of external runtime dependencies. The V toolchain
  and DRIFT are development tools, not dependencies of the installed linter.
- Keep policy explicit and fail closed. Do not embed hidden project defaults
  for paths, rules, or severities; the repository policy belongs in `vlint.toml`.
- Preserve `-gc none` ownership and lifetime discipline. Release owned
  allocations on error paths as well as success paths, and do not let references
  outlive their arena. Add focused regression coverage for ownership changes.
- Preserve compatibility for public CLI flags and exit codes, JSON and SARIF
  output, and baseline files. Call out any intentional compatibility change.
- Keep [`README.md`'s rule catalogue](../README.md#rule-catalogue) in sync with
  `vlint --list-rules --markdown`.
- For rule precision changes, compare before and after against the same pinned
  corpus with [`scripts/ab_corpus.sh`](../scripts/ab_corpus.sh). Inspect changed
  diagnostics for false positives and false negatives, not just count deltas.

## Anti-Collision Rule Authoring Guide

Use `<category>-<subject>[-<qualifier>]-<defect>`, such as `mem-loop-alloc`.
The catalogue enforces these rules:

- IDs are globally unique, 10–48 characters long, and contain 3–5 nonempty
  hyphen-separated tokens. Use only lowercase ASCII letters, digits, and
  hyphens. Start with a letter and end with a letter or digit.
- The prefix maps exactly to the metadata category: `build` ↔ `build`,
  `ffi` ↔ `ffi`, `mem` ↔ `memory`. The subject must not repeat the prefix.
- The defect suffix must be one of `leak`, `alloc`, `uaf`, `oob`, `overflow`,
  `perf`, `bug`, `hazard`, `unchecked`, `abi`, `conflict`, `mismatch`,
  `cloexec`, or `nofollow`.
- Numbered IDs (`^vl[0-9]+$`, regardless of case) are forbidden: independent
  branches must not compete for the next number. Keep existing IDs stable and
  do not reuse retired IDs.

### Zero-collision recipe for an existing family

Limit rule and policy edits to these five paths:

1. `vlint/config/catalogue_<family>.v`: add the `RuleMeta` with applicability,
   preparation dependencies, rationale, and a fix hint.
2. `vlint/rules/<family>_rules.v`: implement and register the check within the family.
3. `vlint/rules/<family>_rules_test.v`: add positive and negative tests and cover
   profile or version boundaries where relevant.
4. `.drift/contracts/vlint-rules-<family>.toml`: update the family's contract
   (use hyphens in the contract name, e.g. `vlint-rules-memory-alloc.toml`).
5. `vlint.toml`: add the canonical ID and severity in alphabetical order in
   `[rules.build]`, `[rules.ffi]`, or `[rules.memory]`.

Use the existing rule and test file stems `build_vlib_shadow_rules` for
`build_shadow` and `memory_rules` for `memory_core`. Never edit `config.v`,
`engine.v`, `prepare.v`, `catalogue.v`, or `vlint-config.toml` to add a rule
to an existing family.

Check `vlint explain <rule-id>` for accuracy. Regenerate the
[README rule catalogue](../README.md#rule-catalogue) with
`vlint --list-rules --markdown` so the table stays sorted by canonical ID.

For compiler and vlib defects, follow the [upstream V guide](https://github.com/radoxv/.github/blob/main/docs/upstream-v.md).

## License of Contributions

By submitting a patch or pull request, you agree to license your contribution
under the [MIT License](../LICENSE). The entire project, including the vendored
DRIFT V bridge, is MIT-licensed.
