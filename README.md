# vlint

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![V 0.5.3](https://img.shields.io/badge/V-0.5.3-5d87bf.svg)
[![45 rules](https://img.shields.io/badge/rules-45-2ea44f.svg)](#rule-catalogue)
[![GitHub Sponsors](https://img.shields.io/badge/Sponsor-rad--ox-ea4aaa?logo=githubsponsors)](https://github.com/sponsors/rad-ox)

Incremental AST and policy linter for V repositories, written in zero-dependency
V (`-gc none`). Missing or invalid project policy fails closed.

## Why vlint?

**Default GC:** 27 rules are GC-independent. They cover C interop, portability,
build recipes, correctness, and avoidable work. Which rules run still depends on
the configured severities and target V version.

**Manual memory:** `[profile] gc_none = true` makes 18 additional rules eligible:
`VL002`, `VL006`, `VL013`, `VL016`, `VL017`, `VL018`, `VL019`, `VL021`,
`VL022`, `VL023`, `VL024`, `VL025`, `VL026`, `VL032`, `VL033`, `VL034`,
`VL039`, `VL044`, and `VL047`. These checks cover leaks, ownership, and lifetime hazards.
Enable them in `[rules]` or start with the `gc-none-v053` template.
That template also enables the `VL048` advisory for direct libc-backed
`os.stat` and `os.lstat` calls targeting exactly V 0.5.3.
`VL047` recognizes common C/Win32 wide-string borrowers. Use
`[profile].non_owning_string_sinks` for additional verified C borrowers
(for example, `"C.read_wide"`); unknown calls are not assumed to borrow.

### What it catches

**`VL004` · Unterminated C string.** `tos` sets the V view's length but does not
add a NUL; `strlen` can read past the buffer.

```v
fn c_length(buf &u8, n int) usize {
	view := unsafe { tos(buf, n) }
	return C.strlen(&char(view.str))
}
```

**`VL037` · Copy into a zero-length destination.** Reserving capacity does not
set length, so `arrays.copy` copies nothing.

```v
import arrays
fn copy_items(src []int) {
	mut dst := []int{cap: src.len}
	arrays.copy(mut dst, src)
}
```

**`VL032` · Use-after-free under `-gc none`.** The slice retains the string's
pointer after its storage is freed.

```v
fn store(mut items []string, src string) {
	item := src.clone()
	items << item
	unsafe { item.free() }
}
```

- `vlint.toml` selects files, severities, and compiler profile. The binary
  supplies no fallback project policy.
- V 0.5.3's official `v.flat` AST parser preserves all `$if` branches.
- Per-file arenas release parser and rule scratch allocations under `-gc none`.
- The CLI has no external runtime dependencies.

## Quickstart

Build and install on Linux x86-64:

```sh
git clone https://github.com/rad-ox/vlint.git && cd vlint
make toolchain && make build PROD=1 && make install
```

`make toolchain` downloads and verifies the pinned compiler. The build prepares
patched copies of the relevant vlib modules in `.build/v053/`, leaving the
pinned toolchain untouched. `make install` installs the release binary to
`$HOME/.local/bin` by default; add it to `PATH` or set `PREFIX` when installing.

From the root of the V project you want to lint:

```sh
vlint init --template gc-default-v053
vlint check-config
vlint .
vlint explain VL004
```

Use `gc-none-v053` for manual-memory projects or `minimal` to start with six
checks. If `vlint.toml` already exists, skip `init`.

## CLI reference

```text
vlint [options] [root_dir]
vlint check-config [--config <vlint.toml>] [root_dir]
vlint explain-path [--config <vlint.toml>] <rel_path> [root_dir]
vlint explain <VLNNN>
vlint init --template <name> [--out <vlint.toml>]
vlint --list-rules [--verbose|-v|--markdown]
vlint --version|-V
vlint --help|-h
```

The default root is the current directory. Value-taking flags accept both
`--flag value` and `--flag=value`. Use `--help` (`-h`) for usage.

| Option | Behavior |
| --- | --- |
| `--config <path>` | Use this policy instead of `<root_dir>/vlint.toml`. |
| `--format text\|json\|github\|sarif` | Emit compiler-style text (default), JSON, GitHub Actions annotations, or SARIF 2.1.0. |
| `--summary` | For text or JSON only, aggregate active diagnostics by rule and severity, ordered by descending count, then rule ID, then severity. |
| `--files <p1,p2,...>` | Check named files. Repeatable; commas delimit paths and surrounding spaces/tabs are trimmed. Use a manifest for filenames containing commas. |
| `--files-from <path\|->` | Read paths from a regular file or stdin (`-`); specify at most once. Newline-delimited by default: ignore empty lines and strip a trailing CR from each line. An unreadable or empty manifest is an error. |
| `--null`, `-0` | With `--files-from`, use NUL separators instead, preserving spaces, commas, and embedded newlines in path entries. Empty entries are invalid; a final separator is allowed. |
| `--jobs <N>` | Cap lint workers at a positive integer; omit for automatic sizing. |
| `--check-suppressions` | Report applicable inline suppressions that no longer match a diagnostic. |
| `--baseline <file.jsonl>` | Override the policy's lint baseline. |
| `--write-baseline <file.jsonl>` | Atomically record current findings, ignoring any existing baseline. Does not replace the file if any `VL000` diagnostic is present. |
| `--check-baseline <file.jsonl>` | Report stale baseline entries in the selected output format without writing. Returns `1` for stale entries; check for new debt separately with ordinary lint. |
| `--prune-baseline <file.jsonl>` | Atomically remove stale entries and print kept/removed counts without adding new ones. |

File selection can combine `--files` with `--files-from`. Paths may be absolute
or relative to the lint root, but must be inside it. Only selected files are
linted, with same-directory policy-eligible V sources for context. Imported
modules and unselected callers are not resolved; use full-tree lint in CI.

```sh
git diff --cached --name-only -z --diff-filter=ACM -- '*.v' |
  vlint --files-from - --null .
```

This command fails with `VL-E003` if there are no selected paths. It reads the
files on disk, not their staged bytes; use the [pre-commit hook](#pre-commit-hook)
to lint the index.

### Rule and policy inspection

- `--list-rules` prints one bare rule ID per line. `--verbose` (`-v`) adds names,
  applicability, contract IDs, and origin metadata; `--markdown` emits the [catalogue](#rule-catalogue).
  These two output modifiers are mutually exclusive.
- `explain <VLNNN>` (alias `--explain <VLNNN>`) shows applicability, rationale,
  origin, an upstream issue when known, and a fix hint offline. Unknown IDs fail with `VL-E002`.
- `check-config` validates the policy strictly, including unknown keys. It
  reports the compiler profile, counts of enabled, version-gated and disabled
  rules, and the number of matched inputs (including existing configured build
  files). Zero matched inputs produce a warning and exit `1`.
- `explain-path <rel_path>` shows why the policy includes or excludes a path
  and the rules and overrides that apply.
- `init --template <name>` writes an explicit policy. Templates are
  `gc-none-v053`, `gc-default-v053`, and `minimal`; there is no default
  template. `--out <path>` overrides `./vlint.toml`; an existing file is
  never overwritten.
- `--version` (`-V`) prints both the vlint and pinned parser versions.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Clean or warn-only lint, or successful inspection/maintenance. |
| `1` | Error diagnostics, stale baseline entries, or zero `check-config` matches. |
| `2` | Operational or integrity failure: `VL-E001` policy unavailable, `VL-E002` unknown rule, `VL-E003` invalid arguments/policy/input, `VL-E004` unreadable lint input, or `VL-E005` baseline integrity or maintenance failure. |

An ordinary V parse or invalid suppression diagnostic is `VL000`. Baseline
maintenance refuses to trust a scan containing `VL000` and exits `2`.

## Policy, suppressions, and baseline

Use the repository's [`vlint.toml`](vlint.toml) as a worked example. Policy
requires `version = 1`, `[profile].gc_none`, a nonempty `[paths].include`, and
the `[rules]` table.

| Section | Purpose |
| --- | --- |
| `[profile]` | Set `gc_none` and optionally `v_version`. |
| `[paths]` | `include` and `exclude` select V files. `build_files` names build inputs explicitly. |
| `[baseline]` | `path` points to a JSONL baseline relative to the lint root (or by absolute path). An empty path disables it. |
| `[rules]` | Set base severities: `error`, `warn`, or `off`. Unlisted rules start off. |
| `[[override]]` | Set path-specific severities with `glob` and `rules`. For a given rule, the last matching override that specifies it wins. |

Optional profile lists describe known vlib C symbols (`vlib_c_symbols`),
functions that return `[]string` with individually owned elements
(`owned_string_slice_ctors`), and functions that consume strings without
taking ownership (`non_owning_string_sinks`).

`[profile].v_version` targets a compiler version or inclusive range, for example
`"0.5.3"`, `">=0.5.3"`, `"<=0.5.2"`, or `"0.5.2..0.5.3"`. Invalid or inverted
ranges fail with `VL-E003`. An absent version is unscoped and conservative.
Version-gated rules generally apply when their ranges overlap the target;
`VL048` requires an exact 0.5.3 pin. Exemptions
based on optimizations introduced in V 0.5.3 only apply when the entire target
range is at least 0.5.3.

For intentional exceptions, place `// vlint:allow(VLNNN): <reason>` on the
diagnostic line or the line immediately before it. Give a nonempty reason
specific to the exception. `--check-suppressions` reports stale directives for
applicable rules.

### Baseline ratchet

1. Run `vlint --write-baseline vlint-baseline.jsonl .` once to record existing
   findings, then commit that file and set `[baseline].path` to it.
2. Run `vlint .` in CI to surface new findings and
   `vlint --check-baseline vlint-baseline.jsonl .` to fail on stale entries.
3. After fixing debt, run `vlint --prune-baseline vlint-baseline.jsonl .` and
   commit the smaller baseline. Pruning never adds findings.

Maintenance requires a full-tree scan. The three modes are mutually exclusive
and cannot be combined with `--baseline`, `--files`, or `--files-from`.
Relative baseline read paths are resolved from the lint root; `--write-baseline`
writes to the supplied path relative to the current directory.

## Pre-commit hook

Install [`scripts/pre-commit-vlint.sh`](scripts/pre-commit-vlint.sh) in the target
repository's hooks directory. For a standard checkout with no existing hook:

```sh
install -m 755 /path/to/vlint/scripts/pre-commit-vlint.sh .git/hooks/pre-commit
```

If you already have a hook, invoke the script from it instead. The hook checks
added, copied, or modified `.v`, `Makefile`, `GNUmakefile`, and `*.mk` paths
against exact index bytes, including sibling V sources, policy, and baseline
from the index. Only configured build inputs are linted.
`VLINT_BIN` overrides the executable on `PATH`; `VLINT_CONFIG` overrides the
policy path. A policy inside the repository is read from the index, while an
external policy is read in place. The hook fails closed on a missing binary or
policy unless `VLINT_OPTIONAL=1`; lint errors are not skipped.

## GitHub Actions and SARIF

Add a job like this to a workflow in the vlint checkout. To lint another
project, install `vlint` and run it from that project's root instead. SARIF
2.1.0 upload requires code scanning and `security-events: write`. For GitHub
Actions annotations without code scanning, use `vlint --format github .`.

```yaml
jobs:
  lint:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
      - run: make toolchain && make build PROD=1
      - id: lint
        shell: bash
        run: |
          status=0
          .build/vlint --format sarif . > vlint.sarif || status=$?
          if [[ "$status" -le 1 ]]; then
            echo 'upload=true' >> "$GITHUB_OUTPUT"
          fi
          exit "$status"
      - if: ${{ !cancelled() && steps.lint.outputs.upload == 'true' }}
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: vlint.sarif
```

The upload still runs when lint finds errors, without masking the lint step's
failure. SARIF rule properties include `origin` for non-`code_invariant` rules
and `upstream_issue` when a verified link is available.

## Corpus benchmarking

[`scripts/ab_corpus.sh`](scripts/ab_corpus.sh) compares diagnostics, exit status,
elapsed time, and peak RSS for two binaries with explicit policies. Start from
the [example manifest](scripts/ab_corpus_manifest.example.txt) and pin each
`owner/repo` to a commit SHA for repeatable results.

```sh
scripts/ab_corpus.sh --bin-a ./vlint-old --bin-b .build/vlint \
  --manifest corpus.txt --config-a old.toml --config-b vlint.toml \
  --work-dir .build/ab-corpus
```

The harness uses Git, GNU `time`, and Python 3. It saves full and summary JSON
under the work directory and prints per-repository totals and per-rule deltas.
Review changed findings to judge precision; counts alone do not measure it.

## Development and DRIFT governance

These targets do not require the DRIFT CLI:

| Command | Purpose |
| --- | --- |
| `make toolchain` | Download and verify the pinned V compiler and archive. |
| `make build` | Build `.build/vlint.dev` and select it as `.build/vlint`. |
| `make build PROD=1` | Build `.build/vlint.prod` and select it as `.build/vlint`. |
| `make install` | Install the release binary to `$PREFIX/bin` (`$HOME/.local/bin` by default). |
| `make fmt` / `make vet` | Verify V formatting / require no vet diagnostics. |
| `make test-unit` | Run standalone lifetime, allocation-rule, and bridge tests. |
| `make lsan` | Run the lifetime test with leak, address, and undefined-behavior sanitizers. |
| `make self-lint` | Lint this repository with its own policy. |
| `make bridge-provenance` | Verify the vendored bridge checksums. |
| `make package` | Assemble the Linux x64 release archive and checksums in `.build/dist/`. |
| `make clean` | Remove `.build/`; keep the installed toolchain. |

With [DRIFT Enterprise](https://github.com/rad-ox/drift) on `PATH` (or
`DRIFT=/path/to/drift` passed to Make), use the contract-backed checks:

| Command | Purpose |
| --- | --- |
| `make test` | Run the full V suite with resolved contracts and emit test and mutation evidence. |
| `make sanitize` | Run the V suite with resolved contracts and ASan/UBSan. |
| `make drift-check` | Validate contracts and run the flow sweep. |
| `make drift-gate` | Run `make test` and verify contract and mutation evidence. |
| `make check` | Run the default gate: format, vet, DRIFT checks and gate, self-lint, and bridge provenance. |

Optional: configure the DRIFT merge driver selected by
[`.gitattributes`](.gitattributes) for contract TOML files:

```sh
git config merge.drift.driver "drift merge %O %A %B"
```

## Rule Catalogue

Generated by `vlint --list-rules --markdown`. `VL011` was retired during the
V 0.5.3 migration; its ID is not reused. Origin distinguishes code invariants
from compiler or vlib bugs without changing a rule's category or applicability.

| Rule | Name | Impact | Risk | Contract | Origin | Upstream issue |
| --- | --- | --- | --- | --- | --- | --- |
| `VL001` | `unscoped-c-flag` | `portability` | `high` | `vlint-rules-ffi` | `code_invariant` | - |
| `VL002` | `alloc-in-loop` | `performance` | `high` | `vlint-rules-memory` | `code_invariant` | - |
| `VL003` | `append-without-cap` | `performance` | `high` | `vlint-rules-memory` | `code_invariant` | - |
| `VL004` | `tos-to-c-call` | `safety` | `critical` | `vlint-rules-ffi` | `code_invariant` | - |
| `VL005` | `c-fn-vlib-collision` | `correctness` | `high` | `vlint-rules-ffi` | `code_invariant` | - |
| `VL006` | `or-block-err-leak` | `correctness` | `high` | `vlint-rules-memory` | `code_invariant` | - |
| `VL007` | `unchecked-float-cast` | `safety` | `high` | `vlint-rules-ffi` | `code_invariant` | - |
| `VL008` | `asymmetric-comptime-flag` | `correctness` | `high` | `vlint-rules-build` | `code_invariant` | - |
| `VL009` | `unconditional-clone-in-loop` | `performance` | `high` | `vlint-rules-memory` | `code_invariant` | - |
| `VL010` | `v-vet-unchecked-stdout` | `correctness` | `high` | `vlint-rules-build` | `code_invariant` | - |
| `VL012` | `prod-missing-ffp-contract-off` | `correctness` | `high` | `vlint-rules-build` | `code_invariant` | - |
| `VL013` | `bytestr-buffer-leak` | `correctness` | `high` | `vlint-rules-memory` | `code_invariant` | - |
| `VL014` | `map-keys-in-for` | `performance` | `medium` | `vlint-rules-memory` | `code_invariant` | - |
| `VL015` | `linear-in-growing-slice` | `performance` | `medium` | `vlint-rules-memory` | `code_invariant` | - |
| `VL016` | `typed-array-free-uaf` | `safety` | `critical` | `vlint-rules-memory` | `code_invariant` | - |
| `VL017` | `builder-buffer-leak` | `correctness` | `high` | `vlint-rules-memory` | `code_invariant` | - |
| `VL018` | `string-concat-in-loop` | `performance` | `medium` | `vlint-rules-memory` | `code_invariant` | - |
| `VL019` | `map-values-alloc-pred` | `performance` | `medium` | `vlint-rules-memory` | `code_invariant` | - |
| `VL020` | `loop-defer-hazard` | `safety` | `high` | `vlint-rules-memory` | `compiler_bug` | - |
| `VL021` | `chained-array-alloc` | `performance` | `medium` | `vlint-rules-memory` | `code_invariant` | - |
| `VL022` | `case-conv-in-loop` | `performance` | `medium` | `vlint-rules-memory` | `code_invariant` | - |
| `VL023` | `sorted-copy-in-for` | `performance` | `medium` | `vlint-rules-memory` | `code_invariant` | - |
| `VL024` | `builder-str-anon-leak` | `correctness` | `medium` | `vlint-rules-memory` | `code_invariant` | - |
| `VL025` | `string-bytes-alloc-pred` | `performance` | `medium` | `vlint-rules-memory` | `code_invariant` | - |
| `VL026` | `split-or-fields-index` | `performance` | `medium` | `vlint-rules-memory` | `code_invariant` | - |
| `VL027` | `discarded-owned-range-result` | `correctness` | `high` | `vlint-rules-memory` | `code_invariant` | - |
| `VL028` | `temporary-string-range-probe` | `performance` | `high` | `vlint-rules-memory` | `code_invariant` | - |
| `VL029` | `loop-invariant-alloc-call` | `performance` | `medium` | `vlint-rules-memory` | `code_invariant` | - |
| `VL030` | `join-in-sort-comparator` | `performance` | `medium` | `vlint-rules-memory` | `code_invariant` | - |
| `VL031` | `c-ffi-int-ptr-abi` | `safety` | `critical` | `vlint-rules-ffi` | `code_invariant` | - |
| `VL032` | `push-then-free-uaf` | `safety` | `critical` | `vlint-rules-memory` | `code_invariant` | - |
| `VL033` | `borrowed-string-slice-free` | `safety` | `critical` | `vlint-rules-memory` | `code_invariant` | - |
| `VL034` | `elem-free-then-deep-free` | `safety` | `critical` | `vlint-rules-memory` | `code_invariant` | - |
| `VL035` | `double-map-lookup` | `performance` | `medium` | `vlint-rules-memory` | `code_invariant` | - |
| `VL036` | `slice-delete-zero-in-loop` | `performance` | `medium` | `vlint-rules-memory` | `code_invariant` | - |
| `VL037` | `arrays-copy-into-zero-len-cap` | `correctness` | `high` | `vlint-rules-memory` | `code_invariant` | - |
| `VL038` | `string-range-prefix-suffix-alloc` | `performance` | `high` | `vlint-rules-memory` | `code_invariant` | - |
| `VL039` | `runes-alloc-in-loop` | `performance` | `medium` | `vlint-rules-memory` | `code_invariant` | - |
| `VL040` | `arena-protocol-violation` | `safety` | `critical` | `vlint-rules-memory` | `code_invariant` | - |
| `VL041` | `arena-payload-after-reset` | `safety` | `critical` | `vlint-rules-memory` | `code_invariant` | - |
| `VL042` | `direct-array-access-oob` | `safety` | `critical` | `vlint-rules-memory` | `code_invariant` | - |
| `VL043` | `invalid-const-alignment-api` | `safety` | `critical` | `vlint-rules-ffi` | `code_invariant` | - |
| `VL044` | `owner-free-invalidates-slice-view` | `safety` | `critical` | `vlint-rules-memory` | `code_invariant` | - |
| `VL045` | `isa-header-or-tu-flag-hazard` | `portability` | `critical` | `vlint-rules-ffi` | `code_invariant` | - |
| `VL046` | `build-fast-math-strict-fp-conflict` | `correctness` | `high` | `vlint-rules-build` | `code_invariant` | - |
| `VL047` | `to-wide-buffer-leak` | `correctness` | `high` | `vlint-rules-memory` | `code_invariant` | - |
| `VL048` | `gc-none-posix-stat-promotion` | `correctness` | `medium` | `vlint-rules-memory` | `compiler_bug` | https://github.com/vlang/v/issues/33522 |
| `VL049` | `aligned-alloc-portability-hazard` | `portability` | `high` | `vlint-rules-ffi` | `code_invariant` | - |
| `VL050` | `anon-slice-arg-leak` | `correctness` | `high` | `vlint-rules-memory` | `code_invariant` | - |
| `VL051` | `owned-alloc-leak-on-error-return` | `correctness` | `high` | `vlint-rules-memory` | `code_invariant` | - |
| `VL052` | `signed-int-add-bounds-overflow` | `safety` | `high` | `vlint-rules-memory` | `code_invariant` | - |
| `VL053` | `float-product-sign-check` | `correctness` | `medium` | `vlint-rules-ffi` | `code_invariant` | - |
| `VL054` | `unchecked-div64-hi` | `safety` | `high` | `vlint-rules-ffi` | `code_invariant` | - |
| `VL055` | `local-c-header-portability-hazard` | `portability` | `high` | `vlint-rules-ffi` | `code_invariant` | - |
| `VL056` | `submodule-shadows-vlib` | `portability` | `high` | `vlint-rules-build` | `code_invariant` | - |
| `VL057` | `generic-fixed-array-memdup` | `correctness` | `high` | `vlint-rules-memory` | `compiler_bug` | https://github.com/vlang/v/issues/33697 |
| `VL058` | `iterator-captures-receiver-ref` | `correctness` | `medium` | `vlint-rules-memory` | `code_invariant` | - |
| `VL059` | `narrow-result-unwrap-with-owned-locals` | `correctness` | `medium` | `vlint-rules-memory` | `compiler_bug` | https://github.com/vlang/v/issues/33658 |
| `VL060` | `or-block-discard-void-codegen` | `correctness` | `high` | `vlint-rules-memory` | `compiler_bug` | https://github.com/vlang/v/issues/33698 |
| `VL061` | `unchecked-vcalloc-alloc` | `safety` | `high` | `vlint-rules-memory` | `code_invariant` | - |
| `VL062` | `unsigned-ceiling-add-overflow` | `safety` | `high` | `vlint-rules-memory` | `code_invariant` | - |

## Support and contributions

- [Contributing](CONTRIBUTING.md) and [code of conduct](CODE_OF_CONDUCT.md)
- [Support](SUPPORT.md) and [security reporting](SECURITY.md)
- [Changelog](CHANGELOG.md)

## Sponsor

Support development on GitHub Sponsors: [https://github.com/sponsors/rad-ox](https://github.com/sponsors/rad-ox).

## License

MIT License ([`LICENSE`](LICENSE)).
