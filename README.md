# vlint

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![V 0.5.3](https://img.shields.io/badge/V-0.5.3-5d87bf.svg)
[![95 rules](https://img.shields.io/badge/rules-95-2ea44f.svg)](#rule-catalogue)
[![GitHub Sponsors](https://img.shields.io/badge/Sponsor-rad--ox-ea4aaa?logo=githubsponsors)](https://github.com/sponsors/rad-ox)

Incremental AST and policy linter for V repositories, written in zero-dependency
V (`-gc none`). Missing or invalid project policy fails closed.

## Why vlint?

**Default GC:** 59 rules are GC-independent. They cover C interop, portability,
build recipes, correctness, and avoidable work. Which rules run still depends on
the configured severities and target V version.

**Manual memory:** `[profile] gc_none = true` makes 36 additional rules eligible,
subject to severity and version gates. They cover leaks, ownership, and lifetime
hazards. Enable them in `[rules.memory]` or start with the `gc-none-v053` template.
That template also enables the `mem-posix-stat-leak` advisory for direct libc-backed
`os.stat` and `os.lstat` calls targeting exactly V 0.5.3.
`mem-to-wide-buf-leak` recognizes common C/Win32 wide-string borrowers. Use
`[profile].non_owning_string_sinks` for additional verified C borrowers
(for example, `"C.read_wide"`); unknown calls are not assumed to borrow.

### What it catches

**`ffi-tos-c-call-hazard` · Unterminated C string.** `tos` sets the V view's
length but does not add a NUL; `strlen` can read past the buffer.

```v
fn c_length(buf &u8, n int) usize {
	view := unsafe { tos(buf, n) }
	return C.strlen(&char(view.str))
}
```

**`mem-copy-zero-len-bug` · Copy into a zero-length destination.** Reserving
capacity does not set length, so `arrays.copy` copies nothing.

```v
import arrays
fn copy_items(src []int) {
	mut dst := []int{cap: src.len}
	arrays.copy(mut dst, src)
}
```

**`mem-push-free-uaf` · Use-after-free under `-gc none`.** The slice retains the
string's pointer after its storage is freed.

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
vlint explain ffi-tos-c-call-hazard
```

Use `gc-none-v053` for manual-memory projects or `minimal` for a small starter
set. If `vlint.toml` already exists, skip `init`.

## CLI reference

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
| `--stdin-path <file>` | Lint the source read from stdin in place of `<file>`; see [editor integration](#editor-integration). Cannot be combined with `--files`, `--files-from`, `--matrix`, `--compare-to`, or baseline maintenance. |
| `--jobs <N>` | Cap lint workers at a positive integer; omit for automatic sizing. |
| `--check-suppressions` | Report applicable inline suppressions that no longer match a diagnostic. |
| `--fail-on-warn` | Opt-in CLI switch: exit `1` when residual warnings remain after baseline and inline suppressions, without altering diagnostic severities in `text`, `json`, `github`, or `sarif` reports. |
| `--diff` | With [`fix`](#fixing-findings) only: preview fixes without writing. |
| `--apply` | With [`fix`](#fixing-findings) only: write the automatic fixes. |
| `--matrix` | Lint every [`[[matrix]]` entry](#matrix-lint) of the policy and report each finding once. Works with `--trace`, `--jobs`, and `--config`; cannot be combined with `--summary`, `--files`, `--files-from`, `--stdin-path`, `--compare-to`, `--check-suppressions`, `--baseline`, or baseline maintenance. |
| `--trace` | Explain findings and list build recipes the analysis cannot resolve; see [tracing findings](#tracing-findings). Cannot be combined with `--summary` or baseline maintenance. |
| `--compare-to <base_dir>` | Lint `base_dir` too and report only what `root_dir` introduces; see [comparing with a base](#comparing-with-a-base). Cannot be combined with `--files`, `--files-from`, `--stdin-path`, `--summary`, `--baseline`, baseline maintenance, or `--check-suppressions`. |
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

### Editor integration

`--stdin-path <file>` checks an unsaved buffer without writing it. Run it from
the project root, or pass the root as the last argument, and send the buffer on
stdin:

```sh
vlint --stdin-path src/main.v --format json . < buffer.v
```

The result is what `--files src/main.v` would report if the file held the
buffer: sibling V sources and configured build files are read from disk. The
file may be new, but its directory must exist. The path is absolute or relative
to the root and must resolve inside it, also through symlinks. A configured
build file is accepted too, and a path that the policy excludes gives an empty,
clean report.

An editor needs these JSON fields:

| Field | Meaning |
| --- | --- |
| `exit_code`, `error_code` | `0` or `1` with an empty `error_code` for a completed lint; `2` with a `VL-E…` code when nothing was checked. |
| `diagnostics[].file` | Path relative to the root, with symlinks resolved. |
| `diagnostics[].line`, `col`, `end_line`, `end_col` | 1-based range; a finding without a span ends where it starts. |
| `diagnostics[].severity` | `error` or `warn`. |
| `diagnostics[].rule_id`, `message` | What to show; `vlint explain <rule_id>` describes a rule (not `VL000`, a parse or directive error). |

### Tracing findings

`--trace` adds the reason a rule is active and the related source locations to
each finding. It does not change which findings are reported, their
fingerprints, or the exit code. Three rules are explained; other findings carry
an empty reason and no related locations.

| Rule | Reason | Related locations |
| --- | --- | --- |
| `build-prod-assert-hazard` | `build-file` or `profile-prod` | The line that sets `-prod` (`flag`) and the recipe that takes it from a variable (`recipe`). |
| `mem-push-free-uaf` | `owned-copy` or `unknown-origin` | In source order: where the value received its own copy (`origin`, when known) and each store that keeps it (`retained`). |
| `ffi-tos-c-call-hazard` | `tos-view` | The statement that created the view (`origin`); none for an inline view. |

Given an `assert` on line 3 of `check.v`, this `Makefile`, and a policy that
lists it in `build_files`:

```make
FLAGS = -prod
build:
	v $(FLAGS) -o app .
	./package.sh
```

`vlint --trace .` prints:

```text
check.v:3:2: warn [build-prod-assert-hazard] assert is stripped in V -prod builds; replace with an explicit error return or panic check
    Makefile:1: -prod is set here
    Makefile:3: this v recipe takes -prod from a variable
Makefile:4: trace-limit [external-script] the recipe names a script that is not read and may run v -prod
```

- The reason is `build-file` when a build file passes `-prod`, or `profile-prod`
  when only `[profile].prod` activates the rule.
- A `trace-limit` marks something the analysis does not resolve: `make-function`
  is an unexpanded make function that mentions `-prod`, and `external-script`
  is a recipe line that names a `.sh` or `.vsh` script, whether or not it runs
  it. Build files are only read, never expanded or executed.
- JSON adds `reason` and `related` (`role`, `file`, `line`, `col`, `end_line`,
  `end_col`, `message`) to each diagnostic and `trace_limits` (`code`, `file`,
  `line`, `message`) to the report. Without `--trace` these keys are absent.
- SARIF lists the locations in `relatedLocations`, at most 100 per result, and
  states the total in the message when it cuts the list. `mem-push-free-uaf`
  also has a `codeFlows` entry that ends at the free. GitHub annotations
  append them to the annotation message. Trace limits appear only in text and
  JSON.

### Comparing with a base

`vlint --compare-to <base_dir> [root_dir]` lints both directories with the same
binary. Each side uses its own `vlint.toml` and baseline; `--config` applies one
policy to both. The report holds only these findings, each with a `status`:

| Status | Meaning |
| --- | --- |
| `new` | Introduced by the change. `causes` names `build` (absent with the base build files), `code` (absent from the base code), or both. |
| `policy` | Already in the base code: the policy, an inline suppression, or the baseline now lets it through. |
| `uncertain` | Outside any function and matched only by rule and line text to a file that exists on one side. |

Findings are matched by file, rule, line text, and enclosing function, so moving
a line does not make it new. The same rule, line text, and function also match
between a removed file and an added one, such as a rename.

- The counts also include `existing`, `resolved`, and `hidden` findings.
  `hidden` means silenced or disabled by the change while the code remains. The
  text report ends with these counts; JSON adds them as `compare`.
- A change to a build file yields one result per build line and rule, placed on
  that line, with the affected source locations as related locations. They
  appear without `--trace`; other explanations still need it.
- To bound that work, at most 8 batches of flag lines are tried per build file
  and flag, and a finding whose flag line falls outside them is still reported as
  `new` with cause `build`, at its own location and ungrouped.
- SARIF sets `baselineState` to `new` for `new` and `uncertain` results and to
  `unchanged` for `policy` results.
- The exit code is `1` when a `new` or `uncertain` finding is an error, or also
  a warning with `--fail-on-warn`; `2` on operational failure; otherwise `0`.
- A parse or directive error (`VL000`) on either side stops the comparison with
  `VL-E006`. A missing `base_dir` is `VL-E003`.

### Rule and policy inspection

- `--list-rules` prints one bare rule ID per line. `--verbose` (`-v`) adds
  applicability, contract IDs, and origin metadata; `--markdown` emits the [catalogue](#rule-catalogue).
  These two output modifiers are mutually exclusive.
- `explain <rule-id>` (alias `--explain <rule-id>`) shows applicability, rationale,
  origin, an upstream issue when known, and a fix hint offline. Unknown IDs fail with `VL-E002`.
- `check-config` validates the policy strictly, including unknown keys. It
  reports the compiler profile, counts of enabled, version-gated and disabled
  rules, and the number of matched inputs (including existing configured build
  files). Zero matched inputs produce a warning and exit `1`. It also prints the
  number of `[[matrix]]` entries when there are any.
- `explain-path <rel_path>` shows why the policy includes or excludes a path
  and the rules and overrides that apply.
- `init --template <name>` writes an explicit policy. Templates are
  `gc-none-v053`, `gc-default-v053`, and `minimal`; there is no default
  template. `--out <path>` overrides `./vlint.toml`; an existing file is
  never overwritten.
- `v-diff <from> <to> [root_dir]` lists the policy's rules that stop or start
  applying between two V versions; see [updating V](#updating-v).
- `--version` (`-V`) prints both the vlint and pinned parser versions.

### Updating V

Before you move a project to another V release, compare the rules that its
policy applies to the two versions:

```sh
vlint v-diff 0.5.3 0.5.4
```

```text
V 0.5.3 -> 0.5.4
change  rule                      severity  origin          V versions        upstream issue
stops   mem-map-delete-exit-leak  error     compiler_bug    0.5.3             https://github.com/vlang/v/issues/35687
A rule that stops applying does not prove that the defect is fixed; check the linked issue before removing workarounds.
```

- A rule is compared when its severity is not `off` in the base tables or in any
  `[[override]]`, and it applies to the policy's `gc_none`. The listed severity
  is the highest one configured. `[profile].v_version` is replaced by each of
  the two versions.
- Both versions must be exact (`major.minor.patch`); ranges and malformed
  versions fail with `VL-E003`.
- `--format json` reports `exit_code`, `ok`, `error_code`, `from`, `to`,
  `stops_applying`, and `starts_applying`, also when the command fails. Each
  listed rule has `rule_id`, `severity`, `origin`, `version_spec`, and
  `upstream_issue`, which may be empty.
- The exit code is `0` whether or not rules differ. Other lint options do not
  apply.

Then set `[profile].v_version` to the new release and lint again.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Clean lint (or warn-only lint without `--fail-on-warn`), or successful inspection/maintenance. |
| `1` | Error diagnostics, residual warnings under `--fail-on-warn`, stale baseline entries, or zero `check-config` matches. |
| `2` | Operational or integrity failure: `VL-E001` policy unavailable, `VL-E002` unknown rule, `VL-E003` invalid arguments/policy/input, `VL-E004` unreadable lint input, `VL-E005` baseline integrity or maintenance failure, `VL-E006` a `VL000` diagnostic stopped a `--compare-to` run, or `VL-E007` [`vlint fix`](#fixing-findings) stopped on a `VL000` diagnostic, an unreadable or changed input, a file it will not replace, or a result it rejected. |

An ordinary V parse or invalid suppression diagnostic is `VL000`. Baseline
maintenance refuses to trust a scan containing `VL000` and exits `2`.

## Policy, suppressions, and baseline

Use the repository's [`vlint.toml`](vlint.toml) as a worked example. Policy
requires `version = 2`, `[profile].gc_none`, a nonempty `[paths].include`, and
at least one rule table.

| Section | Purpose |
| --- | --- |
| `[profile]` | Set `gc_none` and optionally `v_version`. |
| `[paths]` | `include` and `exclude` select V files. `build_files` names build inputs explicitly. |
| `[baseline]` | `path` points to a JSONL baseline relative to the lint root (or by absolute path). An empty path disables it. |
| `[rules.build]`, `[rules.ffi]`, `[rules.memory]` | Set base severities for rules in that category: `error`, `warn`, or `off`. A flat `[rules]` table can contain rules from any category. Unlisted rules start off. |
| `[[override]]` | Set path-specific severities with `glob` and `rules`. For a given rule, the last matching override that specifies it wins. |
| `[[matrix]]` | Name variants of `[profile]` that [`--matrix`](#matrix-lint) lints: `name`, and optionally `gc_none`, `v_version`, `prod`. |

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
mem-anon-slice-arg-leak = "error"
mem-loop-alloc = "warn"

[[override]]
glob = "**/*_test.v"
rules = { mem-anon-slice-arg-leak = "off" }
```

Overrides also accept `[override.rules]` or `[override.rules.<category>]`.
Unknown IDs, category mismatches, and duplicate rule definitions across tables
at the same scope fail with `VL-E002`.

**Migrating to v2:** The 61 numbered rules in the `VL001`–`VL062` range were
replaced with semantic IDs. Update policy keys, overrides, inline suppressions,
and baseline entries. There are no legacy aliases, and v1 policies are rejected
with `VL-E003`.

Optional profile settings also support `prod = true` (explicitly mark `-prod`
builds for `build-prod-assert-hazard`, in addition to detecting `v -prod` in
configured `build_files`), `banned_io_globs` (relative path globs where
`ffi-banned-io-hazard` forbids direct `os.*` file I/O), `monolith_main_max_files`
and `monolith_main_max_imports` (opt-in non-negative integer thresholds for
`build-monolith-main-perf`; `0` disables the corresponding check), known vlib C symbols
(`vlib_c_symbols`), functions that return `[]string` with individually owned
elements (`owned_string_slice_ctors`), functions that consume strings without
taking ownership (`non_owning_string_sinks`), and non-owning generic
containers/constructors whose type arguments must not own heap storage under
`-gc none` (`nonowning_containers`, used by `mem-nonowning-container-leak`).

`[profile].v_version` targets a compiler version or inclusive range, for example
`"0.5.3"`, `">=0.5.3"`, `"<=0.5.2"`, or `"0.5.2..0.5.3"`. Invalid or inverted
ranges fail with `VL-E003`. An absent version is unscoped and conservative.
Version-gated rules generally apply when their ranges overlap the target;
`mem-posix-stat-leak` requires an exact 0.5.3 pin. Exemptions
based on optimizations introduced in V 0.5.3 only apply when the entire target
range is at least 0.5.3.

For intentional exceptions, place a directive such as
`// vlint:allow(mem-loop-alloc): bounded cold path` on the diagnostic line or
the line immediately before it. Give a nonempty reason specific to the
exception. `--check-suppressions` reports stale directives for applicable rules.

### Matrix lint

A project that ships under more than one configuration can declare each one and
lint them together:

```toml
[profile]
gc_none = true
v_version = "0.5.3"

[[matrix]]
name = "dev"
prod = false

[[matrix]]
name = "release"
prod = true

[[matrix]]
name = "gc"
gc_none = false
```

`name` is required, unique, and made of letters, digits, `-`, `_`, and `.`.
Omitted keys are inherited from `[profile]`. An explicit `prod = false` describes
a development build: `-prod` recipes in `build_files` do not activate `-prod`
rules for that entry. When `prod` is omitted, `-prod` is detected as usual.
`build-prod-fp-contract-hazard` and `build-prod-lto-perf` judge each recipe
itself, so they apply to every entry.
Invalid values and duplicate names fail with `VL-E003`.

`vlint --matrix .` lints exactly the declared entries, in declaration order,
reading the sources once. Without `--matrix` only `[profile]` applies, whether or
not entries are declared. A policy without entries fails with `VL-E003`.

```text
check.v:3:2: warn [build-prod-assert-hazard] assert is stripped in V -prod builds; replace with an explicit error return or panic check [profiles: release, gc]
work.v:5:10: error [mem-loop-alloc] allocating method call inside loop under -gc none [profiles: dev, release; not checked: gc]
```

Here `gc` omits `prod`, so it takes a `-prod` recipe from the build files.

- Findings merge when file, position, rule, severity, message, and occurrence
  match. `profiles` names the entries that report one; `not checked` names those
  where `gc_none` or the target version rules the rule out. An entry in neither
  list checked the rule and found nothing, which includes a `-prod` rule in a
  development entry. A `VL000` diagnostic lists every entry.
- JSON adds `profiles` and `not_checked` to each diagnostic and `matrix`
  (`name`, `gc_none`, `v_version`, `prod`) to the report; `prod` tells whether
  `-prod` rules were active, declared or detected. SARIF puts `profiles` and
  `not_checked` in the result `properties`; GitHub annotations append the text
  form to the message.
- Suppressions and the policy's baseline apply to each entry separately.
  `suppressed_count` and `baseline_suppressed_count` report the largest count of
  any single entry, not a sum or a count of distinct findings.
- The exit code is `1` when any entry has an error, or also a warning with
  `--fail-on-warn`; `2` on operational failure; otherwise `0`.

### Fixing findings

```sh
vlint fix --diff .            # preview, never writes
vlint fix --apply .           # write the automatic fixes
vlint fix --diff --stdin-path src/main.v --format json . < buffer.v
```

Exactly one of `--diff` and `--apply` is required. The other options are
`--config`, `--format text|json`, `--jobs`, and, with `--diff` only,
`--stdin-path`; anything else is `VL-E003`. `fix` ignores the baseline.

`root_dir` is trusted as given: if it is a symlink, `--apply` follows it and
writes into the directory it points to. Symlinks below the root are never
replaced.

There is one **automatic** fix: deleting a line that holds nothing but one stale
`// vlint:allow(<rule>): <reason>` directive. The directive must be stale in
`[profile]` and in every [`[[matrix]]` entry](#matrix-lint); an entry in which
the rule is off or does not apply does not object, but at least one has to check
it. Unknown rules, directives after code or with other text in the comment, and
V files outside the policy paths are left alone. So is a directive that shares a
line with one that is not stale, or whose removal would let the directive above
it silence a finding. In a file without a final newline, removing the last line
also removes the newline before it; a last directive after an empty line stays,
because it cannot be removed that way. With `--stdin-path`, a parse or directive
error in a sibling file of the buffer fails the run too.

A **suggestion** is never written, because it changes behaviour. For
[`mem-copy-zero-len-bug`](#rule-catalogue) it replaces the key `cap` with `len`
in the destination initializer.

With `--format text`, `--diff` prints a unified diff of the automatic fixes
that `patch -p1` accepts, followed by one `file:line: suggestion ...` line per
suggestion. `--apply` prints one line per removed directive and suggestion.
JSON has `exit_code`, `ok`, `error_code`, `fix_count`, `suggestion_count`,
`applied_files`, and `fixes`, sorted by file and position:

| `fixes[]` field | Meaning |
| --- | --- |
| `mode` | `automatic` or `suggestion`. |
| `file`, `line`, `col`, `end_line`, `end_col` | The range to replace: 1-based, columns in bytes, end excluded. Automatic fixes use the lines of the linted file; after `--apply`, suggestions use the new lines. |
| `rule_id`, `reason` | The rule of the directive or finding, and why the fix is offered. |
| `expected`, `replacement` | The text in that range and what replaces it. |
| `profiles` | The `[[matrix]]` entries that checked the directive or reported the finding. |

The exit code is `0` on success, also when fixes are pending; use
`--check-suppressions` to fail CI on stale directives. Before writing, the result
is linted in memory and nothing is written if it would not parse or would have a
new finding. A `VL000` diagnostic in any file or entry, an unreadable input, or a
file that changed since it was linted is `VL-E007` with exit `2`. Each file is
replaced atomically and keeps its permissions, line endings and a missing final
newline; symlinks and files that are not regular are refused. If a later file
cannot be replaced, `applied_files` lists the ones already written.

### Baseline ratchet

1. Run `vlint --write-baseline vlint-baseline.jsonl .` once to record existing
   findings, then commit that file and set `[baseline].path` to it.
2. Run `vlint .` in CI to surface new findings and
   `vlint --check-baseline vlint-baseline.jsonl .` to fail on stale entries.
3. After fixing debt, run `vlint --prune-baseline vlint-baseline.jsonl .` and
   commit the smaller baseline. Pruning never adds findings.

Maintenance requires a full-tree scan. The three modes are mutually exclusive
and cannot be combined with `--baseline`, `--files`, `--files-from`, or
`--stdin-path`.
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

### Pull request comparison

This job reports only what a pull request introduces. On `pull_request` events
the checkout is the merge commit, so its first parent is the base. Keep the base
worktree outside the linted directory, otherwise its files are linted as part of
the head. The base needs its own `vlint.toml`; add `--config vlint.toml` to use
the head policy for both sides.

```yaml
jobs:
  lint-changes:
    if: github.event_name == 'pull_request'
    runs-on: ubuntu-24.04
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 2
          persist-credentials: false
      - run: git worktree add --detach "$RUNNER_TEMP/base" HEAD^1
      - run: make toolchain && make build PROD=1
      - id: lint
        shell: bash
        run: |
          status=0
          .build/vlint --compare-to "$RUNNER_TEMP/base" --format sarif . > vlint.sarif || status=$?
          if [[ "$status" -le 1 ]]; then
            echo 'upload=true' >> "$GITHUB_OUTPUT"
          fi
          exit "$status"
      - if: ${{ !cancelled() && steps.lint.outputs.upload == 'true' }}
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: vlint.sarif
          category: vlint-compare
```

Comparison SARIF is for pull requests only. It omits existing findings, so it
must not replace the full upload on the default branch: code scanning would
treat the omitted alerts as fixed.

## Corpus benchmarking

[`scripts/ab_corpus.sh`](scripts/ab_corpus.sh) compares diagnostics, exit status,
elapsed time, and peak RSS for two binaries with explicit policies. The
[pinned manifest](scripts/ab_corpus_manifest.txt) fixes each `owner/repo` to a
commit SHA for repeatable results; to use your own corpus, start from the
[example manifest](scripts/ab_corpus_manifest.example.txt).

```sh
scripts/ab_corpus.sh --bin-a ./vlint-old --bin-b .build/vlint \
  --manifest scripts/ab_corpus_manifest.txt \
  --config-a old/corpus.toml --config-b new/corpus.toml \
  --work-dir .build/ab-corpus --runs 20
```

The repository's `vlint.toml` includes only `cmd/` and `vlint/`, so pass
policies whose `[paths]` match the corpus, for example one written by
`vlint init --template gc-none-v053`. Give the two policies the same file name,
here `corpus.toml`.

`--runs <N>` (positive integer, default `1`) times each side `N` times,
alternating A and B, and reports p50 and p95 elapsed time and peak RSS per
repository and side. Percentiles use the nearest-rank method (rank
`ceil(P * N / 100)`), so p95 is the slowest run when `N` is below 20. The
comparison fails if repeated runs of one side report different diagnostics or
exit codes. With `N` above 1, totals and per-rule deltas come from the first
run, and the comparison also fails if the summary JSON counts disagree with it.

The harness uses Git, GNU `time`, and Python 3. It saves full and summary JSON
under the work directory, prints per-repository totals and per-rule deltas, and
lists findings present on one side only, keyed by file, rule ID, and
fingerprint with multiplicity. Those findings are also saved to
`changed_findings.json` in the work directory. Classify them to judge precision;
counts alone do not measure it.

## Development and DRIFT governance

These targets do not require the DRIFT CLI:

| Command | Purpose |
| --- | --- |
| `make toolchain` | Download and verify the pinned V compiler and archive. |
| `make build` | Build `.build/vlint.dev` and select it as `.build/vlint`. |
| `make build PROD=1` | Build `.build/vlint.prod` and select it as `.build/vlint`. |
| `make install` | Install the release binary to `$PREFIX/bin` (`$HOME/.local/bin` by default). |
| `make fmt` / `make vet` | Verify V formatting / require no vet diagnostics. |
| `make test-unit` | Run standalone CLI, invariant, lifetime, rule, and bridge tests without DRIFT. |
| `make test-ci` | Run `drift check` and the full V suite using DRIFT Free/Core (`drift show`). |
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

### Rule ID Naming Grammar

Rule IDs follow `<category>-<subject>[-<qualifier>]-<defect>`, for example
`mem-loop-alloc`. The prefix is `build`, `ffi`, or `mem` (for `memory`).
The final token must be one of `leak`, `alloc`, `uaf`, `oob`, `overflow`,
`perf`, `bug`, `hazard`, `unchecked`, `abi`, `conflict`, `mismatch`, `cloexec`,
or `nofollow`.
IDs must be unique. `vlint` forbids sequential rule numbers so independent
branches do not compete for the next number, and the ID describes the finding.

The table below is generated by `vlint --list-rules --markdown`. Origin
distinguishes code invariants from compiler or vlib bugs without changing a
rule's category or applicability.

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
