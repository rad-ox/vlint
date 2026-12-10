module config

import arena
import os
import strings
import time

pub enum RuleOrigin {
	code_invariant
	compiler_bug
	vlib_bug
}

// str returns the stable label for a rule origin.
pub fn (o RuleOrigin) str() string {
	return match o {
		.code_invariant { 'code_invariant' }
		.compiler_bug { 'compiler_bug' }
		.vlib_bug { 'vlib_bug' }
	}
}

pub struct RuleMeta {
pub:
	id             string
	name           string
	category       string
	impact         string
	risk           string
	contract       string
	gc_none_only   bool
	version_spec   string
	summary        string
	fix_hint       string
	origin         RuleOrigin
	upstream_issue string
}

fn describe_rule(id string, name string, category string, impact string, risk string, gc_none_only bool, version_spec string, summary string, fix_hint string) RuleMeta {
	contract := match category {
		'ffi' { 'vlint-rules-ffi' }
		'build' { 'vlint-rules-build' }
		else { 'vlint-rules-memory' }
	}
	return RuleMeta{
		id:           id
		name:         name
		category:     category
		impact:       impact
		risk:         risk
		contract:     contract
		gc_none_only: gc_none_only
		version_spec: version_spec
		summary:      summary
		fix_hint:     fix_hint
	}
}

const rule_catalogue = [
	describe_rule('VL001', 'unscoped-c-flag', 'ffi', 'portability', 'high', false, 'all',
		'A C compiler flag is not scoped to a supported OS.', 'Add an OS selector or move the flag to the platform build recipe.'),
	describe_rule('VL002', 'alloc-in-loop', 'memory', 'performance', 'high', true,
		'all (0.5.3 caps)', 'A loop allocates strings or slices without a proven non-allocating context.',
		'Hoist the allocation, reuse storage, or scan the input directly.'),
	describe_rule('VL003', 'append-without-cap', 'memory', 'performance', 'high', false, 'all',
		'A loop appends to a slice declared without reserved capacity.', 'Reserve enough capacity before the loop.'),
	describe_rule('VL004', 'tos-to-c-call', 'ffi', 'safety', 'critical', false, 'all',
		'A string made with tos reaches a C call that may require NUL termination.', 'Use a NUL-terminated buffer or a length-aware C API.'),
	describe_rule('VL005', 'c-fn-vlib-collision', 'ffi', 'correctness', 'high', false, 'all',
		'A C function declaration collides with a known vlib C symbol.', 'Use the existing vlib declaration or give the wrapper a distinct name.'),
	describe_rule('VL006', 'or-block-err-leak', 'memory', 'correctness', 'high', true, 'all',
		'An or-block drops an owned error without freeing or propagating it.', 'Free the error once after use, or propagate it to transfer ownership.'),
	describe_rule('VL007', 'unchecked-float-cast', 'ffi', 'safety', 'high', false, 'all',
		'A float-to-integer cast lacks durable finite-value and range checks.', 'Reject non-finite and out-of-range values before casting.'),
	describe_rule('VL008', 'asymmetric-comptime-flag', 'build', 'correctness', 'high', false,
		'all', 'A compile-time conditional declaration is used without a compatible guard.',
		'Match declaration and call-site guards or provide an appropriate fallback.'),
	describe_rule('VL009', 'unconditional-clone-in-loop', 'memory', 'performance', 'high', false,
		'all', 'An unconditional clone in a loop makes a fresh copy each iteration.', 'Hoist the clone or guard it so copies happen only when needed.'),
	describe_rule('VL010', 'v-vet-unchecked-stdout', 'build', 'correctness', 'high', false, 'all',
		'A V vet recipe checks exit status without requiring empty diagnostics.', 'Capture both stdout and stderr and fail if either contains output.'),
	describe_rule('VL012', 'prod-missing-ffp-contract-off', 'build', 'correctness', 'high', false,
		'all', 'A production V build lacks the required floating-point contraction setting.',
		'Pass -ffp-contract=off in the production C compiler flags.'),
	describe_rule('VL013', 'bytestr-buffer-leak', 'memory', 'correctness', 'high', true, 'all',
		'Converting a byte buffer to a string leaves owned byte storage unreleased.', 'Free the byte buffer after conversion when it is no longer needed.'),
	describe_rule('VL014', 'map-keys-in-for', 'memory', 'performance', 'medium', false, 'all',
		'A for-in loop materializes map keys where direct iteration suffices.', 'Iterate over the map directly.'),
	describe_rule('VL015', 'linear-in-growing-slice', 'memory', 'performance', 'medium', false,
		'all', 'A linear search of a growing slice inside a loop can become quadratic.', 'Track membership in a map or set, or otherwise bound each search.'),
	describe_rule('VL016', 'typed-array-free-uaf', 'memory', 'safety', 'critical', true, 'all',
		'Typed-array free can touch already freed elements or leave an unsafe live alias.', 'Separate element release from backing storage release and end all uses first.'),
	describe_rule('VL017', 'builder-buffer-leak', 'memory', 'correctness', 'high', true, 'all',
		'A local string builder leaves its buffer unreleased.', 'Free the builder when done or explicitly transfer ownership.'),
	describe_rule('VL018', 'string-concat-in-loop', 'memory', 'performance', 'medium', true, 'all',
		'Repeated string concatenation in a loop allocates replacement strings.', 'Use a sized builder and free it after obtaining the result.'),
	describe_rule('VL019', 'map-values-alloc-pred', 'memory', 'performance', 'medium', true, 'all',
		'A map values slice is allocated only to iterate or test its entries.', 'Iterate over the map and apply the predicate directly to its values.'),
	RuleMeta{
		...describe_rule('VL020', 'loop-defer-hazard', 'memory', 'safety', 'high', false,
			'all (0.5.3 caps)', 'A function defer in a loop is unsafe on older compilers or captures loop-local state.',
			'Use scope defer or move each iteration into a helper with its own lifetime.')
		origin: .compiler_bug
	},
	describe_rule('VL021', 'chained-array-alloc', 'memory', 'performance', 'medium', true, 'all',
		'Chained slice operations in a loop allocate intermediate arrays.', 'Fuse the traversal or keep and free each owned intermediate.'),
	describe_rule('VL022', 'case-conv-in-loop', 'memory', 'performance', 'medium', true,
		'all (0.5.3 caps)', 'A loop performs allocating case conversion without proven reuse or release.',
		'Normalize once, compare without allocating, or free the converted string.'),
	describe_rule('VL023', 'sorted-copy-in-for', 'memory', 'performance', 'medium', true, 'all',
		'A loop iterates an allocating sorted copy of a slice.', 'Sort an owned slice in place, or name and free the sorted copy.'),
	describe_rule('VL024', 'builder-str-anon-leak', 'memory', 'correctness', 'medium', true, 'all',
		'An anonymous builder string result is consumed without ownership transfer.', 'Bind and free the resulting string after the non-owning use.'),
	describe_rule('VL025', 'string-bytes-alloc-pred', 'memory', 'performance', 'medium', true,
		'all (0.5.3 caps)', 'Converting a string to bytes just to test or iterate it can allocate a slice.',
		'Scan string bytes by index or explicitly manage the allocated slice.'),
	describe_rule('VL026', 'split-or-fields-index', 'memory', 'performance', 'medium', true, 'all',
		'Indexing or taking an endpoint of split or fields allocates an anonymous slice.', 'Scan for the delimiter or bind and free the owned result.'),
	describe_rule('VL027', 'discarded-owned-range-result', 'memory', 'correctness', 'high', false,
		'all', 'An owned string range is discarded or used without preserving its ownership.',
		'Use a non-allocating scan or bind and release the owned result.'),
	describe_rule('VL028', 'temporary-string-range-probe', 'memory', 'performance', 'high', false,
		'all', 'A temporary string range is allocated only for a probe.', 'Compare or inspect the original string at the relevant bounds.'),
	describe_rule('VL029', 'loop-invariant-alloc-call', 'memory', 'performance', 'medium', false,
		'all', 'A loop repeatedly calls an allocating function with invariant inputs.', 'Hoist the call if its result can safely be reused across iterations.'),
	describe_rule('VL030', 'join-in-sort-comparator', 'memory', 'performance', 'medium', false,
		'all', 'A sort comparator constructs joined strings on each comparison.', 'Precompute sort keys or compare the components without joining.'),
	describe_rule('VL031', 'c-ffi-int-ptr-abi', 'ffi', 'safety', 'critical', false, '>=0.5.0',
		'An ambiguous int type in C-facing storage may have the wrong ABI width.', 'Use the matching fixed-width C-facing field, alias, or pointer element type.'),
	describe_rule('VL032', 'push-then-free-uaf', 'memory', 'safety', 'critical', true, 'all',
		'A retained slice or map element is freed while the container can still use it.', 'Transfer ownership to the container or store an independent owned copy.'),
	describe_rule('VL033', 'borrowed-string-slice-free', 'memory', 'safety', 'critical', true,
		'all', 'Deep-freeing a string slice also frees borrowed strings.', 'Free only the backing storage unless every element is owned.'),
	describe_rule('VL034', 'elem-free-then-deep-free', 'memory', 'safety', 'critical', true, 'all',
		'Deep-freeing a string slice repeats earlier element frees.', 'Choose one element-release path and release backing storage exactly once.'),
	describe_rule('VL035', 'double-map-lookup', 'memory', 'performance', 'medium', false, 'all',
		'A map membership guard repeats the same lookup to read the value.', 'Bind the value from a single optional map lookup.'),
	describe_rule('VL036', 'slice-delete-zero-in-loop', 'memory', 'performance', 'medium', false,
		'all', 'Removing from the start of a slice in a loop repeatedly shifts its backing storage.',
		'Use a cursor, queue, or tail removal when order permits.'),
	describe_rule('VL037', 'arrays-copy-into-zero-len-cap', 'memory', 'correctness', 'high', false,
		'all', 'arrays.copy copies no elements when the destination has capacity but zero length.',
		'Set the destination length or append to the reserved slice.'),
	describe_rule('VL038', 'string-range-prefix-suffix-alloc', 'memory', 'performance', 'high',
		false, 'all', 'A prefix or suffix test allocates a temporary string range.', 'Test the original string directly or compare at bounded offsets.'),
	describe_rule('VL039', 'runes-alloc-in-loop', 'memory', 'performance', 'medium', true, 'all',
		'A loop allocates rune slices without releasing them.', 'Iterate without materializing runes, or hoist and free the slice.'),
	describe_rule('VL040', 'arena-protocol-violation', 'memory', 'safety', 'critical', false,
		'>=0.5.3', 'Arena scopes are unbalanced, popped out of order, or destroyed while active.',
		'Pair push and pop in stack order before resetting or freeing the arena.'),
	describe_rule('VL041', 'arena-payload-after-reset', 'memory', 'safety', 'critical', false,
		'>=0.5.3', 'A value or outer container can retain allocations from a dead arena.', 'Consume the value before reset or migrate it to longer-lived storage.'),
	describe_rule('VL042', 'direct-array-access-oob', 'memory', 'safety', 'critical', false, 'all',
		'Unchecked array indexing relies on a production-erased assert or a proven unsafe offset.',
		'Keep a bounds guard in production or use checked indexing.'),
	describe_rule('VL043', 'invalid-const-alignment-api', 'ffi', 'safety', 'critical', false, 'all',
		'A constant alignment passed to an allocation API is not a positive power of two.', 'Pass a positive power of two satisfying the API-specific alignment requirements.'),
	describe_rule('VL044', 'owner-free-invalidates-slice-view', 'memory', 'safety', 'critical',
		true, 'all', 'A borrowed slice view is used or returned after the owner has been freed.',
		'Keep the owner alive through the last use or return an owned copy.'),
	describe_rule('VL045', 'isa-header-or-tu-flag-hazard', 'ffi', 'portability', 'critical', false,
		'all', 'An ISA-specific header is unguarded or a compiler flag raises the ISA for the translation unit.',
		'Guard the header and isolate ISA-specific code behind target-specific compilation.'),
	describe_rule('VL046', 'build-fast-math-strict-fp-conflict', 'build', 'correctness', 'high',
		false, 'all', 'Fast-math build flags can invalidate IEEE-754 finite-value guards.', 'Remove the fast-math flags from strict floating-point code.'),
	describe_rule('VL047', 'to-wide-buffer-leak', 'memory', 'correctness', 'high', true, 'all',
		'A string.to_wide() buffer is discarded or left owned on a local exit.', 'Name the buffer and free it after the last use, or transfer ownership.'),
	RuleMeta{
		...describe_rule('VL048', 'gc-none-posix-stat-promotion', 'memory', 'correctness', 'medium',
			true, '0.5.3', 'V 0.5.3 can leak the heap-promoted libc stat buffer under -gc none.',
			'Use a verified compiler fix or a platform wrapper that keeps the libc buffer on the stack.')
		origin:         .compiler_bug
		upstream_issue: 'https://github.com/vlang/v/issues/33522'
	},
	describe_rule('VL049', 'aligned-alloc-portability-hazard', 'ffi', 'portability', 'high', false,
		'all', 'A C11 aligned allocation has a non-multiple size or uses the wrong deallocator.',
		'Round the C11 size up with overflow checking and pair each allocator with its matching free.'),
	describe_rule('VL050', 'anon-slice-arg-leak', 'memory', 'correctness', 'high', true, 'all',
		'An anonymous slice literal or .bytes() argument allocates on the heap and leaks under -gc none.',
		'Bind the slice to a local variable and free it via defer or use a stack-allocated fixed array.'),
	describe_rule('VL051', 'owned-alloc-leak-on-error-return', 'memory', 'correctness', 'high',
		true, 'all', 'An owned local allocation lacks rollback cleanup before a fallible !/? propagation under -gc none.',
		'Add a rollback defer (e.g. defer { if !ok { unsafe { buf.free() } } }) before propagating errors.'),
	describe_rule('VL052', 'signed-int-add-bounds-overflow', 'memory', 'safety', 'high', false,
		'all', 'Signed integer addition (i + K <= len) in a bounds check can overflow near max_int.',
		'Rewrite the bounds check against remaining length (len - i >= K or len - i < K).'),
	describe_rule('VL053', 'float-product-sign-check', 'ffi', 'correctness', 'medium', false, 'all',
		'Multiplying two floats to check sign can underflow to 0.0 or overflow to Inf.', 'Compare the signs of the two operands directly after handling exact zero.'),
	describe_rule('VL054', 'unchecked-div64-hi', 'ffi', 'safety', 'high', false, 'all',
		'math.bits.div_64(hi, lo, y) panics with hardware #DE when hi >= y.', 'Prove hi < y (via modulo or an explicit guard) before calling div_64.'),
	describe_rule('VL055', 'local-c-header-portability-hazard', 'ffi', 'portability', 'high',
		false, 'all', 'An included local C header uses unguarded ISA intrinsics or Win32 Vista+/Win7+ APIs unsupported by bundled tcc.',
		'Guard ISA includes by target architecture and guard Win32 Vista+/Win7+ APIs with !defined(__TINYC__) and _WIN32_WINNT.'),
	describe_rule('VL056', 'submodule-shadows-vlib', 'build', 'portability', 'high', false, 'all',
		'A bare import is shadowed by a top-level submodule directory matching a vlib module name.',
		'Rename the colliding local submodule directory or qualify imports to avoid shadowing vlib.'),
	RuleMeta{
		...describe_rule('VL057', 'generic-fixed-array-memdup', 'memory', 'correctness', 'high',
			true, '0.5.3', 'A generic struct with a fixed-size array field and mut methods heap-promotes stack locals via memdup under V 0.5.3 -gc none.',
			'Replace the fixed-size array field with explicit scalar fields or explicit heap backing storage.')
		origin:         .compiler_bug
		upstream_issue: 'https://github.com/vlang/v/issues/33697'
	},
	describe_rule('VL058', 'iterator-captures-receiver-ref', 'memory', 'correctness', 'medium',
		true, 'all', 'A method returning a struct literal that captures its &Container receiver risks heap escape or dangling references under -gc none.',
		'Capture the internal backing pointer and metadata fields rather than &Container.'),
	RuleMeta{
		...describe_rule('VL059', 'narrow-result-unwrap-with-owned-locals', 'memory', 'correctness',
			'medium', true, '0.5.3', 'Unwrapping a narrow-scalar Result (!) alongside stack-owned deferred resources can trigger V 0.5.3 memdup heap-promotion leaks.',
			'Isolate narrow-scalar Result checks in a helper function taking mut &T or &T.')
		origin:         .compiler_bug
		upstream_issue: 'https://github.com/vlang/v/issues/33658'
	},
	RuleMeta{
		...describe_rule('VL060', 'or-block-discard-void-codegen', 'memory', 'correctness', 'high',
			false, '0.5.3', 'Blank-discard `_ = call() or { ... }` with a non-diverging or-block can lower as multi-return and emit invalid C under V 0.5.3 GCC when an unrelated same-named method returns a tuple.',
			'Rewrite as `if _ := call() {} else { ... }` or diverge from the or-block.')
		origin:         .compiler_bug
		upstream_issue: 'https://github.com/vlang/v/issues/33698'
	},
	describe_rule('VL061', 'unchecked-vcalloc-alloc', 'memory', 'safety', 'high', true, 'all',
		'vcalloc/vcalloc_noscan uses an unchecked size multiplication or omits a nil check under -gc none.',
		'Validate the byte product in u64 against max_int and check the returned pointer against nil.'),
	describe_rule('VL062', 'unsigned-ceiling-add-overflow', 'memory', 'safety', 'high', false,
		'all', 'Adding two non-constant unsigned integers inside a ceiling comparison (a + b > max) can wrap around.',
		'Validate b <= max and compare remaining headroom (a > max - b) instead.'),
]!

pub const known_rules = catalogue_rule_ids()

fn catalogue_rule_ids() [61]string {
	mut ids := [61]string{}
	for i, meta in rule_catalogue {
		ids[i] = meta.id
	}
	return ids
}

fn catalogue_rule_index(rule_id string) int {
	mut lo := 0
	mut hi := rule_catalogue.len
	for lo < hi {
		mid := lo + (hi - lo) / 2
		id := rule_catalogue[mid].id
		if id == rule_id {
			return mid
		}
		if id < rule_id {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	return -1
}

// rule_meta returns descriptive metadata for a known rule.
pub fn rule_meta(rule_id string) !RuleMeta {
	idx := catalogue_rule_index(rule_id)
	if idx >= 0 {
		return rule_catalogue[idx]
	}
	return error('VL-E002: unknown rule id "${rule_id}"')
}

// all_rule_meta returns the complete catalogue in ID order.
pub fn all_rule_meta() []RuleMeta {
	mut out := []RuleMeta{cap: rule_catalogue.len}
	for meta in rule_catalogue {
		out << meta
	}
	return out
}

// format_rule_explanation renders the rule's applicability and remediation.
pub fn format_rule_explanation(rule_id string) !string {
	meta := rule_meta(rule_id)!
	return format_rule_explain(meta)
}

fn format_rule_explain(meta RuleMeta) string {
	issue_label, issue_end := if meta.upstream_issue == '' {
		'', ''
	} else {
		'Upstream issue: ', '\n'
	}
	return '${meta.id}: ${meta.name}\nCategory: ${meta.category}\nImpact: ${meta.impact}\nRisk: ${meta.risk}\nContract: ${meta.contract}\nGC none only: ${meta.gc_none_only}\nV versions: ${meta.version_spec}\nOrigin: ${meta.origin.str()}\n${issue_label}${meta.upstream_issue}${issue_end}Summary: ${meta.summary}\nFix: ${meta.fix_hint}\n'
}

// format_rules_verbose renders a plain-text table without policy severities.
pub fn format_rules_verbose() string {
	mut out := strings.new_builder(rule_catalogue.len * 152 + 152)
	defer { unsafe { out.free() } }
	out.writeln('ID     Name                               Category  Impact       Risk      Contract            GC none only  V versions        Origin          Upstream issue')
	for meta in rule_catalogue {
		write_rule_table_row(mut out, meta)
	}
	return copy_rule_listing(mut out)
}

fn write_rule_table_row(mut out strings.Builder, meta RuleMeta) {
	write_padded_field(mut out, meta.id, 7)
	write_padded_field(mut out, meta.name, 35)
	write_padded_field(mut out, meta.category, 10)
	write_padded_field(mut out, meta.impact, 13)
	write_padded_field(mut out, meta.risk, 10)
	write_padded_field(mut out, meta.contract, 20)
	write_padded_field(mut out, meta.gc_none_only.str(), 14)
	write_padded_field(mut out, meta.version_spec, 18)
	write_padded_field(mut out, meta.origin.str(), 16)
	out.writeln(rule_issue_cell(meta))
}

fn write_padded_field(mut out strings.Builder, value string, width int) {
	out.write_string(value)
	for i := value.len; i < width; i++ {
		out.write_u8(` `)
	}
}

// format_rules_markdown renders the README's rule catalogue columns.
pub fn format_rules_markdown() string {
	mut out := strings.new_builder(rule_catalogue.len * 150)
	defer { unsafe { out.free() } }
	out.writeln('| Rule | Name | Impact | Risk | Contract | Origin | Upstream issue |')
	out.writeln('| --- | --- | --- | --- | --- | --- | --- |')
	for meta in rule_catalogue {
		write_rule_markdown_row(mut out, meta)
	}
	return copy_rule_listing(mut out)
}

// Copy through a borrow so V 0.5.3 keeps the caller's builder header on the stack.
fn copy_rule_listing(mut out strings.Builder) string {
	return out.str()
}

fn write_rule_markdown_row(mut out strings.Builder, meta RuleMeta) {
	out.write_string('| `')
	out.write_string(meta.id)
	out.write_string('` | `')
	out.write_string(meta.name)
	out.write_string('` | `')
	out.write_string(meta.impact)
	out.write_string('` | `')
	out.write_string(meta.risk)
	out.write_string('` | `')
	out.write_string(meta.contract)
	out.write_string('` | `')
	out.write_string(meta.origin.str())
	out.write_string('` | ')
	out.write_string(rule_issue_cell(meta))
	out.writeln(' |')
}

fn rule_issue_cell(meta RuleMeta) string {
	return if meta.upstream_issue == '' { '-' } else { meta.upstream_issue }
}

const init_template_names = ['gc-none-v053', 'gc-default-v053', 'minimal']!

// known_init_templates lists the supported explicit policy templates.
pub fn known_init_templates() []string {
	return init_template_names[..].clone()
}

// policy_template renders a named policy with explicit rule severities.
pub fn policy_template(name string) !string {
	if name !in init_template_names {
		return error('VL-E003: unknown template "${name}" (expected gc-none-v053, gc-default-v053, or minimal)')
	}
	mut out := strings.new_builder(4096)
	defer { unsafe { out.free() } }
	out.write_string('# Explicit vlint policy (')
	out.write_string(name)
	out.writeln(').')
	out.writeln('version = 1\n\n[profile]')
	if name == 'gc-none-v053' {
		out.writeln('gc_none = true')
	} else {
		out.writeln('gc_none = false')
	}
	out.write_string('v_version = "')
	out.write_string(pinned_v_version)
	out.writeln('"')
	out.writeln('\n[paths]\ninclude = ["**/*.v"]\nexclude = [".build/**", ".toolchain/**", "bridges/**"]\nbuild_files = ["Makefile"]\n\n[baseline]\npath = ""\n\n[rules]')
	for meta in rule_catalogue {
		if name == 'minimal'
			&& meta.id !in ['VL001', 'VL004', 'VL007', 'VL031', 'VL042', 'VL043', 'VL048']! {
			continue
		}
		severity := if name != 'gc-none-v053' && meta.gc_none_only {
			'off'
		} else if meta.id in ['VL015', 'VL018', 'VL019', 'VL021', 'VL022', 'VL023', 'VL024', 'VL025',
			'VL026', 'VL029', 'VL030', 'VL035', 'VL036', 'VL039', 'VL048', 'VL053', 'VL058', 'VL059']! {
			'warn'
		} else {
			'error'
		}
		out.write_string(meta.id)
		out.write_string(' = "')
		out.write_string(severity)
		out.write_string('" # ')
		out.write_string(meta.name)
		if meta.gc_none_only && severity == 'off' {
			out.write_string(' (gc_none only)')
		}
		out.writeln('')
	}
	return out.str()
}

// write_init_template publishes a complete template without clobbering any entry.
pub fn write_init_template(template_name string, out_path string) ! {
	text := policy_template(template_name)!
	defer { unsafe { text.free() } }
	if out_path == '' {
		return error('VL-E003: init output path must not be empty')
	}
	mut staging := arena.new()
	defer { staging.free() }
	staging.push()
	result := stage_init_template(out_path, text)
	staging.pop()
	if result == .exists {
		return error('VL-E003: refusing to overwrite existing file: ${out_path}')
	}
	if result == .failed {
		return error('VL-E003: cannot write init template: ${out_path}')
	}
}

enum InitWriteResult {
	written
	exists
	failed
}

fn stage_init_template(out_path string, text string) InitWriteResult {
	if init_target_exists(out_path) {
		return .exists
	}
	staging_name := '.vlint-init-${os.getpid()}-${time.sys_mono_now()}'
	staging_dir := os.join_path(os.dir(out_path), staging_name)
	os.mkdir(staging_dir, mode: 0o700) or { return .failed }
	defer { os.rmdir(staging_dir) or {} }
	pending := os.join_path(staging_dir, 'policy.toml')
	defer { os.rm(pending) or {} }
	os.write_file(pending, text) or { return .failed }
	written := os.read_file(pending) or { return .failed }
	if written != text {
		return .failed
	}
	// A hard link publishes the complete file atomically without replacing a racing writer.
	os.link(pending, out_path) or {
		return if init_target_exists(out_path) { .exists } else { .failed }
	}
	return .written
}

fn init_target_exists(path string) bool {
	if os.exists(path) {
		return true
	}
	$if windows {
		return os.is_link(path)
	} $else {
		os.readlink(path) or { return false }
		return true
	}
}
