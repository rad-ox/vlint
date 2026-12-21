module rules

import arena
import drift_v
import v.flat
import v.parser
import v.pref
import vlint.config
import x.json2

fn parse_ffi_fixture(path string, src string) &flat.FlatAst {
	mut prefs := pref.new_preferences()
	prefs.is_fmt = true
	prefs.preserve_comptime_conditionals = true
	mut p := parser.Parser.new(prefs)
	a := p.parse_text(path, src)
	for d in p.diagnostics {
		assert d.severity in ['warning:', 'notice:'], d.message
	}
	return a
}

fn ffi_policy() config.Policy {
	return config.Policy{
		version:        2
		gc_none:        true
		vlib_c_symbols: ['PeekNamedPipe', 'GetStdHandle']
		include:        ['**/*.v']
		rules:          {
			'ffi-c-flag-hazard':        config.Severity.error
			'ffi-tos-c-call-hazard':    config.Severity.error
			'ffi-c-fn-vlib-conflict':   config.Severity.error
			'ffi-float-cast-unchecked': config.Severity.error
			'ffi-int-ptr-abi':          config.Severity.error
			'ffi-const-align-abi':      config.Severity.error
			'ffi-isa-header-hazard':    config.Severity.error
			'ffi-libc-v-free-mismatch': config.Severity.error
		}
	}
}

fn ffi_portability_policy(gc_none bool) config.Policy {
	base := ffi_policy()
	mut rules := base.rules
	rules['ffi-aligned-alloc-hazard'] = .error
	return config.Policy{
		...base
		rules:   rules
		gc_none: gc_none
	}
}

fn ffi_drift_io_policy() config.Policy {
	return config.Policy{
		version:         2
		banned_io_globs: ['**/ffi-banned-io-hazard_bad.v']
		rules:           {
			'ffi-open-missing-cloexec':  config.Severity.error
			'ffi-open-missing-nofollow': config.Severity.warn
			'ffi-open-creat-hazard':     config.Severity.warn
			'ffi-banned-io-hazard':      config.Severity.warn
		}
	}
}

fn ffi_obs_json(findings []config.Finding) string {
	mut capacity := 2
	for f in findings {
		capacity += f.rule_id.len + 3
	}
	mut ids := []u8{cap: capacity}
	ids << `[`
	mut has_err := false
	for i, f in findings {
		if i > 0 {
			ids << `,`
		}
		if f.severity == .error {
			has_err = true
		}
		ids << `"`
		for b in f.rule_id {
			ids << b
		}
		ids << `"`
	}
	ids << `]`
	ids_str := ids.bytestr()
	defer { unsafe { ids_str.free() } }
	unsafe { ids.free() }
	exit_code := if has_err { 1 } else { 0 }
	ok_str := if has_err { 'false' } else { 'true' }
	return '{"exit_code":${exit_code},"ok":${ok_str},"rule_ids":${ids_str},"diagnostic_count":${findings.len}}'
}

fn ffi_require_nonempty_contains(mut ctx drift_v.DriftContext, case_id string, key string, findings []config.Finding) ! {
	raw := ctx.then_any(case_id, key)!
	m := raw.as_map()
	if c := m['contains'] {
		arr := c.as_array()
		if arr.len == 0 {
			return error('empty contains predicate for ${key}')
		}
		for f in findings {
			mut covered := false
			for item in arr {
				if item is string && item == f.rule_id {
					covered = true
					break
				}
			}
			if !covered {
				return error('contains predicate for ${key} omits emitted rule ${f.rule_id}')
			}
		}
	}
}

fn ffi_fixture_src(name string) string {
	return match name {
		'ffi-int-ptr-abi_variadic_voidptr_bad.v' {
			ffi_variadic_voidptr_src
		}
		'ffi-open-missing-cloexec_boundary.v' {
			'module demo
fn probe(dirfd i32, p string, flags i32, mode u32) {
	C.openat(dirfd, &char(p.str), C.O_RDONLY | C.O_NOFOLLOW, mode)
	C.open(&char(p.str), flags, mode)
}
'
		}
		'ffi-open-missing-nofollow_boundary.v' {
			'module demo
fn probe(p string, mode u32) {
	C.open(&char(p.str), C.O_RDONLY | C.O_CLOEXEC, mode)
	C.open(&char("/fixed".str), C.O_RDONLY | C.O_CLOEXEC, mode)
}
'
		}
		'ffi-open-creat-hazard_boundary.v' {
			'module demo
fn probe(p string, mode u32) {
	C.open(&char(p.str), C.O_CREAT | C.O_NOFOLLOW | C.O_CLOEXEC | C.O_RDWR, mode)
	C.open(&char(p.str), C.O_CREAT | C.O_EXCL | C.O_NOFOLLOW | C.O_CLOEXEC | C.O_RDWR, mode)
}
'
		}
		'ffi-open-openat_good.v' {
			'module demo
fn probe(dirfd i32, p string, mode u32) {
	C.openat(dirfd, &char(p.str), fcntl.o_cloexec | fcntl.o_nofollow | fcntl.o_rdonly, mode)
}
'
		}
		'ffi-banned-io-hazard_bad.v', 'ffi-banned-io-hazard_good.v' {
			'module demo
import os
fn probe(path string) ! {
	_ = os.read_file(path)!
	os.write_file(path, "data")!
}
'
		}
		'ffi-const-align-abi_windows.v' {
			'module demo
fn probe() {
	a := C._aligned_malloc(100, 64)
	C._aligned_free(a)
	b := C._aligned_malloc(100, 48)
	C._aligned_free(b)
}
'
		}
		'ffi-aligned-alloc-hazard_boundary.v' {
			'module demo
fn probe(size usize, other voidptr) {
	C.aligned_alloc(64, 128)
	C.aligned_alloc(64, 100)
	C.aligned_alloc(48, 96)
	C.aligned_alloc(64, size)
	win := C._aligned_malloc(100, 64)
	C.free(win)
	matched := C._aligned_malloc(100, 64)
	C._aligned_free(matched)
	c11 := C.aligned_alloc(64, 128)
	C._aligned_free(c11)
	c := C.malloc(80)
	C._aligned_free(c)
	v := vcalloc(80)
	C._aligned_free(v)
	mut replaced := C.malloc(80)
	replaced = other
	C._aligned_free(replaced)
	casted := voidptr(C.malloc(80))
	C._aligned_free(casted)
	escaped := C.malloc(80)
	unknown(escaped)
	C._aligned_free(escaped)
}
'
		}
		'ffi-c-flag-hazard_bad.v' {
			'module demo\n#flag -ldl\nfn ok() {}\n'
		}
		'ffi-libc-v-free-mismatch_bad.v' {
			'module demo
struct C.RenameInfo {
mut:
	flag bool
}
fn bad_alloc(size usize, buf &char) string {
	info := unsafe { &C.RenameInfo(C.calloc(1, size)) }
	if info == unsafe { nil } {
		return ""
	}
	defer { unsafe { free(info) } }
	info.flag = true
	raw := C.malloc(64)
	unsafe { free(raw) }
	p := C.realpath(buf, unsafe { nil })
	if p != unsafe { nil } {
		return unsafe { tos(&u8(p), int(C.strlen(p))) }
	}
	return ""
}
'
		}
		'ffi-libc-v-free-mismatch_good.v' {
			'module demo
struct C.RenameInfo {
mut:
	flag bool
}
fn good_alloc(size usize, buf &char) string {
	info := unsafe { &C.RenameInfo(C.calloc(1, size)) }
	defer { unsafe { C.free(info) } }
	info.flag = true
	raw := C.malloc(64)
	unsafe { C.free(raw) }
	p := C.realpath(buf, unsafe { nil })
	if p != unsafe { nil } {
		out := unsafe { tos_clone(&u8(p)) }
		unsafe { C.free(p) }
		return out
	}
	return ""
}
'
		}
		'ffi-c-flag-hazard_good.v' {
			'module demo\n#flag linux -ldl\nfn ok() {}\n'
		}
		'ffi-tos-c-call-hazard_bad.v' {
			'module demo\nfn C.my_strlen(&char) usize\nfn bad(buf &u8, n int) usize {\n\tview := unsafe { tos(buf, n) }\n\treturn C.my_strlen(&char(view.str))\n}\n'
		}
		'ffi-tos-c-call-hazard_good.v' {
			'module demo\nfn C.my_consume(&u8, int) int\nfn good(buf &u8, n int) int {\n\treturn C.my_consume(buf, n)\n}\n'
		}
		'ffi-c-fn-vlib-conflict_bad.v' {
			'module demo\nfn C.PeekNamedPipe(voidptr, voidptr, u32, &u32, &u32, &u32) int\n'
		}
		'ffi-c-fn-vlib-conflict_good.v' {
			'module demo\nfn C.custom_vlint_probe(int) int\n'
		}
		'ffi-float-cast-unchecked_bad.v' {
			'module demo\nfn to_int(x f64) i64 {\n\treturn i64(x)\n}\n'
		}
		'ffi-float-cast-unchecked_good.v' {
			'module demo\nimport math\nfn to_int(x f64) i64 {\n\tif math.is_nan(x) || math.is_inf(x, 0) { return 0 }\n\treturn i64(x)\n}\n'
		}
		'ffi-float-cast-unchecked_cross_module_bad' {
			'module beta\nfn is_finite_num(x f64) bool { return x == x }\nfn bad(x f64) i64 {\n\tif is_finite_num(x) { return i64(x) }\n\treturn 0\n}\n'
		}
		'ffi-int-ptr-abi_bad.v' {
			'module demo\nfn C.pipe(&int) int\n'
		}
		'ffi-int-ptr-abi_alias_bad.v' {
			'module demo
type WordInt = int
struct C.PipeInfo {
	fd WordInt
}
'
		}
		'ffi-int-ptr-abi_alias_all_forms.v' {
			'module demo
type WordInt = int
type Chained = WordInt
type WordSize = uint
type Fixed = i32
struct C.PipeInfo {
	fd WordInt
	buf [2]Chained
	ptr &WordSize
	safe Fixed
}
fn C.pipe(&Chained) int
fn C.consume(WordSize) WordInt
fn C.open(&char, int, ...int) int
fn example(input []WordSize) {
	pair := [2]Chained{}
	C.pipe(&pair[0])
	C.consume(input.data)
	values := [WordInt(1)]
	C.pipe(values.data)
}
'
		}
		'ffi-int-ptr-abi_all_forms.v' {
			'module demo
struct C.PipeInfo {
	fd int
	buf [2]uint
}
fn C.pipe(&int) int
fn C.consume(&uint)
fn pipe_bad(input []uint) {
	mut pair := [2]int{}
	C.pipe(&pair[0])
	C.consume(input.data)
}
'
		}
		'ffi-int-ptr-abi_good.v' {
			'module demo
struct C.PipeInfo {
	fd i32
	buf [2]u32
}
fn C.pipe(&i32) int
fn C.consume(&u64)
fn pipe_good(input []u64) {
	mut pair := [2]i32{}
	C.pipe(&pair[0])
	C.consume(input.data)
}
'
		}
		'ffi-const-align-abi_bad.v' {
			'module demo
fn use(p voidptr, out &voidptr) {
	memdup_align(p, 16, 3)
	C.aligned_alloc(0, 64)
	C.posix_memalign(out, 64, 64)
}
'
		}
		'ffi-const-align-abi_good.v' {
			'module demo
fn use(p voidptr, out &voidptr) {
	memdup_align(p, 16, 64)
	C.aligned_alloc(16, 64)
	C.posix_memalign(out, 64, 64)
}
'
		}
		'ffi-isa-header-hazard_bad.v' {
			'module demo
#include <immintrin.h>
#flag amd64 -mavx2
'
		}
		'ffi-isa-header-hazard_good.v' {
			'module demo
$if amd64 {
	#include <immintrin.h>
}
#flag linux -ldl
'
		}
		else {
			''
		}
	}
}

fn check_ffi_float_guard_fixture(path string, src string) []config.Finding {
	helper_src := 'module alpha\nimport math\npub fn is_finite_num(x f64) bool { return !math.is_nan(x) && !math.is_inf(x, 0) }\n'
	helper := parse_ffi_fixture('guard.v', helper_src)
	guards := file_float_guard_helpers(helper)
	defer { unsafe { guards.free() } }
	return check_ffi_rules_with_guards(path, src, parse_ffi_fixture(path, src), ffi_policy(),
		guards)
}

fn run_ffi_case(case_id string, test_name string, check_contains bool) {
	// V keeps its captured callback registry outside the test arena.
	check := fn [case_id, check_contains] (mut ctx drift_v.DriftContext) ! {
		src_name := ctx.when_str(case_id, 'source')!
		src := ffi_fixture_src(src_name)
		if src == '' {
			return error('unknown FFI fixture ${src_name}')
		}
		findings := if src_name == 'ffi-float-cast-unchecked_cross_module_bad' {
			check_ffi_float_guard_fixture('caller.v', src)
		} else {
			pol := if src_name == 'ffi-aligned-alloc-hazard_boundary.v' {
				ffi_portability_policy(true)
			} else if src_name.starts_with('ffi-open-') || src_name.starts_with('ffi-banned-io-') {
				ffi_drift_io_policy()
			} else {
				ffi_policy()
			}
			check_ffi_rules(src_name, src, parse_ffi_fixture(src_name, src), pol)
		}
		obs := ffi_obs_json(findings)
		ctx.check_projection(case_id, obs)!
		if !ctx.in_mutation {
			ctx.record_observation(case_id, json2.decode[json2.Any](obs)!)
		}
		if check_contains {
			ffi_require_nonempty_contains(mut ctx, case_id, 'rule_ids', findings)!
		}
	}
	mut memory := arena.new(chunk_size: 1024 * 1024)
	memory.push()
	payload := flat.begin_payload_scope()
	defer {
		flat.end_payload_scope(payload)
		memory.pop()
		memory.free()
	}
	res := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'vlint-rules-ffi'
		test:     'vlint.rules.ffi_rules_test#${test_name}'
		cases:    [case_id]
		level:    'unit'
	}, check) or { panic(err) }
	assert res == 'passed'
}

fn test_ffi_c_flag_hazard_flags_unscoped_c_flag() {
	run_ffi_case('ffi-c-flag-hazard-flags-unscoped-c-flag',
		'test_ffi_c_flag_hazard_flags_unscoped_c_flag', true)
}

fn test_ffi_c_flag_hazard_allows_os_scoped_c_flag() {
	run_ffi_case('ffi-c-flag-hazard-allows-os-scoped-c-flag',
		'test_ffi_c_flag_hazard_allows_os_scoped_c_flag', false)
}

fn test_ffi_tos_c_call_hazard_flags_tos_view_passed_to_c_call() {
	run_ffi_case('ffi-tos-c-call-hazard-flags-tos-view-passed-to-c-call',
		'test_ffi_tos_c_call_hazard_flags_tos_view_passed_to_c_call', true)
}

fn test_ffi_tos_c_call_hazard_allows_explicit_ptr_len_c_call() {
	run_ffi_case('ffi-tos-c-call-hazard-allows-explicit-ptr-len-c-call',
		'test_ffi_tos_c_call_hazard_allows_explicit_ptr_len_c_call', false)
}

fn test_ffi_c_fn_vlib_conflict_flags_vlib_c_fn_collision() {
	run_ffi_case('ffi-c-fn-vlib-conflict-flags-vlib-c-fn-collision',
		'test_ffi_c_fn_vlib_conflict_flags_vlib_c_fn_collision', true)
}

fn test_ffi_c_fn_vlib_conflict_allows_non_colliding_c_fn() {
	run_ffi_case('ffi-c-fn-vlib-conflict-allows-non-colliding-c-fn',
		'test_ffi_c_fn_vlib_conflict_allows_non_colliding_c_fn', false)
}

fn test_ffi_float_cast_unchecked_flags_unchecked_float_to_int_cast() {
	run_ffi_case('ffi-float-cast-unchecked-flags-unchecked-float-to-int-cast',
		'test_ffi_float_cast_unchecked_flags_unchecked_float_to_int_cast', true)
}

fn test_ffi_float_cast_unchecked_allows_guarded_float_to_int_cast() {
	run_ffi_case('ffi-float-cast-unchecked-allows-guarded-float-to-int-cast',
		'test_ffi_float_cast_unchecked_allows_guarded_float_to_int_cast', false)
}

fn test_ffi_float_cast_unchecked_scopes_float_guard_helpers_by_module() {
	run_ffi_case('ffi-float-cast-unchecked-scopes-float-guard-helpers-by-module',
		'test_ffi_float_cast_unchecked_scopes_float_guard_helpers_by_module', true)
}

fn test_ffi_float_cast_unchecked_resolves_same_module_and_imported_guards() {
	mut memory := arena.new(chunk_size: 1024 * 1024)
	memory.push()
	payload := flat.begin_payload_scope()
	defer {
		flat.end_payload_scope(payload)
		memory.pop()
		memory.free()
	}
	same := 'module alpha\nfn use(x f64) i64 {\n\tif is_finite_num(x) { return i64(x) }\n\treturn 0\n}\n'
	aliased := 'module beta\nimport foo.alpha as a\nfn use(x f64) i64 {\n\tif a.is_finite_num(x) { return i64(x) }\n\treturn 0\n}\n'
	imported := 'module beta\nimport foo.alpha\nfn use(x f64) i64 {\n\tif alpha.is_finite_num(x) { return i64(x) }\n\treturn 0\n}\n'
	unimported := 'module beta\nfn use(x f64) i64 {\n\tif alpha.is_finite_num(x) { return i64(x) }\n\treturn 0\n}\n'
	method := 'module alpha\nstruct Checker {}\nfn (obj Checker) is_finite_num(x f64) bool { return x == x }\nfn use(obj Checker, x f64) i64 {\n\tif obj.is_finite_num(x) { return i64(x) }\n\treturn 0\n}\n'
	assert check_ffi_float_guard_fixture('same.v', same).len == 0
	assert check_ffi_float_guard_fixture('aliased.v', aliased).len == 0
	assert check_ffi_float_guard_fixture('imported.v', imported).len == 0
	for src in [unimported, method] {
		findings := check_ffi_float_guard_fixture('caller.v', src)
		assert findings.len == 1
		assert findings[0].rule_id == 'ffi-float-cast-unchecked'
	}
}

fn test_ffi_int_ptr_abi_flags_c_ffi_int_ptr_abi() {
	run_ffi_case('ffi-int-ptr-abi-flags-c-ffi-int-ptr-abi',
		'test_ffi_int_ptr_abi_flags_c_ffi_int_ptr_abi', true)
}

fn test_ffi_int_ptr_abi_allows_fixed_width_c_ffi_abi() {
	run_ffi_case('ffi-int-ptr-abi-allows-fixed-width-c-ffi-abi',
		'test_ffi_int_ptr_abi_allows_fixed_width_c_ffi_abi', false)
}

fn test_ffi_int_ptr_abi_flags_c_ffi_alias_and_value_int_abi() {
	run_ffi_case('ffi-int-ptr-abi-flags-c-ffi-alias-and-value-int-abi',
		'test_ffi_int_ptr_abi_flags_c_ffi_alias_and_value_int_abi', true)
	name := 'ffi-int-ptr-abi_alias_all_forms.v'
	src := ffi_fixture_src(name)
	assert_ffi_lines(name, src, 'ffi-int-ptr-abi', [7, 8, 9, 12, 13, 13, 17, 18, 20])
}

fn test_ffi_const_align_abi_flags_invalid_const_alignment_api() {
	run_ffi_case('ffi-const-align-abi-flags-invalid-const-alignment-api',
		'test_ffi_const_align_abi_flags_invalid_const_alignment_api', true)
}

fn test_ffi_const_align_abi_allows_power_of_two_alignment_api() {
	run_ffi_case('ffi-const-align-abi-allows-power-of-two-alignment-api',
		'test_ffi_const_align_abi_allows_power_of_two_alignment_api', false)
}

fn test_ffi_const_align_abi_checks_windows_alignment_argument() {
	run_ffi_case('ffi-const-align-abi-checks-windows-alignment-argument',
		'test_ffi_const_align_abi_checks_windows_alignment_argument', true)
}

fn test_ffi_aligned_alloc_hazard_reports_only_proven_portability_hazards() {
	run_ffi_case('ffi-aligned-alloc-hazard-reports-size-and-proven-mismatches',
		'test_ffi_aligned_alloc_hazard_reports_only_proven_portability_hazards', true)
	src := ffi_fixture_src('ffi-aligned-alloc-hazard_boundary.v')
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	payload := flat.begin_payload_scope()
	defer { flat.end_payload_scope(payload) }
	findings := check_ffi_rules('probe.v', src, parse_ffi_fixture('probe.v', src), ffi_portability_policy(false))
	aligned_lines := findings.filter(it.rule_id == 'ffi-aligned-alloc-hazard').map(it.line)
	assert aligned_lines == [4, 8, 12, 14, 16]
	assert findings.filter(it.rule_id == 'ffi-const-align-abi').map(it.line) == [5]
}

fn test_ffi_isa_header_hazard_flags_unscoped_isa_include_and_tu_flag() {
	run_ffi_case('ffi-isa-header-hazard-flags-unscoped-isa-include-and-tu-flag',
		'test_ffi_isa_header_hazard_flags_unscoped_isa_include_and_tu_flag', true)
}

fn test_ffi_isa_header_hazard_allows_arch_scoped_isa_include_and_baseline_flag() {
	run_ffi_case('ffi-isa-header-hazard-allows-arch-scoped-isa-include-and-baseline-flag',
		'test_ffi_isa_header_hazard_allows_arch_scoped_isa_include_and_baseline_flag', false)
}

fn test_ffi_int_ptr_abi_pinpoints_each_pointer_width_hazard() {
	mut memory := arena.new(chunk_size: 1024 * 1024)
	memory.push()
	payload := flat.begin_payload_scope()
	defer {
		flat.end_payload_scope(payload)
		memory.pop()
		memory.free()
	}
	src := ffi_fixture_src('ffi-int-ptr-abi_all_forms.v')
	findings := check_ffi_rules('fixture.v', src, parse_ffi_fixture('fixture.v', src), ffi_policy())
	assert findings.map(it.line) == [3, 4, 6, 7, 10, 11]
	assert findings.all(it.rule_id == 'ffi-int-ptr-abi' && it.col > 0 && it.fingerprint != '')
}

fn test_ffi_int_ptr_abi_respects_lexical_shadowing_and_policy() {
	mut memory := arena.new(chunk_size: 1024 * 1024)
	memory.push()
	payload := flat.begin_payload_scope()
	defer {
		flat.end_payload_scope(payload)
		memory.pop()
		memory.free()
	}
	src := 'module demo
fn C.consume(voidptr)
fn use(input [2]int) {
	if true {
		input := []u32{}
		C.consume(input.data)
	}
	C.consume(&input[0])
}
'
	a := parse_ffi_fixture('fixture.v', src)
	findings := check_ffi_rules('fixture.v', src, a, ffi_policy())
	assert findings.map(it.line) == [8]
	assert check_ffi_rules('fixture.v', src, a, config.Policy{ version: 2 }).len == 0
}

fn test_ffi_float_cast_unchecked_covers_v3_word_and_wide_integer_casts() {
	src := 'module demo
fn unchecked(x f64) {
	_ = uint(x)
	_ = i128(x)
	_ = u128(x)
}
'
	assert_ffi_lines('fixture.v', src, 'ffi-float-cast-unchecked', [3, 4, 5])
}

fn assert_ffi_lines(path string, src string, rule string, expected []int) {
	mut memory := arena.new(chunk_size: 1024 * 1024)
	memory.push()
	payload := flat.begin_payload_scope()
	defer {
		flat.end_payload_scope(payload)
		memory.pop()
		memory.free()
		unsafe { expected.free() }
	}
	findings := check_ffi_rules(path, src, parse_ffi_fixture(path, src), ffi_policy())
	assert findings.len == expected.len
	for i, line in expected {
		assert findings[i].rule_id == rule
		assert findings[i].line == line
	}
}

fn test_ffi_c_flag_hazard_recognizes_portable_flags_and_os_scoped_branches() {
	src := 'module demo
$if !windows {
	#flag -ldl
} $else {
	#flag -luser32
}
$if linux || macos {
	#flag -L/opt/tool/lib
}
$if !windows && !freebsd {
	#flag -ldl
}
#flag -I@VMODROOT/include -DPORTABLE=1 @VEXEROOT/vendor/support.c
#flag -L/opt/homebrew/lib
#flag -I@VMODROOT/include -ldl
#flag -I/usr/local/include
'
	assert_ffi_lines('fixture.v', src, 'ffi-c-flag-hazard', [14, 15, 16])
}

fn test_ffi_c_flag_hazard_recognizes_only_explicit_os_filename_suffixes() {
	src := 'module demo\n#flag -ldl\n'
	assert_ffi_lines('foo_linux.c.v', src, 'ffi-c-flag-hazard', []int{})
	assert_ffi_lines('foo_darwin.v', src, 'ffi-c-flag-hazard', []int{})
	assert_ffi_lines('foo_default.c.v', src, 'ffi-c-flag-hazard', [2])
}

fn test_ffi_tos_c_call_hazard_allows_bounded_buffers_and_terminated_strings() {
	src := 'module demo
fn use(dst voidptr, buf &u8, cstr &char, n int) {
	view := unsafe { tos(buf, n) }
	C.memcpy(dst, view.str, view.len)
	C.memcpy(dst, view.str)
	name := unsafe { tos3(cstr) }
	C.fstatat(0, name.str, nil, 0)
	nul_name := unsafe { tos(&u8(cstr), int(C.strlen(cstr))) }
	C.fstatat(0, nul_name.str, nil, 0)
	C.my_strlen(&char(view.str))
}
'
	assert_ffi_lines('fixture.v', src, 'ffi-tos-c-call-hazard', [5, 10])
}

fn test_ffi_float_cast_unchecked_allows_finite_float_constant_expressions() {
	src := 'module demo
fn use() {
	_ = int(0.0)
	_ = i64(1.5)
	_ = u8(-0.0)
	_ = u8(255.0 * 0.5)
	_ = int(1.5 / 0.0)
	_ = int(1e308 * 1e308)
}
'
	assert_ffi_lines('fixture.v', src, 'ffi-float-cast-unchecked', [7, 8])
}

fn test_ffi_float_cast_unchecked_requires_a_finite_range_on_the_cast_path() {
	src := 'module demo
fn use(x f64, y f64, z f64) {
	if x >= 0.0 && 255.0 >= x {
		_ = int(x)
	} else {
		_ = int(x)
	}
	_ = int(x)
	if !(0 <= x && x <= 255) {
		return
	}
	_ = int(x)
	if y < 0.0 || y > 255.0 {
		return
	}
	_ = int(y)
	if z >= x && z <= y {
		_ = int(z)
	}
	for y > 0.0 {
		if !(y >= 0.0 && y <= 255.0) {
			return
		}
		_ = int(y)
		break
	}
	_ = int(y)
}
'
	assert_ffi_lines('fixture.v', src, 'ffi-float-cast-unchecked', [6, 8, 16, 18, 27])
}

fn test_ffi_const_align_abi_checks_only_folded_alignment_arguments() {
	src := 'module demo
fn use(p voidptr, out &voidptr, align usize) {
	memdup_align(p, 3, align)
	memdup_align(p, 3, -8)
	builtin.memdup_align(p, 3, u64((0x12)))
	C.aligned_alloc(usize(0b11), 64)
	C.posix_memalign(out, 2, 64)
	C.posix_memalign(out, (0o4), 3)
	C.aligned_alloc(1_024, 3)
	C.aligned_alloc(u8(257), 3)
	C.aligned_alloc(uint(0), 64)
	C.posix_memalign(out, +6, 64)
}
'
	assert_ffi_lines('fixture.v', src, 'ffi-const-align-abi', [4, 5, 6, 7, 11, 12])
}

fn test_ffi_const_align_abi_ignores_shadowing_free_function_but_not_qualified_builtin() {
	src := 'module demo
fn use(p voidptr) {
	memdup_align(p, 16, 3)
	builtin.memdup_align(p, 16, 3)
	p.memdup_align(16, 3)
}
fn memdup_align(p voidptr, size int, align int) {}
'
	assert_ffi_lines('fixture.v', src, 'ffi-const-align-abi', [4])
}

fn test_ffi_isa_header_hazard_distinguishes_architecture_from_os_scope() {
	src := 'module demo
$if linux {
	#include <immintrin.h>
}
$if !aarch64 {
	#include "emmintrin.h"
} $else {
	#include <arm_neon.h>
}
$if linux || amd64 {
	#include <avxintrin.h>
}
#include <my_arm_neon.h>
'
	assert_ffi_lines('fixture_linux.c.v', src, 'ffi-isa-header-hazard', [3, 11])
	assert_ffi_lines('kernel_amd64.c.v', src, 'ffi-isa-header-hazard', []int{})
	assert_ffi_lines('kernel_x86_64.v', src, 'ffi-isa-header-hazard', []int{})
}

fn test_ffi_isa_header_hazard_tu_flags_take_priority_over_c_flag_hazard_even_with_arch_scope() {
	src := 'module demo
#flag linux -mtune=native
#flag -mavx2
#flag amd64 -O2 -march=x86-64-v3
$if amd64 {
	#flag -mavx512f -mfma
}
#flag windows /arch:AVX2
#flag linux -DNAME="-mavx2" -mno-avx2
'
	assert_ffi_lines('fixture.v', src, 'ffi-isa-header-hazard', [3, 4, 6, 8])
}

fn test_ffi_isa_header_hazard_off_preserves_c_flag_hazard() {
	path := 'fixture.v'
	src := 'module demo\n#flag -mavx2\n'
	mut memory := arena.new(chunk_size: 1024 * 1024)
	memory.push()
	payload := flat.begin_payload_scope()
	defer {
		flat.end_payload_scope(payload)
		memory.pop()
		memory.free()
	}
	policy := config.Policy{
		version: 2
		rules:   {
			'ffi-c-flag-hazard': config.Severity.error
		}
	}
	findings := check_ffi_rules(path, src, parse_ffi_fixture(path, src), policy)
	assert findings.len == 1
	assert findings[0].rule_id == 'ffi-c-flag-hazard'
}

fn test_ffi_libc_v_free_mismatch_flags_v_free_and_tos_return_on_libc_buffers() {
	run_ffi_case('ffi-libc-v-free-mismatch-flags-v-free-and-tos-return-on-libc-buffers',
		'test_ffi_libc_v_free_mismatch_flags_v_free_and_tos_return_on_libc_buffers', true)
}

fn test_ffi_libc_v_free_mismatch_allows_c_free_and_tos_clone() {
	run_ffi_case('ffi-libc-v-free-mismatch-allows-c-free-and-tos-clone',
		'test_ffi_libc_v_free_mismatch_allows_c_free_and_tos_clone', false)
}

fn test_ffi_libc_v_free_mismatch_line_positions_and_borrowed_tos_view() {
	src := 'module demo
fn probe(buf &char, dst &char) string {
	p := C.realpath(buf, unsafe { nil })
	view := unsafe { tos(&u8(p), int(C.strlen(p))) }
	_ = view.len
	unsafe { C.free(p) }
	fixed := C.realpath(buf, dst)
	_ = fixed
	bad := C.strdup(buf)
	unsafe { free(bad) }
	return ""
}
'
	assert_ffi_lines('fixture.v', src, 'ffi-libc-v-free-mismatch', [10])
}

const ffi_variadic_voidptr_src = 'module demo
fn C.openat(i32, &char, i32, ...voidptr) i32
fn C.open(&char, i32, u32) i32
fn C.fcntl(i32, i32, ... voidptr) i32
'

fn test_ffi_int_ptr_abi_flags_variadic_voidptr_param() {
	assert_ffi_lines('fixture.c.v', ffi_variadic_voidptr_src, 'ffi-int-ptr-abi', [2, 4])
	run_ffi_case('ffi-int-ptr-abi-flags-variadic-voidptr-c-param',
		'test_ffi_int_ptr_abi_flags_variadic_voidptr_param', true)
}

fn test_ffi_open_missing_cloexec_and_dynamic_flags() {
	run_ffi_case('ffi-open-missing-cloexec-flags-missing-cloexec-and-allows-dynamic-flags',
		'test_ffi_open_missing_cloexec_and_dynamic_flags', true)
}

fn test_ffi_open_missing_nofollow_and_literal_path() {
	run_ffi_case('ffi-open-missing-nofollow-flags-dynamic-path-and-allows-literal-path',
		'test_ffi_open_missing_nofollow_and_literal_path', true)
}

fn test_ffi_open_creat_without_and_with_excl() {
	run_ffi_case('ffi-open-creat-hazard-flags-creat-without-excl-and-allows-creat-excl',
		'test_ffi_open_creat_without_and_with_excl', true)
}

fn test_ffi_openat_accepts_qualified_lowercase_flags() {
	run_ffi_case('ffi-open-rules-recognize-openat-and-qualified-lowercase-flags',
		'test_ffi_openat_accepts_qualified_lowercase_flags', false)
}

fn test_ffi_banned_io_hazard_flags_matched_glob() {
	run_ffi_case('ffi-banned-io-hazard-flags-os-file-helpers-in-banned-globs',
		'test_ffi_banned_io_hazard_flags_matched_glob', true)
}

fn test_ffi_banned_io_hazard_allows_unmatched_glob() {
	run_ffi_case('ffi-banned-io-hazard-allows-unmatched-globs',
		'test_ffi_banned_io_hazard_allows_unmatched_glob', false)
}
