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
		version:        1
		gc_none:        true
		vlib_c_symbols: ['PeekNamedPipe', 'GetStdHandle']
		include:        ['**/*.v']
		rules:          {
			'VL001': config.Severity.error
			'VL004': config.Severity.error
			'VL005': config.Severity.error
			'VL007': config.Severity.error
			'VL031': config.Severity.error
			'VL043': config.Severity.error
			'VL045': config.Severity.error
		}
	}
}

fn ffi_portability_policy(gc_none bool) config.Policy {
	base := ffi_policy()
	mut rules := base.rules
	rules['VL049'] = .error
	return config.Policy{
		...base
		rules:   rules
		gc_none: gc_none
	}
}

fn ffi_obs_json(findings []config.Finding) string {
	mut ids := []u8{cap: findings.len * 10 + 2}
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
		'vl043_windows.v' {
			'module demo
fn probe() {
	a := C._aligned_malloc(100, 64)
	C._aligned_free(a)
	b := C._aligned_malloc(100, 48)
	C._aligned_free(b)
}
'
		}
		'vl049_boundary.v' {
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
		'vl053_boundary.v' {
			'module demo
fn bracket(fa f64, fb f64) bool {
	if fa * fb > 0.0 { return false }
	if 0.0 >= fa * fb { return true }
	if fa * 2.0 > 0.0 { return true }
	if (fa > 0.0 && fb > 0.0) || (fa < 0.0 && fb < 0.0) { return false }
	return true
}
'
		}
		'vl054_boundary.v' {
			'module demo
import math.bits as mbits
fn div_checks(hi u64, lo u64, d u64) u64 {
	q0, _ := mbits.div_64(hi, lo, d)
	if hi < d {
		q1, _ := mbits.div_64(hi, lo, d)
		_ = q1
	}
	rem := hi % d
	q2, _ := mbits.div_64(rem, lo, d)
	q3, _ := mbits.div_64(0, lo, d)
	if hi >= d {
		return q0 + q2 + q3
	}
	q4, _ := mbits.div_64(hi, lo, d)
	mut bad := hi + 1
	q5, _ := mbits.div_64(bad, lo, d)
	return q4 + q5
}
'
		}
		'vl001_bad.v' {
			'module demo\n#flag -ldl\nfn ok() {}\n'
		}
		'vl001_good.v' {
			'module demo\n#flag linux -ldl\nfn ok() {}\n'
		}
		'vl004_bad.v' {
			'module demo\nfn C.my_strlen(&char) usize\nfn bad(buf &u8, n int) usize {\n\tview := unsafe { tos(buf, n) }\n\treturn C.my_strlen(&char(view.str))\n}\n'
		}
		'vl004_good.v' {
			'module demo\nfn C.my_consume(&u8, int) int\nfn good(buf &u8, n int) int {\n\treturn C.my_consume(buf, n)\n}\n'
		}
		'vl005_bad.v' {
			'module demo\nfn C.PeekNamedPipe(voidptr, voidptr, u32, &u32, &u32, &u32) int\n'
		}
		'vl005_good.v' {
			'module demo\nfn C.custom_vlint_probe(int) int\n'
		}
		'vl007_bad.v' {
			'module demo\nfn to_int(x f64) i64 {\n\treturn i64(x)\n}\n'
		}
		'vl007_good.v' {
			'module demo\nimport math\nfn to_int(x f64) i64 {\n\tif math.is_nan(x) || math.is_inf(x, 0) { return 0 }\n\treturn i64(x)\n}\n'
		}
		'vl007_cross_module_bad' {
			'module beta\nfn is_finite_num(x f64) bool { return x == x }\nfn bad(x f64) i64 {\n\tif is_finite_num(x) { return i64(x) }\n\treturn 0\n}\n'
		}
		'vl031_bad.v' {
			'module demo\nfn C.pipe(&int) int\n'
		}
		'vl031_alias_bad.v' {
			'module demo
type WordInt = int
struct C.PipeInfo {
	fd WordInt
}
'
		}
		'vl031_alias_all_forms.v' {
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
		'vl031_all_forms.v' {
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
		'vl031_good.v' {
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
		'vl043_bad.v' {
			'module demo
fn use(p voidptr, out &voidptr) {
	memdup_align(p, 16, 3)
	C.aligned_alloc(0, 64)
	C.posix_memalign(out, 64, 64)
}
'
		}
		'vl043_good.v' {
			'module demo
fn use(p voidptr, out &voidptr) {
	memdup_align(p, 16, 64)
	C.aligned_alloc(16, 64)
	C.posix_memalign(out, 64, 64)
}
'
		}
		'vl045_bad.v' {
			'module demo
#include <immintrin.h>
#flag amd64 -mavx2
'
		}
		'vl045_good.v' {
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
		findings := if src_name == 'vl007_cross_module_bad' {
			check_ffi_float_guard_fixture('caller.v', src)
		} else {
			pol := if src_name == 'vl049_boundary.v' {
				ffi_portability_policy(true)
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

fn test_vl001_flags_unscoped_c_flag() {
	run_ffi_case('vl001-flags-unscoped-c-flag', 'test_vl001_flags_unscoped_c_flag', true)
}

fn test_vl001_allows_os_scoped_c_flag() {
	run_ffi_case('vl001-allows-os-scoped-c-flag', 'test_vl001_allows_os_scoped_c_flag', false)
}

fn test_vl004_flags_tos_view_passed_to_c_call() {
	run_ffi_case('vl004-flags-tos-view-passed-to-c-call',
		'test_vl004_flags_tos_view_passed_to_c_call', true)
}

fn test_vl004_allows_explicit_ptr_len_c_call() {
	run_ffi_case('vl004-allows-explicit-ptr-len-c-call',
		'test_vl004_allows_explicit_ptr_len_c_call', false)
}

fn test_vl005_flags_vlib_c_fn_collision() {
	run_ffi_case('vl005-flags-vlib-c-fn-collision', 'test_vl005_flags_vlib_c_fn_collision', true)
}

fn test_vl005_allows_non_colliding_c_fn() {
	run_ffi_case('vl005-allows-non-colliding-c-fn', 'test_vl005_allows_non_colliding_c_fn', false)
}

fn test_vl007_flags_unchecked_float_to_int_cast() {
	run_ffi_case('vl007-flags-unchecked-float-to-int-cast',
		'test_vl007_flags_unchecked_float_to_int_cast', true)
}

fn test_vl007_allows_guarded_float_to_int_cast() {
	run_ffi_case('vl007-allows-guarded-float-to-int-cast',
		'test_vl007_allows_guarded_float_to_int_cast', false)
}

fn test_vl007_scopes_float_guard_helpers_by_module() {
	run_ffi_case('vl007-scopes-float-guard-helpers-by-module',
		'test_vl007_scopes_float_guard_helpers_by_module', true)
}

fn test_vl007_resolves_same_module_and_imported_guards() {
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
		assert findings[0].rule_id == 'VL007'
	}
}

fn test_vl031_flags_c_ffi_int_ptr_abi() {
	run_ffi_case('vl031-flags-c-ffi-int-ptr-abi', 'test_vl031_flags_c_ffi_int_ptr_abi', true)
}

fn test_vl031_allows_fixed_width_c_ffi_abi() {
	run_ffi_case('vl031-allows-fixed-width-c-ffi-abi', 'test_vl031_allows_fixed_width_c_ffi_abi', false)
}

fn test_vl031_flags_c_ffi_alias_and_value_int_abi() {
	run_ffi_case('vl031-flags-c-ffi-alias-and-value-int-abi',
		'test_vl031_flags_c_ffi_alias_and_value_int_abi', true)
	name := 'vl031_alias_all_forms.v'
	src := ffi_fixture_src(name)
	assert_ffi_lines(name, src, 'VL031', [7, 8, 9, 12, 13, 13, 17, 18, 20])
}

fn test_vl043_flags_invalid_const_alignment_api() {
	run_ffi_case('vl043-flags-invalid-const-alignment-api',
		'test_vl043_flags_invalid_const_alignment_api', true)
}

fn test_vl043_allows_power_of_two_alignment_api() {
	run_ffi_case('vl043-allows-power-of-two-alignment-api',
		'test_vl043_allows_power_of_two_alignment_api', false)
}

fn test_vl043_checks_windows_alignment_argument() {
	run_ffi_case('vl043-checks-windows-alignment-argument', 'test_vl043_checks_windows_alignment_argument',
		true)
}

fn test_vl049_reports_only_proven_portability_hazards() {
	run_ffi_case('vl049-reports-size-and-proven-mismatches', 'test_vl049_reports_only_proven_portability_hazards',
		true)
	src := ffi_fixture_src('vl049_boundary.v')
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	payload := flat.begin_payload_scope()
	defer { flat.end_payload_scope(payload) }
	findings := check_ffi_rules('probe.v', src, parse_ffi_fixture('probe.v', src), ffi_portability_policy(false))
	assert findings.filter(it.rule_id == 'VL049').map(it.line) == [4, 8, 12, 14, 16]
	assert findings.filter(it.rule_id == 'VL043').map(it.line) == [5]
}

fn test_vl045_flags_unscoped_isa_include_and_tu_flag() {
	run_ffi_case('vl045-flags-unscoped-isa-include-and-tu-flag',
		'test_vl045_flags_unscoped_isa_include_and_tu_flag', true)
}

fn test_vl045_allows_arch_scoped_isa_include_and_baseline_flag() {
	run_ffi_case('vl045-allows-arch-scoped-isa-include-and-baseline-flag',
		'test_vl045_allows_arch_scoped_isa_include_and_baseline_flag', false)
}

fn test_vl031_pinpoints_each_pointer_width_hazard() {
	mut memory := arena.new(chunk_size: 1024 * 1024)
	memory.push()
	payload := flat.begin_payload_scope()
	defer {
		flat.end_payload_scope(payload)
		memory.pop()
		memory.free()
	}
	src := ffi_fixture_src('vl031_all_forms.v')
	findings := check_ffi_rules('fixture.v', src, parse_ffi_fixture('fixture.v', src), ffi_policy())
	assert findings.map(it.line) == [3, 4, 6, 7, 10, 11]
	assert findings.all(it.rule_id == 'VL031' && it.col > 0 && it.fingerprint != '')
}

fn test_vl031_respects_lexical_shadowing_and_policy() {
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
	assert check_ffi_rules('fixture.v', src, a, config.Policy{}).len == 0
}

fn ffi_numeric_policy() config.Policy {
	base := ffi_policy()
	mut rules := base.rules
	rules['VL053'] = .warn
	rules['VL054'] = .error
	rules['VL055'] = .error
	return config.Policy{
		...base
		rules: rules
	}
}

fn test_vl053_flags_float_product_sign_check() {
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
		test:     'vlint.rules.ffi_rules_test#test_vl053_flags_float_product_sign_check'
		cases:    ['vl053-flags-float-product-sign-check']
		level:    'unit'
	}, fn (mut ctx drift_v.DriftContext) ! {
		src_name := ctx.when_str('vl053-flags-float-product-sign-check', 'source')!
		src := ffi_fixture_src(src_name)
		findings := check_ffi_rules(src_name, src, parse_ffi_fixture(src_name, src), ffi_numeric_policy())
		obs := ffi_obs_json(findings)
		ctx.check_projection('vl053-flags-float-product-sign-check', obs)!
		if !ctx.in_mutation {
			ctx.record_observation('vl053-flags-float-product-sign-check', json2.decode[json2.Any](obs)!)
		}
		ffi_require_nonempty_contains(mut ctx, 'vl053-flags-float-product-sign-check', 'rule_ids',
			findings)!
	}) or { panic(err) }
	assert res == 'passed'
}

fn test_vl054_flags_unchecked_div64_hi() {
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
		test:     'vlint.rules.ffi_rules_test#test_vl054_flags_unchecked_div64_hi'
		cases:    ['vl054-flags-unchecked-div64-hi']
		level:    'unit'
	}, fn (mut ctx drift_v.DriftContext) ! {
		src_name := ctx.when_str('vl054-flags-unchecked-div64-hi', 'source')!
		src := ffi_fixture_src(src_name)
		findings := check_ffi_rules(src_name, src, parse_ffi_fixture(src_name, src), ffi_numeric_policy())
		assert findings.map(it.line) == [4, 17]
		obs := ffi_obs_json(findings)
		ctx.check_projection('vl054-flags-unchecked-div64-hi', obs)!
		if !ctx.in_mutation {
			ctx.record_observation('vl054-flags-unchecked-div64-hi', json2.decode[json2.Any](obs)!)
		}
		ffi_require_nonempty_contains(mut ctx, 'vl054-flags-unchecked-div64-hi', 'rule_ids', findings)!
	}) or { panic(err) }
	assert res == 'passed'
}

fn test_vl055_flags_unguarded_local_c_header() {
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
		test:     'vlint.rules.ffi_rules_test#test_vl055_flags_unguarded_local_c_header'
		cases:    ['vl055-flags-unguarded-local-c-header']
		level:    'unit'
	}, fn (mut ctx drift_v.DriftContext) ! {
		_ := ctx.when_str('vl055-flags-unguarded-local-c-header', 'source')!
		v_src := 'module demo\n#include "@DIR/probe.h"\nfn ok() {}\n'
		a := parse_ffi_fixture('probe.v', v_src)
		bad_hdr := '#include <immintrin.h>\nstatic inline void f(void) { GetLogicalProcessorInformationEx(RelationAll, 0, 0); }\n'
		good_hdr := '#ifdef _MSC_VER\n#include <intrin.h>\n#endif\n#if defined(__x86_64__)\n#include <immintrin.h>\n#endif\n#if defined(_WIN32) && !defined(__TINYC__) && defined(_WIN32_WINNT) && (_WIN32_WINNT >= 0x0601)\nstatic inline void f(void) { GetLogicalProcessorInformationEx(RelationAll, 0, 0); }\n#endif\n'
		mut inc_pos := a.node(flat.NodeId(0)).pos
		for raw_id in a.file_node_ids {
			for cid in a.children_of(a.node(flat.NodeId(raw_id))) {
				if a.node(cid).kind == .directive {
					inc_pos = a.node(cid).pos
				}
			}
		}
		assert check_local_c_header_source('probe.v', v_src, inc_pos, a, good_hdr, .error).len == 0
		findings := check_local_c_header_source('probe.v', v_src, inc_pos, a, bad_hdr, .error)
		obs := ffi_obs_json(findings)
		ctx.check_projection('vl055-flags-unguarded-local-c-header', obs)!
		if !ctx.in_mutation {
			ctx.record_observation('vl055-flags-unguarded-local-c-header', json2.decode[json2.Any](obs)!)
		}
		ffi_require_nonempty_contains(mut ctx, 'vl055-flags-unguarded-local-c-header', 'rule_ids',
			findings)!
	}) or { panic(err) }
	assert res == 'passed'
}

fn test_vl007_covers_v3_word_and_wide_integer_casts() {
	src := 'module demo
fn unchecked(x f64) {
	_ = uint(x)
	_ = i128(x)
	_ = u128(x)
}
'
	assert_ffi_lines('fixture.v', src, 'VL007', [3, 4, 5])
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

fn test_vl001_recognizes_portable_flags_and_os_scoped_branches() {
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
	assert_ffi_lines('fixture.v', src, 'VL001', [14, 15, 16])
}

fn test_vl001_recognizes_only_explicit_os_filename_suffixes() {
	src := 'module demo\n#flag -ldl\n'
	assert_ffi_lines('foo_linux.c.v', src, 'VL001', []int{})
	assert_ffi_lines('foo_darwin.v', src, 'VL001', []int{})
	assert_ffi_lines('foo_default.c.v', src, 'VL001', [2])
}

fn test_vl004_allows_bounded_buffers_and_terminated_strings() {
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
	assert_ffi_lines('fixture.v', src, 'VL004', [5, 10])
}

fn test_vl007_allows_finite_float_constant_expressions() {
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
	assert_ffi_lines('fixture.v', src, 'VL007', [7, 8])
}

fn test_vl007_requires_a_finite_range_on_the_cast_path() {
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
	assert_ffi_lines('fixture.v', src, 'VL007', [6, 8, 16, 18, 27])
}

fn test_vl043_checks_only_folded_alignment_arguments() {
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
	assert_ffi_lines('fixture.v', src, 'VL043', [4, 5, 6, 7, 11, 12])
}

fn test_vl043_ignores_shadowing_free_function_but_not_qualified_builtin() {
	src := 'module demo
fn use(p voidptr) {
	memdup_align(p, 16, 3)
	builtin.memdup_align(p, 16, 3)
	p.memdup_align(16, 3)
}
fn memdup_align(p voidptr, size int, align int) {}
'
	assert_ffi_lines('fixture.v', src, 'VL043', [4])
}

fn test_vl045_distinguishes_architecture_from_os_scope() {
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
	assert_ffi_lines('fixture_linux.c.v', src, 'VL045', [3, 11])
	assert_ffi_lines('kernel_amd64.c.v', src, 'VL045', []int{})
	assert_ffi_lines('kernel_x86_64.v', src, 'VL045', []int{})
}

fn test_vl045_tu_flags_take_priority_over_vl001_even_with_arch_scope() {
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
	assert_ffi_lines('fixture.v', src, 'VL045', [3, 4, 6, 8])
}

fn test_vl045_off_preserves_vl001() {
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
		rules: {
			'VL001': config.Severity.error
		}
	}
	findings := check_ffi_rules(path, src, parse_ffi_fixture(path, src), policy)
	assert findings.len == 1
	assert findings[0].rule_id == 'VL001'
}
