module rules

import arena
import drift_v
import v.flat
import v.parser
import v.pref
import vlint.config
import x.json2

fn collections_fixture_src(name string) !string {
	return match name {
		'mem-generic-fixed-array-leak_bad.v' {
			'module demo
struct SmallBox[T] {
mut:
	buf   [8]T
	count int
}
fn (mut s SmallBox[T]) push(v T) {
	s.buf[0] = v
	s.count++
}
'
		}
		'mem-generic-fixed-array-leak_good.v' {
			'module demo
struct SmallBox[T] {
mut:
	e0    T
	e1    T
	count int
}
fn (mut s SmallBox[T]) push(v T) {
	s.e0 = v
	s.count++
}
struct PlainBox {
mut:
	buf [8]int
}
fn (mut p PlainBox) set(v int) {
	p.buf[0] = v
}
'
		}
		'mem-iterator-receiver-leak_bad.v' {
			'module demo
struct Box[T] {
	ptr &T = unsafe { nil }
}
struct BoxIter[T] {
	src &Box[T]
}
fn (b &Box[T]) iter() BoxIter[T] {
	return BoxIter[T]{ src: b }
}
'
		}
		'mem-iterator-receiver-leak_good.v' {
			'module demo
struct Box[T] {
	ptr   &T = unsafe { nil }
	count int
}
struct BoxIter[T] {
	ptr   &T = unsafe { nil }
	count int
}
fn (b &Box[T]) iter() BoxIter[T] {
	return BoxIter[T]{ ptr: b.ptr, count: b.count }
}
'
		}
		'mem-narrow-result-leak_bad.v' {
			'module demo
struct Owner {
mut:
	raw &u8 = unsafe { nil }
}
fn (mut o Owner) destroy() {}
fn try_push_flag(v int) !bool {
	return v > 0
}
fn run() ! {
	mut o := Owner{}
	defer { o.destroy() }
	ok := try_push_flag(1)!
	assert ok
}
'
		}
		'mem-narrow-result-leak_good.v' {
			'module demo
struct Owner {
mut:
	raw &u8 = unsafe { nil }
}
fn (mut o Owner) destroy() {}
fn try_push_flag(v int) !bool {
	return v > 0
}
fn check_push(v int) ! {
	ok := try_push_flag(v)!
	assert ok
}
fn run() ! {
	mut o := Owner{}
	defer { o.destroy() }
	check_push(1)!
}
'
		}
		'mem-or-discard-codegen-bug_bad.v' {
			'module demo
fn step() !bool { return true }
fn destroy_error(err IError) { unsafe { err.free() } }
fn probe() {
	_ = step() or {
		destroy_error(err)
		false
	}
}
'
		}
		'mem-or-discard-codegen-bug_good.v' {
			'module demo
fn step() !bool { return true }
fn destroy_error(err IError) { unsafe { err.free() } }
fn probe() {
	if _ := step() {
	} else {
		destroy_error(err)
	}
}
'
		}
		'mem-vcalloc-unchecked_bad.v' {
			'module demo
fn alloc_mul(n int) &u8 {
	p := unsafe { vcalloc(n * int(sizeof(u64))) }
	if p == unsafe { nil } { return unsafe { nil } }
	return p
}
fn alloc_no_nil(bytes int) &u8 {
	p := unsafe { vcalloc(bytes) }
	return p
}
'
		}
		'mem-vcalloc-unchecked_good.v' {
			'module demo
fn alloc_safe(bytes int) !&u8 {
	p := unsafe { vcalloc(bytes) }
	if p == unsafe { nil } {
		return error("oom")
	}
	return p
}
'
		}
		'mem-unsigned-add-overflow_bad.v' {
			'module demo
fn fits(cur u64, delta u64, max u64) bool {
	if cur + delta > max {
		return false
	}
	if max < cur + delta {
		return false
	}
	return true
}
'
		}
		'mem-narrow-result-leak_direct_destroy_bad.v' {
			'module demo
struct Owner {
mut:
	raw &u8 = unsafe { nil }
}
fn (mut o Owner) destroy() {}
fn try_push_flag(v int) !bool {
	return v > 0
}
fn run() ! {
	mut h := Owner{}
	ok := try_push_flag(1)!
	assert ok
	h.destroy()
}
'
		}
		'mem-narrow-result-leak_if_guard_good.v' {
			'module demo
struct Owner {
mut:
	raw &u8 = unsafe { nil }
}
fn (mut o Owner) destroy() {}
fn try_push_flag(v int) !bool {
	return v > 0
}
fn run() ! {
	mut h := Owner{}
	defer { h.destroy() }
	if ok := try_push_flag(1) {
		assert ok
	} else {
		return err
	}
}
'
		}
		'mem-unsigned-add-overflow_good.v' {
			'module demo
fn fits(cur u64, delta u64, max u64) bool {
	if delta > max || cur > max - delta {
		return false
	}
	if cur + u64(1) > max {
		return false
	}
	return true
}
'
		}
		'mem-unsigned-mul-overflow_bad.v' {
			'module demo
fn fits_mul(w u64, n u64, max u64) bool {
	if w * n > max {
		return false
	}
	if u64(max_int) < w * n {
		return false
	}
	return true
}
'
		}
		'mem-unsigned-mul-overflow_good.v' {
			'module demo
fn fits_mul(w u64, n u64, max u64) bool {
	if n != 0 && w > max / n {
		return false
	}
	if w * u64(8) > max {
		return false
	}
	return true
}
'
		}
		else {
			error('unknown memory collections fixture: ${name}')
		}
	}
}

fn run_memory_collections_case(case_id string, test_name string, check_contains bool) {
	// Captured callbacks outlive the fixture arena.
	check := fn [case_id, check_contains] (mut ctx drift_v.DriftContext) ! {
		src_name := ctx.when_str(case_id, 'source')!
		gc_none := ctx.when_any(case_id, 'gc_none')!
		src := collections_fixture_src(src_name)!
		mut p := parser.Parser.new(&pref.Preferences{
			is_fmt:                         true
			preserve_comptime_conditionals: true
		})
		file := p.parse_text(src_name, src)
		assert p.diagnostics.len == 0, '${p.diagnostics}'
		version := ctx.when_str(case_id, 'v_version') or {
			msg := err.msg()
			unsafe {
				err.free()
				msg.free()
			}
			''
		}
		range := if version == '' {
			config.VersionRange{}
		} else {
			config.parse_v_version_range(version)!
		}
		policy := config.Policy{
			version:   2
			gc_none:   gc_none.bool()
			rules:     {
				'mem-generic-fixed-array-leak': config.Severity.error
				'mem-iterator-receiver-leak':   config.Severity.error
				'mem-narrow-result-leak':       config.Severity.warn
				'mem-or-discard-codegen-bug':   config.Severity.error
				'mem-vcalloc-unchecked':        config.Severity.error
				'mem-unsigned-add-overflow':    config.Severity.error
				'mem-unsigned-mul-overflow':    config.Severity.error
			}
			v_version: version
			v_range:   range
		}
		findings := check_memory_rules(src_name, src, file, policy)
		defer {
			unsafe {
				policy.rules.free()
				for finding in findings {
					finding.fingerprint.free()
				}
				findings.free()
			}
		}
		obs := collections_observation(findings)
		defer { unsafe { obs.free() } }
		ctx.check_projection(case_id, obs)!
		ctx.record_observation(case_id, json2.decode[json2.Any](obs)!)
		if check_contains {
			raw := ctx.then_any(case_id, 'rule_ids')!
			m := raw.as_map()
			c := m['contains'] or { return error('rule_ids must have a contains predicate') }
			if c.as_array().len != 1 {
				return error('rule_ids contains predicate must cover one rule')
			}
		}
	}
	mut scratch := arena.new(chunk_size: 4 * 1024 * 1024)
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	payload := flat.begin_payload_scope()
	defer { flat.end_payload_scope(payload) }
	res := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'vlint-rules-memory-collections'
		test:     'vlint.rules.memory_collections_rules_test#${test_name}'
		cases:    [case_id]
		level:    'unit'
	}, check) or { panic(err) }
	assert res == 'passed'
}

fn collections_observation(findings []config.Finding) string {
	mut ids := []u8{cap: findings.len * 51 + 2}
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
	defer { unsafe { ids_str.free() } }
	exit_code := if has_err { 1 } else { 0 }
	ok_str := if has_err { 'false' } else { 'true' }
	return '{"exit_code":${exit_code},"ok":${ok_str},"rule_ids":${ids_str},"diagnostic_count":${findings.len}}'
}

fn test_generic_fixed_array_leak_flags_memdup_on_v053() {
	run_memory_collections_case('mem-generic-fixed-array-leak-flags-generic-fixed-array-memdup-on-v053',
		'test_generic_fixed_array_leak_flags_memdup_on_v053', true)
}

fn test_generic_fixed_array_leak_allows_scalar_or_non_generic_fixed_arrays() {
	run_memory_collections_case('mem-generic-fixed-array-leak-allows-scalar-or-non-generic-fixed-arrays',
		'test_generic_fixed_array_leak_allows_scalar_or_non_generic_fixed_arrays', false)
}

fn test_generic_fixed_array_leak_excludes_v054() {
	run_memory_collections_case('mem-generic-fixed-array-leak-excludes-v054',
		'test_generic_fixed_array_leak_excludes_v054', false)
}

fn test_iterator_receiver_leak_flags_iterator_capturing_receiver_ref_on_v053() {
	run_memory_collections_case('mem-iterator-receiver-leak-flags-iterator-capturing-receiver-ref-on-v053',
		'test_iterator_receiver_leak_flags_iterator_capturing_receiver_ref_on_v053', true)
}

fn test_iterator_receiver_leak_allows_internal_pointer_capture() {
	run_memory_collections_case('mem-iterator-receiver-leak-allows-internal-pointer-capture',
		'test_iterator_receiver_leak_allows_internal_pointer_capture', false)
}

fn test_narrow_result_leak_flags_narrow_result_unwrap_with_owned_locals() {
	run_memory_collections_case('mem-narrow-result-leak-flags-narrow-result-unwrap-with-owned-locals',
		'test_narrow_result_leak_flags_narrow_result_unwrap_with_owned_locals', true)
}

fn test_narrow_result_leak_allows_isolated_helper_unwrap() {
	run_memory_collections_case('mem-narrow-result-leak-allows-isolated-helper-unwrap',
		'test_narrow_result_leak_allows_isolated_helper_unwrap', false)
}

fn test_or_discard_codegen_bug_flags_blank_discard_non_diverging_or_block() {
	run_memory_collections_case('mem-or-discard-codegen-bug-flags-blank-discard-non-diverging-or-block',
		'test_or_discard_codegen_bug_flags_blank_discard_non_diverging_or_block', true)
}

fn test_or_discard_codegen_bug_allows_if_guard_else_pattern() {
	run_memory_collections_case('mem-or-discard-codegen-bug-allows-if-guard-else-pattern',
		'test_or_discard_codegen_bug_allows_if_guard_else_pattern', false)
}

fn test_vcalloc_unchecked_flags_unchecked_vcalloc_mul_and_missing_nil() {
	run_memory_collections_case('mem-vcalloc-unchecked-flags-unchecked-vcalloc-mul-and-missing-nil',
		'test_vcalloc_unchecked_flags_unchecked_vcalloc_mul_and_missing_nil', true)
}

fn test_vcalloc_unchecked_allows_checked_vcalloc() {
	run_memory_collections_case('mem-vcalloc-unchecked-allows-checked-vcalloc',
		'test_vcalloc_unchecked_allows_checked_vcalloc', false)
}

fn test_unsigned_add_overflow_flags_unsigned_ceiling_add_overflow() {
	run_memory_collections_case('mem-unsigned-add-overflow-flags-unsigned-ceiling-add-overflow',
		'test_unsigned_add_overflow_flags_unsigned_ceiling_add_overflow', true)
}

fn test_unsigned_add_overflow_allows_remaining_headroom_comparison() {
	run_memory_collections_case('mem-unsigned-add-overflow-allows-remaining-headroom-comparison',
		'test_unsigned_add_overflow_allows_remaining_headroom_comparison', false)
}

fn test_narrow_result_leak_flags_direct_destroy_without_defer() {
	run_memory_collections_case('mem-narrow-result-leak-flags-direct-destroy-without-defer',
		'test_narrow_result_leak_flags_direct_destroy_without_defer', true)
}

fn test_narrow_result_leak_allows_if_guard_unwrap() {
	run_memory_collections_case('mem-narrow-result-leak-allows-if-guard-unwrap',
		'test_narrow_result_leak_allows_if_guard_unwrap', false)
}

fn test_unsigned_mul_overflow_flags_unsigned_ceiling_mul_overflow() {
	run_memory_collections_case('mem-unsigned-mul-overflow-flags-unsigned-ceiling-mul-overflow',
		'test_unsigned_mul_overflow_flags_unsigned_ceiling_mul_overflow', true)
}

fn test_unsigned_mul_overflow_allows_div_ceiling_and_constant_factor() {
	run_memory_collections_case('mem-unsigned-mul-overflow-allows-div-ceiling-and-constant-factor',
		'test_unsigned_mul_overflow_allows_div_ceiling_and_constant_factor', false)
}
