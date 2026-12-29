module rules

import arena
import drift_v
import v.flat
import v.parser
import v.pref
import vlint.config
import x.json2

fn kernels_fixture_src(name string) !string {
	return match name {
		'mem-anon-slice-arg-leak_boundary.v' {
			'module demo
fn sink(xs []u8) int { return xs.len }
fn fixed_sink(xs [2]u8) int { return xs.len }
fn probe() {
	_ = sink([u8(1), 2, 3])
	_ = sink("abc".bytes())
	_ = sink([]u8{})
	_ = fixed_sink([u8(1), 2]!)
	named := [u8(1), 2]
	defer { unsafe { named.free() } }
	_ = sink(named)
}
'
		}
		'mem-error-return-leak_bad.v' {
			'module demo
fn step() !int { return 1 }
fn bad_slice() ![]f64 {
	mut out := []f64{len: 4}
	_ = step()!
	return out
}
fn bad_raw() !&u8 {
	raw := unsafe { malloc_noscan(64) }
	_ = step()!
	return raw
}
'
		}
		'mem-error-return-leak_good.v' {
			'module demo
fn step() !int { return 1 }
fn good_rollback() ![]f64 {
	mut out := []f64{len: 4}
	mut ok := false
	defer {
		if !ok {
			unsafe { out.free() }
		}
	}
	_ = step()!
	ok = true
	return out
}
fn good_pre_free() !int {
	buf := []u8{len: 8}
	unsafe { buf.free() }
	return step()!
}
'
		}
		'mem-error-return-leak_helper_good.v' {
			'module demo
fn step() !int { return 1 }
fn free_list(items []string) {
	for item in items {
		unsafe { item.free() }
	}
	unsafe { items.free() }
}
fn good_helper_rollback() ![]string {
	mut items := []string{cap: 4}
	mut ok := false
	defer {
		if !ok {
			free_list(items)
		}
	}
	_ = step()!
	ok = true
	return items
}
fn good_module_helper_rollback() ![]u8 {
	mut buf := []u8{len: 8}
	mut ok := false
	defer {
		if !ok {
			unsafe { pool.destroy_buf(mut buf) }
		}
	}
	_ = step()!
	ok = true
	return buf
}
'
		}
		'mem-error-return-leak_helper_bad.v' {
			'module demo
fn step() !int { return 1 }
fn bad_non_release_name() ![]f64 {
	mut out := []f64{len: 4}
	defer { log_values(out) }
	_ = step()!
	return out
}
fn bad_query_result_used() ![]f64 {
	mut out := []f64{len: 4}
	defer { _ = free_count(out) }
	_ = step()!
	return out
}
fn bad_helper_gets_copy() ![]f64 {
	mut out := []f64{len: 4}
	defer { free_values(copy_of(out)) }
	_ = step()!
	return out
}
'
		}
		'mem-signed-add-overflow_bad.v' {
			'module demo
fn scan(buf []u8) int {
	mut n := 0
	for i := 0; i + 8 <= buf.len; i += 8 {
		n++
	}
	for i := 0; i < buf.len; i++ {
		if i + 3 >= buf.len { break }
		n++
	}
	return n
}
'
		}
		'mem-signed-add-overflow_good.v' {
			'module demo
fn scan(buf []u8) int {
	mut n := 0
	for i := 0; buf.len - i >= 8; i += 8 {
		n++
	}
	for i := 0; i < buf.len; i++ {
		if buf.len - i < 4 { break }
		n++
	}
	return n
}
'
		}
		'mem-fixed-array-slice-leak_bad.v' {
			'module demo
struct Holder {
	buf [4]u8
}
struct Wrap {
	data []u8
}
fn sink(xs []u8) int { return xs.len }
fn probe(param [4]u8, h Holder) []u8 {
	arr := [u8(1), 2, 3]!
	_ = sink(arr[..])
	_ = sink([u8(4), 5]![..])
	_ = sink(param[1..3])
	_ = sink(h.buf[..])
	s := arr[..]
	unsafe { s.free() }
	mut s2 := arr[1..3]
	s2 = param[..]
	unsafe { s2.free() }
	_ = Wrap{ data: arr[..] }
	for x in arr[..] {
		_ = x
	}
	return param[1..2]
}
'
		}
		'mem-fixed-array-slice-leak_good.v' {
			'module demo
fn sink(xs []u8) int { return xs.len }
fn fixed_sink(xs [2]u8) int { return xs.len }
fn probe(dyn []u8) int {
	arr := [u8(1), 2]!
	_ = fixed_sink(arr)
	_ = fixed_sink([u8(1), 2]!)
	_ = sink(dyn[..])
	s := dyn[0..1]
	_ = sink(s)
	mut copied := []u8{len: arr.len}
	defer { unsafe { copied.free() } }
	return int(arr[0]) + dyn.len
}
'
		}
		'mem-noscan-generic-hazard_bad.v' {
			'module demo
fn alloc_sizeof[T]() &T {
	return unsafe { &T(malloc_noscan(int(sizeof(T)))) }
}
fn alloc_vcalloc[T]() &T {
	return unsafe { &T(vcalloc_noscan(64)) }
}
'
		}
		'mem-noscan-generic-hazard_good.v' {
			'module demo
fn alloc_scanned[T]() &T {
	p := unsafe { &T(malloc(int(sizeof(T)))) }
	_ = unsafe { vcalloc(int(sizeof(T))) }
	return p
}
fn alloc_concrete[T]() &u64 {
	raw := unsafe { malloc_noscan(64) }
	_ = raw
	return unsafe { &u64(malloc_noscan(int(sizeof(u64)))) }
}
'
		}
		else {
			error('unknown memory kernels fixture: ${name}')
		}
	}
}

fn run_memory_kernels_case(case_id string, test_name string, check_contains bool) {
	// Captured callbacks outlive the fixture arena.
	check := fn [case_id, check_contains] (mut ctx drift_v.DriftContext) ! {
		src_name := ctx.when_str(case_id, 'source')!
		gc_none := ctx.when_any(case_id, 'gc_none')!
		src := kernels_fixture_src(src_name)!
		mut p := parser.Parser.new(&pref.Preferences{
			is_fmt:                         true
			preserve_comptime_conditionals: true
		})
		file := p.parse_text(src_name, src)
		assert p.diagnostics.len == 0, '${p.diagnostics}'
		policy := config.Policy{
			version: 2
			gc_none: gc_none.bool()
			rules:   {
				'mem-anon-slice-arg-leak':    config.Severity.error
				'mem-error-return-leak':      config.Severity.error
				'mem-fixed-array-slice-leak': config.Severity.error
				'mem-noscan-generic-hazard':  config.Severity.error
				'mem-signed-add-overflow':    config.Severity.error
			}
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
		obs := kernels_observation(findings)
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
		contract: 'vlint-rules-memory-kernels'
		test:     'vlint.rules.memory_kernels_rules_test#${test_name}'
		cases:    [case_id]
		level:    'unit'
	}, check) or { panic(err) }
	assert res == 'passed'
}

fn kernels_observation(findings []config.Finding) string {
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

fn test_anon_slice_arg_leak_flags_anon_slice_and_bytes_args() {
	run_memory_kernels_case('mem-anon-slice-arg-leak-flags-anon-slice-and-bytes-args',
		'test_anon_slice_arg_leak_flags_anon_slice_and_bytes_args', true)
}

fn test_anon_slice_arg_leak_respects_gc_default() {
	run_memory_kernels_case('mem-anon-slice-arg-leak-respects-gc-default',
		'test_anon_slice_arg_leak_respects_gc_default', false)
}

fn test_error_return_leak_flags_owned_alloc_leak_on_error_return() {
	run_memory_kernels_case('mem-error-return-leak-flags-owned-alloc-leak-on-error-return',
		'test_error_return_leak_flags_owned_alloc_leak_on_error_return', true)
}

fn test_error_return_leak_allows_rollback_defer() {
	run_memory_kernels_case('mem-error-return-leak-allows-rollback-defer',
		'test_error_return_leak_allows_rollback_defer', false)
}

fn test_error_return_leak_allows_rollback_helper() {
	run_memory_kernels_case('mem-error-return-leak-allows-rollback-release-helper',
		'test_error_return_leak_allows_rollback_helper', false)
}

fn test_error_return_leak_flags_non_release_helper_calls() {
	run_memory_kernels_case('mem-error-return-leak-flags-non-release-helper-calls',
		'test_error_return_leak_flags_non_release_helper_calls', true)
}

fn test_signed_add_overflow_flags_signed_int_add_bounds_overflow() {
	run_memory_kernels_case('mem-signed-add-overflow-flags-signed-int-add-bounds-overflow',
		'test_signed_add_overflow_flags_signed_int_add_bounds_overflow', true)
}

fn test_signed_add_overflow_allows_remaining_length_guard() {
	run_memory_kernels_case('mem-signed-add-overflow-allows-remaining-length-guard',
		'test_signed_add_overflow_allows_remaining_length_guard', false)
}

fn test_fixed_array_slice_leak_flags_anonymous_fixed_slices() {
	run_memory_kernels_case('mem-fixed-array-slice-leak-flags-anonymous-fixed-slices',
		'test_fixed_array_slice_leak_flags_anonymous_fixed_slices', true)
}

fn test_fixed_array_slice_leak_allows_dynamic_and_named_slices() {
	run_memory_kernels_case('mem-fixed-array-slice-leak-allows-dynamic-and-named-slices',
		'test_fixed_array_slice_leak_allows_dynamic_and_named_slices', false)
}

fn test_fixed_array_slice_leak_respects_gc_default() {
	run_memory_kernels_case('mem-fixed-array-slice-leak-respects-gc-default',
		'test_fixed_array_slice_leak_respects_gc_default', false)
}

fn test_fixed_array_slice_leak_diagnostic_hint() {
	src := kernels_fixture_src('mem-fixed-array-slice-leak_bad.v') or { panic(err) }
	mut scratch := arena.new(chunk_size: 4 * 1024 * 1024)
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	payload := flat.begin_payload_scope()
	defer { flat.end_payload_scope(payload) }
	mut p := parser.Parser.new(&pref.Preferences{
		is_fmt:                         true
		preserve_comptime_conditionals: true
	})
	file := p.parse_text('hint.v', src)
	assert p.diagnostics.len == 0
	policy := config.Policy{
		version: 2
		gc_none: true
		rules:   {
			'mem-fixed-array-slice-leak': config.Severity.error
		}
	}
	findings := check_memory_rules('hint.v', src, file, policy)
	defer {
		unsafe {
			policy.rules.free()
			for finding in findings {
				finding.fingerprint.free()
			}
			findings.free()
		}
	}
	assert findings.len == 10
	for f in findings {
		assert f.rule_id == 'mem-fixed-array-slice-leak'
		assert !f.message.contains('bind and free')
		assert f.message.contains('.nofree | .nogrow')
		assert f.message.contains('[]T{len: n}')
	}
}

fn test_noscan_generic_hazard_flags_noscan_generic_allocs() {
	run_memory_kernels_case('mem-noscan-generic-hazard-flags-noscan-generic-allocs',
		'test_noscan_generic_hazard_flags_noscan_generic_allocs', true)
}

fn test_noscan_generic_hazard_allows_scanned_and_concrete_allocs() {
	run_memory_kernels_case('mem-noscan-generic-hazard-allows-scanned-and-concrete-allocs',
		'test_noscan_generic_hazard_allows_scanned_and_concrete_allocs', false)
}
