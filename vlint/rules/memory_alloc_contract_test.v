module rules

import arena
import drift_v
import v.flat
import v.parser
import v.pref
import vlint.config
import x.json2

fn mem_alloc_drift_fixture(name string) !string {
	return match name {
		'mem-into-direct-alloc_bad.v' {
			'module demo
fn format_into(src []u8, label string) {
	_ = []u8{len: src.len}
	_ = src.clone()
	_ = "tag:\${label}"
}
'
		}
		'mem-into-direct-alloc_good.v' {
			'module demo
struct Counter {
	n int
}
fn (c Counter) clone() Counter {
	return Counter{ n: c.n }
}
fn copy_into(mut dst []u8, src []u8, c Counter) {
	_ = []u8{len: 0}
	_ = c.clone()
	for i := 0; i < src.len && i < dst.len; i++ {
		dst[i] = src[i]
	}
}
'
		}
		'mem-loop-defer-hazard_nocapture_loop.v' {
			'module demo
fn work() {
	mut count := 0
	for _ in 0 .. 3 {
		defer(fn) { count++ }
	}
}
'
		}
		'mem-loop-defer-hazard_capture_loop.v' {
			'module demo
fn work(lines []string) {
	for i in 0 .. lines.len {
		line := lines[i]
		defer(fn) { println(line) }
	}
}
'
		}
		'mem-string-bytes-alloc_pure_pred.v' {
			'module demo
fn work(s string) bool {
	return s.bytes().any(it >= `a` && it <= `z`)
}
'
		}
		'mem-double-map-perf_bad.v' {
			'module demo
fn work(m map[string]int, k string) {
	if k in m {
		_ = m[k]
	}
}
'
		}
		'mem-double-map-perf_good.v' {
			'module demo
fn work(mut m map[string]int, k string) {
	if v := m[k] {
		_ = v
	}
	if k in m {
		m[k]++
	}
}
'
		}
		'mem-slice-delete-zero-perf_bad.v' {
			'module demo
fn work(mut q []int) {
	for q.len > 0 {
		q.delete(0)
	}
}
'
		}
		'mem-slice-delete-zero-perf_good.v' {
			'module demo
fn work(mut q []int) {
	for q.len > 0 {
		_ = q.pop()
	}
	for i in 0 .. q.len {
		_ = q[i]
	}
}
'
		}
		'mem-copy-zero-len-bug_bad.v' {
			'module demo
import arrays
fn work(src []int) {
	mut dst := []int{cap: src.len}
	arrays.copy(mut dst, src)
}
'
		}
		'mem-copy-zero-len-bug_good.v' {
			'module demo
import arrays
fn work(src []int) {
	mut dst := []int{len: src.len}
	arrays.copy(mut dst, src)
}
'
		}
		'mem-range-affix-alloc_bad.v' {
			"module demo
fn work(s string, i int, j int) {
	_ = s[i..j].starts_with('a')
	_ = s[i..j].ends_with('b')
}
"
		}
		'mem-range-affix-alloc_good.v' {
			"module demo
fn work(s string) {
	_ = s.starts_with('a')
	_ = s.ends_with('b')
}
"
		}
		'mem-loop-runes-alloc_bad.v' {
			'module demo
fn work(s string) {
	for _ in 0 .. 3 {
		_ = s.runes().len
	}
}
'
		}
		'mem-loop-runes-alloc_good.v' {
			'module demo
fn work(s string) {
	for i in 0 .. s.len {
		_ = s[i]
		rs := s.runes()
		defer { unsafe { rs.free() } }
	}
}
'
		}
		'arena_noop_leaks_good.v' {
			'module demo
import arena
import strings
fn work(mut a arena.Arena) {
	a.push()
	mut sb := strings.new_builder(10)
	sb.write_string("hello")
	println(sb.str())
	buf := []u8{len: 1}
	println(buf.bytestr())
	a.pop()
	a.reset()
}
'
		}
		'mem-range-clone-leak_bad.v' {
			'module demo
fn work(s string, i int, j int) {
	_ = s[i..].clone()
	_ = s[i..j].clone()
}
'
		}
		'mem-range-clone-leak_good.v' {
			'module demo
fn work(s string, a []u8, i int, j int) {
	_ = a[i..j].clone()
	_ = s[i..j]
	_ = s.clone()
}
'
		}
		'mem-map-key-clone-leak_bad.v' {
			'module demo
fn work(mut m map[string]string, k string, v string) {
	m[k.clone()] = v
	_ = m[k.clone()]
	_ = k.clone() in m
}
'
		}
		'mem-map-key-clone-leak_good.v' {
			'module demo
fn work(mut m map[string]string, k string, v string) {
	m[k] = v.clone()
	_ = m[k]
	_ = k in m
}
'
		}
		'mem-interp-sink-leak_bad.v' {
			"module main
fn greet(name string) {
	println('hello \${name}')
}
fn check(bad bool, code int) int {
	if bad {
		eprintln('code=\${code}')
		return -1
	}
	return 0
}
fn main() {
	x := 42
	print('value=\${x}')
}
"
		}
		'mem-interp-sink-leak_good.v' {
			"module main
struct Logger {}
fn (l Logger) println(s string) {}
fn work(name string, x int, logger Logger) {
	println('plain literal')
	eprint('another literal')
	msg := 'hello \${name}'
	println(msg)
	unsafe { msg.free() }
	unfreed := 'value=\${x}'
	eprintln(unfreed)
	logger.println('method \${x}')
}
"
		}
		'mem-interp-sink-leak_loop.v' {
			"module main
fn work(items []int) {
	for i, x in items {
		println('item \${i}=\${x}')
	}
	for i := 0; i < items.len; i++ {
		print('idx=\${i}')
	}
	mut k := 0
	for k < items.len {
		eprintln('while=\${k}')
		k++
	}
}
"
		}
		'mem-interp-sink-leak_cold.v' {
			"module main
fn load(ok bool) !int {
	if !ok {
		return error('fail')
	}
	return 1
}
fn fatal(msg string) {
	eprintln('fatal: \${msg}')
	exit(1)
}
fn work(bad bool, msg string) int {
	if bad {
		eprintln('boom: \${msg}')
		panic('abort')
	}
	val := load(!bad) or {
		eprintln('load failed: \${err}')
		exit(1)
	}
	return val
}
"
		}
		else {
			error('unknown memory allocation fixture: ${name}')
		}
	}
}

fn mem_alloc_drift_observation(findings []config.Finding) string {
	mut ids := []u8{cap: findings.len * 32 + 2}
	ids << `[`
	mut has_err := false
	for i, finding in findings {
		if i > 0 {
			ids << `,`
		}
		if finding.severity == .error {
			has_err = true
		}
		ids << `"`
		for b in finding.rule_id {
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

fn mem_alloc_drift_run(case_id string, test_name string, check_contains bool) {
	// Captured callbacks outlive the fixture arena.
	check := fn [case_id, check_contains] (mut ctx drift_v.DriftContext) ! {
		src_name := ctx.when_str(case_id, 'source')!
		gc_any := ctx.when_any(case_id, 'gc_none')!
		src := mem_alloc_drift_fixture(src_name)!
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
		mut rule_map := if src_name == 'mem-interp-sink-leak_loop.v' {
			{
				'mem-interp-sink-leak': config.Severity.warn
			}
		} else {
			{
				'mem-loop-defer-hazard':      config.Severity.error
				'mem-loop-case-alloc':        config.Severity.error
				'mem-string-bytes-alloc':     config.Severity.error
				'mem-double-map-perf':        config.Severity.error
				'mem-slice-delete-zero-perf': config.Severity.error
				'mem-copy-zero-len-bug':      config.Severity.error
				'mem-range-affix-alloc':      config.Severity.error
				'mem-range-clone-leak':       config.Severity.error
				'mem-map-key-clone-leak':     config.Severity.error
				'mem-loop-runes-alloc':       config.Severity.error
				'mem-into-direct-alloc':      config.Severity.warn
				'mem-interp-sink-leak':       config.Severity.warn
			}
		}
		defer { unsafe { rule_map.free() } }
		if src_name == 'arena_noop_leaks_good.v' {
			rule_map['mem-bytestr-buf-leak'] = .error
			rule_map['mem-builder-buf-leak'] = .error
			rule_map['mem-builder-str-leak'] = .error
		}
		policy := config.Policy{
			version:   2
			gc_none:   gc_any.bool()
			rules:     rule_map
			v_version: version
			v_range:   range
		}
		findings := check_alloc_rules(src_name, src, file, policy)
		defer {
			unsafe {
				for finding in findings {
					finding.fingerprint.free()
				}
				findings.free()
			}
		}
		observed := mem_alloc_drift_observation(findings)
		defer { unsafe { observed.free() } }
		ctx.check_projection(case_id, observed)!
		ctx.record_observation(case_id, json2.decode[json2.Any](observed)!)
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
		contract: 'vlint-rules-memory-alloc'
		test:     'vlint.rules.memory_alloc_contract_test#${test_name}'
		cases:    [case_id]
		level:    'unit'
	}, check) or { panic(err) }
	assert res == 'passed'
}

fn test_mem_alloc_drift_defer_fn_in_loop_on_legacy_v() {
	mem_alloc_drift_run('mem-loop-defer-hazard-flags-defer-fn-in-loop-on-legacy-v',
		'test_mem_alloc_drift_defer_fn_in_loop_on_legacy_v', true)
}

fn test_mem_alloc_drift_into_direct_alloc_flags_heap_allocations() {
	mem_alloc_drift_run('mem-into-direct-alloc-flags-direct-heap-allocations-in-into-fn',
		'test_mem_alloc_drift_into_direct_alloc_flags_heap_allocations', true)
}

fn test_mem_alloc_drift_into_direct_alloc_allows_zero_len_and_custom_clone() {
	mem_alloc_drift_run('mem-into-direct-alloc-allows-zero-len-and-non-allocating-custom-clone',
		'test_mem_alloc_drift_into_direct_alloc_allows_zero_len_and_custom_clone', false)
}

fn test_mem_alloc_drift_nocapture_defer_fn_on_v053() {
	mem_alloc_drift_run('mem-loop-defer-hazard-allows-nocapture-defer-fn-on-v053',
		'test_mem_alloc_drift_nocapture_defer_fn_on_v053', false)
}

fn test_mem_alloc_drift_loop_local_capture_defer_fn_on_v053() {
	mem_alloc_drift_run('mem-loop-defer-hazard-flags-loop-local-capture-defer-fn-on-v053',
		'test_mem_alloc_drift_loop_local_capture_defer_fn_on_v053', true)
}

fn test_mem_alloc_drift_pure_bytes_pred_on_v053() {
	mem_alloc_drift_run('mem-string-bytes-alloc-allows-pure-bytes-pred-on-v053',
		'test_mem_alloc_drift_pure_bytes_pred_on_v053', false)
}

fn test_mem_alloc_drift_pure_bytes_pred_on_v052_range() {
	mem_alloc_drift_run('mem-string-bytes-alloc-flags-pure-bytes-pred-on-v052-range',
		'test_mem_alloc_drift_pure_bytes_pred_on_v052_range', true)
}

fn test_mem_alloc_drift_double_map_lookup() {
	mem_alloc_drift_run('mem-double-map-perf-flags-double-map-lookup',
		'test_mem_alloc_drift_double_map_lookup', true)
}

fn test_mem_alloc_drift_single_lookup_or_map_mutation() {
	mem_alloc_drift_run('mem-double-map-perf-allows-single-lookup-or-map-mutation',
		'test_mem_alloc_drift_single_lookup_or_map_mutation', false)
}

fn test_mem_alloc_drift_slice_delete_zero_in_loop() {
	mem_alloc_drift_run('mem-slice-delete-zero-perf-flags-slice-delete-zero-in-loop',
		'test_mem_alloc_drift_slice_delete_zero_in_loop', true)
}

fn test_mem_alloc_drift_tail_pop_or_cursor_scan() {
	mem_alloc_drift_run('mem-slice-delete-zero-perf-allows-tail-pop-or-cursor-scan',
		'test_mem_alloc_drift_tail_pop_or_cursor_scan', false)
}

fn test_mem_alloc_drift_arrays_copy_into_zero_len_cap() {
	mem_alloc_drift_run('mem-copy-zero-len-bug-flags-arrays-copy-into-zero-len-cap',
		'test_mem_alloc_drift_arrays_copy_into_zero_len_cap', true)
}

fn test_mem_alloc_drift_arrays_copy_into_sized_len_slice() {
	mem_alloc_drift_run('mem-copy-zero-len-bug-allows-arrays-copy-into-sized-len-slice',
		'test_mem_alloc_drift_arrays_copy_into_sized_len_slice', false)
}

fn test_mem_alloc_drift_string_range_prefix_suffix_alloc() {
	mem_alloc_drift_run('mem-range-affix-alloc-flags-string-range-prefix-suffix-alloc',
		'test_mem_alloc_drift_string_range_prefix_suffix_alloc', true)
}

fn test_mem_alloc_drift_direct_starts_ends_with() {
	mem_alloc_drift_run('mem-range-affix-alloc-allows-direct-starts-ends-with',
		'test_mem_alloc_drift_direct_starts_ends_with', false)
}

fn test_mem_alloc_drift_runes_alloc_in_loop_under_gc_none() {
	mem_alloc_drift_run('mem-loop-runes-alloc-flags-runes-alloc-in-loop-under-gc-none',
		'test_mem_alloc_drift_runes_alloc_in_loop_under_gc_none', true)
}

fn test_mem_alloc_drift_byte_scan_or_freed_runes() {
	mem_alloc_drift_run('mem-loop-runes-alloc-allows-byte-scan-or-freed-runes',
		'test_mem_alloc_drift_byte_scan_or_freed_runes', false)
}

fn test_mem_alloc_drift_arena_suppresses_noop_gc_none_builder_and_bytestr_leaks() {
	mem_alloc_drift_run('arena-suppresses-noop-gc-none-builder-and-bytestr-leaks',
		'test_mem_alloc_drift_arena_suppresses_noop_gc_none_builder_and_bytestr_leaks', false)
}

fn test_mem_alloc_drift_string_range_clone_leak() {
	mem_alloc_drift_run('mem-range-clone-leak-flags-string-range-clone',
		'test_mem_alloc_drift_string_range_clone_leak', true)
}

fn test_mem_alloc_drift_array_range_and_direct_slice() {
	mem_alloc_drift_run('mem-range-clone-leak-allows-array-range-and-direct-slice',
		'test_mem_alloc_drift_array_range_and_direct_slice', false)
}

fn test_mem_alloc_drift_map_key_clone_leak() {
	mem_alloc_drift_run('mem-map-key-clone-leak-flags-map-key-clone',
		'test_mem_alloc_drift_map_key_clone_leak', true)
}

fn test_mem_alloc_drift_direct_key_and_value_clone() {
	mem_alloc_drift_run('mem-map-key-clone-leak-allows-direct-key-and-value-clone',
		'test_mem_alloc_drift_direct_key_and_value_clone', false)
}

fn test_mem_alloc_drift_interp_sink_leak_flags_outside_loops() {
	mem_alloc_drift_run('mem-interp-sink-leak-flags-interpolation-passed-to-print-outside-loops',
		'test_mem_alloc_drift_interp_sink_leak_flags_outside_loops', true)
}

fn test_mem_alloc_drift_interp_sink_leak_allows_literals_and_locals() {
	mem_alloc_drift_run('mem-interp-sink-leak-allows-literals-and-freed-locals',
		'test_mem_alloc_drift_interp_sink_leak_allows_literals_and_locals', false)
}

fn test_mem_alloc_drift_interp_sink_leak_leaves_loops_to_mem_loop_alloc() {
	mem_alloc_drift_run('mem-interp-sink-leak-leaves-loops-to-mem-loop-alloc',
		'test_mem_alloc_drift_interp_sink_leak_leaves_loops_to_mem_loop_alloc', false)
}

fn test_mem_alloc_drift_interp_sink_leak_skips_panic_and_exit_paths() {
	mem_alloc_drift_run('mem-interp-sink-leak-skips-panic-and-exit-paths',
		'test_mem_alloc_drift_interp_sink_leak_skips_panic_and_exit_paths', false)
}

fn test_mem_alloc_drift_interp_sink_leak_respects_gc_default() {
	mem_alloc_drift_run('mem-interp-sink-leak-respects-gc-default',
		'test_mem_alloc_drift_interp_sink_leak_respects_gc_default', false)
}
