module rules

import arena
import drift_v
import os
import v.flat
import v.parser
import v.pref
import vlint.config
import x.json2

fn parse_hardware_fixture(path string, src string) &flat.FlatAst {
	mut p := parser.Parser.new(&pref.Preferences{
		is_fmt:                         true
		preserve_comptime_conditionals: true
	})
	file := p.parse_text(path, src)
	assert p.diagnostics.len == 0, '${p.diagnostics}'
	return file
}

fn hardware_test_policy(gc_none bool, version string, range config.VersionRange) config.Policy {
	return config.Policy{
		version:   2
		gc_none:   gc_none
		rules:     {
			'mem-arena-protocol-hazard': config.Severity.error
			'mem-arena-reset-uaf':       config.Severity.error
			'mem-direct-array-oob':      config.Severity.error
			'mem-view-owner-free-uaf':   config.Severity.error
		}
		v_version: version
		v_range:   range
	}
}

fn hardware_fixture_src(name string) !string {
	return match name {
		'mem-arena-protocol-hazard_bad.v' {
			'module demo
import arena
fn work(mut a arena.Arena, early bool) {
	a.push()
	if early { return }
	a.push()
	a.pop()
}
'
		}
		'mem-arena-protocol-hazard_good.v' {
			'module demo
import arena
fn work(mut a arena.Arena, mut b arena.Arena, early bool) {
	a.push()
	defer { a.pop() }
	b.push()
	defer { b.pop() }
	if early { return }
}
'
		}
		'mem-arena-reset-uaf_bad.v' {
			'module demo
import arena
fn work(mut a arena.Arena, mut outer []int) {
	a.push()
	x := [1]
	outer << 2
	a.pop()
	a.reset()
	println(x)
}
'
		}
		'mem-arena-reset-uaf_good.v' {
			'module demo
import arena
fn work(mut a arena.Arena) int {
	a.push()
	x := [1]
	a.pop()
	n := x.len
	a.reset()
	return n
}
'
		}
		'mem-direct-array-oob_bad.v' {
			'module demo
@[direct_array_access]
fn work(a []int, b []int) {
	assert a.len == b.len
	for i in 0 .. a.len {
		_ = b[i]
		_ = a[i + 1]
	}
}
'
		}
		'mem-direct-array-oob_good.v' {
			'module demo
@[direct_array_access]
fn work(a []int, b []int) {
	assert a.len == b.len
	if a.len != b.len { return }
	for i in 0 .. a.len {
		_ = b[i]
	}
	for i in 0 .. a.len - 1 {
		_ = a[i + 1]
	}
}
'
		}
		'mem-view-owner-free-uaf_bad.v' {
			'module demo
fn work() {
	a := [1, 2]
	view := unsafe { a[..1] }
	unsafe { (&array(&a)).free() }
	println(view)
}
fn escape() []int {
	b := [3, 4]
	defer { unsafe { b.free() } }
	return b[..1]
}
'
		}
		'mem-view-owner-free-uaf_good.v' {
			'module demo
fn work() {
	a := [1, 2]
	view := a[..1]
	println(view)
	unsafe { a.free() }
}
'
		}
		else {
			error('unknown memory hardware fixture: ${name}')
		}
	}
}

fn run_memory_hardware_case(case_id string, test_name string, check_contains bool) {
	// Captured callbacks outlive the fixture arena.
	check := fn [case_id, check_contains] (mut ctx drift_v.DriftContext) ! {
		src_name := ctx.when_str(case_id, 'source')!
		gc_none := ctx.when_any(case_id, 'gc_none')!
		src := hardware_fixture_src(src_name)!
		file := parse_hardware_fixture(src_name, src)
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
		policy := hardware_test_policy(gc_none.bool(), version, range)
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
		obs := hardware_observation(findings)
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
		contract: 'vlint-rules-memory-hardware'
		test:     'vlint.rules.memory_hardware_rules_test#${test_name}'
		cases:    [case_id]
		level:    'unit'
	}, check) or { panic(err) }
	assert res == 'passed'
}

fn hardware_observation(findings []config.Finding) string {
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

fn test_arena_protocol_flags_arena_protocol_violations() {
	run_memory_hardware_case('mem-arena-protocol-hazard-flags-arena-protocol-violations',
		'test_arena_protocol_flags_arena_protocol_violations', true)
}

fn test_arena_protocol_allows_balanced_nested_arena_protocol() {
	run_memory_hardware_case('mem-arena-protocol-hazard-allows-balanced-nested-arena-protocol',
		'test_arena_protocol_allows_balanced_nested_arena_protocol', false)
}

fn test_arena_reset_uaf_flags_payload_after_reset_or_outer_growth() {
	run_memory_hardware_case('mem-arena-reset-uaf-flags-arena-payload-after-reset-or-outer-growth',
		'test_arena_reset_uaf_flags_payload_after_reset_or_outer_growth', true)
}

fn test_arena_reset_uaf_allows_pop_use_then_reset() {
	run_memory_hardware_case('mem-arena-reset-uaf-allows-pop-use-then-reset',
		'test_arena_reset_uaf_allows_pop_use_then_reset', false)
}

fn test_direct_array_oob_flags_prod_erased_guard_and_oob_offset() {
	run_memory_hardware_case('mem-direct-array-oob-flags-direct-array-access-prod-erased-guard-and-oob-offset',
		'test_direct_array_oob_flags_prod_erased_guard_and_oob_offset', true)
}

fn test_direct_array_oob_allows_durable_if_guard_and_bounded_offset() {
	run_memory_hardware_case('mem-direct-array-oob-allows-durable-if-guard-and-bounded-offset',
		'test_direct_array_oob_allows_durable_if_guard_and_bounded_offset', false)
}

fn test_view_owner_free_uaf_flags_owner_free_invalidating_live_slice_view() {
	run_memory_hardware_case('mem-view-owner-free-uaf-flags-owner-free-invalidating-live-slice-view',
		'test_view_owner_free_uaf_flags_owner_free_invalidating_live_slice_view', true)
}

fn test_view_owner_free_uaf_allows_post_view_owner_free() {
	run_memory_hardware_case('mem-view-owner-free-uaf-allows-post-view-owner-free',
		'test_view_owner_free_uaf_allows_post_view_owner_free', false)
}

fn assert_hardware_cases(path string, src string, want map[string]int) {
	defer { unsafe { want.free() } }
	mut scratch := arena.new(chunk_size: 4 * 1024 * 1024)
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	payload := flat.begin_payload_scope()
	defer { flat.end_payload_scope(payload) }
	range := config.parse_v_version_range('0.5.3') or { panic(err) }
	policy := hardware_test_policy(true, '0.5.3', range)
	file := parse_hardware_fixture(path, src)
	findings := check_memory_rules(path, src, file, policy)
	mut actual := map[string]int{}
	for f in findings {
		assert f.rule_id in want, '${f.rule_id}: ${f.file}:${f.line}: ${f.message}'
		actual[f.rule_id] = actual[f.rule_id] + 1
	}
	for id, count in want {
		assert actual[id] == count, '${id}: ${findings}'
	}
}

fn test_arena_rules_accept_engine_and_correlated_handle_switches() {
	src := 'module demo
import arena as scratch
fn work(mut a scratch.Arena, mut b scratch.Arena, keep bool) []int {
	scope := if keep { &a } else { &b }
	scope.push()
	payload := [1]
	if keep {
		a.pop()
		b.push()
	}
	b.pop()
	return payload
}
fn helper(mut stack []int, mut a scratch.Arena) {
	stack.push()
	a.pop()
}
struct ActiveScope {
	memory scratch.Arena
}
fn start_scope() ActiveScope {
	memory := scratch.new()
	memory.push()
	return ActiveScope{memory: memory}
}
'
	assert_hardware_cases('switch.v', src, {})
	mut scratch := arena.new(chunk_size: 4 * 1024 * 1024)
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	path := os.join_path(@VMODROOT, 'vlint', 'engine', 'engine.v')
	engine := os.read_file(path) or { panic(err) }
	assert_hardware_cases('vlint/engine/engine.v', engine, {})
}

fn test_arena_protocol_uses_defer_order_and_checks_control_flow_exits() {
	src := 'module demo
import arena
fn deferred(mut a arena.Arena) {
	a.push()
	defer { a.pop() }
	a.reset()
}
fn wrong(mut a arena.Arena, mut b arena.Arena) {
	a.push()
	b.push()
	a.pop()
	b.pop()
	a.pop()
	a.pop()
}
fn returns(mut a arena.Arena) ! {
	a.push()
	_ = produce()!
	a.pop()
}
fn or_returns(mut a arena.Arena) {
	a.push()
	_ = produce() or { return }
	a.pop()
}
fn loops(mut a arena.Arena, flags []bool) {
	for flag in flags {
		a.push()
		if flag { continue }
		a.pop()
	}
}
fn valid(mut a arena.Arena, flag bool) {
	a.push()
	if flag { a.pop(); return }
	assert flag == false
	a.pop()
	a.push()
	panic("abort")
}
'
	assert_hardware_cases('exits.v', src, {
		'mem-arena-protocol-hazard': 6
	})
}

fn test_arena_reset_uaf_tracks_lifetime_and_not_merely_pop_or_scalar_copies() {
	src := 'module demo
import arena
fn work(mut a arena.Arena, s string) {
	a.push()
	payload := s + "!"
	defer { a.reset() }
	defer { a.pop() }
	println(payload)
}
fn escaped(mut a arena.Arena) []int {
	defer { a.free() }
	a.push()
	payload := [1]
	a.pop()
	return payload
}
fn reassigned(mut a arena.Arena, other []int) {
	a.push()
	mut payload := [1]
	a.pop()
	n := payload.len
	payload = other.clone()
	a.reset()
	println(payload[n])
}
fn growing(mut a arena.Arena) map[int]int {
	mut outer := map[int]int{}
	a.push()
	outer[1] = 2
	a.pop()
	a.reset()
	return outer
}
'
	assert_hardware_cases('payload.v', src, {
		'mem-arena-reset-uaf': 2
	})
}

fn test_direct_array_oob_checks_underflow_and_dominating_guards_outside_test_files() {
	src := 'module demo
@[direct_array_access]
fn work(a []int) {
	for i := 0; i < a.len; i++ {
		_ = a[i - 1]
		if i >= 1 { _ = a[i - 1] }
		if i + 1 >= a.len { continue }
		_ = a[i + 1]
	}
	for i in 1 .. a.len {
		_ = a[i - 1]
	}
	for i in 0 .. a.len {
		if i + 1 < a.len { _ = a[i + 1] }
	}
}
'
	assert_hardware_cases('offset.v', src, {
		'mem-direct-array-oob': 1
	})
	assert_hardware_cases('offset_test.v', src, {})
}

fn test_direct_array_oob_recognizes_short_circuit_and_len_minus_offset_guards() {
	src := 'module demo
@[direct_array_access]
fn scan(s string) int {
	mut n := 0
	for i in 0 .. s.len {
		if s[i] == `\\r` && (i + 1) < s.len && s[i + 1] == `\\n` {
			n++
		}
		if s[i] == `\\r` && i < s.len - 1 && s[i + 1] == `\\n` {
			n += int(s[i + 1])
		}
		if i == 0 || i >= (s.len - 1) {
			return n
		}
		if s[i - 1] == `_` || s[i + 1] == `_` {
			n++
		}
	}
	return n
}
'
	assert_hardware_cases('scan.v', src, {})
}

fn test_view_owner_free_uaf_ignores_growth_clone_reassignment_and_arena_storage() {
	src := 'module demo
import arena
fn work(mut a arena.Arena) {
	mut buf := [1, 2]
	view := buf[..1]
	buf << 3
	println(view)
	saved := buf[..1].clone()
	buf = [3]
	unsafe { buf.free() }
	println(view)
	println(saved)
	a.push()
	b := [1, 2]
	a.pop()
	arena_view := b[..1]
	unsafe { b.free() }
	println(arena_view)
}
'
	assert_hardware_cases('view.v', src, {})
}
