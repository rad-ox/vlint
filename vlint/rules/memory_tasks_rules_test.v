module rules

import arena
import drift_v
import v.flat
import v.parser
import v.pref
import vlint.config
import x.json2

fn tasks_fixture_src(name string) !string {
	return match name {
		'mem-struct-ptr-eq-hazard_bad.v' {
			'module demo
struct Node {
mut:
	id       int
	children []&Node
	next     &Node = unsafe { nil }
}
fn find_child(par &Node, cur &Node) int {
	for i := 0; i < par.children.len; i++ {
		if par.children[i] == cur {
			return i
		}
	}
	if par.next != cur {
		return -1
	}
	return 0
}
'
		}
		'mem-struct-ptr-eq-hazard_good.v' {
			'module demo
struct Node {
mut:
	id       int
	children []&Node
	next     &Node = unsafe { nil }
}
fn find_child(par &Node, cur &Node, p &u8, q &u8) int {
	for i := 0; i < par.children.len; i++ {
		if voidptr(par.children[i]) == voidptr(cur) {
			return i
		}
	}
	if par.next == unsafe { nil } || p == q {
		return -1
	}
	return 0
}
'
		}
		'mem-interface-box-leak_bad.v' {
			'module demo
import io
interface Source {
mut:
	read(mut buf []u8) !int
}
struct MemSource {
mut:
	pos int
}
fn (mut s MemSource) read(mut buf []u8) !int {
	return 0
}
fn consume(mut r Source) !int {
	mut buf := []u8{len: 8}
	return r.read(mut buf)
}
fn run() ! {
	mut src := MemSource{}
	_ := consume(mut &src)!
	_ := io.new_buffered_reader(reader: src)
}
'
		}
		'mem-interface-box-leak_good.v' {
			'module demo
interface Source {
mut:
	read(mut buf []u8) !int
}
struct MemSource {
mut:
	pos int
}
fn (mut s MemSource) read(mut buf []u8) !int {
	return 0
}
fn consume_generic[R](mut r R) !int {
	mut buf := []u8{len: 8}
	return r.read(mut buf)
}
fn forward(mut r Source) !int {
	return consume_iface(mut r)
}
fn consume_iface(mut r Source) !int {
	mut buf := []u8{len: 8}
	return r.read(mut buf)
}
fn run() ! {
	mut src := MemSource{}
	_ := consume_generic(mut src)!
}
'
		}
		'mem-io-break-hazard_bad.v' {
			'module demo
import io
struct Stream {}
fn (mut s Stream) read(mut buf []u8) !int { return 0 }
fn drain(mut s Stream, mut dst Stream) ! {
	mut buf := []u8{len: 64}
	for {
		n := s.read(mut buf) or { break }
		if n == 0 { break }
	}
	io.cp(mut s, mut dst)!
}
'
		}
		'mem-io-break-hazard_good.v' {
			'module demo
import io
struct Stream {}
fn (mut s Stream) read(mut buf []u8) !int { return 0 }
fn drain(mut s Stream) ! {
	mut buf := []u8{len: 64}
	for {
		n := s.read(mut buf) or {
			if err is io.Eof {
				unsafe { err.free() }
				break
			}
			return err
		}
		if n == 0 { break }
	}
}
'
		}
		'mem-vlib-log-leak_bad.v' {
			'module demo
import log
fn probe() {
	_ = log.get_level()
}
'
		}
		'mem-vlib-log-leak_good.v' {
			'module demo
import storage.log
import os
fn probe() {
	_ = os.max_path_len
	_ = log.version
}
'
		}
		'mem-result-ierror-hazard_bad.v' {
			'module demo
fn new_err(msg string) IError {
	return error(msg)
}
fn maybe_err(ok bool) !IError {
	if !ok {
		return new_err("invalid")
	}
	return new_err("payload")
}
'
		}
		'mem-result-ierror-hazard_good.v' {
			'module demo
fn new_err(msg string) IError {
	return error(msg)
}
fn step() !int { return 1 }
fn build_err_propagating() !IError {
	_ = step()!
	return new_err("payload")
}
fn void_res() ! {
	return error("boom")
}
fn opt_err() ?IError {
	return error("boom")
}
fn total_err() IError {
	return error("boom")
}
fn int_res() !int {
	return 1
}
'
		}
		else {
			error('unknown memory_tasks fixture: ${name}')
		}
	}
}

fn tasks_observation(findings []config.Finding) string {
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

fn run_memory_tasks_case(case_id string, test_name string, check_contains bool) {
	check := fn [case_id, check_contains] (mut ctx drift_v.DriftContext) ! {
		src_name := ctx.when_str(case_id, 'source')!
		gc_none := ctx.when_any(case_id, 'gc_none')!
		src := tasks_fixture_src(src_name)!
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
				'mem-struct-ptr-eq-hazard': config.Severity.error
				'mem-interface-box-leak':   config.Severity.error
				'mem-io-break-hazard':      config.Severity.warn
				'mem-result-ierror-hazard': config.Severity.error
				'mem-vlib-log-leak':        config.Severity.error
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
		obs := tasks_observation(findings)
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
		contract: 'vlint-rules-memory-tasks'
		test:     'vlint.rules.memory_tasks_rules_test#${test_name}'
		cases:    [case_id]
		level:    'unit'
	}, check) or { panic(err) }
	assert res == 'passed'
}

fn test_struct_ptr_eq_hazard_flags_on_v053() {
	run_memory_tasks_case('mem-struct-ptr-eq-hazard-flags-struct-pointer-equality-on-v053',
		'test_struct_ptr_eq_hazard_flags_on_v053', true)
}

fn test_struct_ptr_eq_hazard_allows_voidptr_and_scalar_pointers() {
	run_memory_tasks_case('mem-struct-ptr-eq-hazard-allows-voidptr-and-scalar-pointers',
		'test_struct_ptr_eq_hazard_allows_voidptr_and_scalar_pointers', false)
}

fn test_struct_ptr_eq_hazard_excludes_v054() {
	run_memory_tasks_case('mem-struct-ptr-eq-hazard-excludes-v054',
		'test_struct_ptr_eq_hazard_excludes_v054', false)
}

fn test_interface_box_leak_flags_on_v053_gc_none() {
	run_memory_tasks_case('mem-interface-box-leak-flags-concrete-boxing-on-v053-gc-none',
		'test_interface_box_leak_flags_on_v053_gc_none', true)
}

fn test_interface_box_leak_allows_generic_and_interface_forwarding() {
	run_memory_tasks_case('mem-interface-box-leak-allows-generic-and-interface-forwarding',
		'test_interface_box_leak_allows_generic_and_interface_forwarding', false)
}

fn test_interface_box_leak_excludes_default_gc() {
	run_memory_tasks_case('mem-interface-box-leak-excludes-default-gc-and-v054',
		'test_interface_box_leak_excludes_default_gc', false)
}

fn test_io_break_hazard_flags_unconditional_break_and_io_cp() {
	run_memory_tasks_case('mem-io-break-hazard-flags-unconditional-read-or-break-and-io-cp',
		'test_io_break_hazard_flags_unconditional_break_and_io_cp', true)
}

fn test_io_break_hazard_allows_explicit_eof_check() {
	run_memory_tasks_case('mem-io-break-hazard-allows-explicit-eof-check-and-error-propagation',
		'test_io_break_hazard_allows_explicit_eof_check', false)
}

fn test_vlib_log_leak_flags_on_v053_gc_none() {
	run_memory_tasks_case('mem-vlib-log-leak-flags-vlib-log-import-on-v053-gc-none',
		'test_vlib_log_leak_flags_on_v053_gc_none', true)
}

fn test_vlib_log_leak_allows_submodule_log_import() {
	run_memory_tasks_case('mem-vlib-log-leak-allows-submodule-log-import',
		'test_vlib_log_leak_allows_submodule_log_import', false)
}

fn test_vlib_log_leak_excludes_default_gc() {
	run_memory_tasks_case('mem-vlib-log-leak-excludes-default-gc',
		'test_vlib_log_leak_excludes_default_gc', false)
}

fn test_vlib_log_leak_excludes_v054() {
	run_memory_tasks_case('mem-vlib-log-leak-excludes-v054',
		'test_vlib_log_leak_excludes_v054', false)
}

fn test_result_ierror_hazard_flags_result_ierror_return() {
	run_memory_tasks_case('mem-result-ierror-hazard-flags-result-ierror-return',
		'test_result_ierror_hazard_flags_result_ierror_return', true)
}

fn test_result_ierror_hazard_allows_void_optional_and_total_ierror() {
	run_memory_tasks_case('mem-result-ierror-hazard-allows-void-optional-and-total-ierror',
		'test_result_ierror_hazard_allows_void_optional_and_total_ierror', false)
}
