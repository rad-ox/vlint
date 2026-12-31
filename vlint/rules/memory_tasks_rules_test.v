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
		'mem-struct-ptr-eq-hazard_prefix_not_bad.v' {
			struct_ptr_eq_negated_src
		}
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
		'mem-vlib-os-list-leak_bad.v' {
			'module demo
import os as o
fn probe(p string) ![]string {
	$if windows {
		_ = o.walk_ext(p, ".v")
	}
	return o.read_lines(p)!
}
'
		}
		'mem-vlib-os-list-leak_good.v' {
			'module demo
import storage.os
import os as real
fn probe(p string, r Reader) ![]string {
	_ = os.read_lines(p)
	_ = r.walk_ext(p, ".v")
	content := real.read_file(p)!
	defer { unsafe { content.free() } }
	return content.split_into_lines()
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
		'mem-hidden-memdup-leak_bad.v' {
			'module demo\nstruct Probe { mut: count i64 }\nfn get_probe() &Probe {\n\tunsafe {\n\t\tmut static p := Probe{}\n\t\treturn &p\n\t}\n}\nstruct Mapped { mut: size i64 }\nstruct Runtime { mut: file Mapped\n\ttag i64 }\nfn inspect(m &Mapped) i64 { return m.size }\nfn open_rt() Runtime {\n\tmut file := Mapped{ size: 16 }\n\ttag := inspect(&file)\n\treturn Runtime{ file: file, tag: tag }\n}\nstruct Entry { val i64 }\nstruct Container { entries []Entry }\nfn scan(c Container) i64 {\n\tmut acc := i64(0)\n\tfor x in c.entries {\n\t\tp := &x\n\t\tacc += p.val\n\t}\n\treturn acc\n}\n'
		}
		'mem-hidden-memdup-leak_good.v' {
			'module demo\nstruct Probe { mut: count i64 }\nfn inc_probe() i64 {\n\tunsafe {\n\t\tmut static p := Probe{}\n\t\tp.count++\n\t\treturn p.count\n\t}\n}\nstruct Mapped { mut: size i64 }\nstruct Runtime { mut: file Mapped\n\ttag i64 }\nfn inspect_mut(mut m Mapped) i64 { return m.size }\nfn open_rt() Runtime {\n\tmut file := Mapped{ size: 16 }\n\ttag := inspect_mut(mut file)\n\treturn Runtime{ file: file, tag: tag }\n}\nstruct Entry { val i64 }\nstruct Container { entries []Entry }\nfn scan_ok(c Container) i64 {\n\tmut acc := i64(0)\n\tfor x in c.entries {\n\t\tacc += x.val\n\t}\n\tfor i in 0 .. c.entries.len {\n\t\tp := &c.entries[i]\n\t\tacc += p.val\n\t}\n\treturn acc\n}\n'
		}
		'mem-concurrent-slice-hazard_bad.v' {
			'module demo\nfn worker(buf []u8, a int, b int) int {\n\tview := buf[a..b]\n\treturn view.len\n}\nfn dispatch_two() {\n\tbuf := []u8{ len: 64 }\n\tt1 := spawn worker(buf, 0, 32)\n\tt2 := spawn worker(buf, 32, 64)\n\t_ = t1.wait()\n\t_ = t2.wait()\n}\nfn dispatch_loop() {\n\tdata := []u8{ len: 64 }\n\tfor i in 0 .. 2 {\n\t\t_ = spawn worker(data, i * 32, (i + 1) * 32)\n\t}\n}\n'
		}
		'mem-concurrent-slice-hazard_good.v' {
			'module demo\nfn worker(buf []u8, a int, b int) int {\n\tview := buf[a..b]\n\treturn view.len\n}\nfn dispatch_premarked() {\n\tbuf := []u8{ len: 64 }\n\t_ = unsafe { buf[0..0] }\n\tt1 := spawn worker(buf, 0, 32)\n\tt2 := spawn worker(buf, 32, 64)\n\t_ = t1.wait()\n\t_ = t2.wait()\n}\nfn dispatch_single() {\n\tdata := []u8{ len: 64 }\n\tt := spawn worker(data, 0, 32)\n\t_ = t.wait()\n}\n'
		}
		'mem-spawn-stack-addr-leak_bad.v' {
			'module demo
struct Box {
mut:
	x i64
}
struct Arg {
mut:
	ptr voidptr = unsafe { nil }
}
fn worker_ptr(raw voidptr) bool {
	return raw != unsafe { nil }
}
fn worker_mut(mut b Box) bool {
	b.x++
	return true
}
fn bad_cases() {
	mut b := Box{ x: 1 }
	mut args := []Arg{len: 1, cap: 1}
	args[0] = Arg{ ptr: voidptr(&b) }
	t1 := spawn worker_ptr(voidptr(unsafe { &args[0] }))
	t2 := spawn worker_mut(mut b)
	_ = t1.wait()
	_ = t2.wait()
	unsafe { args.free() }
}
'
		}
		'mem-spawn-stack-addr-leak_good.v' {
			'module demo
struct Box {
mut:
	x i64
}
struct HeapArg {
	ptr &Box = unsafe { nil }
}
fn worker_ptr(raw voidptr) bool {
	return raw != unsafe { nil }
}
fn worker_slice(mut xs []int) {
	xs[0] = 1
}
fn read_sync(b &Box) i64 {
	return b.x
}
fn good_cases() {
	mut b := &Box{ x: 7 }
	defer { unsafe { free(b) } }
	mut s := Box{ x: 9 }
	_ = read_sync(&s)
	mut h := &HeapArg{ ptr: &s }
	defer { unsafe { free(h) } }
	mut xs := []int{len: 2, cap: 2}
	defer { unsafe { xs.free() } }
	t1 := spawn worker_ptr(voidptr(b))
	t2 := spawn worker_ptr(voidptr(h))
	t3 := spawn worker_slice(mut xs)
	_ = t1.wait()
	_ = t2.wait()
	t3.wait()
}
'
		}
		'mem-uninit-voidptr-hazard_bad.v' {
			'module demo
struct WorkerArg {
mut:
	ptr voidptr
	id  int
}
fn make_args(n int) {
	mut args := []WorkerArg{len: n, cap: n}
	unsafe { args.free() }
}
'
		}
		'mem-uninit-voidptr-hazard_good.v' {
			'module demo
struct WorkerArg {
mut:
	ptr voidptr = unsafe { nil }
	id  int
}
struct WorkerArgNoDef {
mut:
	ptr voidptr
	id  int
}
fn make_args(n int) {
	mut a := []WorkerArg{len: n, cap: n}
	mut b := []WorkerArgNoDef{len: n, cap: n, init: WorkerArgNoDef{ ptr: unsafe { nil }, id: index }}
	unsafe {
		a.free()
		b.free()
	}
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
				'mem-struct-ptr-eq-hazard':    config.Severity.error
				'mem-interface-box-leak':      config.Severity.error
				'mem-io-break-hazard':         config.Severity.warn
				'mem-result-ierror-hazard':    config.Severity.error
				'mem-concurrent-slice-hazard': config.Severity.warn
				'mem-hidden-memdup-leak':      config.Severity.warn
				'mem-spawn-stack-addr-leak':   config.Severity.error
				'mem-uninit-voidptr-hazard':   config.Severity.warn
				'mem-vlib-log-leak':           config.Severity.error
				'mem-vlib-os-list-leak':       config.Severity.error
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

fn test_vlib_os_list_leak_flags_on_v053_gc_none() {
	run_memory_tasks_case('mem-vlib-os-list-leak-flags-read-lines-and-walk-ext-on-v053-gc-none',
		'test_vlib_os_list_leak_flags_on_v053_gc_none', true)
}

fn test_vlib_os_list_leak_allows_other_receivers() {
	run_memory_tasks_case('mem-vlib-os-list-leak-allows-other-modules-and-read-file',
		'test_vlib_os_list_leak_allows_other_receivers', false)
}

fn test_vlib_os_list_leak_excludes_default_gc() {
	run_memory_tasks_case('mem-vlib-os-list-leak-excludes-default-gc',
		'test_vlib_os_list_leak_excludes_default_gc', false)
}

fn test_vlib_os_list_leak_excludes_v054() {
	run_memory_tasks_case('mem-vlib-os-list-leak-excludes-v054',
		'test_vlib_os_list_leak_excludes_v054', false)
}

fn test_result_ierror_hazard_flags_result_ierror_return() {
	run_memory_tasks_case('mem-result-ierror-hazard-flags-result-ierror-return',
		'test_result_ierror_hazard_flags_result_ierror_return', true)
}

fn test_result_ierror_hazard_allows_void_optional_and_total_ierror() {
	run_memory_tasks_case('mem-result-ierror-hazard-allows-void-optional-and-total-ierror',
		'test_result_ierror_hazard_allows_void_optional_and_total_ierror', false)
}

fn test_spawn_stack_addr_leak_flags_on_v053_gc_none() {
	run_memory_tasks_case('mem-spawn-stack-addr-leak-flags-stack-addr-in-spawn-on-v053-gc-none',
		'test_spawn_stack_addr_leak_flags_on_v053_gc_none', true)
}

fn test_spawn_stack_addr_leak_allows_heap_and_slice_args() {
	run_memory_tasks_case('mem-spawn-stack-addr-leak-allows-heap-and-slice-args',
		'test_spawn_stack_addr_leak_allows_heap_and_slice_args', false)
}

fn test_spawn_stack_addr_leak_excludes_default_gc() {
	run_memory_tasks_case('mem-spawn-stack-addr-leak-excludes-default-gc',
		'test_spawn_stack_addr_leak_excludes_default_gc', false)
}

fn test_spawn_stack_addr_leak_excludes_v054() {
	run_memory_tasks_case('mem-spawn-stack-addr-leak-excludes-v054',
		'test_spawn_stack_addr_leak_excludes_v054', false)
}

fn test_uninit_voidptr_field_flags_len_array_without_default() {
	run_memory_tasks_case('mem-uninit-voidptr-hazard-flags-len-array-without-default',
		'test_uninit_voidptr_field_flags_len_array_without_default', true)
}

fn test_uninit_voidptr_field_allows_nil_default_and_explicit_init() {
	run_memory_tasks_case('mem-uninit-voidptr-hazard-allows-nil-default-and-explicit-init',
		'test_uninit_voidptr_field_allows_nil_default_and_explicit_init', false)
}

const struct_ptr_eq_negated_src = 'module demo
struct Node {
	id int
}
fn same(a Node, b Node) bool {
	if !(&a == &b) {
		return false
	}
	return true
}
'

fn test_hidden_memdup_leak_flags_static_amp_and_for_in_on_v053_gc_none() {
	run_memory_tasks_case('mem-hidden-memdup-leak-flags-patterns-on-v053-gc-none',
		'test_hidden_memdup_leak_flags_static_amp_and_for_in_on_v053_gc_none', true)
}

fn test_hidden_memdup_leak_allows_mut_param_and_indexed_loop() {
	run_memory_tasks_case('mem-hidden-memdup-leak-allows-safe-alternatives',
		'test_hidden_memdup_leak_allows_mut_param_and_indexed_loop', false)
}

fn test_hidden_memdup_leak_excludes_default_gc() {
	run_memory_tasks_case('mem-hidden-memdup-leak-excludes-default-gc',
		'test_hidden_memdup_leak_excludes_default_gc', false)
}

fn test_hidden_memdup_leak_excludes_v054() {
	run_memory_tasks_case('mem-hidden-memdup-leak-excludes-v054',
		'test_hidden_memdup_leak_excludes_v054', false)
}

fn test_concurrent_slice_hazard_flags_unpremarked_shared_spawn_slices() {
	run_memory_tasks_case('mem-concurrent-slice-hazard-flags-unpremarked-spawns-on-v053',
		'test_concurrent_slice_hazard_flags_unpremarked_shared_spawn_slices', true)
}

fn test_concurrent_slice_hazard_allows_premarked_and_single_spawn() {
	run_memory_tasks_case('mem-concurrent-slice-hazard-allows-premarked-and-single-spawn',
		'test_concurrent_slice_hazard_allows_premarked_and_single_spawn', false)
}

fn test_concurrent_slice_hazard_excludes_v054() {
	run_memory_tasks_case('mem-concurrent-slice-hazard-excludes-v054',
		'test_concurrent_slice_hazard_excludes_v054', false)
}

fn test_struct_ptr_eq_prefix_expr_amp_and_not() {
	src := struct_ptr_eq_negated_src
	prefs := &pref.Preferences{
		is_fmt:                         true
		preserve_comptime_conditionals: true
	}
	mut p := parser.Parser.new(prefs)
	ast := p.parse_text('demo/ptr.v', src)
	assert p.diagnostics.len == 0, '${p.diagnostics}'
	pol := config.Policy{
		version:   2
		gc_none:   true
		v_version: '0.5.3'
		v_range:   config.parse_v_version_range('0.5.3') or { panic(err) }
		rules:     {
			'mem-struct-ptr-eq-hazard': config.Severity.error
		}
	}
	defer { unsafe { pol.rules.free() } }
	findings := check_memory_rules('demo/ptr.v', src, ast, pol)
	defer {
		unsafe {
			for f in findings {
				f.fingerprint.free()
			}
			findings.free()
		}
	}
	assert findings.len == 1, 'expected 1 finding for !(&a == &b), got ${findings.len}'
	assert findings[0].rule_id == 'mem-struct-ptr-eq-hazard'
	assert findings[0].line == 6
	run_memory_tasks_case('mem-struct-ptr-eq-hazard-flags-negated-prefix-struct-ptr-eq',
		'test_struct_ptr_eq_prefix_expr_amp_and_not', true)
}
