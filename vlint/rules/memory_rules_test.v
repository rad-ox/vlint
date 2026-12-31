module rules

import arena
import drift_v
import v.flat
import v.parser
import v.pref
import vlint.config
import x.json2

fn parse_mem_fixture(path string, src string) &flat.FlatAst {
	mut p := parser.Parser.new(&pref.Preferences{
		is_fmt:                         true
		preserve_comptime_conditionals: true
	})
	file := p.parse_text(path, src)
	assert p.diagnostics.len == 0, '${p.diagnostics}'
	return file
}

fn mem_policy(gc_none bool) config.Policy {
	return config.Policy{
		version: 2
		gc_none: gc_none
		rules:   {
			'mem-loop-alloc':            config.Severity.error
			'mem-append-uncapped-alloc': config.Severity.error
			'mem-const-cap-grow-leak':   config.Severity.warn
			'mem-or-err-leak':           config.Severity.error
			'mem-loop-clone-alloc':      config.Severity.error
			'mem-to-wide-buf-leak':      config.Severity.error
			'mem-posix-stat-leak':       config.Severity.warn
			'mem-loop-case-alloc':       config.Severity.error
		}
	}
}

fn mem_fixture_src(name string) !string {
	return match name {
		'mem-loop-alloc_deferred_free_good.v' {
			'module demo
fn probe(items []string) {
	for item in items {
		filename := "\${item}.json"
		defer { unsafe { filename.free() } }
		_ = filename
	}
}
'
		}
		'mem-loop-clone-alloc_append_transfer_good.v' {
			'module demo
fn probe(groups []string) []string {
	mut out := []string{cap: groups.len}
	for group in groups {
		out << group.clone()
	}
	return out
}
'
		}
		'mem-to-wide-buf-leak_boundary.v' {
			'module demo
struct WideLike {}
fn (w WideLike) to_wide() &u16 { return unsafe { nil } }
fn bad(s string, early bool) {
	$if windows {
		C.MoveFileExW(s.to_wide(), s.to_wide(), 1)
	}
	_ := s.to_wide()
	s.to_wide()
	wide := s.to_wide()
	if early { return }
	unsafe { C.free(wide) }
}
fn released(s string, early bool) {
	wide := s.to_wide()
	defer { unsafe { free(wide) } }
	if early { return }
	other := s.to_wide()
	unsafe { C.free(other) }
}
fn retained(s string, custom WideLike) &u16 {
	_ := custom.to_wide()
	wide := s.to_wide()
	take(wide)
	return s.to_wide()
}
fn returned(s string) &u16 {
	wide := s.to_wide()
	return wide
}
fn selected(s string, b bool) &u16 {
	return if b { s.to_wide() } else { unsafe { s.to_wide() } }
}
'
		}
		'mem-posix-stat-leak_boundary.v' {
			'module demo
import os
import os as myos
fn stat(s string) {}
struct Local {}
fn (l Local) stat(s string) {}
fn probe(s string, local Local) {
	os.stat(s) or {}
	os.lstat(s) or {}
	stat(s)
	local.stat(s)
	$if windows || freestanding || syscalls {
		myos.stat(s) or {}
	} $else {
		myos.stat(s) or {}
	}
	C.stat(s)
}
fn shadow(os Local, s string) {
	os.stat(s)
}
'
		}
		'mem-posix-stat-leak_wrappers.v' {
			'module demo
import os
import os as myos
fn is_dir(s string) bool { return false }
fn probe(p string, dst string) ! {
	_ = os.is_dir(p)
	_ = os.is_file(p)
	_ = os.is_link(p)
	_ = os.file_size(p)
	os.mkdir_all(p)!
	myos.rmdir_all(p)!
	os.copy_file(p, dst)!
	_ = is_dir(p)
	$if windows || freestanding || syscalls {
		_ = os.is_dir(p)
		_ = os.is_file(p)
	}
}
'
		}
		'mem-loop-alloc-and-mem-loop-case-alloc_fused_eq.v' {
			'module demo
fn work(lines []string) bool {
	for s in lines {
		if s.trim_space() == "x" && s.to_lower_ascii() == "x" { return true }
	}
	return false
}
'
		}
		'mem-loop-alloc-and-mem-loop-case-alloc_unfused_eq.v' {
			'module demo
fn work(lines []string, other string) bool {
	for s in lines {
		if s.trim_space() == other || s.to_lower_ascii() == other { return true }
	}
	return false
}
'
		}
		'mem-loop-alloc_bad.v' {
			'module demo\nfn work(lines []string) int {\n\tmut n := 0\n\tfor s in lines {\n\t\tparts := s.split(",")\n\t\tn += parts.len\n\t}\n\treturn n\n}\n'
		}
		'mem-loop-alloc_good.v' {
			'module demo\nfn work(lines []string) int {\n\tmut n := 0\n\tfor s in lines {\n\t\tfor i := 0; i < s.len; i++ {\n\t\t\tif s[i] == `,` { n++ }\n\t\t}\n\t}\n\treturn n\n}\n'
		}
		'mem-append-uncapped-alloc_bad.v' {
			'module demo\nfn collect(src []int) []int {\n\tmut out := []int{}\n\tfor x in src {\n\t\tout << x\n\t}\n\treturn out\n}\n'
		}
		'mem-append-uncapped-alloc_good.v' {
			'module demo\nfn collect(src []int) []int {\n\tmut out := []int{cap: src.len}\n\tfor x in src {\n\t\tout << x\n\t}\n\treturn out\n}\n'
		}
		'mem-const-cap-grow-leak_bad.v' {
			'module demo
fn parse_items(src []int, n int) []int {
	mut out := []int{cap: 4}
	for x in src {
		out << x
	}
	mut more := []int{cap: 2}
	mut i := 0
	for i < n {
		more << i
		i++
	}
	_ = more
	return out
}
'
		}
		'mem-const-cap-grow-leak_good.v' {
			'module demo
fn parse_ok(src []int) []int {
	mut with_flag := []int{cap: 4}
	unsafe { with_flag.flags.set(.noslices) }
	for x in src {
		with_flag << x
	}
	mut dynamic := []int{cap: src.len}
	for x in src {
		dynamic << x
	}
	mut exact := []int{cap: 4}
	for i in 0 .. 4 {
		exact << i
	}
	mut cold := []int{cap: 4}
	for x in src {
		if x < 0 {
			cold << x
			return cold
		}
	}
	for _ in src {
		mut inner := []int{cap: 4}
		inner << 1
		_ = inner
	}
	_ = dynamic
	_ = exact
	return with_flag
}
'
		}
		'mem-or-err-leak_bad.v' {
			'module demo\nfn fallible() !int { return error("boom") }\nfn run() int {\n\tv := fallible() or {\n\t\tmsg := err.msg()\n\t\treturn msg.len\n\t}\n\treturn v\n}\n'
		}
		'mem-or-err-leak_good.v' {
			'module demo\nfn fallible() !int { return error("boom") }\nfn run() int {\n\tv := fallible() or {\n\t\tmsg := err.msg().clone()\n\t\tunsafe { err.free() }\n\t\treturn msg.len\n\t}\n\treturn v\n}\n'
		}
		'mem-or-err-leak_helper_good.v' {
			'module demo\nfn fallible() !int { return error("boom") }\nfn free_err(e IError) { unsafe { e.free() } }\nfn cleanup_start_err(e IError) { unsafe { e.free() } }\nfn release_err(e IError) { unsafe { e.free() } }\nfn run() int {\n\ta := fallible() or {\n\t\tfree_err(err)\n\t\treturn 1\n\t}\n\tb := fallible() or {\n\t\tcleanup_start_err(err)\n\t\treturn 2\n\t}\n\tc := fallible() or {\n\t\tdefer { release_err(err) }\n\t\treturn 3\n\t}\n\treturn a + b + c\n}\n'
		}
		'mem-or-err-leak_helper_bad.v' {
			'module demo\nfn fallible() !int { return error("boom") }\nfn log_err(e IError) { _ = e.msg() }\nfn destroy_error_msg(s string) { _ = s }\nfn run() int {\n\ta := fallible() or {\n\t\tlog_err(err)\n\t\treturn 1\n\t}\n\tb := fallible() or {\n\t\tdestroy_error_msg(err.msg())\n\t\treturn 2\n\t}\n\treturn a + b\n}\n'
		}
		'mem-loop-clone-alloc_bad.v' {
			'module demo\nfn copy_all(m map[string]int, xs []int) int {\n\tmut n := 0\n\tfor _ in xs {\n\t\tc := m.clone()\n\t\tn += c.len\n\t}\n\treturn n\n}\n'
		}
		'mem-loop-clone-alloc_good.v' {
			'module demo\nfn copy_guarded(m map[string]int, xs []int) int {\n\tmut n := 0\n\tfor x in xs {\n\t\tif x > 0 {\n\t\t\tc := m.clone()\n\t\t\tn += c.len\n\t\t}\n\t}\n\treturn n\n}\n'
		}
		else {
			error('unknown core memory fixture: ${name}')
		}
	}
}

fn free_core_results(policy config.Policy, findings []config.Finding) {
	unsafe {
		policy.rules.free()
		for finding in findings {
			finding.fingerprint.free()
		}
		findings.free()
	}
}

fn mem_obs_json(findings []config.Finding) string {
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

fn run_mem_case(case_id string, test_name string, expected_rules int) {
	// Captured callbacks outlive the fixture arena.
	check := fn [case_id, expected_rules] (mut ctx drift_v.DriftContext) ! {
		src_name := ctx.when_str(case_id, 'source')!
		gc_none := ctx.when_any(case_id, 'gc_none')!
		src := mem_fixture_src(src_name)!
		file := parse_mem_fixture(src_name, src)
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
			...mem_policy(gc_none.bool())
			v_version: version
			v_range:   range
		}
		mut tree := mem_flat_tree(file)
		defer { tree.release() }
		mut findings := check_memory_tree(src_name, src, tree, policy)
		if src_name in ['mem-loop-alloc-and-mem-loop-case-alloc_fused_eq.v',
			'mem-loop-alloc-and-mem-loop-case-alloc_unfused_eq.v'] {
			unsafe { findings.flags.set(.noslices) }
			append_owned_findings(mut findings, check_alloc_tree(src_name, src, tree, policy))
		}
		defer { free_core_results(policy, findings) }
		obs := mem_obs_json(findings)
		defer { unsafe { obs.free() } }
		ctx.check_projection(case_id, obs)!
		ctx.record_observation(case_id, json2.decode[json2.Any](obs)!)
		if expected_rules > 0 {
			raw := ctx.then_any(case_id, 'rule_ids')!
			m := raw.as_map()
			c := m['contains'] or { return error('rule_ids must have a contains predicate') }
			if c.as_array().len != expected_rules {
				return error('rule_ids contains predicate must cover ${expected_rules} rules')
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
		contract: 'vlint-rules-memory-core'
		test:     'vlint.rules.memory_rules_test#${test_name}'
		cases:    [case_id]
		level:    'unit'
	}, check) or { panic(err) }
	assert res == 'passed'
}

fn test_loop_alloc_flags_alloc_in_loop_under_gc_none() {
	run_mem_case('mem-loop-alloc-flags-alloc-in-loop-under-gc-none',
		'test_loop_alloc_flags_alloc_in_loop_under_gc_none', 1)
}

fn test_loop_alloc_allows_index_scan_in_loop() {
	run_mem_case('mem-loop-alloc-allows-index-scan-in-loop',
		'test_loop_alloc_allows_index_scan_in_loop', 0)
}

fn test_loop_alloc_allows_same_block_deferred_free() {
	run_mem_case('mem-loop-alloc-exempts-same-block-deferred-free-local',
		'test_loop_alloc_allows_same_block_deferred_free', 0)
}

fn test_loop_clone_alloc_allows_append_ownership_transfer() {
	run_mem_case('mem-loop-clone-alloc-exempts-direct-append-ownership-transfer',
		'test_loop_clone_alloc_allows_append_ownership_transfer', 0)
}

fn test_loop_alloc_respects_gc_none_false() {
	run_mem_case('mem-loop-alloc-respects-gc-none-false', 'test_loop_alloc_respects_gc_none_false', 0)
}

fn test_append_uncapped_alloc_flags_append_without_cap_in_loop() {
	run_mem_case('mem-append-uncapped-alloc-flags-append-without-cap-in-loop',
		'test_append_uncapped_alloc_flags_append_without_cap_in_loop', 1)
}

fn test_append_uncapped_alloc_allows_preallocated_cap_slice() {
	run_mem_case('mem-append-uncapped-alloc-allows-preallocated-cap-slice',
		'test_append_uncapped_alloc_allows_preallocated_cap_slice', 0)
}

fn test_or_err_leak_flags_or_block_err_leak_under_gc_none() {
	run_mem_case('mem-or-err-leak-flags-or-block-err-leak-under-gc-none',
		'test_or_err_leak_flags_or_block_err_leak_under_gc_none', 1)
}

fn test_or_err_leak_allows_freed_or_propagated_err() {
	run_mem_case('mem-or-err-leak-allows-freed-or-propagated-err',
		'test_or_err_leak_allows_freed_or_propagated_err', 0)
}

fn test_or_err_leak_allows_teardown_helpers() {
	run_mem_case('mem-or-err-leak-allows-teardown-helpers',
		'test_or_err_leak_allows_teardown_helpers', 0)
}

fn test_or_err_leak_flags_non_teardown_and_msg_only_helpers() {
	run_mem_case('mem-or-err-leak-flags-non-teardown-and-msg-only-helpers',
		'test_or_err_leak_flags_non_teardown_and_msg_only_helpers', 1)
}

fn test_loop_clone_alloc_flags_unconditional_clone_in_loop() {
	run_mem_case('mem-loop-clone-alloc-flags-unconditional-clone-in-loop',
		'test_loop_clone_alloc_flags_unconditional_clone_in_loop', 1)
}

fn test_loop_clone_alloc_allows_guarded_clone_in_loop() {
	run_mem_case('mem-loop-clone-alloc-allows-guarded-clone-in-loop',
		'test_loop_clone_alloc_allows_guarded_clone_in_loop', 0)
}

fn test_loop_alloc_and_case_alloc_allow_v053_fused_literal_eq() {
	run_mem_case('mem-loop-alloc-and-mem-loop-case-alloc-allow-v053-fused-literal-eq',
		'test_loop_alloc_and_case_alloc_allow_v053_fused_literal_eq', 0)
}

fn test_loop_alloc_and_case_alloc_flag_unfused_var_eq_on_v053() {
	run_mem_case('mem-loop-alloc-and-mem-loop-case-alloc-flag-unfused-var-eq-on-v053',
		'test_loop_alloc_and_case_alloc_flag_unfused_var_eq_on_v053', 2)
}

fn test_to_wide_buf_leak_reports_unowned_wide_buffers() {
	run_mem_case('mem-to-wide-buf-leak-reports-unowned-wide-buffers',
		'test_to_wide_buf_leak_reports_unowned_wide_buffers', 1)
}

fn test_to_wide_buf_leak_respects_gc_default() {
	run_mem_case('mem-to-wide-buf-leak-respects-gc-default',
		'test_to_wide_buf_leak_respects_gc_default', 0)
}

fn test_posix_stat_leak_reports_only_affected_posix_stat_calls() {
	run_mem_case('mem-posix-stat-leak-reports-posix-stat-on-v053',
		'test_posix_stat_leak_reports_only_affected_posix_stat_calls', 1)
	src := mem_fixture_src('mem-posix-stat-leak_boundary.v') or { panic(err) }
	a := parse_mem_fixture('probe.v', src)
	for version in ['', '0.5.2', '0.5.3', '0.5.3..0.5.4'] {
		target := if version == '' {
			config.VersionRange{}
		} else {
			config.parse_v_version_range(version) or { panic(err) }
		}
		pol := config.Policy{
			...mem_policy(true)
			v_version: version
			v_range:   target
		}
		findings := check_memory_rules('probe.v', src, a, pol)
		defer { free_core_results(pol, findings) }
		assert findings.map(it.line) == if version == '0.5.3' { [8, 9, 15] } else { []int{} }
	}
}

fn test_posix_stat_leak_respects_gc_default() {
	run_mem_case('mem-posix-stat-leak-respects-gc-default',
		'test_posix_stat_leak_respects_gc_default', 0)
}

fn test_posix_stat_leak_excludes_v054() {
	run_mem_case('mem-posix-stat-leak-excludes-v054', 'test_posix_stat_leak_excludes_v054', 0)
}

fn test_posix_stat_leak_reports_transitive_os_wrappers() {
	run_mem_case('mem-posix-stat-leak-reports-transitive-os-wrappers-on-v053',
		'test_posix_stat_leak_reports_transitive_os_wrappers', 1)
	src := mem_fixture_src('mem-posix-stat-leak_wrappers.v') or { panic(err) }
	a := parse_mem_fixture('wrappers.v', src)
	pol := config.Policy{
		...mem_policy(true)
		v_version: '0.5.3'
		v_range:   config.parse_v_version_range('0.5.3') or { panic(err) }
	}
	findings := check_memory_rules('wrappers.v', src, a, pol)
	defer { free_core_results(pol, findings) }
	assert findings.map(it.line) == [6, 7, 8, 9, 10, 11, 12]
}

fn test_append_uncapped_alloc_checks_locals_but_not_map_index_appends() {
	src := 'module demo
fn grow(xs []int) {
	mut buckets := map[int][]int{}
	mut flat := []int{}
	for x in xs {
		buckets[x] << x
		flat << x
	}
}
'
	file := parse_mem_fixture('scoped.v', src)
	policy := mem_policy(true)
	findings := check_memory_rules('scoped.v', src, file, policy)
	defer { free_core_results(policy, findings) }
	assert findings.len == 1
	assert findings[0].rule_id == 'mem-append-uncapped-alloc'
	assert findings[0].line == 7
	assert findings[0].col == 8
}

fn test_or_err_leak_recognizes_destroy_error_helper() {
	src := 'module demo
fn fail() !int { return error("boom") }
fn destroy_error(err IError) { unsafe { err.free() } }
fn run() int {
	v := fail() or {
		destroy_error(err)
		return 0
	}
	return v
}
'
	file := parse_mem_fixture('destroy_error.v', src)
	pol := mem_policy(true)
	findings := check_memory_rules('destroy_error.v', src, file, pol)
	defer { free_core_results(pol, findings) }
	assert findings.len == 0
}

fn test_to_wide_buf_leak_uses_lexical_cleanup_identity() {
	src := 'module demo
fn probe(s string, other &u16, flag bool) {
	wide := s.to_wide()
	if flag {
		wide := other
		unsafe { free(wide) }
	} else {
		unsafe { free(wide) }
	}
}
fn win(s string) {
	wide := s.to_wide()
	if C.GetFileAttributesW(wide) == 0 { return }
	unsafe { free(wide) }
}
'
	policy := mem_policy(true)
	findings := check_memory_rules('probe.v', src, parse_mem_fixture('probe.v', src), policy)
	defer { free_core_results(policy, findings) }
	assert findings.map(it.line) == [3, 12]
}

fn test_to_wide_buf_leak_respects_explicit_non_owning_c_sink() {
	src := 'module demo
fn probe(s string) {
	C.read_wide(s.to_wide())
	C.own_wide(s.to_wide())
}
'
	a := parse_mem_fixture('probe.v', src)
	pol := mem_policy(true)
	assert check_memory_rules('probe.v', src, a, pol).len == 0
	with_sink := config.Policy{
		...pol
		non_owning_string_sinks: ['C.read_wide']
	}
	assert check_memory_rules('probe.v', src, a, with_sink).map(it.line) == [3]
}

fn test_core_memory_leaves_aligned_alloc_hazards_to_ffi() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	payload := flat.begin_payload_scope()
	defer { flat.end_payload_scope(payload) }
	path := 'aligned_alloc.v'
	src := 'module demo
fn probe() {
	p := C._aligned_malloc(64, 64)
	C.free(p)
}
'
	policy := config.Policy{
		version: 2
		rules:   {
			'ffi-aligned-alloc-hazard': config.Severity.error
		}
	}
	file := parse_mem_fixture(path, src)
	assert check_memory_rules(path, src, file, policy).len == 0
	severity := policy.effective_severity('ffi-aligned-alloc-hazard', path)
	findings := check_pointer_pairs(path, src, file, severity, .off, [])
	assert findings.len == 1
	assert findings[0].rule_id == 'ffi-aligned-alloc-hazard'
	assert findings[0].severity == .error
}

fn test_mem_loop_alloc_exempts_same_block_freed_local() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	payload := flat.begin_payload_scope()
	defer { flat.end_payload_scope(payload) }
	src := 'module demo
fn probe(items []string, cond bool) {
	for item in items {
		expected_name := "\${item}.json"
		defer { unsafe { expected_name.free() } }
		_ = expected_name
		direct := item.trim_space()
		unsafe { direct.free() }
		leaked := "\${item}.bad"
		_ = leaked
		_ = "\${item}.tmp"
		after_exit := "\${item}.late"
		if cond {
			continue
		}
		unsafe { after_exit.free() }
		trimmed := item.trim_space()
		_ = trimmed
	}
}
'
	pol := config.Policy{
		version: 2
		gc_none: true
		rules:   {
			'mem-loop-alloc': config.Severity.error
		}
	}
	file := parse_mem_fixture('loop_alloc.v', src)
	lines := check_memory_rules('loop_alloc.v', src, file, pol).map(it.line)
	assert lines == [9, 11, 12, 17], 'expected mem-loop-alloc on lines [9, 11, 12, 17], got ${lines}'
}

fn test_mem_loop_clone_alloc_exempts_direct_append_transfer() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	payload := flat.begin_payload_scope()
	defer { flat.end_payload_scope(payload) }
	src := 'module demo
struct Matrix {
mut:
	groups []string
}
fn probe(groups []string, mut m Matrix) {
	mut capped := []string{cap: groups.len}
	for group in groups {
		m.groups << group.clone()
		capped << group.clone()
		copy := group.clone()
		_ = copy
		capped << group.clone().clone()
	}
}
'
	pol := config.Policy{
		version: 2
		gc_none: true
		rules:   {
			'mem-loop-clone-alloc': config.Severity.error
		}
	}
	file := parse_mem_fixture('loop_clone.v', src)
	lines := check_memory_rules('loop_clone.v', src, file, pol).map(it.line)
	assert lines == [11, 13], 'expected mem-loop-clone-alloc on lines [11, 13], got ${lines}'
}

fn test_const_cap_grow_leak_flags_const_cap_append_without_noslices() {
	run_mem_case('mem-const-cap-grow-leak-flags-const-cap-append-without-noslices',
		'test_const_cap_grow_leak_flags_const_cap_append_without_noslices', 1)
}

fn test_const_cap_grow_leak_allows_noslices_dynamic_cap_and_bounded_range() {
	run_mem_case('mem-const-cap-grow-leak-allows-noslices-dynamic-cap-and-bounded-range',
		'test_const_cap_grow_leak_allows_noslices_dynamic_cap_and_bounded_range', 0)
}

fn test_const_cap_grow_leak_respects_gc_default() {
	run_mem_case('mem-const-cap-grow-leak-respects-gc-default',
		'test_const_cap_grow_leak_respects_gc_default', 0)
}

fn test_mem_const_cap_grow_leak_bounds_multi_unsafe_and_arena() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	payload := flat.begin_payload_scope()
	defer { flat.end_payload_scope(payload) }
	src := 'module demo
import arena
fn work(xs []int) {
	mut over := []int{cap: 4}
	for i in 0 .. 5 {
		over << i
	}
	mut nested_over := []int{cap: 4}
	for _ in 0 .. 3 {
		for j in 0 .. 3 {
			nested_over << j
		}
	}
	mut nested_ok := []int{cap: 4}
	for _ in 0 .. 2 {
		for j in 0 .. 2 {
			nested_ok << j
		}
	}
	mut a := []int{cap: 4}
	mut b := []int{cap: 4}
	unsafe {
		a.flags.set(.noslices)
		b.flags.set(.noslices)
	}
	for x in xs {
		a << x
		b << x
	}
	mut zero := []int{cap: 0}
	for i in 0 .. 1 {
		zero << i
	}
	mut uncapped := []int{}
	for x in xs {
		uncapped << x
	}
	_ = over
	_ = nested_over
	_ = nested_ok
	_ = zero
	_ = uncapped
}
fn in_local_arena(xs []int) {
	mut sc := arena.new()
	defer { sc.free() }
	sc.push()
	defer { sc.pop() }
	mut buf := []int{cap: 4}
	for x in xs {
		buf << x
	}
	_ = buf
}
'
	pol := config.Policy{
		version: 2
		gc_none: true
		rules:   {
			'mem-const-cap-grow-leak': config.Severity.warn
		}
	}
	defer { unsafe { pol.rules.free() } }
	file := parse_mem_fixture('const_cap.v', src)
	lines := check_memory_rules('const_cap.v', src, file, pol).map(it.line)
	assert lines == [6, 11, 32], 'expected mem-const-cap-grow-leak on lines [6, 11, 32], got ${lines}'
}

fn check_memory_tree(file_path string, src string, tree &MemFlatTree, pol config.Policy) []config.Finding {
	return check_memory_tree_with_layouts(file_path, src, tree, pol, unsafe { nil })
}
