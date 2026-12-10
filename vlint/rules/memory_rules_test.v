module rules

import arena
import drift_v
import os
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
		version:                  1
		gc_none:                  gc_none
		include:                  ['**/*.v']
		rules:                    {
			'VL002': config.Severity.error
			'VL003': config.Severity.error
			'VL006': config.Severity.error
			'VL009': config.Severity.error
			'VL020': config.Severity.error
			'VL022': config.Severity.error
			'VL025': config.Severity.error
			'VL032': config.Severity.error
			'VL033': config.Severity.error
			'VL034': config.Severity.error
			'VL035': config.Severity.error
			'VL036': config.Severity.error
			'VL037': config.Severity.error
			'VL038': config.Severity.error
			'VL039': config.Severity.error
			'VL040': config.Severity.error
			'VL041': config.Severity.error
			'VL042': config.Severity.error
			'VL044': config.Severity.error
			'VL047': config.Severity.error
			'VL048': config.Severity.warn
			'VL050': config.Severity.error
			'VL051': config.Severity.error
			'VL052': config.Severity.error
			'VL057': config.Severity.error
			'VL058': config.Severity.error
			'VL059': config.Severity.warn
			'VL060': config.Severity.error
			'VL061': config.Severity.error
			'VL062': config.Severity.error
		}
		owned_string_slice_ctors: ['fixture.owned_words']
	}
}

fn mem_obs_json(findings []config.Finding) string {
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
	defer { unsafe { ids_str.free() } }
	exit_code := if has_err { 1 } else { 0 }
	ok_str := if has_err { 'false' } else { 'true' }
	return '{"exit_code":${exit_code},"ok":${ok_str},"rule_ids":${ids_str},"diagnostic_count":${findings.len}}'
}

fn mem_require_rule_count(mut ctx drift_v.DriftContext, case_id string, count int) ! {
	raw := ctx.then_any(case_id, 'rule_ids')!
	m := raw.as_map()
	c := m['contains'] or { return error('rule_ids must have a contains predicate') }
	if c.as_array().len != count {
		return error('rule_ids contains predicate must cover ${count} rules')
	}
}

fn mem_fixture_src(name string) string {
	return match name {
		'vl047_boundary.v' {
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
		'vl048_boundary.v' {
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
		'vl040_bad.v' {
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
		'vl040_good.v' {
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
		'vl041_bad.v' {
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
		'vl041_good.v' {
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
		'vl042_bad.v' {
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
		'vl042_good.v' {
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
		'vl044_bad.v' {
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
		'vl044_good.v' {
			'module demo
fn work() {
	a := [1, 2]
	view := a[..1]
	println(view)
	unsafe { a.free() }
}
'
		}
		'vl035_bad.v' {
			'module demo
fn work(m map[string]int, k string) {
	if k in m {
		_ = m[k]
	}
}
'
		}
		'vl035_good.v' {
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
		'vl036_bad.v' {
			'module demo
fn work(mut q []int) {
	for q.len > 0 {
		q.delete(0)
	}
}
'
		}
		'vl036_good.v' {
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
		'vl037_bad.v' {
			'module demo
import arrays
fn work(src []int) {
	mut dst := []int{cap: src.len}
	arrays.copy(mut dst, src)
}
'
		}
		'vl037_good.v' {
			'module demo
import arrays
fn work(src []int) {
	mut dst := []int{len: src.len}
	arrays.copy(mut dst, src)
}
'
		}
		'vl038_bad.v' {
			"module demo
fn work(s string, i int, j int) {
	_ = s[i..j].starts_with('a')
	_ = s[i..j].ends_with('b')
}
"
		}
		'vl038_good.v' {
			"module demo
fn work(s string) {
	_ = s.starts_with('a')
	_ = s.ends_with('b')
}
"
		}
		'vl039_bad.v' {
			'module demo
fn work(s string) {
	for _ in 0 .. 3 {
		_ = s.runes().len
	}
}
'
		}
		'vl039_good.v' {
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
		'vl020_nocapture_loop.v' {
			'module demo
fn work() {
	mut count := 0
	for _ in 0 .. 3 {
		defer(fn) { count++ }
	}
}
'
		}
		'vl020_capture_loop.v' {
			'module demo
fn work(lines []string) {
	for i in 0 .. lines.len {
		line := lines[i]
		defer(fn) { println(line) }
	}
}
'
		}
		'vl025_pure_pred.v' {
			'module demo
fn work(s string) bool {
	return s.bytes().any(it >= `a` && it <= `z`)
}
'
		}
		'vl002_vl022_fused_eq.v' {
			'module demo
fn work(lines []string) bool {
	for s in lines {
		if s.trim_space() == "x" && s.to_lower_ascii() == "x" { return true }
	}
	return false
}
'
		}
		'vl002_vl022_unfused_eq.v' {
			'module demo
fn work(lines []string, other string) bool {
	for s in lines {
		if s.trim_space() == other || s.to_lower_ascii() == other { return true }
	}
	return false
}
'
		}
		'vl002_bad.v' {
			'module demo\nfn work(lines []string) int {\n\tmut n := 0\n\tfor s in lines {\n\t\tparts := s.split(",")\n\t\tn += parts.len\n\t}\n\treturn n\n}\n'
		}
		'vl002_good.v' {
			'module demo\nfn work(lines []string) int {\n\tmut n := 0\n\tfor s in lines {\n\t\tfor i := 0; i < s.len; i++ {\n\t\t\tif s[i] == `,` { n++ }\n\t\t}\n\t}\n\treturn n\n}\n'
		}
		'vl003_bad.v' {
			'module demo\nfn collect(src []int) []int {\n\tmut out := []int{}\n\tfor x in src {\n\t\tout << x\n\t}\n\treturn out\n}\n'
		}
		'vl003_good.v' {
			'module demo\nfn collect(src []int) []int {\n\tmut out := []int{cap: src.len}\n\tfor x in src {\n\t\tout << x\n\t}\n\treturn out\n}\n'
		}
		'vl006_bad.v' {
			'module demo\nfn fallible() !int { return error("boom") }\nfn run() int {\n\tv := fallible() or {\n\t\tmsg := err.msg()\n\t\treturn msg.len\n\t}\n\treturn v\n}\n'
		}
		'vl006_good.v' {
			'module demo\nfn fallible() !int { return error("boom") }\nfn run() int {\n\tv := fallible() or {\n\t\tmsg := err.msg().clone()\n\t\tunsafe { err.free() }\n\t\treturn msg.len\n\t}\n\treturn v\n}\n'
		}
		'vl009_bad.v' {
			'module demo\nfn copy_all(m map[string]int, xs []int) int {\n\tmut n := 0\n\tfor _ in xs {\n\t\tc := m.clone()\n\t\tn += c.len\n\t}\n\treturn n\n}\n'
		}
		'vl009_good.v' {
			'module demo\nfn copy_guarded(m map[string]int, xs []int) int {\n\tmut n := 0\n\tfor x in xs {\n\t\tif x > 0 {\n\t\t\tc := m.clone()\n\t\t\tn += c.len\n\t\t}\n\t}\n\treturn n\n}\n'
		}
		'vl032_bad.v' {
			'module demo
fn work(s string) []string {
	x := s.clone()
	mut out := []string{cap: 1}
	out << x
	unsafe { x.free() }
	return out
}
'
		}
		'vl032_good.v' {
			'module demo
fn work(s string, mut seen map[string]bool) []string {
	x := s.clone()
	mut out := []string{cap: 1}
	if x !in seen {
		seen[x] = true
		out << x
	} else {
		unsafe { x.free() }
	}
	return out
}
'
		}
		'vl033_bad.v' {
			'module demo
fn work(xs []string) {
	unsafe { xs.free() }
}
'
		}
		'vl033_good.v' {
			'module demo
import fixture as producer
fn work(s string) {
	mut borrowed := []string{cap: 1}
	borrowed << s
	unsafe { (&array(&borrowed)).free() }
	owned := producer.owned_words()
	unsafe { owned.free() }
}
'
		}
		'vl034_bad.v' {
			'module demo
fn work(s string) {
	xs := s.split(",")
	for x in xs {
		unsafe { x.free() }
	}
	unsafe { xs.free() }
}
'
		}
		'vl034_good.v' {
			'module demo
fn work(s string) {
	xs := s.split(",")
	for x in xs {
		unsafe { x.free() }
	}
	unsafe { (&array(&xs)).free() }
}
'
		}
		'vl050_boundary.v' {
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
		'vl051_bad.v' {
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
		'vl051_good.v' {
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
		'vl052_bad.v' {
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
		'vl052_good.v' {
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
		'vl057_bad.v' {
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
		'vl057_good.v' {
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
		'vl058_bad.v' {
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
		'vl058_good.v' {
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
		'vl059_bad.v' {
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
		'vl059_good.v' {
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
		'vl060_bad.v' {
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
		'vl060_good.v' {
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
		'vl061_bad.v' {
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
		'vl061_good.v' {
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
		'vl062_bad.v' {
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
		'vl062_good.v' {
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
		else {
			''
		}
	}
}

fn test_vl040_flags_arena_protocol_violations() {
	run_mem_case('vl040-flags-arena-protocol-violations', 'test_vl040_flags_arena_protocol_violations',
		true)
}

fn test_vl040_allows_balanced_nested_arena_protocol() {
	run_mem_case('vl040-allows-balanced-nested-arena-protocol',
		'test_vl040_allows_balanced_nested_arena_protocol', false)
}

fn test_vl041_flags_arena_payload_after_reset_or_outer_growth() {
	run_mem_case('vl041-flags-arena-payload-after-reset-or-outer-growth',
		'test_vl041_flags_arena_payload_after_reset_or_outer_growth', true)
}

fn test_vl041_allows_pop_use_then_reset() {
	run_mem_case('vl041-allows-pop-use-then-reset', 'test_vl041_allows_pop_use_then_reset',
		false)
}

fn test_arena_suppresses_noop_gc_none_builder_and_bytestr_leaks() {
	run_mem_case('arena-suppresses-noop-gc-none-builder-and-bytestr-leaks',
		'test_arena_suppresses_noop_gc_none_builder_and_bytestr_leaks', false)
}

fn test_vl042_flags_direct_array_access_prod_erased_guard_and_oob_offset() {
	run_mem_case('vl042-flags-direct-array-access-prod-erased-guard-and-oob-offset',
		'test_vl042_flags_direct_array_access_prod_erased_guard_and_oob_offset', true)
}

fn test_vl042_allows_durable_if_guard_and_bounded_offset() {
	run_mem_case('vl042-allows-durable-if-guard-and-bounded-offset',
		'test_vl042_allows_durable_if_guard_and_bounded_offset', false)
}

fn test_vl044_flags_owner_free_invalidating_live_slice_view() {
	run_mem_case('vl044-flags-owner-free-invalidating-live-slice-view',
		'test_vl044_flags_owner_free_invalidating_live_slice_view', true)
}

fn test_vl044_allows_post_view_owner_free() {
	run_mem_case('vl044-allows-post-view-owner-free', 'test_vl044_allows_post_view_owner_free',
		false)
}

fn test_vl047_reports_unowned_wide_buffers() {
	run_mem_case('vl047-reports-unowned-wide-buffers', 'test_vl047_reports_unowned_wide_buffers', true)
}

fn test_vl047_respects_gc_default() {
	run_mem_case('vl047-respects-gc-default', 'test_vl047_respects_gc_default', false)
}

fn test_vl050_flags_anon_slice_and_bytes_args() {
	run_mem_case('vl050-flags-anon-slice-and-bytes-args', 'test_vl050_flags_anon_slice_and_bytes_args',
		true)
}

fn test_vl050_respects_gc_default() {
	run_mem_case('vl050-respects-gc-default', 'test_vl050_respects_gc_default', false)
}

fn test_vl051_flags_owned_alloc_leak_on_error_return() {
	run_mem_case('vl051-flags-owned-alloc-leak-on-error-return',
		'test_vl051_flags_owned_alloc_leak_on_error_return', true)
}

fn test_vl051_allows_rollback_defer() {
	run_mem_case('vl051-allows-rollback-defer', 'test_vl051_allows_rollback_defer', false)
}

fn test_vl052_flags_signed_int_add_bounds_overflow() {
	run_mem_case('vl052-flags-signed-int-add-bounds-overflow',
		'test_vl052_flags_signed_int_add_bounds_overflow', true)
}

fn test_vl052_allows_remaining_length_guard() {
	run_mem_case('vl052-allows-remaining-length-guard', 'test_vl052_allows_remaining_length_guard',
		false)
}

fn test_vl047_uses_lexical_cleanup_identity() {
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
	findings := check_memory_rules('probe.v', src, parse_mem_fixture('probe.v', src), mem_policy(true))
	assert findings.map(it.line) == [3, 12]
}

fn test_vl047_respects_explicit_non_owning_c_sink() {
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

fn test_vl048_reports_only_affected_posix_stat_calls() {
	run_mem_case('vl048-reports-posix-stat-on-v053', 'test_vl048_reports_only_affected_posix_stat_calls',
		true)
	src := mem_fixture_src('vl048_boundary.v')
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
		assert findings.map(it.line) == if version == '0.5.3' { [8, 9, 15] } else { []int{} }
	}
}

fn test_vl048_respects_gc_default() {
	run_mem_case('vl048-respects-gc-default', 'test_vl048_respects_gc_default', false)
}

fn test_vl048_excludes_v054() {
	run_mem_case('vl048-excludes-v054', 'test_vl048_excludes_v054', false)
}

fn assert_hardware_cases(path string, src string, want map[string]int) {
	defer { unsafe { want.free() } }
	mut scratch := arena.new(chunk_size: 4 * 1024 * 1024)
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	payload := flat.begin_payload_scope()
	defer { flat.end_payload_scope(payload) }
	policy := config.Policy{
		...mem_policy(true)
		v_range: config.parse_v_version_range('0.5.3') or { panic(err) }
	}
	file := parse_mem_fixture(path, src)
	findings := check_memory_rules(path, src, file, policy)
	mut actual := map[string]int{}
	for f in findings {
		if f.rule_id in ['VL040', 'VL041', 'VL042', 'VL044'] {
			assert f.rule_id in want, '${f.rule_id}: ${f.file}:${f.line}: ${f.message}'
			actual[f.rule_id] = actual[f.rule_id] + 1
		}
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

fn test_vl040_uses_defer_order_and_checks_control_flow_exits() {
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
		'VL040': 6
	})
}

fn test_vl041_tracks_lifetime_and_not_merely_pop_or_scalar_copies() {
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
		'VL041': 2
	})
}

fn test_vl042_checks_c_style_underflow_and_dominating_guards_outside_test_files() {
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
		'VL042': 1
	})
	assert_hardware_cases('offset_test.v', src, {})
}

fn test_vl042_recognizes_short_circuit_and_len_minus_offset_guards() {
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

fn test_vl044_ignores_growth_clone_reassignment_and_arena_storage() {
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

fn run_mem_case(case_id string, test_name string, check_contains bool) {
	// The compiler's captured callback registry outlives the fixture arena.
	check := fn [case_id, check_contains] (mut ctx drift_v.DriftContext) ! {
		src_name := ctx.when_str(case_id, 'source')!
		gc_any := ctx.when_any(case_id, 'gc_none')!
		gc_none := gc_any.bool()
		src := mem_fixture_src(src_name)
		f := parse_mem_fixture(src_name, src)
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
		base_policy := mem_policy(gc_none)
		mut rule_map := base_policy.rules.clone()
		defer { unsafe { base_policy.rules.free() } }
		if src_name == 'arena_noop_leaks_good.v' {
			rule_map['VL013'] = .error
			rule_map['VL017'] = .error
			rule_map['VL024'] = .error
		}
		policy := config.Policy{
			...base_policy
			rules:     rule_map
			v_version: version
			v_range:   range
		}
		mut tree := mem_flat_tree(f)
		defer { tree.release() }
		mut findings := check_memory_tree(src_name, src, tree, policy)
		unsafe { findings.flags.set(.noslices) }
		append_owned_findings(mut findings, check_alloc_tree(src_name, src, tree, policy))
		defer {
			unsafe {
				policy.rules.free()
				policy.include.free()
				(&array(&policy.owned_string_slice_ctors)).free()
				for finding in findings {
					finding.fingerprint.free()
				}
				findings.free()
			}
		}
		observed := mem_obs_json(findings)
		defer { unsafe { observed.free() } }
		ctx.check_projection(case_id, observed)!
		ctx.record_observation(case_id, json2.decode[json2.Any](observed)!)
		if check_contains {
			count := if src_name == 'vl002_vl022_unfused_eq.v' { 2 } else { 1 }
			mem_require_rule_count(mut ctx, case_id, count)!
		}
	}
	mut scratch := arena.new(chunk_size: 4 * 1024 * 1024)
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	payload := flat.begin_payload_scope()
	defer { flat.end_payload_scope(payload) }
	res := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'vlint-rules-memory'
		test:     'vlint.rules.memory_rules_test#${test_name}'
		cases:    [case_id]
		level:    'unit'
	}, check) or { panic(err) }
	assert res == 'passed'
}

fn test_vl020_flags_defer_fn_in_loop_on_legacy_v() {
	run_mem_case('vl020-flags-defer-fn-in-loop-on-legacy-v',
		'test_vl020_flags_defer_fn_in_loop_on_legacy_v', true)
}

fn test_vl020_allows_nocapture_defer_fn_on_v053() {
	run_mem_case('vl020-allows-nocapture-defer-fn-on-v053',
		'test_vl020_allows_nocapture_defer_fn_on_v053', false)
}

fn test_vl020_flags_loop_local_capture_defer_fn_on_v053() {
	run_mem_case('vl020-flags-loop-local-capture-defer-fn-on-v053',
		'test_vl020_flags_loop_local_capture_defer_fn_on_v053', true)
}

fn test_vl025_allows_pure_bytes_pred_on_v053() {
	run_mem_case('vl025-allows-pure-bytes-pred-on-v053',
		'test_vl025_allows_pure_bytes_pred_on_v053', false)
}

fn test_vl025_flags_pure_bytes_pred_on_v052_range() {
	run_mem_case('vl025-flags-pure-bytes-pred-on-v052-range',
		'test_vl025_flags_pure_bytes_pred_on_v052_range', true)
}

fn test_vl002_and_vl022_allow_v053_fused_literal_eq() {
	run_mem_case('vl002-and-vl022-allow-v053-fused-literal-eq',
		'test_vl002_and_vl022_allow_v053_fused_literal_eq', false)
}

fn test_vl002_and_vl022_flag_unfused_var_eq_on_v053() {
	run_mem_case('vl002-and-vl022-flag-unfused-var-eq-on-v053',
		'test_vl002_and_vl022_flag_unfused_var_eq_on_v053', true)
}

fn test_vl003_checks_uncapped_locals_but_not_map_index_appends() {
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
	defer {
		unsafe {
			policy.rules.free()
			policy.include.free()
			(&array(&policy.owned_string_slice_ctors)).free()
			for item in findings {
				item.fingerprint.free()
			}
			findings.free()
		}
	}
	assert findings.len == 1
	assert findings[0].rule_id == 'VL003'
	assert findings[0].line == 7
	assert findings[0].col == 8
}

fn test_vl002_flags_alloc_in_loop_under_gc_none() {
	run_mem_case('vl002-flags-alloc-in-loop-under-gc-none',
		'test_vl002_flags_alloc_in_loop_under_gc_none', true)
}

fn test_vl002_allows_index_scan_in_loop() {
	run_mem_case('vl002-allows-index-scan-in-loop', 'test_vl002_allows_index_scan_in_loop', false)
}

fn test_vl002_respects_gc_none_false() {
	run_mem_case('vl002-respects-gc-none-false', 'test_vl002_respects_gc_none_false', false)
}

fn test_vl003_flags_append_without_cap_in_loop() {
	run_mem_case('vl003-flags-append-without-cap-in-loop',
		'test_vl003_flags_append_without_cap_in_loop', true)
}

fn test_vl003_allows_preallocated_cap_slice() {
	run_mem_case('vl003-allows-preallocated-cap-slice', 'test_vl003_allows_preallocated_cap_slice',
		false)
}

fn test_vl006_flags_or_block_err_leak_under_gc_none() {
	run_mem_case('vl006-flags-or-block-err-leak-under-gc-none',
		'test_vl006_flags_or_block_err_leak_under_gc_none', true)
}

fn test_vl006_allows_freed_or_propagated_err() {
	run_mem_case('vl006-allows-freed-or-propagated-err',
		'test_vl006_allows_freed_or_propagated_err', false)
}

fn test_vl006_recognizes_destroy_error_helper() {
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
	file := parse_mem_fixture('vl006_destroy.v', src)
	pol := mem_policy(true)
	findings := check_memory_rules('vl006_destroy.v', src, file, pol)
	defer {
		unsafe {
			pol.rules.free()
			pol.include.free()
			(&array(&pol.owned_string_slice_ctors)).free()
			for item in findings {
				item.fingerprint.free()
			}
			findings.free()
		}
	}
	assert findings.len == 0
}

fn test_vl057_flags_generic_fixed_array_memdup_on_v053() {
	run_mem_case('vl057-flags-generic-fixed-array-memdup-on-v053',
		'test_vl057_flags_generic_fixed_array_memdup_on_v053', true)
}

fn test_vl057_allows_scalar_or_non_generic_fixed_arrays() {
	run_mem_case('vl057-allows-scalar-or-non-generic-fixed-arrays',
		'test_vl057_allows_scalar_or_non_generic_fixed_arrays', false)
}

fn test_vl057_excludes_v054() {
	run_mem_case('vl057-excludes-v054', 'test_vl057_excludes_v054', false)
}

fn test_vl058_flags_iterator_capturing_receiver_ref_on_v053() {
	run_mem_case('vl058-flags-iterator-capturing-receiver-ref-on-v053',
		'test_vl058_flags_iterator_capturing_receiver_ref_on_v053', true)
}

fn test_vl058_allows_internal_pointer_capture() {
	run_mem_case('vl058-allows-internal-pointer-capture',
		'test_vl058_allows_internal_pointer_capture', false)
}

fn test_vl059_flags_narrow_result_unwrap_with_owned_locals() {
	run_mem_case('vl059-flags-narrow-result-unwrap-with-owned-locals',
		'test_vl059_flags_narrow_result_unwrap_with_owned_locals', true)
}

fn test_vl059_allows_isolated_helper_unwrap() {
	run_mem_case('vl059-allows-isolated-helper-unwrap',
		'test_vl059_allows_isolated_helper_unwrap', false)
}

fn test_vl060_flags_blank_discard_non_diverging_or_block() {
	run_mem_case('vl060-flags-blank-discard-non-diverging-or-block',
		'test_vl060_flags_blank_discard_non_diverging_or_block', true)
}

fn test_vl060_allows_if_guard_else_pattern() {
	run_mem_case('vl060-allows-if-guard-else-pattern',
		'test_vl060_allows_if_guard_else_pattern', false)
}

fn test_vl061_flags_unchecked_vcalloc_mul_and_missing_nil() {
	run_mem_case('vl061-flags-unchecked-vcalloc-mul-and-missing-nil',
		'test_vl061_flags_unchecked_vcalloc_mul_and_missing_nil', true)
}

fn test_vl061_allows_checked_vcalloc() {
	run_mem_case('vl061-allows-checked-vcalloc', 'test_vl061_allows_checked_vcalloc', false)
}

fn test_vl062_flags_unsigned_ceiling_add_overflow() {
	run_mem_case('vl062-flags-unsigned-ceiling-add-overflow',
		'test_vl062_flags_unsigned_ceiling_add_overflow', true)
}

fn test_vl062_allows_remaining_headroom_comparison() {
	run_mem_case('vl062-allows-remaining-headroom-comparison',
		'test_vl062_allows_remaining_headroom_comparison', false)
}

fn test_vl009_flags_unconditional_clone_in_loop() {
	run_mem_case('vl009-flags-unconditional-clone-in-loop',
		'test_vl009_flags_unconditional_clone_in_loop', true)
}

fn test_vl009_allows_guarded_clone_in_loop() {
	run_mem_case('vl009-allows-guarded-clone-in-loop', 'test_vl009_allows_guarded_clone_in_loop',
		false)
}

fn test_vl032_flags_push_then_free_uaf() {
	run_mem_case('vl032-flags-push-then-free-uaf', 'test_vl032_flags_push_then_free_uaf', true)
}

fn test_vl032_allows_exclusive_branch_free() {
	run_mem_case('vl032-allows-exclusive-branch-free', 'test_vl032_allows_exclusive_branch_free',
		false)
}

fn test_vl033_flags_borrowed_string_slice_free() {
	run_mem_case('vl033-flags-borrowed-string-slice-free', 'test_vl033_flags_borrowed_string_slice_free',
		true)
}

fn test_vl033_allows_backing_free_or_owned_ctor() {
	run_mem_case('vl033-allows-backing-free-or-owned-ctor', 'test_vl033_allows_backing_free_or_owned_ctor',
		false)
}

fn test_vl034_flags_elem_free_then_deep_free() {
	run_mem_case('vl034-flags-elem-free-then-deep-free', 'test_vl034_flags_elem_free_then_deep_free',
		true)
}

fn test_vl034_allows_elem_free_then_backing_free() {
	run_mem_case('vl034-allows-elem-free-then-backing-free', 'test_vl034_allows_elem_free_then_backing_free',
		false)
}

fn test_vl035_flags_double_map_lookup() {
	run_mem_case('vl035-flags-double-map-lookup', 'test_vl035_flags_double_map_lookup', true)
}

fn test_vl035_allows_single_lookup_or_map_mutation() {
	run_mem_case('vl035-allows-single-lookup-or-map-mutation',
		'test_vl035_allows_single_lookup_or_map_mutation', false)
}

fn test_vl036_flags_slice_delete_zero_in_loop() {
	run_mem_case('vl036-flags-slice-delete-zero-in-loop',
		'test_vl036_flags_slice_delete_zero_in_loop', true)
}

fn test_vl036_allows_tail_pop_or_cursor_scan() {
	run_mem_case('vl036-allows-tail-pop-or-cursor-scan',
		'test_vl036_allows_tail_pop_or_cursor_scan', false)
}

fn test_vl037_flags_arrays_copy_into_zero_len_cap() {
	run_mem_case('vl037-flags-arrays-copy-into-zero-len-cap',
		'test_vl037_flags_arrays_copy_into_zero_len_cap', true)
}

fn test_vl037_allows_arrays_copy_into_sized_len_slice() {
	run_mem_case('vl037-allows-arrays-copy-into-sized-len-slice',
		'test_vl037_allows_arrays_copy_into_sized_len_slice', false)
}

fn test_vl038_flags_string_range_prefix_suffix_alloc() {
	run_mem_case('vl038-flags-string-range-prefix-suffix-alloc',
		'test_vl038_flags_string_range_prefix_suffix_alloc', true)
}

fn test_vl038_allows_direct_starts_ends_with() {
	run_mem_case('vl038-allows-direct-starts-ends-with',
		'test_vl038_allows_direct_starts_ends_with', false)
}

fn test_vl039_flags_runes_alloc_in_loop_under_gc_none() {
	run_mem_case('vl039-flags-runes-alloc-in-loop-under-gc-none',
		'test_vl039_flags_runes_alloc_in_loop_under_gc_none', true)
}

fn test_vl039_allows_byte_scan_or_freed_runes() {
	run_mem_case('vl039-allows-byte-scan-or-freed-runes',
		'test_vl039_allows_byte_scan_or_freed_runes', false)
}

fn test_lifetime_rules_follow_reassignment_defer_and_slice_ownership() {
	src := 'module demo
fn work(s string, xs []string, flag bool, mut out []string, mut m map[int]string) {
	mut x := s.clone()
	defer { unsafe { x.free() } }
	out << x
	x = s.clone()
	m[1] = x
	y := s.clone()
	out << y.clone()
	unsafe { y.free() }
	if flag {
		z := s.clone()
		out << z
		defer { unsafe { z.free() } }
	}
	mut mixed := []string{cap: 2}
	mixed << s.clone()
	mixed << s
	unsafe { mixed.free() }
	literal := ["a"]
	unsafe { literal.free() }
	alias := xs
	unsafe { alias.free() }
	empty := []string{cap: 1}
	unsafe { empty.free() }
	mut owned := s.split(",")
	for i := 0; i < owned.len; i++ {
		unsafe { owned[i].free() }
	}
	unsafe { owned.free() }
	owned.clear()
	unsafe { owned.free() }
	nums := [][]int{len: 1}
	for n in nums {
		unsafe { n.free() }
	}
	unsafe { nums.free() }
}
'
	file := parse_mem_fixture('lifetime.v', src)
	policy := mem_policy(true)
	findings := check_memory_rules('lifetime.v', src, file, policy)
	defer {
		unsafe {
			policy.rules.free()
			policy.include.free()
			(&array(&policy.owned_string_slice_ctors)).free()
			for finding in findings {
				finding.fingerprint.free()
			}
			findings.free()
		}
	}
	assert findings.filter(it.rule_id == 'VL032').map(it.line) == [14, 4]
	assert findings.filter(it.rule_id == 'VL033').map(it.line) == [19, 21, 23]
	assert findings.filter(it.rule_id == 'VL034').map(it.line) == [30]
}

fn test_lifetime_rules_recognize_policy_and_stdlib_ctors() {
	src := 'module demo
import fixture as producer
fn work(s string, keys map[string]int) {
	mut configured := producer.owned_words()
	configured << s
	unsafe { configured.free() }
	xs := keys.keys()
	for x in xs {
		unsafe { x.free() }
		break
	}
	unsafe { xs.free() }
}
'
	file := parse_mem_fixture('constructors.v', src)
	policy := mem_policy(true)
	findings := check_memory_rules('constructors.v', src, file, policy)
	defer {
		unsafe {
			policy.rules.free()
			policy.include.free()
			(&array(&policy.owned_string_slice_ctors)).free()
			for finding in findings {
				finding.fingerprint.free()
			}
			findings.free()
		}
	}
	assert findings.map(it.rule_id) == ['VL033', 'VL034']
	assert findings.map(it.line) == [6, 12]
}

fn assert_lifetime_precision(src string, rule string, expected []int) {
	defer { unsafe { expected.free() } }
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	file := parse_mem_fixture('precision.v', src)
	policy := mem_policy(true)
	findings := check_memory_rules('precision.v', src, file, policy)
	mut count := 0
	for finding in findings {
		if finding.rule_id == rule {
			assert finding.line in expected, '${rule} at ${finding.line}'
			assert count < expected.len
			assert finding.line == expected[count]
			count++
		}
	}
	assert count == expected.len
}

fn test_vl032_distinguishes_slice_concat_and_element_append() {
	assert_lifetime_precision('module demo
struct Arena {
mut:
	nodes []int
}
fn (mut a &Arena) resize() {
	old := a.nodes
	a.nodes = []int{cap: 8}
	a.nodes << old
	unsafe { old.free() }
}
fn packet() ![]u8 { return []u8{} }
fn collect(s string, mut bytes []u8, mut runes []rune, mut rows [][]int) ! {
	b := s.bytes()
	bytes << b
	unsafe { b.free() }
	r := s.runes()
	runes << r
	unsafe { r.free() }
	p := packet() or { return err }
	bytes << p
	unsafe { p.free() }
	q := packet()!
	bytes << q
	unsafe { q.free() }
	row := [1, 2]
	mut copy := row.clone()
	copy << row
	unsafe { row.free() }
	nested := []int{cap: 1}
	rows << nested
	unsafe { nested.free() }
}
fn byte_value() u8 { return u8(1) }
fn scalar(mut bytes []u8) {
	b := byte_value()
	bytes << b
	unsafe { b.free() }
}
fn clone_rows(rows [][]int) {
	for row in rows {
		mut copy := row.clone()
		copy << row
		unsafe { row.free() }
	}
}
', 'VL032', [32, 38])
}

fn test_vl032_respects_rollback_guards_on_the_exit_path() {
	assert_lifetime_precision('module demo
fn safe(s string, mut out []string, mut entries map[int]string, fail bool) {
	x := s.clone()
	mut queued := false
	defer { if !queued { unsafe { x.free() } } }
	if fail { return }
	out << x
	queued = true
	y := s.clone()
	mut inserted := false
	defer { if !inserted { unsafe { y.free() } } }
	entries[1] = y
	inserted = true
}
fn unsafe_reset(s string, mut out []string, rollback bool) {
	x := s.clone()
	mut queued := false
	defer { if !queued { unsafe { x.free() } } }
	out << x
	queued = true
	if rollback { queued = false }
}
fn unsafe_early_exit(s string, mut out []string, fail bool) {
	x := s.clone()
	mut queued := false
	defer { if !queued { unsafe { x.free() } } }
	out << x
	if fail { return }
	queued = true
}
', 'VL032', [18, 26])
}

fn test_vl032_requires_all_local_destinations_to_be_destroyed_first() {
	assert_lifetime_precision('module demo
fn safe(s string) {
	x := s + "!"
	defer { unsafe { x.free() } }
	mut a := []string{cap: 1}
	defer { unsafe { (&array(&a)).free() } }
	mut b := []string{cap: 1}
	defer {
		b.clear()
		unsafe { b.free() }
	}
	a << x
	b << x
}
fn wrong_order(s string) {
	mut a := []string{cap: 1}
	defer { unsafe { (&array(&a)).free() } }
	x := s + "!"
	defer { unsafe { x.free() } }
	a << x
}
fn escapes(s string) []string {
	x := s + "!"
	defer { unsafe { x.free() } }
	mut a := []string{cap: 1}
	defer { unsafe { (&array(&a)).free() } }
	a << x
	return a
}
fn another_destination(s string, mut out []string) {
	x := s + "!"
	defer { unsafe { x.free() } }
	mut a := []string{cap: 1}
	defer { unsafe { (&array(&a)).free() } }
	a << x
	out << x
}
fn conditional_drop(s string, drop bool) {
	x := s + "!"
	defer { unsafe { x.free() } }
	mut a := []string{cap: 1}
	defer { if drop { unsafe { (&array(&a)).free() } } }
	a << x
}
', 'VL032', [19, 24, 32, 40])
}

fn test_vl033_distinguishes_owned_unknown_and_borrowed_appends() {
	assert_lifetime_precision('module demo
struct Layout {}
fn (layout Layout) code() string { return "code" }
fn make_cell(s string) string { return s.clone() }
fn clean(s string, layout Layout) {
	mut a := []string{cap: 3}
	a << (s + "!")
	a << make_cell(s)
	a << layout.code()
	unsafe { a.free() }
	mut b := []string{cap: 2}
	b << make_cell(s)
	b << s.trim_space()
	unsafe { b.free() }
}
', 'VL033', [14])
}
