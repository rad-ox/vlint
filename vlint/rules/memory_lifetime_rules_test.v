module rules

import arena
import drift_v
import v.flat
import v.parser
import v.pref
import vlint.config
import x.json2

fn parse_lifetime_fixture(path string, src string) &flat.FlatAst {
	mut p := parser.Parser.new(&pref.Preferences{
		is_fmt:                         true
		preserve_comptime_conditionals: true
	})
	file := p.parse_text(path, src)
	assert p.diagnostics.len == 0, '${p.diagnostics}'
	return file
}

fn lifetime_test_policy(gc_none bool) config.Policy {
	return config.Policy{
		version:                  2
		gc_none:                  gc_none
		rules:                    {
			'mem-push-free-uaf':           config.Severity.error
			'mem-borrowed-slice-uaf':      config.Severity.error
			'mem-elem-deep-free-uaf':      config.Severity.error
			'mem-unsafe-mut-alias-hazard': config.Severity.error
		}
		owned_string_slice_ctors: ['fixture.owned_words']
	}
}

fn lifetime_fixture_src(name string) !string {
	return match name {
		'mem-push-free-uaf_bad.v' {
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
		'mem-push-free-uaf_good.v' {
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
		'mem-push-free-uaf_bool_str_good.v' {
			'module demo
fn work(flag bool) []string {
	item := flag.str()
	mut out := []string{cap: 1}
	out << item
	unsafe { item.free() }
	return out
}
'
		}
		'mem-borrowed-slice-uaf_bad.v' {
			'module demo
fn work(xs []string) {
	unsafe { xs.free() }
}
'
		}
		'mem-borrowed-slice-uaf_good.v' {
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
		'mem-elem-deep-free-uaf_bad.v' {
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
		'mem-elem-deep-free-uaf_good.v' {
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
		'mem-unsafe-mut-alias-hazard_bad.v' {
			'module demo
struct Item {
mut:
	val int
}
fn from_param(p &Item) {
	unsafe {
		mut q := p
		q.val = 1
	}
}
fn from_cast(p &Item) int {
	return unsafe {
		if p.val == 0 {
			mut q := &Item((p))
			q.val = 1
		}
		p.val
	}
}
fn (p &Item) from_receiver() {
	unsafe { mut q := (p) }
}
fn from_local() {
	x := Item{}
	p := (&x)
	unsafe { mut q := p }
}
'
		}
		'mem-unsafe-mut-alias-hazard_good.v' {
			'module demo
struct Item {
mut:
	val int
}
fn (mut p Item) from_mutable_receiver() {
	unsafe { mut q := p }
}
fn (p Item) from_value_receiver() {
	unsafe { mut q := p }
}
fn from_mutable_param(mut p &Item) {
	unsafe {
		mut q := p
		mut r := &Item(p)
	}
}
fn no_alias(p &Item, n int) {
	mut outside := unsafe { p }
	mut local := &Item{}
	x := 42
	item := Item{}
	mut addressed := Item{}
	mut local_ref := &addressed
	unsafe {
		q := p
		mut cloned := p.clone()
		mut literal := Item{val: 1}
		mut copied := *p
		mut copy_again := copied
		mut alias := local
		mut alias_ref := &Item(local_ref)
		mut integer := 0
		mut ptr := nil
		mut cast_nil := &u8(nil)
		mut value := x
		mut param_value := n
		mut literal_value := item
		mut from_integer := &Item(n)
	}
}
'
		}
		else {
			error('unknown memory lifetime fixture: ${name}')
		}
	}
}

fn run_memory_lifetime_case(case_id string, test_name string, check_contains bool) {
	// Captured callbacks outlive the fixture arena.
	check := fn [case_id, check_contains] (mut ctx drift_v.DriftContext) ! {
		src_name := ctx.when_str(case_id, 'source')!
		gc_none := ctx.when_any(case_id, 'gc_none')!
		src := lifetime_fixture_src(src_name)!
		file := parse_lifetime_fixture(src_name, src)
		policy := lifetime_test_policy(gc_none.bool())
		findings := check_memory_rules(src_name, src, file, policy)
		defer { free_lifetime_results(policy, findings) }
		obs := lifetime_observation(findings)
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
		contract: 'vlint-rules-memory-lifetime'
		test:     'vlint.rules.memory_lifetime_rules_test#${test_name}'
		cases:    [case_id]
		level:    'unit'
	}, check) or { panic(err) }
	assert res == 'passed'
}

fn free_lifetime_results(policy config.Policy, findings []config.Finding) {
	unsafe {
		policy.rules.free()
		(&array(&policy.owned_string_slice_ctors)).free()
		for finding in findings {
			finding.fingerprint.free()
		}
		findings.free()
	}
}

fn lifetime_observation(findings []config.Finding) string {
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

fn test_push_free_uaf_flags_push_then_free_uaf() {
	run_memory_lifetime_case('mem-push-free-uaf-flags-push-then-free-uaf',
		'test_push_free_uaf_flags_push_then_free_uaf', true)
}

fn test_push_free_uaf_allows_exclusive_branch_free() {
	run_memory_lifetime_case('mem-push-free-uaf-allows-exclusive-branch-free',
		'test_push_free_uaf_allows_exclusive_branch_free', false)
}

fn test_push_free_uaf_allows_literal_bool_str() {
	run_memory_lifetime_case('mem-push-free-uaf-allows-literal-bool-str',
		'test_push_free_uaf_allows_literal_bool_str', false)
}

fn test_borrowed_slice_uaf_flags_borrowed_string_slice_free() {
	run_memory_lifetime_case('mem-borrowed-slice-uaf-flags-borrowed-string-slice-free',
		'test_borrowed_slice_uaf_flags_borrowed_string_slice_free', true)
}

fn test_borrowed_slice_uaf_allows_backing_free_or_owned_ctor() {
	run_memory_lifetime_case('mem-borrowed-slice-uaf-allows-backing-free-or-owned-ctor',
		'test_borrowed_slice_uaf_allows_backing_free_or_owned_ctor', false)
}

fn test_elem_deep_free_uaf_flags_elem_free_then_deep_free() {
	run_memory_lifetime_case('mem-elem-deep-free-uaf-flags-elem-free-then-deep-free',
		'test_elem_deep_free_uaf_flags_elem_free_then_deep_free', true)
}

fn test_elem_deep_free_uaf_allows_elem_free_then_backing_free() {
	run_memory_lifetime_case('mem-elem-deep-free-uaf-allows-elem-free-then-backing-free',
		'test_elem_deep_free_uaf_allows_elem_free_then_backing_free', false)
}

fn test_unsafe_mut_alias_hazard_flags_immutable_reference_aliases() {
	run_memory_lifetime_case('mem-unsafe-mut-alias-hazard-flags-immutable-reference-aliases',
		'test_unsafe_mut_alias_hazard_flags_immutable_reference_aliases', true)
}

fn test_unsafe_mut_alias_hazard_allows_mutable_references_and_value_copies() {
	run_memory_lifetime_case('mem-unsafe-mut-alias-hazard-allows-mutable-references-and-value-copies',
		'test_unsafe_mut_alias_hazard_allows_mutable_references_and_value_copies', false)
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
	file := parse_lifetime_fixture('lifetime.v', src)
	policy := lifetime_test_policy(true)
	findings := check_memory_rules('lifetime.v', src, file, policy)
	defer { free_lifetime_results(policy, findings) }
	assert findings.filter(it.rule_id == 'mem-push-free-uaf').map(it.line) == [14, 4]
	assert findings.filter(it.rule_id == 'mem-borrowed-slice-uaf').map(it.line) == [
		19,
		21,
		23,
	]
	assert findings.filter(it.rule_id == 'mem-elem-deep-free-uaf').map(it.line) == [30]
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
	file := parse_lifetime_fixture('constructors.v', src)
	policy := lifetime_test_policy(true)
	findings := check_memory_rules('constructors.v', src, file, policy)
	defer { free_lifetime_results(policy, findings) }
	assert findings.map(it.rule_id) == ['mem-borrowed-slice-uaf', 'mem-elem-deep-free-uaf']
	assert findings.map(it.line) == [6, 12]
}

fn assert_lifetime_precision(src string, rule string, expected []int) {
	defer { unsafe { expected.free() } }
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	file := parse_lifetime_fixture('precision.v', src)
	policy := lifetime_test_policy(true)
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

fn test_push_free_uaf_distinguishes_slice_concat_and_element_append() {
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
', 'mem-push-free-uaf', [32, 38])
}

fn test_push_free_uaf_respects_rollback_guards_on_the_exit_path() {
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
', 'mem-push-free-uaf', [18, 26])
}

fn test_push_free_uaf_requires_all_local_destinations_to_be_destroyed_first() {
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
', 'mem-push-free-uaf', [19, 24, 32, 40])
}

fn test_borrowed_slice_uaf_distinguishes_owned_unknown_and_borrowed_appends() {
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
', 'mem-borrowed-slice-uaf', [14])
}

fn test_push_free_uaf_allows_bool_str_from_every_known_bool() {
	assert_lifetime_precision('module demo
struct Item {
	ok bool
}
fn ready() bool { return true }
fn work(flag bool, item Item, flags []bool, seen map[string]bool, n int, mut out []string, mut m map[int]string) {
	a := flag.str()
	out << a
	unsafe { a.free() }
	b := item.ok.str()
	out << b
	unsafe { b.free() }
	c := ready().str()
	m[1] = c
	unsafe { c.free() }
	d := (n == 0).str()
	out << d
	unsafe { d.free() }
	e := (!flag).str()
	out << e
	unsafe { e.free() }
	local := true
	f := local.str()
	out << f
	unsafe { f.free() }
	g := (flag && n > 0).str()
	out << g
	unsafe { g.free() }
	h := (n in [1] || flag).str()
	out << h
	unsafe { h.free() }
	i := unsafe { flags[0].str() }
	out << i
	unsafe { i.free() }
	j := seen["k"].str()
	out << j
	unsafe { j.free() }
	for one in flags {
		k := one.str()
		out << k
		unsafe { k.free() }
	}
	mut local_out := []string{cap: 1}
	l := flag.str()
	local_out << l
	unsafe { l.free() }
	unsafe { local_out.free() }
}
', 'mem-push-free-uaf', []int{})
}

fn test_push_free_uaf_tracks_bool_str_through_reassignment_and_branches() {
	assert_lifetime_precision('module demo
fn reassigned(s string, flag bool, mut out []string) {
	mut x := flag.str()
	x = s.clone()
	out << x
	unsafe { x.free() }
}
fn one_branch(s string, flag bool, mut out []string) {
	mut x := s.clone()
	if flag {
		x = flag.str()
	}
	out << x
	unsafe { x.free() }
}
fn one_arm(s string, flag bool, mut out []string) {
	mut x := ""
	if flag {
		x = flag.str()
	} else {
		x = s.clone()
	}
	out << x
	unsafe { x.free() }
}
fn concatenated(flag bool, mut out []string) {
	mut x := flag.str()
	x += flag.str()
	out << x
	unsafe { x.free() }
}
fn both_arms(flag bool, mut out []string, mut m map[int]string) {
	mut x := ""
	if flag {
		x = flag.str()
	} else {
		x = (!flag).str()
	}
	out << x
	m[1] = x
	unsafe { x.free() }
}
fn pushed_before_reassignment(s string, flag bool, mut out []string) {
	mut first, mut x := s.clone(), flag.str()
	out << x
	unsafe { x.free() }
	x = s.clone()
	unsafe { x.free() }
	out << first
}
fn next_iteration(words []string, flag bool, mut out []string) {
	mut x := flag.str()
	for word in words {
		out << x
		unsafe { x.free() }
		x = word.clone()
	}
}
fn declared_in_loop(flags []bool, mut out []string) {
	item := flags[0].str()
	for flag in flags {
		mut x := flag.str()
		out << x
		out << item
		unsafe { x.free() }
		unsafe { item.free() }
	}
}
fn loop_variable(flag bool, mut names []string, mut out []string) {
	for mut name in names {
		if flag {
			name = flag.str()
		}
		out << name
		unsafe { name.free() }
	}
}
', 'mem-push-free-uaf', [6, 14, 24, 30, 55, 75])
}

fn test_push_free_uaf_reports_str_on_unknown_or_non_builtin_bool() {
	assert_lifetime_precision('module demo
import other
type Flag = bool
fn (f Flag) str() string { return "flag".clone() }
type Plain = bool
fn work(flag Flag, plain Plain, ref &bool, mut out []string) {
	a := flag.str()
	out << a
	unsafe { a.free() }
	b := (!flag).str()
	out << b
	unsafe { b.free() }
	c := plain.str()
	out << c
	unsafe { c.free() }
	d := ref.str()
	out << d
	unsafe { d.free() }
	e := other.ready().str()
	out << e
	unsafe { e.free() }
	f := (flag && true).str()
	out << f
	unsafe { f.free() }
}
', 'mem-push-free-uaf', [9, 12, 15, 18, 21, 24])
}
