module engine

// --trace steps of mem-push-free-uaf, observed through the real formatters.
import arena
import drift_v
import os
import x.json2
import vlint.config

// The same text as golden_push_free_source in golden_test.v.
const push_free_copy_source = 'module demo
fn collect(src string) []string {
	mut items := []string{}
	item := src.clone()
	items << item
	unsafe { item.free() }
	return items
}
'

const push_free_branches_source = 'module demo
fn collect(src string, mut a []string, mut b []string) {
	item := src.clone()
	if src.len > 1 {
		a << item
	} else {
		b << item
	}
	unsafe { item.free() }
}
'

const push_free_parameter_source = 'module demo
fn collect(item string, mut out []string) {
	out << item
	unsafe { item.free() }
}
'

fn push_free_policy() config.Policy {
	return config.Policy{
		version: 2
		gc_none: true
		rules:   {
			'mem-push-free-uaf': config.Severity.error
		}
	}
}

fn push_free_fixture_source(name string) !string {
	return match name {
		'copy-push-free' { push_free_copy_source }
		'copy-push-in-two-branches-free' { push_free_branches_source }
		'parameter-push-free' { push_free_parameter_source }
		else { error('unknown fixture source ${name}') }
	}
}

fn push_free_run(source string, trace bool) RunReport {
	return run_on_memory_with_options(push_free_policy(), {
		'check.v': source
	}, map[string]string{}, '', RunOptions{
		trace: trace
	})
}

fn observe_push_free_case(mut ctx drift_v.DriftContext, case_id string) ! {
	assert ctx.when_str(case_id, 'operation')! == 'lint-trace'
	format := ctx.when_str(case_id, 'format')!
	assert format in ['json', 'sarif']
	rep := push_free_run(push_free_fixture_source(ctx.when_str(case_id, 'source')!)!, true)
	payload := if format == 'sarif' { format_sarif(rep) } else { format_json(rep) }
	ctx.check_projection(case_id, payload)!
	if raw := ctx.then_any(case_id, 'rule_ids') {
		// An emptied predicate would hold for any report.
		contains := raw.as_map()['contains'] or { return error('rule_ids must use contains') }
		if contains.as_array().len != 1 {
			return error('rule_ids contains must name one rule')
		}
	}
	if !ctx.in_mutation {
		// DRIFT observations reserve "$" keys, so the SARIF schema key is escaped.
		observed := payload.replace(r'"$schema":', r'"$$schema":')
		ctx.record_observation(case_id, json2.decode[json2.Any](observed)!)
	}
}

fn run_push_free_case(case_id string, test_name string) {
	// V registers closures in a process-wide map, so create this one outside the arena.
	body := fn [case_id] (mut ctx drift_v.DriftContext) ! {
		observe_push_free_case(mut ctx, case_id)!
	}
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	res := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'vlint-engine-trace-flow'
		test:     'vlint.engine.trace_push_free_test#${test_name}'
		cases:    [case_id]
		level:    'unit'
	}, body) or { panic(err) }
	assert res == 'passed'
}

fn test_push_free_trace_orders_copy_and_retention() {
	run_push_free_case('push-free-trace-orders-copy-and-retention',
		'test_push_free_trace_orders_copy_and_retention')
}

fn test_push_free_trace_lists_both_branches_in_source_order() {
	run_push_free_case('push-free-trace-lists-both-branches-in-source-order',
		'test_push_free_trace_lists_both_branches_in_source_order')
}

fn test_push_free_trace_says_parameter_origin_is_unknown() {
	run_push_free_case('push-free-trace-says-parameter-origin-is-unknown',
		'test_push_free_trace_says_parameter_origin_is_unknown')
}

fn test_push_free_sarif_uses_an_ordered_code_flow() {
	run_push_free_case('push-free-sarif-uses-an-ordered-code-flow',
		'test_push_free_sarif_uses_an_ordered_code_flow')
}

fn push_free_member(value json2.Any, key string) json2.Any {
	return value.as_map()[key] or { panic('missing ${key}') }
}

fn push_free_step(loc json2.Any) string {
	return '${push_free_member(loc, 'role').str()}:${push_free_member(loc, 'line').int()}'
}

fn push_free_row(diagnostic json2.Any) string {
	line := push_free_member(diagnostic, 'line').int()
	reason := push_free_member(diagnostic, 'reason').str()
	steps := push_free_member(diagnostic, 'related').as_array().map(push_free_step(it)).join(' ')
	return '${line} ${reason} ${steps}'
}

// push_free_steps renders each traced diagnostic as "primary reason role:line ...".
fn push_free_steps(source string) []string {
	rep := push_free_run(source, true)
	payload := json2.decode[json2.Any](format_json(rep)) or { panic(err) }
	return push_free_member(payload, 'diagnostics').as_array().map(push_free_row(it))
}

fn assert_push_free_steps(source string, expected []string) {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	assert push_free_steps(source) == expected
}

fn test_push_free_trace_follows_a_store_inside_a_loop() {
	assert_push_free_steps('module demo
fn collect(src string, mut out []string, n int) {
	item := src.clone()
	for _ in 0 .. n {
		out << item
		if n > 2 {
			out << item
			break
		}
	}
	unsafe { item.free() }
}
', ['11 owned-copy origin:3 retained:5 retained:7'])
}

fn test_push_free_trace_joins_every_exit_of_a_deferred_free() {
	assert_push_free_steps('module demo
fn collect(src string, mut a []string, mut b []string, early bool) {
	item := src.clone()
	defer { unsafe { item.free() } }
	if early {
		a << item
		return
	}
	b << item
}
', ['4 owned-copy origin:3 retained:6 retained:9'])
}

fn test_push_free_trace_names_map_assignment_and_local_slice_stores() {
	assert_push_free_steps('module demo
fn index(src string, mut seen map[int]string) {
	item := src.clone()
	seen[1] = item
	unsafe { item.free() }
}
fn local(src string) {
	item := src + "!"
	defer { unsafe { item.free() } }
	mut a := []string{cap: 1}
	a << item
}
', ['5 owned-copy origin:3 retained:4', '9 owned-copy origin:8 retained:11'])
}

fn test_push_free_trace_reports_only_the_current_value() {
	// A new value drops the earlier copy and store; a moved string keeps its copy.
	assert_push_free_steps('module demo
fn again(src string, mut out []string) {
	mut item := src.clone()
	out << item
	item = src.to_upper()
	out << item
	unsafe { item.free() }
}
fn moved(src string, mut out []string) {
	item := src.clone()
	other := item
	out << other
	unsafe { other.free() }
}
fn grown(src string, suffix string, mut out []string) {
	mut item := src.clone()
	item += suffix
	out << item
	unsafe { item.free() }
}
', ['7 owned-copy origin:5 retained:6', '13 owned-copy origin:10 retained:12',
		'19 owned-copy origin:17 retained:18'])
}

fn test_push_free_trace_omits_an_origin_that_is_unknown_on_any_path() {
	assert_push_free_steps('module demo
fn one_arm(mut item string, mut out []string, copy bool) {
	if copy {
		item = item.clone()
	}
	out << item
	unsafe { item.free() }
}
fn from_call(src string, mut out []string, copy bool) {
	mut item := src.clone()
	if copy {
		item = make_item(src)
	}
	out << item
	unsafe { item.free() }
}
fn in_loop(mut item string, mut out []string, n int) {
	for _ in 0 .. n {
		item = item.clone()
	}
	out << item
	unsafe { item.free() }
}
fn in_fallback(src string, mut out []string) {
	mut item := src.clone()
	risky() or { item = src }
	out << item
	unsafe { item.free() }
}
', ['7 unknown-origin retained:6', '15 unknown-origin retained:14', '22 unknown-origin retained:21',
		'28 unknown-origin retained:27'])
}

fn test_push_free_trace_lists_every_copy_that_reaches_the_free() {
	assert_push_free_steps('module demo
fn pick(src string, mut out []string, upper bool) {
	mut item := ""
	if upper {
		item = src.to_upper()
	} else {
		item = src.to_lower()
	}
	out << item
	unsafe { item.free() }
}
', ['10 owned-copy origin:5 origin:7 retained:9'])
}

fn test_push_free_trace_starts_each_function_on_a_reached_path() {
	assert_push_free_steps('module demo
fn earlier(flag bool) int { if flag { return 1 } else { return 2 } }
fn collect(src string, mut a []string, mut b []string) {
	item := src.clone()
	if src.len > 1 {
		a << item
	} else {
		b << item
	}
	unsafe { item.free() }
}
', ['10 owned-copy origin:4 retained:6 retained:8'])
}

fn test_push_free_trace_claims_no_copy_from_a_method_name() {
	assert_push_free_steps('module demo
struct Entry {
	name string
}
fn (e Entry) str() string {
	return e.name
}
fn (e Entry) clone() Entry {
	return e
}
fn add_flag(src bool, mut out []string) {
	item := src.str()
	out << item
	unsafe { item.free() }
}
fn add_entry(e Entry, mut out []string) {
	item := e.str()
	out << item
	unsafe { item.free() }
}
fn add_same(e Entry, mut out []Entry) {
	item := e.clone()
	out << item
	unsafe { item.free() }
}
fn add_number(src int, mut out []string) {
	item := src.str()
	out << item
	unsafe { item.free() }
}
fn add_unresolved(mut out []string) {
	item := lookup().to_lower()
	out << item
	unsafe { item.free() }
}
', ['19 unknown-origin retained:18', '24 unknown-origin retained:23', '29 unknown-origin retained:28',
		'34 unknown-origin retained:33'])
}

fn test_push_free_trace_copies_the_value_even_when_elements_stay_shared() {
	assert_push_free_steps('module demo
fn nested(src []string, mut rows [][]string) {
	item := src.clone()
	rows << item
	unsafe { item.free() }
}
fn numbers(src []int, mut rows [][]int) {
	item := src.clone()
	rows << item
	unsafe { item.free() }
}
fn wrapped(src []string, mut rows [][]string) {
	item := unsafe { src.clone() }
	rows << item
	unsafe { item.free() }
}
fn tail(src string, mut out []string) {
	item := src[1..]
	out << item
	unsafe { item.free() }
}
', ['5 owned-copy origin:3 retained:4', '10 owned-copy origin:8 retained:9',
		'15 owned-copy origin:13 retained:14', '20 owned-copy origin:18 retained:19'])
}

fn test_push_free_trace_carries_the_origin_across_moves() {
	assert_push_free_steps('module demo
fn grow(src string, mut out []string) {
	mut x := src.clone()
	x += src
	a := x
	out << a
	unsafe { a.free() }
}
fn raw(src string, mut out [][]u8) {
	x := src.bytes()
	a := x
	out << a
	unsafe { a.free() }
}
fn paired(src string, mut out []string) {
	x := src.clone()
	y := src.clone()
	a, b := x, y
	out << a
	out << b
	unsafe { a.free() }
	unsafe { b.free() }
}
fn swapped(mut x string, src string, mut out []string) {
	mut y := src.clone()
	x, y = y, x
	out << x
	out << y
	unsafe { x.free() }
	unsafe { y.free() }
}
', ['7 owned-copy origin:4 retained:6', '13 owned-copy origin:10 retained:12',
		'21 owned-copy origin:16 retained:19', '22 owned-copy origin:17 retained:20',
		'29 owned-copy origin:25 retained:27', '30 unknown-origin retained:28'])
}

fn push_free_module(part string) string {
	return 'module demo\n' + part.all_before("\n'") + '\n'
}

// push_free_corpus reads every module literal of the lifetime rule tests.
fn push_free_corpus() []string {
	path := @VMODROOT + '/vlint/rules/memory_lifetime_rules_test.v'
	text := os.read_file(path) or { panic(err) }
	return text.split("'module demo\n")[1..].map(push_free_module(it))
}

fn test_push_free_trace_does_not_change_which_findings_are_reported() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	policy := config.Policy{
		version: 2
		gc_none: true
		rules:   {
			'mem-push-free-uaf':           config.Severity.error
			'mem-borrowed-slice-uaf':      config.Severity.error
			'mem-elem-deep-free-uaf':      config.Severity.error
			'mem-unsafe-mut-alias-hazard': config.Severity.error
		}
	}
	mut corpus := push_free_corpus()
	assert corpus.len > 10
	corpus << [push_free_copy_source, push_free_branches_source, push_free_parameter_source]
	mut traced_steps := 0
	mut borrowed_traces := 0
	mut deep_free_traces := 0
	for source in corpus {
		sources := {
			'check.v': source
		}
		plain := run_on_memory(policy, sources, map[string]string{}, '')
		traced := run_on_memory_with_options(policy, sources, map[string]string{}, '', RunOptions{
			trace: true
		})
		assert traced.exit_code == plain.exit_code
		assert traced.findings.len == plain.findings.len
		for i, f in traced.findings {
			before := plain.findings[i]
			assert f.rule_id == before.rule_id
			assert f.line == before.line
			assert f.col == before.col
			assert f.message == before.message
			assert f.fingerprint == before.fingerprint
			assert before.related.len == 0
			assert !before.related_ordered
			match f.rule_id {
				'mem-push-free-uaf' {
					assert f.related_ordered
					assert f.related.any(it.role == 'retained')
					traced_steps++
				}
				'mem-borrowed-slice-uaf' {
					assert f.related_ordered
					assert f.reason == 'borrowed-slice'
					assert f.related.all(it.role == 'origin')
					borrowed_traces += int(f.related.len > 0)
				}
				'mem-elem-deep-free-uaf' {
					assert f.related_ordered
					assert f.reason == 'elem-deep-free'
					assert f.related.len > 0
					assert f.related.all(it.role == 'element-free')
					deep_free_traces++
				}
				else {
					assert !f.related_ordered
					assert f.related.len == 0
				}
			}
		}
	}
	assert traced_steps > 5
	assert borrowed_traces > 0
	assert deep_free_traces > 0
}
