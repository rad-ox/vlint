module engine

import arena
import drift_v
import x.json2
import vlint.config

// The text of golden_tos_source in golden_test.v; test files cannot share constants.
const tos_variable_source = 'module demo
fn C.puts(s &char) i32

fn show(p &u8, n int) {
	v := unsafe { tos(p, n) }
	C.puts(v.str)
}
'

const tos_inline_source = 'module demo
fn C.puts(s &char) i32

fn show(p &u8, n int) {
	C.puts(unsafe { tos(p, n) }.str)
}
'

// The second assignment in one branch is the latest one the checker tracks, and a
// later non-view assignment does not clear it.
const tos_reassigned_source = "module demo
fn C.puts(s &char) i32

fn show(p &u8, n int) {
	mut v := unsafe { tos(p, n) }
	C.puts(v.str)
	if n > 1 {
		v = unsafe { tos(p, n - 1) }
	}
	C.puts(v.str)
	v = 'literal'
	C.puts(v.str)
}
"

const tos_two_views_source = 'module demo
fn C.strcmp(a &char, b &char) i32

fn same(p &u8, q &u8, n int) i32 {
	a := unsafe { tos(p, n) }
	b := unsafe {
		tos(q, n)
	}
	return C.strcmp(b.str, a.str)
}
'

// Origins stay inside their function, and casts and unsafe blocks are looked through.
const tos_scoped_source = 'module demo
fn C.puts(s &char) i32

fn first(p &u8, n int) {
	v := unsafe { tos(p, n) }
	C.puts(&char(v.str))
}

fn second(v string, p &u8, n int) {
	C.puts(v.str)
	w := unsafe { tos(p, n) }
	C.puts(unsafe { w.str })
}
'

fn tos_trace_policy() config.Policy {
	return config.Policy{
		version: 2
		gc_none: true
		rules:   {
			'ffi-tos-c-call-hazard': config.Severity.error
		}
	}
}

fn tos_fixture_source(source string) !string {
	return match source {
		'tos-view-in-variable' { tos_variable_source }
		'tos-view-inline' { tos_inline_source }
		else { error('unknown fixture source ${source}') }
	}
}

fn tos_lint(sources map[string]string, trace bool) RunReport {
	return run_on_memory_with_options(tos_trace_policy(), sources, map[string]string{}, '', RunOptions{
		trace: trace
	})
}

fn observe_tos_case(mut ctx drift_v.DriftContext, case_id string) ! {
	operation := ctx.when_str(case_id, 'operation')!
	source := ctx.when_str(case_id, 'source')!
	format := ctx.when_str(case_id, 'format')!
	assert operation == 'lint-trace'
	assert format in ['json', 'sarif']
	rep := tos_lint({
		'tos.v': tos_fixture_source(source)!
	}, true)
	payload := if format == 'sarif' { format_sarif(rep) } else { format_json(rep) }
	ctx.check_projection(case_id, payload)!
	// An empty contains list would match any report.
	if raw := ctx.then_any(case_id, 'rule_ids') {
		contains := raw.as_map()['contains'] or { return error('rule_ids must use contains') }
		if contains.as_array().len == 0 {
			return error('empty contains predicate for rule_ids')
		}
	}
	if !ctx.in_mutation {
		// DRIFT observations reserve "$" keys, so the SARIF schema key is escaped.
		observed := payload.replace(r'"$schema":', r'"$$schema":')
		ctx.record_observation(case_id, json2.decode[json2.Any](observed)!)
	}
}

fn run_tos_case(case_id string, test_name string) {
	// V registers closures in a process-wide map, so create this one outside the arena.
	body := fn [case_id] (mut ctx drift_v.DriftContext) ! {
		observe_tos_case(mut ctx, case_id)!
	}
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	res := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'vlint-engine-trace-flow'
		test:     'vlint.engine.trace_tos_test#${test_name}'
		cases:    [case_id]
		level:    'unit'
	}, body) or { panic(err) }
	assert res == 'passed'
}

fn test_tos_trace_links_view_creation() {
	run_tos_case('tos-trace-links-view-creation', 'test_tos_trace_links_view_creation')
}

fn test_tos_trace_omits_origin_for_inline_view() {
	run_tos_case('tos-trace-omits-origin-for-inline-view',
		'test_tos_trace_omits_origin_for_inline_view')
}

fn test_tos_sarif_has_no_code_flow() {
	run_tos_case('tos-sarif-has-no-code-flow', 'test_tos_sarif_has_no_code_flow')
}

fn tos_member(value json2.Any, key string) json2.Any {
	return value.as_map()[key] or { panic('missing ${key}') }
}

// tos_steps renders each diagnostic of the real JSON report as
// "line<-origin_line:col-end_col", with nothing after the arrow for no origin.
fn tos_steps(source string) []string {
	rep := tos_lint({
		'tos.v': source
	}, true)
	payload := json2.decode[json2.Any](format_json(rep)) or { panic(err) }
	diagnostics := tos_member(payload, 'diagnostics').as_array()
	mut steps := []string{cap: diagnostics.len}
	for d in diagnostics {
		steps << tos_step(d)
	}
	return steps
}

fn tos_step(diagnostic json2.Any) string {
	assert tos_member(diagnostic, 'reason').str() == 'tos-view'
	related := tos_member(diagnostic, 'related').as_array()
	line := tos_member(diagnostic, 'line').int()
	if related.len == 0 {
		return '${line}<-'
	}
	assert related.len == 1
	origin := related[0]
	assert tos_member(origin, 'role').str() == 'origin'
	assert tos_member(origin, 'file').str() == 'tos.v'
	from := tos_member(origin, 'line').int()
	col := tos_member(origin, 'col').int()
	end_col := tos_member(origin, 'end_col').int()
	return '${line}<-${from}:${col}-${end_col}'
}

fn test_tos_trace_follows_the_latest_view_assignment() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	assert tos_steps(tos_reassigned_source) == ['6<-5:6-7', '10<-8:3-4', '12<-8:3-4']
}

fn test_tos_trace_gives_each_view_argument_its_own_origin() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	assert tos_steps(tos_two_views_source) == ['9<-6:2-3', '9<-5:2-3']
}

fn test_tos_trace_keeps_origins_inside_their_function() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	assert tos_steps(tos_scoped_source) == ['6<-5:2-3', '12<-11:2-3']
}

fn test_tos_trace_does_not_change_which_findings_are_reported() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	sources := [tos_variable_source, tos_inline_source, tos_reassigned_source, tos_two_views_source,
		tos_scoped_source]
	for source in sources {
		plain := tos_lint({
			'tos.v': source
		}, false)
		traced := tos_lint({
			'tos.v': source
		}, true)
		assert plain.findings.len > 0
		assert traced.exit_code == plain.exit_code
		assert traced.findings.len == plain.findings.len
		for i, f in plain.findings {
			t := traced.findings[i]
			assert t.line == f.line
			assert t.col == f.col
			assert t.rule_id == f.rule_id
			assert t.message == f.message
			assert t.fingerprint == f.fingerprint
			assert f.reason == ''
			assert f.related.len == 0
		}
		assert !format_json(plain).contains('tos-view"')
		assert !format_sarif(plain).contains('relatedLocations')
	}
}
