module engine

// --trace steps of mem-borrowed-slice-uaf and mem-elem-deep-free-uaf, observed
// through the real formatters.
import arena
import drift_v
import x.json2
import vlint.config

const flow_borrowed_view_source = 'module demo
fn drop_head(src string) {
	mut items := src.split(",")
	view := items[0..1]
	unsafe { view.free() }
}
'

const flow_elem_loop_source = 'module demo
fn release(src string) {
	xs := src.split(",")
	for x in xs {
		unsafe { x.free() }
	}
	unsafe { xs.free() }
}
'

fn flow_policy() config.Policy {
	return config.Policy{
		version: 2
		gc_none: true
		rules:   {
			'mem-push-free-uaf':      config.Severity.error
			'mem-borrowed-slice-uaf': config.Severity.error
			'mem-elem-deep-free-uaf': config.Severity.error
		}
	}
}

fn flow_fixture_source(name string) !string {
	return match name {
		'borrowed-slice-view-free' { flow_borrowed_view_source }
		'elem-deep-free-in-loop' { flow_elem_loop_source }
		else { error('unknown fixture source ${name}') }
	}
}

fn flow_run(source string, trace bool) RunReport {
	return run_on_memory_with_options(flow_policy(), {
		'check.v': source
	}, map[string]string{}, '', RunOptions{
		trace: trace
	})
}

fn observe_flow_case(mut ctx drift_v.DriftContext, case_id string) ! {
	assert ctx.when_str(case_id, 'operation')! == 'lint-trace'
	format := ctx.when_str(case_id, 'format')!
	assert format in ['json', 'sarif']
	rep := flow_run(flow_fixture_source(ctx.when_str(case_id, 'source')!)!, true)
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

fn run_flow_case(case_id string, test_name string) {
	// V registers closures in a process-wide map, so create this one outside the arena.
	body := fn [case_id] (mut ctx drift_v.DriftContext) ! {
		observe_flow_case(mut ctx, case_id)!
	}
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	res := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'vlint-engine-trace-flow'
		test:     'vlint.engine.trace_flow_test#${test_name}'
		cases:    [case_id]
		level:    'unit'
	}, body) or { panic(err) }
	assert res == 'passed'
}

fn test_borrowed_slice_trace_links_borrow_origin() {
	run_flow_case('borrowed-slice-trace-links-borrow-origin',
		'test_borrowed_slice_trace_links_borrow_origin')
}

fn test_elem_deep_free_trace_links_loop_element_free() {
	run_flow_case('elem-deep-free-trace-links-loop-element-free',
		'test_elem_deep_free_trace_links_loop_element_free')
}

fn test_elem_deep_free_sarif_uses_an_ordered_code_flow() {
	run_flow_case('elem-deep-free-sarif-uses-an-ordered-code-flow',
		'test_elem_deep_free_sarif_uses_an_ordered_code_flow')
}

fn flow_member(value json2.Any, key string) json2.Any {
	return value.as_map()[key] or { panic('missing ${key}') }
}

fn flow_step(loc json2.Any) string {
	return '${flow_member(loc, 'role').str()}:${flow_member(loc, 'line').int()}'
}

fn flow_row(diagnostic json2.Any) string {
	line := flow_member(diagnostic, 'line').int()
	reason := flow_member(diagnostic, 'reason').str()
	steps := flow_member(diagnostic, 'related').as_array().map(flow_step(it)).join(' ')
	return '${line} ${reason} ${steps}'
}

// assert_flow_steps renders each traced diagnostic as "primary reason role:line ...".
fn assert_flow_steps(source string, expected []string) {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	rep := flow_run(source, true)
	payload := json2.decode[json2.Any](format_json(rep)) or { panic(err) }
	assert flow_member(payload, 'diagnostics').as_array().map(flow_row(it)) == expected
}

fn test_elem_deep_free_trace_lists_frees_in_branches_in_source_order() {
	assert_flow_steps('module demo
fn release(src string, n int) {
	xs := src.split(",")
	for i, x in xs {
		if i > n {
			unsafe { x.free() }
		} else if i == n {
			unsafe { xs[i].free() }
		} else {
			defer { unsafe { x.free() } }
			continue
		}
	}
	unsafe { xs.free() }
}
', ['14 elem-deep-free element-free:6 element-free:8 element-free:10'])
}

fn test_elem_deep_free_trace_reports_only_the_current_slice() {
	// A cleared or reassigned slice drops its earlier element frees.
	assert_flow_steps('module demo
fn again(src string) {
	mut xs := src.split(",")
	for x in xs {
		unsafe { x.free() }
	}
	xs.clear()
	for x in xs {
		unsafe { x.free() }
	}
	unsafe { xs.free() }
	xs = src.split(";")
	for i in 0 .. xs.len {
		unsafe { xs[i].free() }
	}
	unsafe { xs.free() }
}
fn other(src string) {
	xs := src.split(",")
	ys := src.split(";")
	for y in ys {
		unsafe { y.free() }
	}
	for x in xs {
		unsafe { x.free() }
		break
	}
	unsafe { xs.free() }
	unsafe { ys.free() }
}
', ['11 elem-deep-free element-free:9', '16 elem-deep-free element-free:14',
		'28 elem-deep-free element-free:25', '29 elem-deep-free element-free:22'])
}

fn test_borrowed_slice_trace_names_parameter_view_and_append_origins() {
	// A view or alias of a parameter names its own line; appending to a parameter
	// keeps both places.
	assert_flow_steps('module demo
fn parameter(xs []string) {
	unsafe { xs.free() }
}
fn view(xs []string, n int) {
	head := xs[..n]
	unsafe { head.free() }
}
fn alias(xs []string) {
	same := xs
	unsafe { same.free() }
}
fn appended(a string, b string) {
	mut out := []string{cap: 2}
	out << a
	out << b
	unsafe { out.free() }
}
fn literal(a string) {
	out := ["x", a]
	unsafe { out.free() }
}
fn grown(mut xs []string, a string) {
	xs << a
	unsafe { xs.free() }
}
', ['3 borrowed-slice origin:2', '7 borrowed-slice origin:6', '11 borrowed-slice origin:10',
		'17 borrowed-slice origin:15 origin:16', '21 borrowed-slice origin:20',
		'25 borrowed-slice origin:23 origin:24'])
}

fn test_borrowed_slice_trace_follows_a_shallow_clone() {
	// A shallow clone alone is not reported; a later borrow lists the clone too.
	assert_flow_steps('module demo
fn copied(xs []string) {
	out := xs.clone()
	unsafe { out.free() }
}
fn extended(xs []string, a string) {
	mut out := xs.clone()
	out << a
	unsafe { out.free() }
}
', ['9 borrowed-slice origin:7 origin:8'])
}

fn test_borrowed_slice_trace_follows_clones_of_views_fields_and_appended_slices() {
	// An owned string clone and a clone of an empty slice add no origin.
	assert_flow_steps('module demo
struct Names {
	items []string
}
fn viewed(xs []string, a string, n int) {
	mut out := xs[..n].clone()
	out << a
	unsafe { out.free() }
}
fn field(names Names, a string) {
	mut out := names.items.clone()
	out << a
	unsafe { out.free() }
}
fn concatenated(xs []string, a string) {
	mut out := []string{cap: xs.len + 1}
	out << xs.clone()
	out << a
	unsafe { out.free() }
}
fn inline(names Names, xs []string, a string, n int) {
	mut out := []string{}
	out << xs[..n].clone()
	out << names.items.clone()
	out << a
	unsafe { out.free() }
}
fn owned(a string, b string) {
	mut out := []string{}
	out << a.clone()
	out << b
	unsafe { out.free() }
}
fn empty(a string) {
	blank := []string{}
	mut out := blank[..0].clone()
	out << blank.clone()
	out << a
	unsafe { out.free() }
}
', ['8 borrowed-slice origin:6 origin:7', '13 borrowed-slice origin:11 origin:12',
		'19 borrowed-slice origin:17 origin:18', '26 borrowed-slice origin:23 origin:24 origin:25',
		'32 borrowed-slice origin:31', '39 borrowed-slice origin:38'])
}

fn test_borrowed_slice_trace_joins_paths_and_drops_stale_origins() {
	assert_flow_steps('module demo
fn joined(xs []string, ys []string, pick bool) {
	mut out := []string{}
	if pick {
		out = xs[..1]
	} else {
		out = ys[..1]
	}
	unsafe { out.free() }
}
fn replaced(xs []string, src string) {
	mut out := xs[..1]
	out = src.split(",")
	out = xs[1..]
	unsafe { out.free() }
}
fn cleared(a string, b string) {
	mut out := []string{cap: 2}
	out << a
	out.clear()
	out << b
	unsafe { out.free() }
}
fn looped(a string, b string, n int) {
	mut out := []string{}
	for _ in 0 .. n {
		out << a
		if n > 1 {
			out << b
			break
		}
	}
	defer { unsafe { out.free() } }
}
', ['9 borrowed-slice origin:5 origin:7', '15 borrowed-slice origin:14', '22 borrowed-slice origin:21',
		'33 borrowed-slice origin:27 origin:29'])
}

fn test_flow_trace_off_keeps_the_fields_absent() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	for source in [flow_borrowed_view_source, flow_elem_loop_source] {
		plain := flow_run(source, false)
		traced := flow_run(source, true)
		assert plain.findings.len == 1
		assert traced.findings.len == 1
		f := plain.findings[0]
		t := traced.findings[0]
		assert t.rule_id == f.rule_id
		assert t.line == f.line
		assert t.col == f.col
		assert t.message == f.message
		assert t.fingerprint == f.fingerprint
		assert f.reason == ''
		assert f.related.len == 0
		assert !f.related_ordered
		json := format_json(plain)
		assert !json.contains('"related"')
		assert !json.contains('"reason"')
		sarif := format_sarif(plain)
		assert !sarif.contains('relatedLocations')
		assert !sarif.contains('codeFlows')
		assert format_sarif(traced).contains('codeFlows')
	}
}

fn test_flow_trace_is_the_same_serial_and_parallel() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	mut sources := map[string]string{}
	for dir in ['a', 'b', 'c', 'd'] {
		sources['${dir}/view.v'] = flow_borrowed_view_source
		sources['${dir}/loop.v'] = flow_elem_loop_source
	}
	mut reports := []string{cap: 2}
	for jobs in [1, 4] {
		rep := run_on_memory_with_options(flow_policy(), sources, map[string]string{}, '', RunOptions{
			max_jobs: jobs
			trace:    true
		})
		assert rep.findings.len == 8
		assert rep.findings.all(it.related.len == 1 && it.related_ordered)
		reports << format_sarif(rep)
	}
	assert reports[0] == reports[1]
}
