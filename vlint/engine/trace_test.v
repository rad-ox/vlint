module engine

import arena
import drift_v
import os
import x.json2
import vlint.config

const trace_assert_source = 'module demo\nfn check(n int) {\n\tassert n > 0\n}\n'

const trace_literal_makefile = 'build:\n\tv -prod -o app .\n'

fn trace_policy(prod bool) config.Policy {
	return config.Policy{
		version: 2
		gc_none: true
		prod:    prod
		rules:   {
			'build-prod-assert-hazard': config.Severity.warn
		}
	}
}

// trace_fixture_makefile returns the build file text behind one contract source name.
fn trace_fixture_makefile(source string) !string {
	return match source {
		'recipe-with-literal-prod' {
			trace_literal_makefile
		}
		'recipe-with-prod-in-variable' {
			'FLAGS = -prod\nbuild:\n\tv $(FLAGS) -o app .\n'
		}
		'recipe-with-make-if-without-spaces' {
			'FLAGS = $(if $(RELEASE),-prod,)\nbuild:\n\tv $(FLAGS) -o app cmd/app\n'
		}
		'recipe-with-make-if-with-spaces' {
			'FLAGS = $(if $(RELEASE), -prod ,)\nbuild:\n\tv $(FLAGS) -o app cmd/app\n'
		}
		'recipe-calling-build-script' {
			'build:\n\t./build.sh\n'
		}
		else {
			error('unknown fixture source ${source}')
		}
	}
}

fn observe_trace_case(mut ctx drift_v.DriftContext, case_id string) ! {
	operation := ctx.when_str(case_id, 'operation')!
	source := ctx.when_str(case_id, 'source')!
	format := ctx.when_str(case_id, 'format')!
	assert operation in ['lint', 'lint-trace']
	assert format in ['json', 'sarif']
	profile_only := source == 'profile-prod-without-build-file'
	mut build_sources := map[string]string{}
	if !profile_only {
		build_sources['Makefile'] = trace_fixture_makefile(source)!
	}
	policy := trace_policy(profile_only)
	sources := {
		'check.v': trace_assert_source
	}
	mut baseline := ''
	if ctx.find_when_str(case_id, 'baseline', '') == 'recorded-without-trace' {
		recorded := run_on_memory(policy, sources, build_sources, '')
		assert recorded.findings.len == 1
		baseline = format_baseline_jsonl(recorded.findings)
	}
	rep := run_on_memory_with_options(policy, sources, build_sources, baseline, RunOptions{
		trace: operation == 'lint-trace'
	})
	payload := if format == 'sarif' { format_sarif(rep) } else { format_json(rep) }
	ctx.check_projection(case_id, payload)!
	if !ctx.in_mutation {
		// DRIFT observations reserve "$" keys, so the SARIF schema key is escaped.
		observed := payload.replace(r'"$schema":', r'"$$schema":')
		ctx.record_observation(case_id, json2.decode[json2.Any](observed)!)
	}
}

fn run_trace_case(case_id string, test_name string) {
	// V registers closures in a process-wide map, so create this one outside the arena.
	body := fn [case_id] (mut ctx drift_v.DriftContext) ! {
		observe_trace_case(mut ctx, case_id)!
	}
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	res := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'vlint-engine-trace'
		test:     'vlint.engine.trace_test#${test_name}'
		cases:    [case_id]
		level:    'unit'
	}, body) or { panic(err) }
	assert res == 'passed'
}

fn test_trace_links_assert_to_recipe_line() {
	run_trace_case('trace-links-assert-to-recipe-line', 'test_trace_links_assert_to_recipe_line')
}

fn test_trace_links_assert_to_variable_definition_and_recipe() {
	run_trace_case('trace-links-assert-to-variable-definition-and-recipe',
		'test_trace_links_assert_to_variable_definition_and_recipe')
}

fn test_trace_names_profile_prod_without_build_location() {
	run_trace_case('trace-names-profile-prod-without-build-location',
		'test_trace_names_profile_prod_without_build_location')
}

fn test_trace_reports_unexpanded_make_function() {
	run_trace_case('trace-reports-unexpanded-make-function',
		'test_trace_reports_unexpanded_make_function')
}

fn test_trace_marks_spaced_make_function_finding_as_limited() {
	run_trace_case('trace-marks-spaced-make-function-finding-as-limited',
		'test_trace_marks_spaced_make_function_finding_as_limited')
}

fn test_trace_reports_script_recipe() {
	run_trace_case('trace-reports-script-recipe', 'test_trace_reports_script_recipe')
}

fn test_trace_off_keeps_current_fields() {
	run_trace_case('trace-off-keeps-current-fields', 'test_trace_off_keeps_current_fields')
}

fn test_trace_keeps_baseline_matching() {
	run_trace_case('trace-keeps-baseline-matching', 'test_trace_keeps_baseline_matching')
}

fn test_trace_sarif_uses_related_locations() {
	run_trace_case('trace-sarif-uses-related-locations', 'test_trace_sarif_uses_related_locations')
}

fn traced_run(sources map[string]string, makefile string, max_jobs int) RunReport {
	return run_on_memory_with_options(trace_policy(false), sources, {
		'Makefile': makefile
	}, '', RunOptions{
		max_jobs: max_jobs
		trace:    true
	})
}

fn json_member(value json2.Any, key string) json2.Any {
	return value.as_map()[key] or { panic('missing ${key}') }
}

fn location_step(file string, line int, message string) string {
	return '${file}:${line}: ${message}'
}

fn test_trace_text_json_sarif_and_github_report_the_same_locations() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	rep := traced_run({
		'check.v': trace_assert_source
	}, 'FLAGS = -prod\nbuild:\n\tv $(FLAGS) -o app .\nrel:\n\tv -prod -o rel .\n\t./pack.sh\n', 0)
	assert rep.findings.len == 1

	payload := json2.decode[json2.Any](format_json(rep)) or { panic(err) }
	diagnostic := json_member(payload, 'diagnostics').as_array()[0]
	related := json_member(diagnostic, 'related').as_array()
	sarif := json2.decode[json2.Any](format_sarif(rep)) or { panic(err) }
	result := json_member(json_member(sarif, 'runs').as_array()[0], 'results').as_array()[0]
	sarif_related := json_member(result, 'relatedLocations').as_array()
	text := format_text(rep).split_into_lines()
	annotations := format_github(rep).split_into_lines()

	assert related.len == 3
	assert sarif_related.len == related.len
	mut lines := []int{cap: related.len}
	mut steps := ''
	for i, loc in related {
		file := json_member(loc, 'file').str()
		line := json_member(loc, 'line').int()
		message := json_member(loc, 'message').str()
		lines << line
		step := location_step(file, line, message)
		assert text[i + 1] == '    ' + step
		// vlint:allow(mem-loop-concat-alloc): test expectation, bounded by three locations
		steps += '%0A' + step
		entry := sarif_related[i]
		assert json_member(entry, 'id').int() == i + 1
		physical := json_member(entry, 'physicalLocation')
		assert json_member(json_member(physical, 'artifactLocation'), 'uri').str() == file
		region := json_member(physical, 'region')
		assert json_member(region, 'startLine').int() == line
		assert json_member(region, 'startColumn').int() == json_member(loc, 'col').int()
		assert json_member(region, 'endColumn').int() == json_member(loc, 'end_col').int()
		assert json_member(json_member(entry, 'message'), 'text').str() == message
	}
	assert lines == [1, 3, 5]
	assert annotations[0].ends_with(steps)
	assert text[4] == 'Makefile:6: trace-limit [external-script] the recipe names a script that is not read and may run v -prod'
	assert text.len == 5
}

fn test_trace_sarif_caps_related_locations_and_states_the_total() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	makefile := 't:\n\tv -prod .\n'.repeat(101)
	rep := traced_run({
		'check.v': trace_assert_source
	}, makefile, 0)
	sarif := json2.decode[json2.Any](format_sarif(rep)) or { panic(err) }
	result := json_member(json_member(sarif, 'runs').as_array()[0], 'results').as_array()[0]
	assert json_member(result, 'relatedLocations').as_array().len == 100
	assert json_member(json_member(result, 'message'), 'text').str().ends_with(' (showing 100 of 101 related locations)')
	assert 'codeFlows' !in result.as_map()
	payload := json2.decode[json2.Any](format_json(rep)) or { panic(err) }
	diagnostic := json_member(payload, 'diagnostics').as_array()[0]
	assert json_member(diagnostic, 'related').as_array().len == 101
}

fn sarif_region(location json2.Any) string {
	region := json_member(json_member(location, 'physicalLocation'), 'region')
	mut at := []int{cap: 4}
	for key in ['startLine', 'startColumn', 'endLine', 'endColumn'] {
		at << json_member(region, key).int()
	}
	return '${at[0]}:${at[1]}-${at[2]}:${at[3]}'
}

// No rule marks its locations as ordered yet, so the report is assembled here.
fn test_trace_sarif_code_flow_for_ordered_steps_ends_at_the_finding() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	rep := RunReport{
		traced:   true
		findings: [
			config.Finding{
				file:            'mem.v'
				line:            9
				col:             2
				rule_id:         'mem-push-free-uaf'
				severity:        .error
				message:         'freed while retained'
				related:         [
					config.RelatedLocation{
						role:    'origin'
						file:    'mem.v'
						line:    4
						col:     2
						message: 'copy made'
					},
					config.RelatedLocation{
						role:    'retained'
						file:    'mem.v'
						line:    5
						col:     2
						message: 'kept by the slice'
					},
				]
				related_ordered: true
			},
		]
	}
	sarif := json2.decode[json2.Any](format_sarif(rep)) or { panic(err) }
	result := json_member(json_member(sarif, 'runs').as_array()[0], 'results').as_array()[0]
	flow := json_member(json_member(json_member(result, 'codeFlows').as_array()[0], 'threadFlows').as_array()[0],
		'locations').as_array()
	assert flow.len == 3
	// Locations without an explicit end are points, not spans reaching back to 1:1.
	mut regions := []string{cap: 5}
	for step in flow {
		regions << sarif_region(json_member(step, 'location'))
	}
	for location in json_member(result, 'relatedLocations').as_array() {
		regions << sarif_region(location)
	}
	assert regions == ['4:2-4:2', '5:2-5:2', '9:2-9:2', '4:2-4:2', '5:2-5:2']
}

fn test_trace_does_not_change_which_findings_are_reported() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	sources := {
		'check.v': trace_assert_source
	}
	for source in ['recipe-with-literal-prod', 'recipe-with-prod-in-variable',
		'recipe-with-make-if-without-spaces', 'recipe-with-make-if-with-spaces',
		'recipe-calling-build-script'] {
		build := {
			'Makefile': trace_fixture_makefile(source) or { panic(err) }
		}
		plain := run_on_memory(trace_policy(false), sources, build, '')
		traced := run_on_memory_with_options(trace_policy(false), sources, build, '', RunOptions{
			trace: true
		})
		assert traced.exit_code == plain.exit_code
		assert format_baseline_jsonl(traced.findings) == format_baseline_jsonl(plain.findings)
		assert plain.trace_limits.len == 0
		for f in plain.findings {
			assert f.reason == ''
			assert f.related.len == 0
		}
		assert !format_json(plain).contains('trace_limits')
	}
}

fn test_trace_output_is_identical_with_one_and_four_jobs() {
	// make test targets export VJOBS=1, which would silently keep both runs on one worker.
	previous_jobs := os.getenv('VJOBS')
	// vlint:allow(build-test-global-hazard): runtime.nr_jobs reads only the process environment
	os.setenv('VJOBS', '4', true)
	// vlint:allow(build-test-global-hazard): restores the caller's VJOBS value
	defer { os.setenv('VJOBS', previous_jobs, true) }

	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	mut sources := map[string]string{}
	for dir in ['alpha', 'beta', 'delta', 'gamma'] {
		for name in ['a.v', 'b.v', 'c.v', 'd.v'] {
			sources['${dir}/${name}'] = trace_assert_source
		}
	}
	mut paths := sources.keys()
	paths.sort()
	for jobs in [1, 4] {
		mut shards, _ := lint_shards(paths, sources, false, jobs)
		assert shards.len == jobs
		for mut shard in shards {
			shard.free()
		}
	}
	makefile := 'FLAGS = -prod\nMODE = $(if $(R),-prod)\nbuild:\n\tv $(FLAGS) $(MODE) -o app .\n\t./pack.sh\n'
	serial := traced_run(sources, makefile, 1)
	parallel := traced_run(sources, makefile, 4)
	assert serial.findings.len == 16
	assert serial.trace_limits.len == 2
	for f in parallel.findings {
		assert f.reason == 'build-file'
		assert f.related.len == 2
	}
	assert format_json(parallel) == format_json(serial)
	assert format_text(parallel) == format_text(serial)
	assert format_sarif(parallel) == format_sarif(serial)
	assert format_github(parallel) == format_github(serial)
}
