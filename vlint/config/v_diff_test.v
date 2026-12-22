module config

import arena
import drift_v
import os
import x.json2

const v_diff_map_delete = 'mem-map-delete-exit-leak'

struct VDiffFixture {
	rules string
	from  string
	to    string
}

// v_diff_policy keeps one rule for all versions, so a listing of it would be wrong.
fn v_diff_policy(gc_none bool, rules string) string {
	return 'version = 2\n[profile]\ngc_none = ${gc_none}\nv_version = "0.5.3"\n[paths]\ninclude = ["**/*.v"]\n[rules.memory]\nmem-loop-alloc = "warn"\n' +
		rules
}

fn v_diff_fixture(source string) !VDiffFixture {
	enabled := '${v_diff_map_delete} = "error"\n'
	return match source {
		'map-delete-exit-enabled-from-053-to-054' {
			VDiffFixture{enabled, '0.5.3', '0.5.4'}
		}
		'map-delete-exit-off-from-053-to-054' {
			VDiffFixture{'${v_diff_map_delete} = "off"\n', '0.5.3', '0.5.4'}
		}
		'map-delete-exit-enabled-from-054-to-053' {
			VDiffFixture{enabled, '0.5.4', '0.5.3'}
		}
		'range-instead-of-exact-version' {
			VDiffFixture{enabled, '0.5.3..0.5.4', '0.5.4'}
		}
		else {
			error('unknown fixture source ${source}')
		}
	}
}

// v_diff_run writes text as a policy below .build/ and runs v-diff on it.
fn v_diff_run(name string, text string, from string, to string) !VDiffReport {
	root := os.join_path(os.getwd(), '.build', 'vlint-v-diff-${os.getpid()}-${name}')
	os.mkdir_all(root)!
	defer { os.rmdir_all(root) or { panic(err) } }
	cfg := os.join_path(root, 'vlint.toml')
	os.write_file(cfg, text)!
	return run_v_diff(cfg, from, to)
}

fn observe_v_diff_case(mut ctx drift_v.DriftContext, case_id string) ! {
	if ctx.when_str(case_id, 'operation')! != 'v-diff' || ctx.when_str(case_id, 'format')! != 'json' {
		return error('unsupported operation or format')
	}
	fixture := v_diff_fixture(ctx.when_str(case_id, 'source')!)!
	rep := v_diff_run(case_id, v_diff_policy(true, fixture.rules), fixture.from, fixture.to)!
	mut payload := format_v_diff_json(rep)
	failed := rep.error_code != ''
	if failed {
		// A failed run declares writes = []: count what reached the report.
		writes := rep.stops.len + rep.starts.len
		payload = payload[..payload.len - 1] + ',"_frame":{"V_DIFF_REPORT":{"writes":${writes}}}}'
	}
	ctx.check_projection(case_id, payload)!
	if ctx.in_mutation {
		return
	}
	observed := json2.decode[json2.Any](payload)!
	if failed {
		ctx.record_observation_with_writes(case_id, observed, []string{})
	} else {
		ctx.record_observation(case_id, observed)
	}
}

fn run_v_diff_case(case_id string, test_name string) {
	// V registers closures in a process-wide map, so create this one outside the arena.
	body := fn [case_id] (mut ctx drift_v.DriftContext) ! {
		observe_v_diff_case(mut ctx, case_id)!
	}
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	res := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'vlint-config-v-diff'
		test:     'vlint.config.v_diff_test#${test_name}'
		cases:    [case_id]
		level:    'unit'
	}, body) or { panic(err) }
	assert res == 'passed'
}

fn test_rule_pinned_to_old_version_stops_applying() {
	run_v_diff_case('rule-pinned-to-old-version-stops-applying',
		'test_rule_pinned_to_old_version_stops_applying')
}

fn test_disabled_rule_is_not_listed() {
	run_v_diff_case('disabled-rule-is-not-listed', 'test_disabled_rule_is_not_listed')
}

fn test_reverse_direction_starts_applying() {
	run_v_diff_case('reverse-direction-starts-applying',
		'test_reverse_direction_starts_applying')
}

fn test_version_range_argument_fails_closed() {
	run_v_diff_case('version-range-argument-fails-closed',
		'test_version_range_argument_fails_closed')
}

fn test_rule_enabled_only_by_override_uses_highest_severity() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }

	// Off in the base tables; the later, lower and off overrides do not reduce the severity.
	text := v_diff_policy(true, '${v_diff_map_delete} = "off"\nmem-narrow-result-leak = "warn"\n') +
		'[[override]]\nglob = "a/**"\nrules = { ${v_diff_map_delete} = "warn", mem-narrow-result-leak = "error" }\n' +
		'[[override]]\nglob = "b/**"\nrules = { mem-narrow-result-leak = "off" }\n'
	rep := v_diff_run('override', text, '0.5.3', '0.5.4') or { panic(err) }
	assert rep.ok
	assert rep.starts.len == 0
	assert rep.stops.len == 2
	assert rep.stops[0].rule_id == v_diff_map_delete
	assert rep.stops[0].severity == .warn
	assert rep.stops[1].rule_id == 'mem-narrow-result-leak'
	assert rep.stops[1].severity == .error
}

fn test_gc_none_only_rule_is_not_listed_without_gc_none() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }

	text := v_diff_policy(false, '${v_diff_map_delete} = "error"\n') +
		'[[override]]\nglob = "a/**"\nrules = { ${v_diff_map_delete} = "error" }\n'
	rep := v_diff_run('gc-default', text, '0.5.3', '0.5.4') or { panic(err) }
	assert rep.ok
	assert rep.stops.len == 0
	assert rep.starts.len == 0
}

fn test_equal_versions_change_nothing() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }

	text := v_diff_policy(true, '${v_diff_map_delete} = "error"\n')
	caveat_line := '${v_diff_caveat}\n'
	for version in ['0.5.3', '0.5.4']! {
		rep := v_diff_run('equal', text, version, version) or { panic(err) }
		assert rep.ok
		assert rep.stops.len == 0
		assert rep.starts.len == 0
		rendered := format_v_diff_text(rep)
		assert rendered.contains('No configured rule stops or starts applying.\n')
		assert rendered.ends_with(caveat_line)
	}
}

fn test_listed_rules_render_in_id_order_and_end_with_the_caveat() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }

	text := v_diff_policy(true,
		'mem-narrow-result-leak = "warn"\n${v_diff_map_delete} = "error"\nmem-generic-fixed-array-leak = "error"\n')
	rep := v_diff_run('order', text, '0.5.3', '0.5.4') or { panic(err) }
	assert rep.stops.map(it.rule_id) == ['mem-generic-fixed-array-leak', v_diff_map_delete,
		'mem-narrow-result-leak']

	rendered := format_v_diff_text(rep)
	assert rendered.starts_with('V 0.5.3 -> 0.5.4\nchange  rule ')
	assert rendered.contains('\nstops   ${v_diff_map_delete}      error     compiler_bug    0.5.3             https://github.com/vlang/v/issues/35687\n')
	assert rendered.ends_with('\nA rule that stops applying does not prove that the defect is fixed; check the linked issue before removing workarounds.\n')

	doc := json2.decode[json2.Any](format_v_diff_json(rep)) or { panic(err) }
	report := doc.as_map()
	assert (report['from'] or { json2.Any('') }).str() == '0.5.3'
	assert (report['to'] or { json2.Any('') }).str() == '0.5.4'
	first := (report['stops_applying'] or { json2.Any('') }).as_array()[0].as_map()
	assert first.keys() == ['rule_id', 'severity', 'origin', 'version_spec', 'upstream_issue']
}

fn test_inexact_versions_and_missing_policy_fail_closed() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }

	text := v_diff_policy(true, '')
	for bad in ['', '0.5', '0.5.3.1', 'v0.5.3', ' 0.5.3', '0.5.x', '>=0.5.3', '<=0.5.3', '0.5.3..0.5.4',
		'0.5."3']! {
		for rep in [
			v_diff_run('bad-from', text, bad, '0.5.4') or { panic(err) },
			v_diff_run('bad-to', text, '0.5.3', bad) or { panic(err) },
		]! {
			assert rep.exit_code == 2, bad
			assert !rep.ok, bad
			assert rep.error_code == 'VL-E003', bad
			rendered := format_v_diff_text(rep)
			assert rendered.starts_with(rep.error_message), bad
			assert rendered.len == rep.error_message.len + 1, bad
			json2.decode[json2.Any](format_v_diff_json(rep)) or { panic(err) }
		}
	}
	missing := run_v_diff(os.join_path(os.getwd(), '.build', 'vlint-v-diff-none.toml'), '0.5.3',
		'0.5.4')
	assert missing.exit_code == 2
	assert missing.error_code == 'VL-E001'
}
