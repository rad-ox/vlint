module config

import arena
import drift_v
import os
import strings
import x.json2

fn test_globstar_only_spans_whole_segments() {
	assert match_glob('**/testdata/**', 'testdata/a.v')
	assert match_glob('**/testdata/**', 'src/nested/testdata/a.v')
	assert !match_glob('**/testdata/**', 'src/notestdata/a.v')
	assert !match_glob('**/testdata/**', 'src/testdata2/a.v')
	assert match_glob('**/*.v', 'a.v')
	assert match_glob('**/*.v', 'dir/a.v')
	assert match_glob('src/**/a.v', 'src/a.v')
	assert match_glob('src/**', 'src')
	assert !match_glob('src/**', 'src2/a.v')
	assert !match_glob('src**.v', 'src/a.v')
}

fn test_string_slice_ownership_policy() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	base := 'version = 1
[profile]
gc_none = true
[paths]
include = ["**/*.v"]
[rules]
VL032 = "error"
VL033 = "warn"
VL034 = "off"
'
	defaults := parse_policy(base) or { panic(err) }
	assert defaults.owned_string_slice_ctors.len == 0
	text := base.replace('gc_none = true', 'gc_none = true\nowned_string_slice_ctors = ["demo.read", "produce"]')
	pol := parse_policy(text) or { panic(err) }
	assert pol.owned_string_slice_ctors == ['demo.read', 'produce']
	assert pol.effective_severity('VL032', 'a.v') == .error
	assert pol.effective_severity('VL033', 'a.v') == .warn
	assert pol.effective_severity('VL034', 'a.v') == .off
}

fn test_version_range_forms_and_inclusive_overlap() {
	v052 := VVersion{0, 5, 2}
	v053 := VVersion{0, 5, 3}
	pinned := parse_v_version_range(' \t0.5.3\r\n') or { panic(err) }
	lower := parse_v_version_range('>=0.5.3') or { panic(err) }
	upper := parse_v_version_range('<=0.5.2') or { panic(err) }
	bounded := parse_v_version_range('0.5.2..0.5.3') or { panic(err) }
	assert pinned == VersionRange{true, v053, true, v053}
	assert lower == VersionRange{ has_min: true, min: v053 }
	assert upper == VersionRange{ has_max: true, max: v052 }
	assert bounded == VersionRange{true, v052, true, v053}
	assert bounded.overlaps(lower)
	assert bounded.overlaps(upper)
	assert !lower.overlaps(upper)
	assert !upper.overlaps(lower)
	assert VersionRange{}.overlaps(pinned)
	assert pinned.min_at_least(v053)
	assert !bounded.min_at_least(v053)
	assert !upper.min_at_least(v052)
	assert !VersionRange{}.min_at_least(VVersion{})
}

fn test_version_caps_and_severity_follow_policy_range() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	for i, raw in ['', '0.5.2', '0.5.2..0.5.3', '0.5.3', '>=0.5.3']! {
		text := if raw == '' {
			version_fixture_config('version-gated-rule', '')
		} else {
			version_fixture_with_target('version-gated-rule', raw)
		}
		pol := parse_policy(text) or { panic(err) }
		assert pol.v_version == raw
		assert pol.effective_severity('VL031', 'vlint/a.v') == .error
		if raw == '' {
			assert pol.v_range == VersionRange{}
		}
		caps := pol.v_caps()
		expected := i >= 3
		assert caps.loop_defer_fn_multi_run == expected
		assert caps.fused_string_bytes_pred == expected
		assert caps.fused_trim_space_lit_eq == expected
		assert caps.fused_lower_ascii_lit_eq == expected
	}
	legacy := version_fixture_with_target('version-gated-rule', '0.4.12')
	pol := parse_policy('${legacy}[[override]]\nglob = "vlint/**"\nrules = { VL031 = "warn" }\n') or {
		panic(err)
	}
	assert pol.effective_severity('VL031', 'vlint/a.v') == .off
	assert pol.effective_severity('VL001', 'vlint/a.v') == .error
}

fn test_rule_catalogue_version_ranges() {
	v050 := VVersion{0, 5, 0}
	v053 := VVersion{0, 5, 3}
	assert rule_version_range('VL031') == VersionRange{ has_min: true, min: v050 }
	assert rule_version_range('VL040') == VersionRange{ has_min: true, min: v053 }
	assert rule_version_range('VL001') == VersionRange{}
	assert rule_version_range('VL020') == VersionRange{}

	upper := RuleMeta{ version_spec: '<=0.5.3' }.version_range()
	bounded := RuleMeta{ version_spec: '0.5.0..0.5.3' }.version_range()
	assert upper == VersionRange{ has_max: true, max: v053 }
	assert bounded == VersionRange{ has_min: true, min: v050, has_max: true, max: v053 }
	for affected in [upper, bounded]! {
		assert affected.overlaps(parse_v_version_range('0.5.3') or { panic(err) })
		assert !affected.overlaps(parse_v_version_range('0.5.4') or { panic(err) })
		assert affected.overlaps(parse_v_version_range('0.5.3..0.5.4') or { panic(err) })
		assert affected.overlaps(VersionRange{})
	}
}

fn test_version_parser_rejects_malformed_input() {
	exact := parse_v_version('0.5.3') or { panic(err) }
	assert exact == VVersion{0, 5, 3}
	for raw in ['', '0.5', 'latest', '0.5.3..0.5.2', '>0.5.2', '0.5.2...0.5.3', '0.5.2 ..0.5.3',
		'>= 0.5.3', '+0.5.3', '0..3', '0.5.1000000000', '   ']! {
		parse_v_version_range(raw) or {
			msg := err.msg()
			unsafe { err.free() }
			assert msg.starts_with('VL-E003: invalid [profile].v_version')
			continue
		}
		assert false, 'unexpectedly parsed ${raw}'
	}
	parse_v_version(' 0.5.3') or {
		msg := err.msg()
		unsafe { err.free() }
		assert msg.starts_with('VL-E003:')
		return
	}
	assert false, 'unexpectedly accepted whitespace in exact version parser'
}

fn test_policy_version_key_requires_a_string() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	text := version_fixture_config('valid-v-version-range', 'v_version = true\n')
	parse_policy(text) or {
		msg := err.msg()
		unsafe { err.free() }
		assert msg.starts_with('VL-E003:')
		return
	}
	assert false, 'unexpectedly accepted a non-string version field'
}

fn json_str(s string) string {
	mut out := []u8{cap: s.len + 4}
	out << `"`
	for b in s {
		if b == `"` {
			out << `\\`
			out << `"`
		} else if b == `\\` {
			out << `\\`
			out << `\\`
		} else {
			out << b
		}
	}
	out << `"`
	res := out.bytestr()
	unsafe { out.free() }
	return res
}

fn json_str_arr(items []string) string {
	mut parts := []u8{cap: items.len * 12 + 2}
	parts << `[`
	for i, item in items {
		if i > 0 {
			parts << `,`
		}
		q := json_str(item)
		for b in q {
			parts << b
		}
	}
	parts << `]`
	res := parts.bytestr()
	unsafe { parts.free() }
	return res
}

fn observe_ok_policy(pol Policy, override_target string) string {
	enabled := pol.enabled_rule_ids()
	mut sevs := []string{cap: 1}
	if override_target.len > 0 {
		sevs << pol.effective_severity('VL002', override_target).str()
	}
	return '{"exit_code":0,"ok":true,"error_code":"","enabled_rules":${json_str_arr(enabled)},"severities":${json_str_arr(sevs)}}'
}

fn observe_err(msg string) string {
	code := extract_error_code(msg)
	return '{"exit_code":2,"ok":false,"error_code":${json_str(code)},"enabled_rules":[],"severities":[],"_frame":{"POLICY_MODEL":{"writes":0}}}'
}

fn require_nonempty_contains(mut ctx drift_v.DriftContext, case_id string, key string) ! {
	raw := ctx.then_any(case_id, key)!
	m := raw.as_map()
	if c := m['contains'] {
		if c.as_array().len == 0 {
			return error('empty contains predicate for ${key}')
		}
	}
}

fn require_contains_count(mut ctx drift_v.DriftContext, case_id string, key string, expected int) ! {
	raw := ctx.then_any(case_id, key)!
	m := raw.as_map()
	if c := m['contains'] {
		if c.as_array().len != expected {
			return error('contains predicate for ${key} expected ${expected} entries, got ${c.as_array().len}')
		}
	}
}

fn check_policy_observation(mut ctx drift_v.DriftContext, case_id string, obs string) ! {
	ctx.check_projection(case_id, obs)!
	if !ctx.in_mutation {
		payload := json2.decode[json2.Any](obs)!
		if '_frame' in payload.as_map() {
			ctx.record_observation_with_writes(case_id, payload, []string{})
		} else {
			ctx.record_observation(case_id, payload)
		}
	}
}

fn observe_policy_text(text string, override_target string) string {
	pol := parse_policy(text) or {
		msg := err.msg().clone()
		unsafe { err.free() }
		return observe_err(msg)
	}
	return observe_ok_policy(pol, override_target)
}

fn observe_policy_file(path string, override_target string) string {
	pol := load_policy(path) or {
		msg := err.msg().clone()
		unsafe { err.free() }
		return observe_err(msg)
	}
	return observe_ok_policy(pol, override_target)
}

fn fixture_config(name string) string {
	return match name {
		'valid-gc-none' {
			'version = 1\n[profile]\ngc_none = true\n[paths]\ninclude = ["vlint/**/*.v"]\n[rules]\nVL001 = "error"\nVL002 = "error"\n'
		}
		'unknown-rule' {
			'version = 1\n[profile]\ngc_none = true\n[paths]\ninclude = ["vlint/**/*.v"]\n[rules]\nVL999 = "error"\n'
		}
		'invalid-severity' {
			'version = 1\n[profile]\ngc_none = true\n[paths]\ninclude = ["vlint/**/*.v"]\n[rules]\nVL001 = "fatal"\n'
		}
		'empty-include' {
			'version = 1\n[profile]\ngc_none = true\n[paths]\ninclude = []\n[rules]\nVL001 = "error"\n'
		}
		'with-override' {
			'version = 1\n[profile]\ngc_none = true\n[paths]\ninclude = ["vlint/**/*.v"]\n[rules]\nVL002 = "error"\n[[override]]\nglob = "vlint/legacy/**"\n[override.rules]\nVL002 = "warn"\n'
		}
		else {
			''
		}
	}
}

fn version_fixture_config(name string, version_value string) string {
	rules := match name {
		'valid-v-version-range', 'invalid-v-version' { 'VL001 = "error"' }
		'version-gated-rule' { 'VL001 = "error"\nVL031 = "error"' }
		'vl035-to-vl039' {
			'VL035 = "warn"\nVL036 = "warn"\nVL037 = "error"\nVL038 = "error"\nVL039 = "warn"'
		}
		'vl040-to-vl046' {
			'VL040 = "error"\nVL041 = "error"\nVL042 = "error"\nVL043 = "error"\nVL044 = "error"\nVL045 = "error"\nVL046 = "error"'
		}
		'vl047-to-vl049' { 'VL047 = "error"\nVL048 = "warn"\nVL049 = "error"' }
		'vl050-to-vl056' {
			'VL050 = "error"\nVL051 = "error"\nVL052 = "error"\nVL053 = "warn"\nVL054 = "error"\nVL055 = "error"\nVL056 = "error"'
		}
		'vl057-to-vl062' {
			'VL057 = "error"\nVL058 = "warn"\nVL059 = "warn"\nVL060 = "error"\nVL061 = "error"\nVL062 = "error"'
		}
		else { return '' }
	}
	return 'version = 1\n[profile]\ngc_none = true\n${version_value}[paths]\ninclude = ["vlint/**/*.v"]\n[rules]\n${rules}\n'
}

fn version_fixture_with_target(name string, version string) string {
	return version_fixture_config(name, 'v_version = "${version}"\n')
}

fn test_policy_version_contract() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	res := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'vlint-config'
		test:     'vlint.config.config_test#test_policy_version_contract'
		cases:    ['valid-v-version-range-loads', 'invalid-v-version-fails-closed',
			'version-range-gates-out-of-range-rule', 'known-rules-accept-vl035-to-vl039',
			'known-rules-accept-vl040-to-vl046']
		level:    'unit'
	}, fn (mut ctx drift_v.DriftContext) ! {
		for case_id in ['valid-v-version-range-loads', 'invalid-v-version-fails-closed',
			'version-range-gates-out-of-range-rule', 'known-rules-accept-vl035-to-vl039',
			'known-rules-accept-vl040-to-vl046']! {
			cfg_name := ctx.when_str(case_id, 'config')!
			version := ctx.when_str(case_id, 'v_version')!
			text := version_fixture_with_target(cfg_name, version)
			check_policy_observation(mut ctx, case_id, observe_policy_text(text, ''))!
		}
	}) or { panic(err) }
	assert res == 'passed'
}

fn test_valid_policy_loads() {
	res := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'vlint-config'
		test:     'vlint.config.config_test#test_valid_policy_loads'
		cases:    ['valid-policy-loads']
		level:    'unit'
	}, fn (mut ctx drift_v.DriftContext) ! {
		cfg_name := ctx.when_str('valid-policy-loads', 'config')!
		obs := observe_policy_text(fixture_config(cfg_name), '')
		check_policy_observation(mut ctx, 'valid-policy-loads', obs)!
		require_nonempty_contains(mut ctx, 'valid-policy-loads', 'enabled_rules')!
	}) or { panic(err) }
	assert res == 'passed'
}

fn test_vl047_to_vl049_policy_contract() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	res := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'vlint-config'
		test:     'vlint.config.config_test#test_vl047_to_vl049_policy_contract'
		cases:    ['vl047-to-vl049-load-on-gc-none-v053', 'vl049-loads-on-gc-default']
		level:    'unit'
	}, fn (mut ctx drift_v.DriftContext) ! {
		for case_id in ['vl047-to-vl049-load-on-gc-none-v053', 'vl049-loads-on-gc-default']! {
			name := ctx.when_str(case_id, 'config')!
			version := ctx.when_str(case_id, 'v_version')!
			gc_none := ctx.when_any(case_id, 'gc_none')!.bool()
			text := if gc_none {
				version_fixture_with_target(name, version)
			} else {
				policy_template(name)!
			}
			check_policy_observation(mut ctx, case_id, observe_policy_text(text, ''))!
			if !gc_none {
				require_nonempty_contains(mut ctx, case_id, 'enabled_rules')!
			}
		}
	}) or { panic(err) }
	assert res == 'passed'
}

fn test_vl050_to_vl056_policy_contract() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	res := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'vlint-config'
		test:     'vlint.config.config_test#test_vl050_to_vl056_policy_contract'
		cases:    ['vl050-to-vl056-load-on-gc-none-v053', 'vl052-to-vl056-load-on-gc-default']
		level:    'unit'
	}, fn (mut ctx drift_v.DriftContext) ! {
		for case_id in ['vl050-to-vl056-load-on-gc-none-v053', 'vl052-to-vl056-load-on-gc-default']! {
			name := ctx.when_str(case_id, 'config')!
			version := ctx.when_str(case_id, 'v_version')!
			gc_none := ctx.when_any(case_id, 'gc_none')!.bool()
			text := if gc_none {
				version_fixture_with_target(name, version)
			} else {
				policy_template(name)!
			}
			check_policy_observation(mut ctx, case_id, observe_policy_text(text, ''))!
			if !gc_none {
				require_contains_count(mut ctx, case_id, 'enabled_rules', 5)!
			}
		}
	}) or { panic(err) }
	assert res == 'passed'
}

fn test_vl057_to_vl062_policy_contract() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	res := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'vlint-config'
		test:     'vlint.config.config_test#test_vl057_to_vl062_policy_contract'
		cases:    ['vl057-to-vl062-load-on-gc-none-v053', 'vl057-to-vl060-excluded-on-v054']
		level:    'unit'
	}, fn (mut ctx drift_v.DriftContext) ! {
		for case_id in ['vl057-to-vl062-load-on-gc-none-v053', 'vl057-to-vl060-excluded-on-v054']! {
			name := ctx.when_str(case_id, 'config')!
			version := ctx.when_str(case_id, 'v_version')!
			text := version_fixture_with_target(name, version)
			check_policy_observation(mut ctx, case_id, observe_policy_text(text, ''))!
		}
	}) or { panic(err) }
	assert res == 'passed'
}

fn test_missing_policy_fails_closed() {
	res := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'vlint-config'
		test:     'vlint.config.config_test#test_missing_policy_fails_closed'
		cases:    ['missing-policy-fails-closed']
		level:    'unit'
	}, fn (mut ctx drift_v.DriftContext) ! {
		_ := ctx.when_str('missing-policy-fails-closed', 'config')!
		missing_path := os.join_path(os.temp_dir(), 'vlint-definitely-missing-policy.toml')
		obs := observe_policy_file(missing_path, '')
		check_policy_observation(mut ctx, 'missing-policy-fails-closed', obs)!
	}) or { panic(err) }
	assert res == 'passed'
}

fn test_unknown_rule_id_fails_closed() {
	res := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'vlint-config'
		test:     'vlint.config.config_test#test_unknown_rule_id_fails_closed'
		cases:    ['unknown-rule-id-fails-closed']
		level:    'unit'
	}, fn (mut ctx drift_v.DriftContext) ! {
		cfg_name := ctx.when_str('unknown-rule-id-fails-closed', 'config')!
		obs := observe_policy_text(fixture_config(cfg_name), '')
		check_policy_observation(mut ctx, 'unknown-rule-id-fails-closed', obs)!
	}) or { panic(err) }
	assert res == 'passed'
}

fn test_policy_registers_new_allocation_rule_ids() {
	pol := parse_policy('version = 1
[profile]
gc_none = true
[paths]
include = ["**/*.v"]
[rules]
VL027 = "error"
VL028 = "error"
VL029 = "warn"
VL030 = "warn"
VL031 = "error"
') or {
		panic(err)
	}
	assert pol.effective_severity('VL027', 'example.v') == .error
	assert pol.effective_severity('VL028', 'example.v') == .error
	assert pol.effective_severity('VL029', 'example.v') == .warn
	assert pol.effective_severity('VL030', 'example.v') == .warn
	assert pol.effective_severity('VL031', 'example.v') == .error
	assert !is_known_rule('VL011')
}

fn test_invalid_severity_fails_closed() {
	res := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'vlint-config'
		test:     'vlint.config.config_test#test_invalid_severity_fails_closed'
		cases:    ['invalid-severity-fails-closed']
		level:    'unit'
	}, fn (mut ctx drift_v.DriftContext) ! {
		cfg_name := ctx.when_str('invalid-severity-fails-closed', 'config')!
		obs := observe_policy_text(fixture_config(cfg_name), '')
		check_policy_observation(mut ctx, 'invalid-severity-fails-closed', obs)!
	}) or { panic(err) }
	assert res == 'passed'
}

fn test_empty_include_paths_fails_closed() {
	res := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'vlint-config'
		test:     'vlint.config.config_test#test_empty_include_paths_fails_closed'
		cases:    ['empty-include-paths-fails-closed']
		level:    'unit'
	}, fn (mut ctx drift_v.DriftContext) ! {
		cfg_name := ctx.when_str('empty-include-paths-fails-closed', 'config')!
		obs := observe_policy_text(fixture_config(cfg_name), '')
		check_policy_observation(mut ctx, 'empty-include-paths-fails-closed', obs)!
	}) or { panic(err) }
	assert res == 'passed'
}

fn test_path_override_resolves_severity() {
	res := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'vlint-config'
		test:     'vlint.config.config_test#test_path_override_resolves_severity'
		cases:    ['path-override-resolves-severity']
		level:    'unit'
	}, fn (mut ctx drift_v.DriftContext) ! {
		cfg_name := ctx.when_str('path-override-resolves-severity', 'config')!
		obs := observe_policy_text(fixture_config(cfg_name), 'vlint/legacy/old.v')
		check_policy_observation(mut ctx, 'path-override-resolves-severity', obs)!
		require_nonempty_contains(mut ctx, 'path-override-resolves-severity', 'severities')!
	}) or { panic(err) }
	assert res == 'passed'
}

fn test_policy_introspection_contract() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	res := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'vlint-config'
		test:     'vlint.config.config_test#test_policy_introspection_contract'
		cases:    ['strict-config-check-reports-unknown-key',
			'explain-path-resolves-override-and-version-gate',
			'init-template-refuses-overwrite-fail-closed']
		level:    'unit'
	}, fn (mut ctx drift_v.DriftContext) ! {
		strict_case := 'strict-config-check-reports-unknown-key'
		assert ctx.when_str(strict_case, 'config')! == 'unknown-profile-key'
		text := fixture_config('valid-gc-none').replace('gc_none = true', 'gc_none = true\ngc_non = true')
		mut strict_obs := '{"exit_code":0,"ok":true,"error_code":""}'
		parse_policy_strict(text) or {
			msg := err.msg()
			unsafe { err.free() }
			assert msg == 'VL-E003: unknown key "gc_non" in [profile]'
			strict_obs = observe_err(msg)
		}
		check_policy_observation(mut ctx, strict_case, strict_obs)!

		explain_case := 'explain-path-resolves-override-and-version-gate'
		assert ctx.when_str(explain_case, 'config')! == 'with-override-and-version'
		version := ctx.when_str(explain_case, 'v_version')!
		base := fixture_config('with-override').replace('gc_none = true', 'gc_none = true\nv_version = "${version}"')
		pol := parse_policy_strict(base.replace('[[override]]', 'VL031 = "error"\n[[override]]'))!.policy
		exp := pol.explain_path('vlint/legacy/old.v')
		assert exp.included
		assert exp.matched_include == 'vlint/**/*.v'
		assert exp.matched_overrides == ['vlint/legacy/**']
		assert exp.version_gated_rules == ['VL031']
		assert exp.effective_rules['VL002'] == .warn
		assert exp.effective_rules['VL031'] == .off
		sevs := [exp.effective_rules['VL002'].str()]
		check_policy_observation(mut ctx, explain_case,
			'{"exit_code":0,"ok":true,"severities":${json_str_arr(sevs)}}')!
		require_nonempty_contains(mut ctx, explain_case, 'severities')!

		init_case := 'init-template-refuses-overwrite-fail-closed'
		assert ctx.when_str(init_case, 'config')! == 'existing-target'
		path := os.join_path(os.getenv('VTMP'), 'vlint-existing-policy-${os.getpid()}.toml')
		os.write_file(path, 'original contents')!
		defer { os.rm(path) or {} }
		mut init_obs := '{"exit_code":0,"ok":true,"error_code":""}'
		write_init_template('minimal', path) or {
			msg := err.msg()
			unsafe { err.free() }
			assert msg.starts_with('VL-E003: refusing to overwrite existing file: ')
			init_obs = observe_err(msg)
		}
		assert os.read_file(path)! == 'original contents'
		check_policy_observation(mut ctx, init_case, init_obs)!
	}) or { panic(err) }
	assert res == 'passed'
}

fn test_rule_catalogue_and_spans() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	metas := all_rule_meta()
	assert metas.len == 61
	assert metas.len == known_rules.len
	for i, meta in metas {
		expected := i + if i < 10 { 1 } else { 2 }
		assert meta.id == known_rules[i]
		assert meta.id.len == 5 && meta.id.starts_with('VL0')
		assert meta.id[3] == `0` + u8(expected / 10)
		assert meta.id[4] == `0` + u8(expected % 10)
		assert meta.impact in ['safety', 'correctness', 'performance', 'portability']
		assert meta.risk in ['critical', 'high', 'medium']
	}
	explanation := format_rule_explanation('VL042') or { panic(err) }
	assert explanation.contains('direct-array-access-oob')
	assert explanation.contains('Impact: safety')
	assert explanation.contains('Risk: critical')
	assert explanation.contains('vlint-rules-memory')
	unknown := if _ := format_rule_explanation('VL999') { '' } else { err.msg() }
	assert unknown == 'VL-E002: unknown rule id "VL999"'
	assert format_rules_markdown().contains('| `VL045` | `isa-header-or-tu-flag-hazard` | `portability` | `critical` | `vlint-rules-ffi` | `code_invariant` | - |')
	assert format_rules_verbose().contains('>=0.5.0')
	assert format_rules_verbose().contains('Impact') && format_rules_verbose().contains('Risk')

	point := Finding{ line: 12, col: 8 }
	assert point.effective_end_line() == 12
	assert point.effective_end_col() == 8
	span := Finding{ line: 12, col: 8, end_line: 13, end_col: 3 }
	assert span.effective_end_line() == 13
	assert span.effective_end_col() == 3
}

fn test_rule_catalogue_origin_metadata() {
	issue := 'https://github.com/vlang/v/issues/33522'
	issue_33658 := 'https://github.com/vlang/v/issues/33658'
	issue_33697 := 'https://github.com/vlang/v/issues/33697'
	issue_33698 := 'https://github.com/vlang/v/issues/33698'
	for id in known_rules {
		meta := rule_meta(id) or { panic(err) }
		assert meta.origin == if id in ['VL020', 'VL048', 'VL057', 'VL059', 'VL060']! {
			RuleOrigin.compiler_bug
		} else {
			.code_invariant
		}
		assert meta.upstream_issue == if id == 'VL048' {
			issue
		} else if id == 'VL057' {
			issue_33697
		} else if id == 'VL059' {
			issue_33658
		} else if id == 'VL060' {
			issue_33698
		} else {
			''
		}
	}

	table := format_rules_verbose()
	defer { unsafe { table.free() } }
	assert table.contains('Origin          Upstream issue\n')
	assert table.contains('all               code_invariant  -\n')
	assert table.contains('all (0.5.3 caps)  compiler_bug    -\n')
	assert table.contains(issue)

	markdown := format_rules_markdown()
	defer { unsafe { markdown.free() } }
	assert markdown.contains('| Contract | Origin | Upstream issue |\n')
	assert markdown.contains('| `vlint-rules-ffi` | `code_invariant` | - |\n')
	assert markdown.contains('| `vlint-rules-memory` | `compiler_bug` | - |\n')
	assert markdown.contains('| `VL048` | `gc-none-posix-stat-promotion` | `correctness` | `medium` | `vlint-rules-memory` | `compiler_bug` | ${issue} |')

	explanation := format_rule_explanation('VL001') or { panic(err) }
	defer { unsafe { explanation.free() } }
	assert explanation.contains('\nOrigin: code_invariant\n')
	assert !explanation.contains('Upstream issue:')
	compiler := format_rule_explanation('VL020') or { panic(err) }
	defer { unsafe { compiler.free() } }
	assert compiler.contains('\nOrigin: compiler_bug\n')
	assert !compiler.contains('Upstream issue:')
	stat := format_rule_explanation('VL048') or { panic(err) }
	defer { unsafe { stat.free() } }
	assert stat.contains('\nOrigin: compiler_bug\n')
	assert stat.contains('\nUpstream issue: ${issue}\n')
}

fn test_rule_catalogue_renders_upstream_issue() {
	meta := RuleMeta{
		id:             'VL999'
		origin:         .vlib_bug
		upstream_issue: 'https://example.com/issues/123'
	}
	mut out := strings.new_builder(256)
	defer { unsafe { out.free() } }
	write_rule_table_row(mut out, meta)
	table := out.str()
	defer { unsafe { table.free() } }
	assert table.ends_with('vlib_bug        https://example.com/issues/123\n')

	write_rule_markdown_row(mut out, meta)
	markdown := out.str()
	defer { unsafe { markdown.free() } }
	assert markdown.ends_with('| `vlib_bug` | https://example.com/issues/123 |\n')

	explanation := format_rule_explain(meta)
	defer { unsafe { explanation.free() } }
	assert explanation.contains('\nOrigin: vlib_bug\nUpstream issue: https://example.com/issues/123\n')
}

fn test_strict_policy_classifies_rules_and_preserves_permissive_loader() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	base := version_fixture_with_target('version-gated-rule', '0.4.12')
	checked := check_policy_strict(base + 'VL002 = "off"\n') or { panic(err) }
	assert checked.enabled_rules == ['VL001']
	assert checked.version_gated_rules == ['VL031']
	assert checked.disabled_rules.len == known_rules.len - 2
	assert 'VL002' in checked.disabled_rules
	assert 'VL003' in checked.disabled_rules
	for invalid in [
		'typo = true\n${base}',
		'${base}[unexpected]\n',
		'${base}[[paths]]\n',
		'${base}[baseline]\nfile = ""\n',
		base.replace('[paths]', '[paths]\nbuild_file = []'),
		'${base}[[override]]\nglob = "**/*.v"\nrules = { VL001 = "warn" }\nglobs = []\n',
	] {
		assert (parse_policy(invalid) or { panic(err) }).rules['VL001'] == .error
		parse_policy_strict(invalid) or {
			msg := err.msg()
			unsafe { err.free() }
			assert msg.starts_with('VL-E003: unknown key ')
			continue
		}
		assert false, 'strict mode accepted: ${invalid}'
	}
	parse_policy_strict(base + '[[override]]\nglob = "**/*.v"\nrules = { VL999 = "off" }\n') or {
		msg := err.msg()
		unsafe { err.free() }
		assert msg.starts_with('VL-E002: unknown rule id "VL999"')
		return
	}
	assert false, 'strict mode accepted an unknown override rule'
}

fn test_path_explanation_accounts_for_selection_and_ordered_overrides() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	p := Policy{
		include:     ['**/*.v']
		exclude:     ['**/vendor/**']
		build_files: ['Makefile']
		rules:       {
			'VL001': Severity.error
		}
		overrides:   [
			PathOverride{
				glob:  'src/**'
				rules: {
					'VL001': Severity.warn
					'VL002': Severity.error
				}
			},
			PathOverride{
				glob:  'src/nested/**'
				rules: {
					'VL001': Severity.off
				}
			},
		]
	}
	exp := p.explain_path('src/nested/file.v')
	assert exp.included
	assert exp.matched_overrides == ['src/**', 'src/nested/**']
	assert exp.enabled_rules == ['VL002']
	assert exp.effective_rules['VL001'] == .off
	assert exp.effective_rules['VL002'] == .error
	assert format_path_explanation(exp).contains('Matched overrides: src/** src/nested/**')
	assert p.explain_path('src/.drift-work/file.v').excluded_by == '.drift-work'
	assert p.explain_path('src/.git/file.v').excluded_by == '.git'
	assert !p.explain_path('src/vendor/file.v').included
	assert p.explain_path('src/vendor/file.v').excluded_by == '**/vendor/**'
	assert p.explain_path('bridges/file.v').included
	assert p.explain_path('Makefile').included
	assert !p.explain_path('README.md').included
}

fn test_named_templates_create_valid_explicit_policies() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	for name in known_init_templates() {
		text := policy_template(name) or { panic(err) }
		checked := parse_policy_strict(text) or { panic(err) }
		assert checked.policy.v_version == '0.5.3'
		assert checked.policy.rules['VL048'] == if name == 'gc-none-v053' {
			Severity.warn
		} else {
			.off
		}
		if name == 'minimal' {
			assert !checked.policy.gc_none
			assert checked.enabled_rules.len < 10
		} else {
			assert checked.policy.rules.len == known_rules.len
			assert checked.policy.gc_none == (name == 'gc-none-v053')
			assert (checked.policy.rules['VL002'] == .off) == (name == 'gc-default-v053')
			assert checked.policy.rules['VL049'] == .error
			assert checked.policy.rules['VL047'] == if name == 'gc-none-v053' {
				Severity.error
			} else {
				.off
			}
		}
	}
	unknown_template_msg := if _ := policy_template('unknown') { '' } else { err.msg() }
	assert unknown_template_msg.starts_with('VL-E003: unknown template "unknown"')
	path := os.join_path(os.getenv('VTMP'), 'vlint-new-policy-${os.getpid()}.toml')
	write_init_template('minimal', path) or { panic(err) }
	defer { os.rm(path) or {} }
	p := load_policy_strict(path) or { panic(err) }
	assert p.policy.rules['VL042'] == .error
	$if !windows {
		link_path := '${path}.link'
		absent_path := '${path}.absent'
		os.symlink(absent_path, link_path) or { panic(err) }
		defer { os.rm(link_path) or {} }
		write_init_template('minimal', link_path) or {
			msg := err.msg()
			unsafe { err.free() }
			assert msg.starts_with('VL-E003: refusing to overwrite existing file: ')
			assert !os.exists(absent_path)
			return
		}
		assert false, 'init replaced a dangling symlink'
	}
}
