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
	// Pathological multi-wildcard patterns must terminate in polynomial time.
	assert !match_glob('*a*a*a*a*a*a*a*a*a*a*a*a*b', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa')
	assert !match_glob('**/a/**/a/**/a/**/a/**/a/**/b.v', 'a/a/a/a/a/a/a/a/a/a/a/a/c.v')
	assert match_glob('**/a/**/b/**/c.v', 'x/a/y/b/z/c.v')
}

fn test_string_slice_ownership_policy() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	base := 'version = 2
[profile]
gc_none = true
[paths]
include = ["**/*.v"]
[rules]
mem-push-free-uaf = "error"
mem-borrowed-slice-uaf = "warn"
mem-elem-deep-free-uaf = "off"
'
	defaults := parse_policy(base) or { panic(err) }
	assert defaults.owned_string_slice_ctors.len == 0
	assert defaults.nonowning_containers.len == 0
	text := base.replace('gc_none = true', 'gc_none = true\nowned_string_slice_ctors = ["demo.read", "produce"]\nnonowning_containers = ["Cache", "slotmap.SlotMap", "new_slot_map"]')
	pol := parse_policy(text) or { panic(err) }
	assert pol.owned_string_slice_ctors == ['demo.read', 'produce']
	assert pol.nonowning_containers == ['Cache', 'slotmap.SlotMap', 'new_slot_map']
	assert pol.is_nonowning_container('Cache')
	assert !pol.is_nonowning_container('Other')
	prod_text := base.replace('gc_none = true', 'gc_none = true\nprod = true\nbanned_io_globs = ["kernel/**", "distill/*.v"]')
	prod_pol := parse_policy(prod_text) or { panic(err) }
	assert prod_pol.prod
	assert prod_pol.is_banned_io_path('kernel/a/b.v')
	assert prod_pol.is_banned_io_path('distill/io.v')
	assert !prod_pol.is_banned_io_path('tools/io.v')
	bad_text := base.replace('gc_none = true', 'gc_none = true\nnonowning_containers = "Cache"')
	if _ := parse_policy(bad_text) {
		assert false, 'nonowning_containers must reject non-array value'
	}
	assert pol.effective_severity('mem-push-free-uaf', 'a.v') == .error
	assert pol.effective_severity('mem-borrowed-slice-uaf', 'a.v') == .warn
	assert pol.effective_severity('mem-elem-deep-free-uaf', 'a.v') == .off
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
		assert pol.effective_severity('ffi-int-ptr-abi', 'vlint/a.v') == .error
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
	pol := parse_policy('${legacy}[[override]]\nglob = "vlint/**"\nrules = { ffi-int-ptr-abi = "warn" }\n') or {
		panic(err)
	}
	assert pol.effective_severity('ffi-int-ptr-abi', 'vlint/a.v') == .off
	assert pol.effective_severity('ffi-c-flag-hazard', 'vlint/a.v') == .error
}

fn test_rule_catalogue_version_ranges() {
	v050 := VVersion{0, 5, 0}
	v053 := VVersion{0, 5, 3}
	assert rule_version_range('ffi-int-ptr-abi') == VersionRange{ has_min: true, min: v050 }
	assert rule_version_range('mem-arena-protocol-hazard') == VersionRange{ has_min: true, min: v053 }
	assert rule_version_range('ffi-c-flag-hazard') == VersionRange{}
	assert rule_version_range('mem-loop-defer-hazard') == VersionRange{}
	close_rule := rule_meta('mem-interface-close-leak') or { panic(err) }
	assert rule_version_range(close_rule.id) == VersionRange{
		has_min: true
		min:     v053
		has_max: true
		max:     v053
	}
	assert close_rule.exact_version_pin && close_rule.gc_none_only
	assert close_rule.template_severity == .warn
	assert close_rule.prepare.vlib_shadowing
	assert close_rule.contract == ''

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
		sevs << pol.effective_severity('mem-loop-alloc', override_target).str()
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

const policy_header = 'version = 2\n[profile]\ngc_none = true\n[paths]\ninclude = ["vlint/**/*.v"]\n'

fn fixture_config(name string) string {
	return match name {
		'valid-gc-none' {
			policy_header + '[rules]\nffi-c-flag-hazard = "error"\nmem-loop-alloc = "error"\n'
		}
		'unknown-rule' {
			policy_header + '[rules]\nVL001 = "error"\n'
		}
		'invalid-severity' {
			policy_header + '[rules]\nffi-c-flag-hazard = "fatal"\n'
		}
		'empty-include' {
			'version = 2\n[profile]\ngc_none = true\n[paths]\ninclude = []\n[rules]\nffi-c-flag-hazard = "error"\n'
		}
		'with-override' {
			policy_header + '[rules]\nmem-loop-alloc = "error"\n[[override]]\nglob = "vlint/legacy/**"\n[override.rules.memory]\nmem-loop-alloc = "warn"\n'
		}
		'version-1' {
			fixture_config('unknown-rule').replace('version = 2', 'version = 1')
		}
		'category-tables' {
			policy_header + '[rules.build]\nbuild-comptime-guard-mismatch = "error"\n[rules.ffi]\nffi-c-flag-hazard = "warn"\n[rules.memory]\nmem-loop-alloc = "error"\n'
		}
		'category-mismatch' {
			policy_header + '[rules.memory]\nffi-c-flag-hazard = "error"\n'
		}
		'duplicate-rule' {
			policy_header + '[rules]\nffi-c-flag-hazard = "off"\n[rules.ffi]\nffi-c-flag-hazard = "error"\n'
		}
		else {
			''
		}
	}
}

fn version_fixture_config(name string, version_value string) string {
	rules := match name {
		'valid-v-version-range', 'invalid-v-version' { 'ffi-c-flag-hazard = "error"' }
		'version-gated-rule' { 'ffi-c-flag-hazard = "error"\nffi-int-ptr-abi = "error"' }
		'exact-version-pin' {
			'mem-generic-fixed-array-leak = "error"\nmem-iterator-receiver-leak = "warn"\nmem-narrow-result-leak = "warn"\nmem-or-discard-codegen-bug = "error"\nmem-vcalloc-unchecked = "error"\nmem-unsigned-add-overflow = "error"'
		}
		else { return '' }
	}
	return 'version = 2\n[profile]\ngc_none = true\n${version_value}[paths]\ninclude = ["vlint/**/*.v"]\n[rules]\n${rules}\n'
}

fn version_fixture_with_target(name string, version string) string {
	return version_fixture_config(name, 'v_version = "${version}"\n')
}

fn target_fixture(text string, version string) string {
	return text.replace('gc_none = true', 'gc_none = true\nv_version = "${version}"')
}

fn test_policy_prod_and_banned_io_contract() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	res := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'vlint-config'
		test:     'vlint.config.config_test#test_policy_prod_and_banned_io_contract'
		cases:    ['profile-prod-and-banned-io-globs-load',
			'invalid-profile-prod-or-banned-io-globs-fails-closed']
		level:    'unit'
	}, fn (mut ctx drift_v.DriftContext) ! {
		valid := 'profile-prod-and-banned-io-globs-load'
		assert ctx.when_str(valid, 'operation')! == 'load-config'
		assert ctx.when_str(valid, 'config')! == 'prod-and-banned-io'
		gc_none := ctx.when_any(valid, 'gc_none')!.bool()
		base := fixture_config('valid-gc-none')
		text := base.replace('gc_none = true', 'gc_none = ${gc_none}\nprod = true\nbanned_io_globs = ["kernel/**", "distill/*.v"]')
		pol := parse_policy(text)!
		assert pol.gc_none == gc_none
		assert pol.prod
		assert pol.is_banned_io_path('kernel/a/b.v')
		assert pol.is_banned_io_path('distill/io.v')
		assert !pol.is_banned_io_path('tools/io.v')
		check_policy_observation(mut ctx, valid, observe_ok_policy(pol, ''))!

		invalid := 'invalid-profile-prod-or-banned-io-globs-fails-closed'
		assert ctx.when_str(invalid, 'operation')! == 'load-config'
		assert ctx.when_str(invalid, 'config')! == 'invalid-prod-or-banned-io'
		bad_prod := text.replace('prod = true', 'prod = "true"')
		bad_globs := text.replace('["kernel/**", "distill/*.v"]', '"kernel/**"')
		ctx.check_projection(invalid, observe_policy_text(bad_globs, ''))!
		check_policy_observation(mut ctx, invalid, observe_policy_text(bad_prod, ''))!
	}) or { panic(err) }
	assert res == 'passed'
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
			'version-range-gates-out-of-range-rule', 'exact-version-pin-excludes-newer-v']
		level:    'unit'
	}, fn (mut ctx drift_v.DriftContext) ! {
		for case_id in ['valid-v-version-range-loads', 'invalid-v-version-fails-closed',
			'version-range-gates-out-of-range-rule', 'exact-version-pin-excludes-newer-v']! {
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

fn test_policy_v2_schema_contract() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	res := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'vlint-config'
		test:     'vlint.config.config_test#test_policy_v2_schema_contract'
		cases:    ['version-1-policy-fails-closed', 'category-rule-tables-load',
			'category-mismatch-in-rules-table-fails-closed', 'duplicate-rule-across-tables-fails-closed']
		level:    'unit'
	}, fn (mut ctx drift_v.DriftContext) ! {
		for case_id in ['version-1-policy-fails-closed', 'category-rule-tables-load',
			'category-mismatch-in-rules-table-fails-closed', 'duplicate-rule-across-tables-fails-closed']! {
			name := ctx.when_str(case_id, 'config')!
			base := fixture_config(name)
			text := if case_id == 'category-rule-tables-load' {
				version := ctx.when_str(case_id, 'v_version')!
				assert ctx.when_any(case_id, 'gc_none')!.bool()
				target_fixture(base, version)
			} else {
				base
			}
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
		pol := parse_policy_strict(base.replace('[[override]]', 'ffi-int-ptr-abi = "error"\n[[override]]'))!.policy
		exp := pol.explain_path('vlint/legacy/old.v')
		assert exp.included
		assert exp.matched_include == 'vlint/**/*.v'
		assert exp.matched_overrides == ['vlint/legacy/**']
		assert exp.version_gated_rules == ['ffi-int-ptr-abi']
		assert exp.effective_rules['mem-loop-alloc'] == .warn
		assert exp.effective_rules['ffi-int-ptr-abi'] == .off
		sevs := [exp.effective_rules['mem-loop-alloc'].str()]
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
	validate_catalogue() or { panic(err) }
	assert rule_count() == 100
	metas := all_rule_meta()
	ids := known_rule_ids()
	assert metas.len == rule_count()
	assert ids.len == rule_count()
	markdown := format_rules_markdown()
	verbose := format_rules_verbose()
	assert markdown.starts_with('| Rule | Category | Family | Impact | Risk | Contract | Origin | Upstream issue |\n')
	md_rows := markdown.split_into_lines()
	table_rows := verbose.split_into_lines()
	assert md_rows.len == rule_count() + 2
	assert table_rows.len == rule_count() + 1
	for i, meta in metas {
		assert meta.id == ids[i]
		if i > 0 {
			assert ids[i - 1] < meta.id
		}
		assert is_known_rule(meta.id)
		assert rule_category(meta.id) == meta.category
		assert (rule_meta(meta.id) or { panic(err) }) == meta
		assert meta.impact in ['safety', 'correctness', 'performance', 'portability']
		assert meta.risk in ['critical', 'high', 'medium']
		assert md_rows[i + 2].starts_with(rule_markdown_prefix(meta))
		assert table_rows[i + 1].starts_with(meta.id + ' ')
	}
	explanation := format_rule_explanation('mem-direct-array-oob') or { panic(err) }
	assert explanation.starts_with('Rule: mem-direct-array-oob\nCategory: memory\nFamily: memory_hardware\n')
	assert explanation.contains('Impact: safety')
	assert explanation.contains('Risk: critical')
	assert explanation.contains('Contract: vlint-rules-memory-hardware')
	unknown := if _ := format_rule_explanation('VL999') { '' } else { err.msg() }
	assert unknown == 'VL-E002: unknown rule id "VL999"'
	assert verbose.contains('>=0.5.0')
	assert verbose.contains('Impact') && verbose.contains('Risk')

	point := Finding{ line: 12, col: 8 }
	assert point.effective_end_line() == 12
	assert point.effective_end_col() == 8
	span := Finding{ line: 12, col: 8, end_line: 13, end_col: 3 }
	assert span.effective_end_line() == 13
	assert span.effective_end_col() == 3
}

fn rule_markdown_prefix(meta RuleMeta) string {
	return '| `${meta.id}` | `${meta.category}` | `${meta.family}` |'
}

fn test_rule_catalogue_origin_metadata() {
	ids := known_rule_ids()
	defer { unsafe { (&array(&ids)).free() } }
	issue := 'https://github.com/vlang/v/issues/33522'
	issue_33658 := 'https://github.com/vlang/v/issues/33658'
	issue_33697 := 'https://github.com/vlang/v/issues/33697'
	issue_33698 := 'https://github.com/vlang/v/issues/33698'
	issue_33854 := 'https://github.com/vlang/v/issues/33854'
	issue_33855 := 'https://github.com/vlang/v/issues/33855'
	issue_33856 := 'https://github.com/vlang/v/issues/33856'
	issue_33857 := 'https://github.com/vlang/v/issues/33857'
	issue_33871 := 'https://github.com/vlang/v/issues/33871'
	issue_33872 := 'https://github.com/vlang/v/issues/33872'
	issue_34194 := 'https://github.com/vlang/v/issues/34194'
	issue_35004 := 'https://github.com/vlang/v/issues/35004'
	issue_35421 := 'https://github.com/vlang/v/issues/35421'
	issue_35499 := 'https://github.com/vlang/v/issues/35499'
	issue_35687 := 'https://github.com/vlang/v/issues/35687'
	issue_38712 := 'https://github.com/vlang/v/issues/38712'
	for id in ids {
		meta := rule_meta(id) or { panic(err) }
		assert meta.origin == if id in ['mem-fixed-array-slice-leak', 'mem-loop-defer-hazard',
			'mem-posix-stat-leak', 'mem-generic-fixed-array-leak', 'mem-hidden-memdup-leak',
			'mem-narrow-result-leak', 'mem-or-discard-codegen-bug', 'mem-spawn-stack-addr-leak',
			'mem-struct-ptr-eq-hazard', 'mem-interface-box-leak', 'mem-interface-close-leak',
			'ffi-win-macro-conflict', 'ffi-win-proto-conflict', 'build-prod-lto-perf',
			'build-sum-alias-hazard', 'mem-map-delete-exit-leak']! {
			RuleOrigin.compiler_bug
		} else if id in ['mem-concurrent-slice-hazard', 'mem-io-break-hazard', 'mem-vlib-log-leak',
			'mem-vlib-os-list-leak']! {
			RuleOrigin.vlib_bug
		} else {
			.code_invariant
		}
		assert meta.upstream_issue == if id == 'mem-posix-stat-leak' {
			issue
		} else if id == 'mem-generic-fixed-array-leak' {
			issue_33697
		} else if id == 'mem-narrow-result-leak' {
			issue_33658
		} else if id == 'mem-or-discard-codegen-bug' {
			issue_33698
		} else if id == 'mem-struct-ptr-eq-hazard' {
			issue_33854
		} else if id == 'mem-interface-box-leak' {
			issue_33855
		} else if id == 'ffi-win-macro-conflict' {
			issue_33856
		} else if id == 'mem-io-break-hazard' {
			issue_33857
		} else if id == 'mem-vlib-log-leak' {
			issue_33871
		} else if id == 'ffi-win-proto-conflict' {
			issue_33872
		} else if id == 'build-prod-lto-perf' {
			issue_34194
		} else if id == 'mem-spawn-stack-addr-leak' {
			issue_35004
		} else if id == 'mem-fixed-array-slice-leak' {
			issue_35421
		} else if id == 'mem-hidden-memdup-leak' {
			issue_35499
		} else if id == 'mem-map-delete-exit-leak' {
			issue_35687
		} else if id == 'mem-vlib-os-list-leak' {
			issue_38712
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
	assert table.contains(issue_33697)
	assert table.contains(issue_33698)
	assert table.contains(issue_35421)
	assert table.contains(issue_35687)

	markdown := format_rules_markdown()
	defer { unsafe { markdown.free() } }
	assert markdown.contains('| Contract | Origin | Upstream issue |\n')
	assert markdown.contains('| `vlint-rules-ffi` | `code_invariant` | - |\n')
	assert markdown.contains('| `vlint-rules-memory-alloc` | `compiler_bug` | - |\n')
	expected_row := '| `mem-posix-stat-leak` | `memory` | `memory_core` | `correctness` | `medium` | `vlint-rules-memory-core` | `compiler_bug` | ${issue} |'
	defer { unsafe { expected_row.free() } }
	assert markdown.contains(expected_row)

	explanation := format_rule_explanation('ffi-c-flag-hazard') or { panic(err) }
	defer { unsafe { explanation.free() } }
	assert explanation.contains('\nOrigin: code_invariant\n')
	assert !explanation.contains('Upstream issue:')
	compiler := format_rule_explanation('mem-loop-defer-hazard') or { panic(err) }
	defer { unsafe { compiler.free() } }
	assert compiler.contains('\nOrigin: compiler_bug\n')
	assert !compiler.contains('Upstream issue:')
	stat := format_rule_explanation('mem-posix-stat-leak') or { panic(err) }
	defer { unsafe { stat.free() } }
	assert stat.contains('\nOrigin: compiler_bug\n')
	expected_issue := '\nUpstream issue: ${issue}\n'
	defer { unsafe { expected_issue.free() } }
	assert stat.contains(expected_issue)
}

fn test_rule_catalogue_renders_upstream_issue() {
	meta := RuleMeta{
		id:             'ffi-example-abi'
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
	checked := check_policy_strict(base + 'mem-loop-alloc = "off"\n') or { panic(err) }
	assert checked.enabled_rules == ['ffi-c-flag-hazard']
	assert checked.version_gated_rules == ['ffi-int-ptr-abi']
	assert checked.disabled_rules.len == rule_count() - 2
	assert 'mem-loop-alloc' in checked.disabled_rules
	assert 'mem-append-uncapped-alloc' in checked.disabled_rules
	for invalid in [
		'typo = true\n${base}',
		'${base}[unexpected]\n',
		'${base}[[paths]]\n',
		'${base}[baseline]\nfile = ""\n',
		base.replace('[paths]', '[paths]\nbuild_file = []'),
		'${base}[[override]]\nglob = "**/*.v"\nrules = { ffi-c-flag-hazard = "warn" }\nglobs = []\n',
	] {
		assert (parse_policy(invalid) or { panic(err) }).rules['ffi-c-flag-hazard'] == .error
		parse_policy_strict(invalid) or {
			msg := err.msg()
			unsafe { err.free() }
			assert msg.starts_with('VL-E003: unknown key ')
			continue
		}
		assert false, 'strict mode accepted: ${invalid}'
	}
	parse_policy_strict(base + '[[override]]\nglob = "**/*.v"\nrules = { VL001 = "off" }\n') or {
		msg := err.msg()
		unsafe { err.free() }
		assert msg == 'VL-E002: unknown rule id "VL001"'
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
		gc_none:     true
		include:     ['**/*.v']
		exclude:     ['**/vendor/**']
		build_files: ['Makefile']
		rules:       {
			'ffi-c-flag-hazard': Severity.error
		}
		overrides:   [
			PathOverride{
				glob:  'src/**'
				rules: {
					'ffi-c-flag-hazard': Severity.warn
					'mem-loop-alloc':    Severity.error
				}
			},
			PathOverride{
				glob:  'src/nested/**'
				rules: {
					'ffi-c-flag-hazard': Severity.off
				}
			},
		]
	}
	exp := p.explain_path('src/nested/file.v')
	assert exp.included
	assert exp.matched_overrides == ['src/**', 'src/nested/**']
	assert exp.enabled_rules == ['mem-loop-alloc']
	assert exp.effective_rules['ffi-c-flag-hazard'] == .off
	assert exp.effective_rules['mem-loop-alloc'] == .error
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
		assert checked.policy.version == 2
		assert checked.policy.is_vlib_c_symbol('open')
		assert checked.policy.is_vlib_c_symbol('lstat')
		assert checked.policy.is_vlib_c_symbol('dup2')
		if name != 'minimal' {
			assert checked.policy.rules['mem-probe-loop-hazard'] == .off
			assert checked.policy.rules['mem-interp-sink-leak'] == .off
			assert checked.policy.rules['mem-const-cap-grow-leak'] == .off
		}
		assert !checked.policy.is_vlib_c_symbol('fsync')
		assert !checked.policy.is_vlib_c_symbol('flock')
		assert !checked.policy.is_vlib_c_symbol('fstat')
		assert !checked.policy.is_vlib_c_symbol('unlink')
		assert !checked.policy.is_vlib_c_symbol('dup')
		assert checked.policy.rules['mem-posix-stat-leak'] == if name == 'gc-none-v053' {
			Severity.warn
		} else {
			.off
		}
		if name == 'minimal' {
			assert !checked.policy.gc_none
			assert checked.enabled_rules.len == 6
			assert !text.contains('[rules.build]')
		} else {
			assert text.contains('[rules.build]')
			assert checked.policy.rules.len == rule_count()
			assert checked.policy.gc_none == (name == 'gc-none-v053')
			assert (checked.policy.rules['mem-loop-alloc'] == .off) == (name == 'gc-default-v053')
			assert checked.policy.rules['ffi-aligned-alloc-hazard'] == .error
			assert checked.policy.rules['mem-to-wide-buf-leak'] == if name == 'gc-none-v053' {
				Severity.error
			} else {
				.off
			}
		}
		assert text.contains('[rules.ffi]')
		assert text.contains('[rules.memory]')
	}
	unknown_template_msg := if _ := policy_template('unknown') { '' } else { err.msg() }
	assert unknown_template_msg.starts_with('VL-E003: unknown template "unknown"')
	path := os.join_path(os.getenv('VTMP'), 'vlint-new-policy-${os.getpid()}.toml')
	write_init_template('minimal', path) or { panic(err) }
	defer { os.rm(path) or {} }
	p := load_policy_strict(path) or { panic(err) }
	assert p.policy.rules['mem-direct-array-oob'] == .error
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

fn test_invalid_rule_id_grammar() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	for id in ['ffi-ab-uaf', 'mem-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-alloc']! {
		category := if id.starts_with('ffi-') { 'ffi' } else { 'memory' }
		validate_rule_id(RuleMeta{ id: id, category: category }) or { panic(err) }
	}
	invalid := [
		'VL001',
		'vl12345678',
		'mem-Loop-alloc',
		'mem-loop_scan-alloc',
		'mem-lóop-alloc',
		'mem--loop-alloc',
		'-mem-loop-alloc',
		'mem-loop-alloc-',
		'0mem-loop-alloc',
		'ffi-loop-alloc',
		'mem-mem-alloc',
		'mem-loop-free',
		'mem-allocation',
		'mem-a-b-c-d-alloc',
		'mem-a-uaf',
		'mem-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-alloc',
	]
	for id in invalid {
		validate_rule_id(RuleMeta{ id: id, category: 'memory' }) or { continue }
		assert false, 'accepted invalid ID ${id}'
	}
	validate_rule_id(RuleMeta{ id: 'mem-loop-alloc', category: 'mem' }) or { return }
	assert false, 'accepted invalid category'
}

fn test_monolith_main_profile_thresholds_validation() {
	base := 'version = 2\n[profile]\ngc_none = false\nmonolith_main_max_files = 12\nmonolith_main_max_imports = 8\n[paths]\ninclude = ["**/*.v"]\n[rules.build]\nbuild-monolith-main-perf = "warn"\nbuild-test-global-hazard = "warn"\n'
	res := parse_policy_strict(base) or { panic(err) }
	assert res.policy.monolith_main_max_files == 12
	assert res.policy.monolith_main_max_imports == 8
	assert res.policy.any_rule_needs_main_modules()

	zero_text := base.replace('monolith_main_max_files = 12', 'monolith_main_max_files = 0').replace('monolith_main_max_imports = 8',
		'monolith_main_max_imports = 0')
	zero_res := parse_policy_strict(zero_text) or { panic(err) }
	assert zero_res.policy.monolith_main_max_files == 0
	assert zero_res.policy.monolith_main_max_imports == 0
	assert !zero_res.policy.any_rule_needs_main_modules()

	for bad in [
		base.replace('monolith_main_max_files = 12', 'monolith_main_max_files = -1'),
		base.replace('monolith_main_max_files = 12', 'monolith_main_max_files = "12"'),
		base.replace('monolith_main_max_files = 12',
			'monolith_main_max_files = 99999999999999999999999'),
		base.replace('monolith_main_max_imports = 8', 'monolith_main_max_imports = -2'),
		base.replace('monolith_main_max_imports = 8', 'monolith_main_max_imports = true'),
		base.replace('monolith_main_max_imports = 8',
			'monolith_main_max_imports = 99999999999999999999999'),
	] {
		parse_policy_strict(bad) or {
			msg := err.msg()
			unsafe { err.free() }
			assert msg.starts_with('VL-E003: [profile].monolith_main_max_'), msg
			continue
		}
		assert false, 'accepted invalid monolith_main threshold: ${bad}'
	}
}

fn test_unknown_rule_lookup() {
	assert !is_known_rule('VL001')
	assert rule_category('VL001') == ''
	assert rule_version_range('VL001') == VersionRange{}
	rule_meta('VL001') or {
		assert err.msg() == 'VL-E002: unknown rule id'
		unsafe { err.free() }
		return
	}
	assert false, 'accepted a legacy rule ID'
}

fn expect_policy_error(text string, expected string) {
	parse_policy(text) or {
		assert err.msg() == expected
		unsafe { err.free() }
		parse_policy_strict(text) or {
			assert err.msg() == expected
			unsafe { err.free() }
			return
		}
		assert false, 'strict mode accepted invalid policy'
		return
	}
	assert false, 'permissive mode accepted invalid policy'
}

fn expect_unsupported_version(version string) {
	text := fixture_config('valid-gc-none').replace('version = 2', 'version = ${version}')
	expect_policy_error(text,
		'VL-E003: unsupported policy version ${version} (expected 2; migrate VLNNN rule IDs to canonical semantic IDs)')
}

fn test_policy_v2_rejects_legacy_version_and_id() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	expect_policy_error(fixture_config('version-1'),
		'VL-E003: unsupported policy version 1 (expected 2; migrate VLNNN rule IDs to canonical semantic IDs)')
	for version in ['0', '3', '-1', '4294967298', '18446744073709551618']! {
		expect_unsupported_version(version)
	}
	expect_policy_error(fixture_config('unknown-rule'), 'VL-E002: unknown rule id "VL001"')
	expect_policy_error(policy_header + '[rules.ffi]\nVL001 = "warn"\n',
		'VL-E002: unknown rule id "VL001"')
	expect_policy_error(policy_header + '[rules.ffi]\nVL001 = false\n',
		'VL-E002: unknown rule id "VL001"')
}

fn test_policy_v2_category_and_dotted_tables() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	dotted := 'rules.build.build-comptime-guard-mismatch = "error"
	rules.ffi-c-flag-hazard = "warn"
	rules.memory.mem-loop-alloc = "error"
	${policy_header}'
	for text in [fixture_config('category-tables'), dotted]! {
		check := parse_policy_strict(text) or { panic(err) }
		assert check.enabled_rules == ['build-comptime-guard-mismatch', 'ffi-c-flag-hazard',
			'mem-loop-alloc']
		assert check.policy.rules['ffi-c-flag-hazard'] == .warn
	}
	empty := parse_policy_strict(policy_header + '[rules.build]\n') or { panic(err) }
	assert empty.enabled_rules.len == 0
	expect_policy_error(policy_header, 'VL-E003: missing required [rules] table')
	expect_policy_error(fixture_config('category-mismatch'),
		'VL-E002: rule "ffi-c-flag-hazard" belongs to category "ffi", not "memory"')
	expect_policy_error(fixture_config('duplicate-rule'),
		'VL-E002: duplicate rule id "ffi-c-flag-hazard" in policy')
	expect_policy_error('rules.ffi.ffi-c-flag-hazard = "warn"\n' + fixture_config('valid-gc-none'),
		'VL-E002: duplicate rule id "ffi-c-flag-hazard" in policy')
	for text in [
		policy_header + '[rules.unknown]\n',
		policy_header + '[rules.ffi.extra]\n',
		policy_header + '["rules.ffi"]\n',
		'rules.unknown.ffi-c-flag-hazard = "warn"\n${policy_header}[rules]\n',
		'rules.ffi.extra.ffi-c-flag-hazard = "warn"\n${policy_header}[rules]\n',
		policy_header + '[rules]\n[[override]]\nglob = "**/*.v"\n[override.rules.unknown]\n',
	] {
		parse_policy_strict(text) or {
			msg := err.msg()
			unsafe { err.free() }
			assert msg.starts_with('VL-E003: unknown key ')
			continue
		}
		assert false, 'strict policy accepted an invalid table or dotted key: ${text}'
	}
}

fn test_policy_v2_override_rule_forms_and_validation() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	base := fixture_config('category-tables')
	ov := '[[override]]\nglob = "vlint/legacy/**"\n'
	for rules in [
		'rules = { mem-loop-alloc = "warn" }\n',
		'[override.rules]\nmem-loop-alloc = "warn"\n',
		'[override.rules.memory]\nmem-loop-alloc = "warn"\n',
		'rules.mem-loop-alloc = "warn"\n',
		'rules.memory.mem-loop-alloc = "warn"\n',
	]! {
		p := (parse_policy_strict(base + ov + rules) or { panic(err) }).policy
		assert p.effective_severity('mem-loop-alloc', 'vlint/legacy/a.v') == .warn
		assert p.effective_severity('mem-loop-alloc', 'vlint/app.v') == .error
	}
	all_categories := '${base}${ov}[override.rules.build]\nbuild-comptime-guard-mismatch = "off"\n[override.rules.ffi]\nffi-c-flag-hazard = "error"\n[override.rules.memory]\nmem-loop-alloc = "warn"\n${ov}[override.rules]\nmem-loop-alloc = "off"\n'
	p := (parse_policy_strict(all_categories) or { panic(err) }).policy
	assert p.overrides.len == 2
	assert p.effective_severity('build-comptime-guard-mismatch', 'vlint/legacy/a.v') == .off
	assert p.effective_severity('ffi-c-flag-hazard', 'vlint/legacy/a.v') == .error
	assert p.effective_severity('mem-loop-alloc', 'vlint/legacy/a.v') == .off
	expect_policy_error(base + '[override.rules.ffi]\n',
		'VL-E003: [override.rules.ffi] requires preceding [[override]]')
	expect_policy_error(base + ov + '[override.rules.build]\nffi-c-flag-hazard = "error"\n',
		'VL-E002: rule "ffi-c-flag-hazard" belongs to category "ffi", not "build"')
	expect_policy_error(base + ov + '[override.rules.memory]\nVL001 = "error"\n',
		'VL-E002: unknown rule id "VL001"')
	for rules in [
		'rules = { mem-loop-alloc = "warn", mem-loop-alloc = "off" }\n',
		'rules = { mem-loop-alloc = "warn" }\n[override.rules.memory]\nmem-loop-alloc = "off"\n',
		'[override.rules]\nmem-loop-alloc = "warn"\n[override.rules.memory]\nmem-loop-alloc = "off"\n',
	]! {
		expect_policy_error(base + ov + rules, 'VL-E002: duplicate rule id "mem-loop-alloc" in policy')
	}
}

fn test_policy_metadata_preparation_queries() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	text := '${policy_header}[rules.build]
	build-comptime-guard-mismatch = "warn"
	[[override]]
	glob = "src/**"
	[override.rules.ffi]
	ffi-float-cast-unchecked = "warn"
	[override.rules.build]
	build-submodule-vlib-conflict = "error"
	[override.rules.memory]
	mem-loop-invariant-alloc = "warn"
	[[override]]
	glob = "src/skip/**"
	[override.rules]
	build-comptime-guard-mismatch = "off"
	mem-loop-invariant-alloc = "off"
	'
	p := (parse_policy_strict(text) or { panic(err) }).policy
	assert p.any_rule_needs_float_guards()
	assert p.any_rule_needs_vlib_shadowing()
	assert p.any_rule_needs_comptime()
	assert p.any_rule_needs_storage()
	assert p.any_rule_needs_comptime_for('other/a.v')
	assert p.any_rule_needs_comptime_for('src/a.v')
	assert !p.any_rule_needs_comptime_for('src/skip/a.v')
	assert !p.any_rule_needs_storage_for('other/a.v')
	assert p.any_rule_needs_storage_for('src/a.v')
	assert !p.any_rule_needs_storage_for('src/skip/a.v')
	assert !p.any_rule_requires_lowering('other/a.v')
	assert p.any_rule_requires_lowering('src/a.v')
	assert !p.any_rule_requires_lowering('src/skip/a.v')
	empty := Policy{}
	assert !empty.any_rule_requires_lowering('src/a.v')
	assert !empty.any_rule_needs_float_guards()
	assert !empty.any_rule_needs_comptime()
	assert !empty.any_rule_needs_storage()
	assert !empty.any_rule_needs_vlib_shadowing()
	assert !empty.any_rule_needs_struct_layouts()
	layouts_p := parse_policy('version = 2
[profile]
gc_none = true
v_version = "0.5.3"
[paths]
include = ["**/*.v"]
[rules.memory]
mem-generic-fixed-array-leak = "error"
[[override]]
glob = "src/skip/**"
[override.rules.memory]
mem-generic-fixed-array-leak = "off"
') or { panic(err) }
	assert layouts_p.any_rule_needs_struct_layouts()
	assert layouts_p.any_rule_needs_struct_layouts_for('src/a.v')
	assert !layouts_p.any_rule_needs_struct_layouts_for('src/skip/a.v')
	layouts_v054 := parse_policy('version = 2
[profile]
gc_none = true
v_version = "0.5.4"
[paths]
include = ["**/*.v"]
[rules.memory]
mem-generic-fixed-array-leak = "error"
') or { panic(err) }
	assert !layouts_v054.any_rule_needs_struct_layouts()
}

fn test_hot_catalogue_queries_allocate_nothing() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	p := parse_policy('version = 2
[profile]
gc_none = true
v_version = "0.5.3"
[paths]
include = ["**/*.v"]
[rules]
mem-posix-stat-leak = "warn"
ffi-float-cast-unchecked = "error"
build-comptime-guard-mismatch = "error"
build-submodule-vlib-conflict = "error"
[[override]]
glob = "src/**"
[override.rules.memory]
mem-loop-invariant-alloc = "warn"
') or { panic(err) }
	before := scratch.used()
	id := 'mem-posix-stat-leak'
	meta := rule_meta(id) or { panic(err) }
	assert is_known_rule(id) && rule_category(id) == 'memory'
	assert meta.exact_version_pin && rule_version_range(id).has_min
	assert !is_known_rule('VL001') && rule_category('VL001') == ''
	assert !rule_version_range('VL001').has_min
	assert p.any_rule_requires_lowering('src/a.v')
	assert p.any_rule_needs_float_guards()
	assert p.any_rule_needs_comptime()
	assert p.any_rule_needs_comptime_for('src/a.v')
	assert p.any_rule_needs_storage()
	assert p.any_rule_needs_storage_for('src/a.v')
	assert p.any_rule_needs_vlib_shadowing()
	assert !p.any_rule_needs_struct_layouts()
	assert !p.any_rule_needs_struct_layouts_for('src/a.v')
	if _ := rule_meta('VL001') {
		assert false
	} else {
		assert err.msg() == 'VL-E002: unknown rule id'
		unsafe { err.free() }
	}
	assert scratch.used() == before
}

fn single_rule_fixture(meta RuleMeta, gc_none bool, target string) string {
	version_line := if target == '' { '' } else { 'v_version = "${target}"\n' }
	return 'version = 2\n[profile]\ngc_none = ${gc_none}\n${version_line}[paths]\ninclude = ["**/*.v"]\n[rules.${meta.category}]\n${meta.id} = "error"\n'
}

fn assert_catalogue_explanation(meta RuleMeta) {
	explanation := format_rule_explanation(meta.id) or { panic(err) }
	assert explanation.contains('Rule: ${meta.id}\n')
	assert explanation.contains('Family: ${meta.family}\n')
	assert explanation.contains('GC none only: ${meta.gc_none_only}\n')
	assert explanation.contains('V versions: ${meta.version_spec}\n')
	assert explanation.contains('Summary: ${meta.summary}\n')
	assert explanation.contains('Fix: ${meta.fix_hint}\n')
}

fn template_rule_position(text string, id string) int {
	return text.index('${id} = "') or { -1 }
}

fn test_every_rule_loads_and_respects_profile_metadata() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	metas := all_rule_meta()
	for meta in metas {
		for gc_none in [true, false]! {
			for target in ['0.5.3', '0.5.4', '>=0.5.3', '']! {
				text := single_rule_fixture(meta, gc_none, target)
				check := parse_policy_strict(text) or { panic(err) }
				assert check.policy.rules[meta.id] == .error
				version_applies := if meta.exact_version_pin {
					target == '0.5.3'
				} else {
					meta.version_range().overlaps(check.policy.v_range)
				}
				applies := (!meta.gc_none_only || gc_none)
					&& version_applies
				assert (check.policy.effective_severity(meta.id, 'example.v') == .error) == applies
				assert (meta.id in check.enabled_rules) == applies
				assert check.policy.any_rule_requires_lowering('example.v') == (applies
					&& meta.requires_lowering)
			}
		}
		assert_catalogue_explanation(meta)
	}
	p053 := (parse_policy_strict(version_fixture_with_target('exact-version-pin', '0.5.3')) or {
		panic(err)
	}).policy
	p054 := (parse_policy_strict(version_fixture_with_target('exact-version-pin', '0.5.4')) or {
		panic(err)
	}).policy
	assert p053.rule_applies_to_version('mem-generic-fixed-array-leak')
	assert !p054.rule_applies_to_version('mem-generic-fixed-array-leak')
	assert p054.enabled_rule_ids() == ['mem-iterator-receiver-leak', 'mem-unsigned-add-overflow',
		'mem-vcalloc-unchecked']
	for name in known_init_templates() {
		text := policy_template(name) or { panic(err) }
		policy := (parse_policy_strict(text) or { panic(err) }).policy
		mut previous := -1
		for meta in metas {
			listed := name != 'minimal' || meta.in_minimal_template
			assert (meta.id in policy.rules) == listed
			if listed {
				expected := if !policy.gc_none && meta.gc_none_only {
					Severity.off
				} else {
					meta.template_severity
				}
				assert policy.rules[meta.id] == expected
				position := template_rule_position(text, meta.id)
				assert position > previous
				previous = position
			}
		}
	}
}

fn test_toml_parser_malformed_inputs_fail_closed() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	malformed := [
		'',
		'[profile\ngc_none = true\n',
		'[[override]\nglob = "*.v"\n',
		'version = 999999999999999999999999999999\n',
		'version = 2\n[profile]\ngc_none = "unterminated\n',
		'version = 2\n[profile]\ngc_none = true\nv_version = "\\u000"\n',
		'version = 2\n[profile]\ngc_none = true\n[paths]\ninclude = ["a.v", \n',
		'version = 2\n[profile]\ngc_none = true\n[paths]\ninclude = ["a.v"]\n[[override]]\nglob = "*.v"\nrules = { ffi-c-flag-hazard = "error"\n',
		'version = 2\x00\n[profile]\ngc_none = true\n',
		'\xff\xfe[profile]\ngc_none = true\n',
		'version = 2\n[profile]\ngc_none = true\n[paths]\ninclude = ["**/*.v"]\n[rules.memory]\nmem-loop-alloc = { bad = "table" }\n',
	]
	for raw in malformed {
		if _ := parse_policy_strict(raw) {
			assert false, 'parse_policy_strict accepted malformed input: ${raw}'
		} else {
			msg := err.msg()
			unsafe { err.free() }
			assert msg.starts_with('VL-E002:') || msg.starts_with('VL-E003:'), 'unexpected error code: ${msg}'
		}
	}
}

fn test_clone_related_returns_an_independent_owned_copy() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	source := [
		RelatedLocation{
			role:    'flag'
			file:    'Makefile'
			line:    2
			message: 'here'
		},
	]
	copied := clone_related(source)
	assert copied == source
	assert copied.data != source.data
	assert copied[0].file.str != source[0].file.str
	assert clone_related([]RelatedLocation{}).cap == 0
}
