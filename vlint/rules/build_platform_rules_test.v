module rules

import arena
import drift_v
import vlint.config
import x.json2

fn build_platform_obs(findings []config.Finding) string {
	mut ids := []u8{cap: findings.len * 32 + 2}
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

fn run_build_platform_case(case_id string, test_name string, check_contains bool) {
	check := fn [case_id, check_contains] (mut ctx drift_v.DriftContext) ! {
		src_path := ctx.when_str(case_id, 'source')!
		src := 'module reactor\nfn ok() {}\n'
		siblings := {
			'reactor/reactor_linux.c.v': 'module reactor\n'
			src_path:                    src
		}
		pol := config.Policy{
			version: 2
			include: ['**/*.v']
			rules:   {
				'build-os-suffix-hazard': config.Severity.error
			}
		}
		findings := check_os_suffix_with_sources(src_path, src, siblings, pol)
		defer {
			unsafe {
				siblings.free()
				pol.rules.free()
				for f in findings {
					f.fingerprint.free()
				}
				findings.free()
			}
		}
		obs := build_platform_obs(findings)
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
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	res := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'vlint-rules-build-platform'
		test:     'vlint.rules.build_platform_rules_test#${test_name}'
		cases:    [case_id]
		level:    'unit'
	}, check) or { panic(err) }
	assert res == 'passed'
}

fn test_build_platform_flags_other_c_v() {
	run_build_platform_case('build-os-suffix-hazard-flags-unrecognized-other-c-v-suffix',
		'test_build_platform_flags_other_c_v', true)
}

fn test_build_platform_flags_fallback_v_with_os_sibling() {
	run_build_platform_case('build-os-suffix-hazard-flags-fallback-v-with-os-sibling',
		'test_build_platform_flags_fallback_v_with_os_sibling', true)
}

fn test_build_platform_allows_default_c_v() {
	run_build_platform_case('build-os-suffix-hazard-allows-default-c-v-and-standalone-other-v',
		'test_build_platform_allows_default_c_v', false)
	// Standalone _other.v without OS-specific siblings must not fire.
	pol := config.Policy{
		version: 2
		rules:   {
			'build-os-suffix-hazard': config.Severity.error
		}
	}
	defer { unsafe { pol.rules.free() } }
	findings := check_os_suffix('misc/notes_other.v', 'module misc\n', pol)
	assert findings.len == 0
}
