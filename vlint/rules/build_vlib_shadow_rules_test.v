module rules

import arena
import drift_v
import v.parser
import v.pref
import vlint.config
import x.json2

fn run_build_shadow_case(case_id string, test_name string, check_contains bool) {
	check := fn [case_id, check_contains] (mut ctx drift_v.DriftContext) ! {
		src_name := ctx.when_str(case_id, 'source')!
		src := match src_name {
			'build-submodule-vlib-conflict_bad' {
				'module demo\nimport math\nimport math.bits as mbits\nimport kernels.bytes as kbytes\nfn ok() {}\n'
			}
			'build-submodule-vlib-conflict_good' {
				'module demo\nimport kernels.arith\nimport kernels.bytes as kbytes\nimport time\nfn ok() {}\n'
			}
			else {
				return error('unknown vlib shadow fixture: ${src_name}')
			}
		}
		shadowed := {
			'math':  true
			'bytes': true
		}
		pol := config.Policy{
			version: 2
			include: ['**/*.v']
			rules:   {
				'build-submodule-vlib-conflict': config.Severity.error
			}
		}
		mut prefs := pref.new_preferences()
		prefs.is_fmt = true
		prefs.preserve_comptime_conditionals = true
		mut p := parser.Parser.new(prefs)
		ast := p.parse_text('demo.v', src)
		assert p.diagnostics.len == 0
		findings := check_vlib_shadowing_with_dirs('demo.v', src, ast, pol, shadowed)
		has_err := findings.any(it.severity == .error)
		exit_code := if has_err { 1 } else { 0 }
		rule_ids := json2.encode(findings.map(it.rule_id))
		obs := '{"exit_code":${exit_code},"ok":${!has_err},"rule_ids":${rule_ids},"diagnostic_count":${findings.len}}'
		ctx.check_projection(case_id, obs)!
		if !ctx.in_mutation {
			ctx.record_observation(case_id, json2.decode[json2.Any](obs)!)
		}
		if check_contains {
			raw := ctx.then_any(case_id, 'rule_ids')!
			m := raw.as_map()
			if c := m['contains'] {
				if c.as_array().len == 0 {
					return error('empty contains predicate for rule_ids')
				}
			}
		}
	}
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	res := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'vlint-rules-build-shadow'
		test:     'vlint.rules.build_vlib_shadow_rules_test#${test_name}'
		cases:    [case_id]
		level:    'unit'
	}, check) or { panic(err) }
	assert res == 'passed'
}

fn test_build_shadow_flags_bare_import_shadowed_by_root_dir() {
	run_build_shadow_case('build-submodule-vlib-conflict-flags-bare-import-shadowed-by-root-dir',
		'test_build_shadow_flags_bare_import_shadowed_by_root_dir', true)
}

fn test_build_shadow_allows_qualified_and_unshadowed_imports() {
	run_build_shadow_case('build-submodule-vlib-conflict-allows-qualified-and-unshadowed-imports',
		'test_build_shadow_allows_qualified_and_unshadowed_imports', false)
}
