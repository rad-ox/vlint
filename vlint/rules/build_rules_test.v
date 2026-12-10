module rules

import arena
import drift_v
import v.flat
import v.parser
import v.pref
import vlint.config
import x.json2

fn parse_build_fixture(path string, src string) &flat.FlatAst {
	mut prefs := pref.new_preferences()
	prefs.is_fmt = true
	prefs.preserve_comptime_conditionals = true
	mut p := parser.Parser.new(prefs)
	a := p.parse_text(path, src)
	assert p.diagnostics.len == 0
	return a
}

fn build_policy() config.Policy {
	return config.Policy{
		version:     2
		gc_none:     true
		include:     ['**/*.v']
		build_files: ['Makefile']
		rules:       {
			'build-comptime-guard-mismatch': config.Severity.error
			'build-vet-stdout-unchecked':    config.Severity.error
			'build-prod-fp-contract-hazard': config.Severity.error
			'build-fast-math-fp-conflict':   config.Severity.error
		}
	}
}

fn build_obs_json(findings []config.Finding) string {
	mut ids := []u8{cap: findings.len * 10 + 2}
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
	exit_code := if has_err { 1 } else { 0 }
	ok_str := if has_err { 'false' } else { 'true' }
	return '{"exit_code":${exit_code},"ok":${ok_str},"rule_ids":${ids_str},"diagnostic_count":${findings.len}}'
}

fn build_require_nonempty_contains(mut ctx drift_v.DriftContext, case_id string, key string) ! {
	raw := ctx.then_any(case_id, key)!
	m := raw.as_map()
	if c := m['contains'] {
		if c.as_array().len == 0 {
			return error('empty contains predicate for ${key}')
		}
	}
}

fn check_build_observation(mut ctx drift_v.DriftContext, case_id string, findings []config.Finding) ! {
	obs := build_obs_json(findings)
	ctx.check_projection(case_id, obs)!
	if !ctx.in_mutation {
		ctx.record_observation(case_id, json2.decode[json2.Any](obs)!)
	}
}

fn run_build_comptime_case(case_id string, test_name string, check_contains bool) {
	res := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'vlint-rules-build'
		test:     'vlint.rules.build_rules_test#${test_name}'
		cases:    [case_id]
		level:    'unit'
	}, fn [case_id, check_contains] (mut ctx drift_v.DriftContext) ! {
		src_name := ctx.when_str(case_id, 'source')!
		enterprise_decl := 'module demo\n@[if enterprise_mode]\nfn enterprise_only() int { return 42 }\n'
		decl_src, caller_src := match src_name {
			'build-comptime-guard-mismatch_bad_pair' {
				enterprise_decl, 'module demo\nfn entry() int {\n\treturn enterprise_only()\n}\n'
			}
			'build-comptime-guard-mismatch_good_pair' {
				enterprise_decl, 'module demo\nfn entry() int {\n\t\$if enterprise_mode ? {\n\t\treturn enterprise_only()\n\t}\n\treturn 0\n}\n'
			}
			'build-comptime-guard-mismatch_void_at_if_good_pair' {
				'module demo\n@[if debug_trace ?]\nfn trace(msg string) {}\n', "module demo\nfn entry() { trace('ok') }\n"
			}
			else {
				return error('unknown comptime guard fixture: ${src_name}')
			}
		}
		units := [
			ParsedUnit{
				path: 'decl.v'
				src:  decl_src
				ast:  parse_build_fixture('decl.v', decl_src)
			},
			ParsedUnit{
				path: 'caller.v'
				src:  caller_src
				ast:  parse_build_fixture('caller.v', caller_src)
			},
		]
		findings := check_comptime_symmetry(units, build_policy())
		check_build_observation(mut ctx, case_id, findings)!
		if check_contains {
			build_require_nonempty_contains(mut ctx, case_id, 'rule_ids')!
		}
	}) or { panic(err) }
	assert res == 'passed'
}

fn build_file_fixture(name string) !string {
	return match name {
		'Makefile.build-vet-stdout-unchecked_bad' {
			'export V_C_ERROR_BUG_REPORT_DISABLED := 1\nvet:\n\tv vet src\n'
		}
		'Makefile.build-vet-stdout-unchecked_good' {
			'export V_C_ERROR_BUG_REPORT_DISABLED := 1\nvet:\n\t@out=\$\$(v vet src 2>&1); test -z "\$\$out"\n'
		}
		'Makefile.build-prod-fp-contract-hazard_bad' {
			'export V_C_ERROR_BUG_REPORT_DISABLED := 1\nrelease:\n\tv -prod -gc none -o app cmd/app\n'
		}
		'Makefile.build-prod-fp-contract-hazard_good' {
			'export V_C_ERROR_BUG_REPORT_DISABLED := 1\nrelease:\n\tv -prod -cflags -ffp-contract=off -gc none -o app cmd/app\n'
		}
		'Makefile.build-fast-math-fp-conflict_bad' {
			'release:\n\tv -prod -cflags "-ffp-contract=off -ffast-math" -gc none -o app cmd/app\n'
		}
		'Makefile.build-fast-math-fp-conflict_good' {
			'release:\n\tv -prod -cflags -ffp-contract=off -gc none -o app cmd/app\n'
		}
		else {
			return error('unknown build file fixture: ${name}')
		}
	}
}

fn run_build_file_case(case_id string, test_name string, check_contains bool) {
	res := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'vlint-rules-build'
		test:     'vlint.rules.build_rules_test#${test_name}'
		cases:    [case_id]
		level:    'unit'
	}, fn [case_id, check_contains] (mut ctx drift_v.DriftContext) ! {
		src_name := ctx.when_str(case_id, 'source')!
		content := build_file_fixture(src_name)!
		findings := check_build_file('Makefile', content, build_policy())
		check_build_observation(mut ctx, case_id, findings)!
		if check_contains {
			build_require_nonempty_contains(mut ctx, case_id, 'rule_ids')!
		}
	}) or { panic(err) }
	assert res == 'passed'
}

fn test_build_comptime_flags_asymmetric_call() {
	run_build_comptime_case('build-comptime-guard-mismatch-flags-asymmetric-comptime-call',
		'test_build_comptime_flags_asymmetric_call', true)
}

fn test_build_comptime_allows_symmetric_call() {
	run_build_comptime_case('build-comptime-guard-mismatch-allows-symmetric-comptime-call',
		'test_build_comptime_allows_symmetric_call', false)
}

fn test_build_comptime_allows_void_at_if_elided_call() {
	run_build_comptime_case('build-comptime-guard-mismatch-allows-void-at-if-elided-call',
		'test_build_comptime_allows_void_at_if_elided_call', false)
}

fn test_build_vet_flags_relying_on_exit_code() {
	run_build_file_case('build-vet-stdout-unchecked-flags-v-vet-relying-on-exit-code',
		'test_build_vet_flags_relying_on_exit_code', true)
}

fn test_build_vet_allows_stdout_check() {
	run_build_file_case('build-vet-stdout-unchecked-allows-v-vet-with-stdout-check',
		'test_build_vet_allows_stdout_check', false)
}

fn test_build_prod_fp_flags_missing_ffp_contract_off() {
	run_build_file_case('build-prod-fp-contract-hazard-flags-prod-build-without-ffp-contract-off',
		'test_build_prod_fp_flags_missing_ffp_contract_off', true)
}

fn test_build_prod_fp_allows_ffp_contract_off() {
	run_build_file_case('build-prod-fp-contract-hazard-allows-prod-build-with-ffp-contract-off',
		'test_build_prod_fp_allows_ffp_contract_off', false)
}

fn test_build_fast_math_flags_build_recipe() {
	run_build_file_case('build-fast-math-fp-conflict-flags-fast-math-in-build-recipe',
		'test_build_fast_math_flags_build_recipe', true)
}

fn test_build_fast_math_allows_strict_fp_prod_recipe() {
	run_build_file_case('build-fast-math-fp-conflict-allows-strict-fp-prod-recipe',
		'test_build_fast_math_allows_strict_fp_prod_recipe', false)
}

fn test_build_comptime_nested_and_compound_guards() {
	src := 'module demo
\$if feature ? {
	fn optional_fn() {}
}
fn calls() {
	\$if linux {
		\$if (feature ? && other ?) { optional_fn() }
	}
	\$if feature ? || other ? { optional_fn() }
	\$if feature ? {} \$else { optional_fn() }
}
'
	findings := check_comptime_symmetry([ParsedUnit{
		path: 'nested.v'
		src:  src
		ast:  parse_build_fixture('nested.v', src)
	}], build_policy())
	assert findings.map(it.line) == [9, 10]
}

fn test_build_comptime_void_functions_still_require_their_enclosing_guard() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	src := 'module demo
\$if debug_trace ? {
	fn block_only() {}
	@[if verbose ?]
	fn nested_trace() {}
}
fn calls() {
	\$if debug_trace ? { nested_trace() }
	block_only()
	nested_trace()
}
'
	findings := check_comptime_symmetry([ParsedUnit{
		path: 'block.v'
		src:  src
		ast:  parse_build_fixture('block.v', src)
	}], build_policy())
	assert findings.map(it.line) == [9, 10]
}

fn test_build_vet_redirection_alone_does_not_check_output() {
	src := 'vet:\n\t"$(V)" vet src 2>&1\n'
	findings := check_build_file('Makefile', src, build_policy())
	assert findings.len == 1
	assert findings[0].rule_id == 'build-vet-stdout-unchecked'
	assert findings[0].message.contains('combined output')
}

fn test_build_comptime_resolves_c_functions_methods_and_import_aliases_separately() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	db := 'module db
struct DB {}
\$if backend ? {
	fn (d DB) exec() {}
	fn run() {}
	fn C.close(int) int
}
fn use(d DB) { d.exec() }
'
	caller := 'module demo
import os
import plugins.db as storage
fn use(d storage.DB) {
	os.exec()
	os.close()
	exec()
	run()
	close()
	d.exec()
	storage.exec()
	storage.run()
	C.close(1)
}
'
	findings := check_comptime_symmetry([
		ParsedUnit{'db.v', db, parse_build_fixture('db.v', db)},
		ParsedUnit{'caller.v', caller, parse_build_fixture('caller.v', caller)},
	], build_policy())
	assert findings.len == 4
	assert findings[0].file == 'db.v' && findings[0].line == 8
	assert findings[1].file == 'caller.v' && findings[1].line == 10
	assert findings[2].file == 'caller.v' && findings[2].line == 12
	assert findings[3].file == 'caller.v' && findings[3].line == 13
}

fn test_build_comptime_fallback_is_scoped_and_can_come_from_another_file() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	decl := 'module demo
\$if feature ? {
	fn backend() {}
	fn second() {}
	fn optional_only() {}
} \$else {
	fn backend() {}
}
fn calls() {
	backend()
	second()
	optional_only()
}
'
	fallback := 'module demo
\$if linux { fn second() {} }
'
	unrelated := 'module other
fn optional_only() {}
'
	findings := check_comptime_symmetry([
		ParsedUnit{'decl.v', decl, parse_build_fixture('decl.v', decl)},
		ParsedUnit{'fallback.v', fallback, parse_build_fixture('fallback.v', fallback)},
		ParsedUnit{'unrelated.v', unrelated, parse_build_fixture('unrelated.v', unrelated)},
	], build_policy())
	assert findings.len == 1
	assert findings[0].line == 12
}

fn test_build_comptime_proves_spaced_negation_and_preserves_nested_else_polarity() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	src := 'module demo
\$if feature ? {
	fn positive() {}
} \$else {
	fn negative() {}
}
@[if !prod]
fn debug_only() int { return 1 }
fn calls() {
	\$if ! prod { debug_only() }
	\$if feature ? {} \$else {
		\$if linux {
			negative()
			positive()
		}
	}
	\$if feature ? { negative() }
	debug_only()
}
'
	findings := check_comptime_symmetry([
		ParsedUnit{'guarded.v', src, parse_build_fixture('guarded.v', src)},
	], build_policy())
	assert findings.map(it.line) == [14, 17, 18]
}

fn test_build_comptime_complementary_nested_branches_still_require_the_outer_guard() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	src := 'module demo
\$if backend ? {
	\$if feature ? { fn optional_fn() {} } \$else { fn optional_fn() {} }
}
fn calls() {
	\$if backend ? { optional_fn() }
	optional_fn()
}
'
	findings := check_comptime_symmetry([
		ParsedUnit{'nested.v', src, parse_build_fixture('nested.v', src)},
	], build_policy())
	assert findings.map(it.line) == [7]
}

fn test_build_prod_fp_ffp_contract_off_does_not_escape_recipe_scope() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	src := 'good:\n\tv -prod \\\n\t  -cflags -ffp-contract=off .\nbad:\n\tv -prod .\n'
	findings := check_build_file('Makefile', src, build_policy())
	assert findings.len == 1
	assert findings[0].rule_id == 'build-prod-fp-contract-hazard' && findings[0].line == 5
	for global in ['CFLAGS += -ffp-contract=off\n', 'VFLAGS := -cflags -ffp-contract=off\n']! {
		assert check_build_file('Makefile', global + src, build_policy()).len == 0
	}
	scoped := 'SAFE_FLAGS := -cflags -ffp-contract=off\ngood:\n\tv -prod \$(SAFE_FLAGS) .\nbad:\n\tv -prod .\n'
	assert check_build_file('Makefile', scoped, build_policy()).map(it.line) == [5]
}

fn test_build_fast_math_global_and_recipe_scoped_flags() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	for global in [
		'CFLAGS += -ffast-math\nbuild:\n\tv .\n\tv version\n\tv -cflags -fno-fast-math .\n',
		'VFLAGS += -ffast-math\nbuild:\n\tv .\n',
		'MODE_FLAGS += -ffast-math\nbuild:\n\tv .\n',
	]! {
		findings := check_build_file('Makefile', global, build_policy())
		assert findings.len == 1
		assert findings[0].rule_id == 'build-fast-math-fp-conflict' && findings[0].line == 3
	}
	scoped := 'FAST_FLAGS := -cflags -ffast-math\nfast:\n\tv \$(FAST_FLAGS) .\nstrict:\n\tv .\n'
	assert check_build_file('Makefile', scoped, build_policy()).map(it.line) == [3]
	target := 'fast: FAST_FLAGS := -cflags -ffast-math\nfast:\n\tv \$(FAST_FLAGS) .\nstrict:\n\tv \$(FAST_FLAGS) .\n'
	assert check_build_file('Makefile', target, build_policy()).map(it.line) == [3]
}

fn test_build_fast_math_compiler_flag_order() {
	policy := config.Policy{
		version: 2
		rules:   {
			'build-fast-math-fp-conflict': config.Severity.error
		}
	}
	src := 'FLAGS = -ffast-math\nFLAGS += -fno-fast-math\nbuild:\n\tv -cflags "-ffast-math -fno-fast-math" .\n\tcc -ffinite-math-only -fno-finite-math-only -c app.c\n\tv \$(FLAGS) .\n\tv -cflags -ffast-math -cflags -ffp-contract=off .\n\tcc -fno-fast-math -Ofast -c app.c\n\tcl /fp:fast app.c\n\tcc -fast-math -c app.c\n\tcc \\\n\t\t-ffinite-math-only -c app.c\nfast: FLAGS += -ffast-math\nfast:\n\tv \$(FLAGS) .\n'
	findings := check_build_file('Makefile', src, policy)
	defer {
		unsafe {
			for finding in findings {
				finding.fingerprint.free()
			}
			findings.free()
			policy.rules.free()
		}
	}
	expected := [7, 8, 9, 10, 11, 15]!
	assert findings.len == expected.len
	for i, line in expected {
		assert findings[i].rule_id == 'build-fast-math-fp-conflict' && findings[i].line == line
	}
}

fn test_build_fast_math_ignores_comments_substrings_and_non_build_commands() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	src := '# do not use -ffast-math\nCFLAGS = -O2 # do not use -Ofast\nbuild:\n\t# do not use -ffast-math\n\tv . # do not use -ffast-math\n\tcc -Dfoo=-ffast-math -o /tmp/-fast-math -Ofast-not-a-flag app.c\n\t@echo -ffast-math\n\tv version && echo -ffast-math\n'
	assert check_build_file('Makefile', src, build_policy()).len == 0
}
