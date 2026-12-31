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
		if src_name.starts_with('file-guard-') {
			findings := check_comptime_symmetry(file_guard_fixture(src_name)!, build_policy())
			check_build_observation(mut ctx, case_id, findings)!
			if check_contains {
				build_require_nonempty_contains(mut ctx, case_id, 'rule_ids')!
			}
			return
		}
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

fn build_test_unit(path string, src string) ParsedUnit {
	return ParsedUnit{path, src, parse_build_fixture(path, src)}
}

fn file_guard_fixture(name string) ![]ParsedUnit {
	decl := 'module demo\nfn helper() {}\n'
	caller := 'module demo\nfn entry() { helper() }\n'
	return match name {
		'file-guard-notd-unguarded' {
			[build_test_unit('b_notd_free_only.v', decl), build_test_unit('a.v', caller)]
		}
		'file-guard-d-unguarded' {
			[build_test_unit('b_d_pro.v', decl), build_test_unit('a.v', caller)]
		}
		'file-guard-notd-inline' {
			[
				build_test_unit('b_notd_free_only.v', decl),
				build_test_unit('a.v', 'module demo\nfn entry() {\n\t\$if !free_only ? { helper() }\n}\n'),
			]
		}
		'file-guard-notd-symmetric' {
			[build_test_unit('b_notd_free_only.v', decl),
				build_test_unit('c_notd_free_only.v', caller)]
		}
		'file-guard-complementary' {
			[
				build_test_unit('b_d_free_only.v', decl),
				build_test_unit('b_notd_free_only.v', decl),
				build_test_unit('a.v', caller),
			]
		}
		else {
			return error('unknown file guard fixture: ${name}')
		}
	}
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
		'Makefile.build-prod-lto-perf_bad' {
			'release:\n\tv -prod -cflags -ffp-contract=off cmd/app\n'
		}
		'Makefile.build-prod-lto-perf_separate' {
			'release:\n\tv -prod -cflags -ffp-contract=off -cflags -fno-lto cmd/app\n'
		}
		'Makefile.build-prod-lto-perf_quoted' {
			"release:\n\tv -prod -cflags '-O2 -fno-lto -ffp-contract=off' cmd/app\n"
		}
		'Makefile.build-prod-lto-perf_dev' {
			'build:\n\tv -gc none cmd/app\n'
		}
		else {
			return error('unknown build file fixture: ${name}')
		}
	}
}

fn prod_lto_policy() config.Policy {
	return config.Policy{
		version: 2
		rules:   {
			'build-prod-lto-perf': config.Severity.warn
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
		policy := if src_name.starts_with('Makefile.build-prod-lto-perf_') {
			prod_lto_policy()
		} else {
			build_policy()
		}
		findings := check_build_file('Makefile', content, policy)
		check_build_observation(mut ctx, case_id, findings)!
		if check_contains {
			build_require_nonempty_contains(mut ctx, case_id, 'rule_ids')!
		}
	}) or { panic(err) }
	assert res == 'passed'
}

fn build_prod_assert_findings(name string) ![]config.Finding {
	src := 'module demo\nfn check(n int) {\n\tassert n > 0\n}\n'
	pol := config.Policy{
		version: 2
		rules:   {
			'build-prod-assert-hazard': config.Severity.warn
		}
	}
	prod := build_sources_use_prod({
		'Makefile': 'release:\n\tv -prod -o app cmd/app\n'
	})
	return match name {
		'build-prod-assert-hazard_bad' {
			path := 'check.v'
			check_prod_asserts(path, src, parse_build_fixture(path, src), pol, prod)
		}
		'build-prod-assert-hazard_good' {
			dev := build_sources_use_prod({
				'Makefile': 'build:\n\tv -o app cmd/app\n'
			})
			mut findings := check_prod_asserts('check_test.v', src,
				parse_build_fixture('check_test.v', src), pol, prod)
			unsafe { findings.flags.set(.noslices) }
			append_owned_findings(mut findings, check_prod_asserts('check.v', src,
				parse_build_fixture('check.v', src), pol, dev))
			findings
		}
		else {
			return error('unknown production assert fixture: ${name}')
		}
	}
}

fn build_sum_alias_fixture(name string) !string {
	return match name {
		'build-sum-alias-hazard_bad' {
			'module demo
type First = int
type Second = int
type Value = First | Second | string
fn probe(v Value) bool {
	return v is First
}
'
		}
		'build-sum-alias-hazard_good' {
			'module demo
type First = int
type Value = First | string
fn probe(v Value) bool {
	return match v {
		First { true }
		string { false }
	}
}
'
		}
		else {
			return error('unknown sum alias fixture: ${name}')
		}
	}
}

fn run_build_source_case(case_id string, test_name string, check_contains bool) {
	check := fn [case_id, check_contains] (mut ctx drift_v.DriftContext) ! {
		assert ctx.when_str(case_id, 'operation')! == 'rule-build'
		name := ctx.when_str(case_id, 'source')!
		findings := if name.starts_with('build-prod-assert-hazard_') {
			build_prod_assert_findings(name)!
		} else {
			src := build_sum_alias_fixture(name)!
			version := ctx.when_str(case_id, 'v_version')!
			pol := config.Policy{
				version:   2
				v_version: version
				v_range:   config.parse_v_version_range(version)!
				rules:     {
					'build-sum-alias-hazard': config.Severity.error
				}
			}
			path := 'values.v'
			check_sum_type_aliases(path, src, parse_build_fixture(path, src), pol, unsafe { nil })
		}
		check_build_observation(mut ctx, case_id, findings)!
		if check_contains {
			build_require_nonempty_contains(mut ctx, case_id, 'rule_ids')!
		}
	}
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	payload := flat.begin_payload_scope()
	defer { flat.end_payload_scope(payload) }
	res := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'vlint-rules-build'
		test:     'vlint.rules.build_rules_test#${test_name}'
		cases:    [case_id]
		level:    'unit'
	}, check) or { panic(err) }
	assert res == 'passed'
}

fn test_build_prod_assert_flags_prod_source() {
	run_build_source_case('build-prod-assert-hazard-flags-non-test-assert-in-prod-build',
		'test_build_prod_assert_flags_prod_source', true)
}

fn test_build_prod_assert_allows_test_and_dev_source() {
	run_build_source_case('build-prod-assert-hazard-ignores-test-files-and-non-prod-builds',
		'test_build_prod_assert_allows_test_and_dev_source', false)
}

fn test_build_sum_alias_flags_collisions_on_v053() {
	run_build_source_case('build-sum-alias-hazard-flags-colliding-sum-variants-and-is-on-v053',
		'test_build_sum_alias_flags_collisions_on_v053', true)
}

fn test_build_sum_alias_allows_non_colliding_match() {
	run_build_source_case('build-sum-alias-hazard-allows-non-colliding-alias-and-match',
		'test_build_sum_alias_allows_non_colliding_match', false)
}

fn test_build_sum_alias_excludes_v054() {
	run_build_source_case('build-sum-alias-hazard-excludes-v054', 'test_build_sum_alias_excludes_v054',
		false)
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

fn test_build_comptime_flags_unguarded_notd_call() {
	run_build_comptime_case('build-comptime-guard-mismatch-flags-unguarded-notd-call',
		'test_build_comptime_flags_unguarded_notd_call', true)
}

fn test_build_comptime_flags_unguarded_d_call() {
	run_build_comptime_case('build-comptime-guard-mismatch-flags-unguarded-d-call',
		'test_build_comptime_flags_unguarded_d_call', true)
}

fn test_build_comptime_allows_symmetric_inline_guard() {
	run_build_comptime_case('build-comptime-guard-mismatch-allows-symmetric-inline-guard',
		'test_build_comptime_allows_symmetric_inline_guard', false)
}

fn test_build_comptime_allows_symmetric_file_guard() {
	run_build_comptime_case('build-comptime-guard-mismatch-allows-symmetric-file-guard',
		'test_build_comptime_allows_symmetric_file_guard', false)
}

fn test_build_comptime_allows_complementary_file_declarations() {
	run_build_comptime_case('build-comptime-guard-mismatch-allows-complementary-file-declarations',
		'test_build_comptime_allows_complementary_file_declarations', false)
}

fn test_build_comptime_file_guard_handles_platform_and_directory_names() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	decl := 'module demo\nfn helper() {}\n'
	caller := 'module demo\nfn entry() { helper() }\n'
	for path in ['b_linux_d_feature.v', 'b_d_feature.c.v']! {
		findings := check_comptime_symmetry([
			build_test_unit(path, decl),
			build_test_unit('a.v', caller),
		], build_policy())
		assert findings.len == 1 && findings[0].file == 'a.v'
	}
	for path in ['dir_notd_feature/b_linux.v', 'b_d_9invalid.v', 'b_d_invalid-flag.v']! {
		findings := check_comptime_symmetry([
			build_test_unit(path, decl),
			build_test_unit('a.v', caller),
		], build_policy())
		assert findings.len == 0
	}
	findings := check_comptime_symmetry([
		build_test_unit('b_d_feature.v', decl),
		build_test_unit('b_notd_feature_test.v', decl),
		build_test_unit('c_d_feature_test.v', caller),
		build_test_unit('a.v', caller),
	], build_policy())
	assert findings.len == 1 && findings[0].file == 'a.v'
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

fn test_build_prod_lto_flags_implicit_lto() {
	run_build_file_case('build-prod-lto-perf-flags-implicit-lto',
		'test_build_prod_lto_flags_implicit_lto', true)
}

fn test_build_prod_lto_allows_separate_cflags() {
	run_build_file_case('build-prod-lto-perf-allows-separate-cflags',
		'test_build_prod_lto_allows_separate_cflags', false)
}

fn test_build_prod_lto_allows_quoted_cflags() {
	run_build_file_case('build-prod-lto-perf-allows-quoted-cflags',
		'test_build_prod_lto_allows_quoted_cflags', false)
}

fn test_build_prod_lto_allows_non_production_build() {
	run_build_file_case('build-prod-lto-perf-allows-non-production-build',
		'test_build_prod_lto_allows_non_production_build', false)
}

fn test_build_prod_lto_distinguishes_scoped_flags_and_shell_commands() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	src := 'BASE := -prod
safe: MODE_FLAGS := \$(BASE) -cflags \\
	-fno-lto
safe:
	"\$(V)" \$(BASE) \$(MODE_FLAGS) app
bad:
	"\$(V)" \$(BASE) \$(MODE_FLAGS) app # -cflags -fno-lto
	@echo v -prod app
	v -prod app && echo -cflags -fno-lto
	v -prod -cflags "-fno-lto -flto=auto" app
	v -prod -cflags "-DFLAG=-fno-lto" app
	v -prod -no-prod-options app
	v -prod -parallel-cc app
	v -prod -shared app
	v -prod -cflags "-flto helpers.o" app
	v -prod -cflags "-flto -fno-lto" app
'
	findings := check_build_file('Makefile', src, prod_lto_policy())
	assert findings.map(it.line) == [7, 9, 10, 11]
	assert findings.all(it.rule_id == 'build-prod-lto-perf' && it.severity == .warn)
}

fn test_build_prod_lto_checks_multiline_shell_build() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	src := '#!/bin/sh
./v -prod \\
	-cflags -ffp-contract=off app
./v -prod \\
	-cflags -fno-lto app
'
	findings := check_build_file('build.sh', src, prod_lto_policy())
	assert findings.len == 1 && findings[0].line == 2
}

fn test_build_prod_lto_handles_quoted_env_assignments() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	src := 'build-bad:\n\tTMPDIR=\'\$(CURDIR)/.build/tmp\' \'\$(V)\' -prod -cflags -ffp-contract=off cmd/app\n\tTMPDIR="\$(CURDIR)/tmp" VTMP="\$(CURDIR)/tmp" \\\n\t\t\'\$(V)\' -prod -cflags -ffp-contract=off cmd/app\nbuild-ok:\n\tTMPDIR=\'\$(CURDIR)/.build/tmp\' \'\$(V)\' -prod -cflags -ffp-contract=off -cflags -fno-lto cmd/app\n'
	findings := check_build_file('Makefile', src, prod_lto_policy())
	assert findings.map(it.line) == [2, 3]
	assert findings.all(it.rule_id == 'build-prod-lto-perf' && it.severity == .warn)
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

fn test_makefile_parser_adversarial_inputs_terminate_safely() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	policy := config.Policy{
		version: 2
		rules:   {
			'build-fast-math-fp-conflict':   config.Severity.error
			'build-prod-fp-contract-hazard': config.Severity.error
			'build-prod-lto-perf':           config.Severity.warn
			'build-vet-stdout-unchecked':    config.Severity.error
		}
	}
	defer { unsafe { policy.rules.free() } }
	adversarial := [
		'A = \$(B) \$(B)\nB = \$(A) \$(A)\nbuild:\n\tv \$(A) .\n',
		'build:\n\tv -cflags "unclosed quote -prod .\n',
		"build:\n\tv -cflags 'unclosed single -ffast-math .\n",
		'FLAGS = \\\n\\\n\\\n\\\n\\\n\\\n-prod\nbuild:\n\tv \$(FLAGS) .\n',
		'build:\x00\n\tv -prod \x01\x02 .\n',
	]
	for src in adversarial {
		findings := check_build_file('Makefile', src, policy)
		for f in findings {
			unsafe { f.fingerprint.free() }
		}
		unsafe { findings.free() }
		_ = build_sources_use_prod({
			'Makefile': src
		})
	}
}

fn test_build_rules_accept_blank_lines_in_crlf_makefiles() {
	for rule in ['build-fast-math-fp-conflict', 'build-prod-lto-perf'] {
		pol := config.Policy{
			version: 2
			rules:   {
				rule: config.Severity.warn
			}
		}
		content := 'app: FLAGS := -prod -cflags -ffast-math\r\n\r\napp:\r\n\tv $(FLAGS) -o app .\r\n\r\n'
		findings := check_build_file('Makefile', content, pol)
		assert findings.map(it.line) == [4], rule
		assert findings[0].rule_id == rule
	}
}

fn run_unsafe_call_case(case_id string, test_name string, check_contains bool) {
	mut scratch := arena.new(chunk_size: 4 * 1024 * 1024)
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	_ = drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'vlint-rules-build'
		test:     'vlint.rules.build_rules_test#${test_name}'
		cases:    [case_id]
		level:    'unit'
	}, fn [case_id, check_contains] (mut ctx drift_v.DriftContext) ! {
		src_name := ctx.when_str(case_id, 'source')!
		decl_src := 'module low
pub struct Buf {}
@[unsafe]
pub fn raw_view(p voidptr) int { return int(usize(p)) }
@[unsafe]
pub fn (b &Buf) raw_ptr() int { return 1 }
pub fn safe_len() int { return 0 }
'
		other_src := 'module other
pub struct Safe {}
pub fn (s &Safe) dup_name() int { return 1 }
'
		dup_src := 'module third
pub struct Risky {}
@[unsafe]
pub fn (r &Risky) dup_name() int { return 2 }
'
		caller_src := match src_name {
			'build-unsafe-call-hazard_bad' {
				'module app
import pkg.low
import pkg.other
fn run(b &low.Buf, s &other.Safe) int {
	a := low.raw_view(unsafe { nil })
	c := b.raw_ptr()
	// Homonym method dup_name is both safe and @[unsafe] across modules -> zero FP.
	d := s.dup_name()
	return a + c + d
}
'
			}
			'build-unsafe-call-hazard_good' {
				'module app
import pkg.low
fn run_ok(b &low.Buf) int {
	a := unsafe { low.raw_view(nil) }
	c := unsafe { b.raw_ptr() }
	return a + c + low.safe_len()
}
@[unsafe]
fn run_in_unsafe_fn(b &low.Buf) int {
	return low.raw_view(nil) + b.raw_ptr()
}
'
			}
			else {
				return error('unknown unsafe-call fixture: ${src_name}')
			}
		}
		decl_ast := parse_build_fixture('pkg/low/raw.v', decl_src)
		other_ast := parse_build_fixture('pkg/other/safe.v', other_src)
		dup_ast := parse_build_fixture('pkg/third/risky.v', dup_src)
		caller_ast := parse_build_fixture('pkg/app/main.v', caller_src)
		mut layouts := StructLayouts{}
		defer { layouts.free() }
		layouts.collect('pkg/low/raw.v', decl_ast)
		layouts.collect('pkg/other/safe.v', other_ast)
		layouts.collect('pkg/third/risky.v', dup_ast)
		layouts.collect('pkg/app/main.v', caller_ast)
		pol := config.Policy{
			version: 2
			rules:   {
				'build-unsafe-call-hazard': config.Severity.warn
			}
		}
		defer { unsafe { pol.rules.free() } }
		findings := check_unsafe_calls('pkg/app/main.v', caller_src, caller_ast, pol, &layouts)
		defer {
			unsafe {
				for f in findings {
					f.fingerprint.free()
				}
				findings.free()
			}
		}
		check_build_observation(mut ctx, case_id, findings)!
		if check_contains {
			build_require_nonempty_contains(mut ctx, case_id, 'rule_ids')!
		}
	}) or { panic(err.msg()) }
}

fn test_unsafe_call_hazard_flags_cross_module_calls() {
	run_unsafe_call_case('build-unsafe-call-hazard-flags-cross-module-calls',
		'test_unsafe_call_hazard_flags_cross_module_calls', true)
}

fn test_unsafe_call_hazard_allows_unsafe_block_and_unsafe_fn() {
	run_unsafe_call_case('build-unsafe-call-hazard-allows-unsafe-block-and-unsafe-fn',
		'test_unsafe_call_hazard_allows_unsafe_block_and_unsafe_fn', false)
}
