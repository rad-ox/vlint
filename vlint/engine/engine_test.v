module engine

import arena
import drift_v
import os
import x.json2
import vlint.config
import vlint.rules

fn engine_policy(loop_alloc_sev config.Severity) config.Policy {
	return config.Policy{
		version: 2
		gc_none: true
		include: ['**/*.v']
		rules:   {
			'ffi-c-flag-hazard':         config.Severity.error
			'mem-loop-alloc':            loop_alloc_sev
			'mem-append-uncapped-alloc': config.Severity.error
			'mem-or-err-leak':           config.Severity.error
		}
	}
}

fn test_single_pass_lints_valid_files_and_reports_syntax_errors() {
	policy := config.Policy{
		rules: {
			'ffi-c-flag-hazard':             config.Severity.warn
			'ffi-float-cast-unchecked':      .off
			'build-comptime-guard-mismatch': .off
			'mem-loop-invariant-alloc':      .off
		}
	}
	assert !rules.needs_cross_file_prepare(policy)
	report := run_on_memory(policy, {
		'bad.v':  'module demo\nfn broken( { return }\n'
		'flag.v': 'module demo\n#flag -O2\n'
	}, map[string]string{}, '')
	defer { release_baseline_fixture_findings(report.findings) }
	assert report.exit_code == 1
	assert report.findings.len == 2
	assert report.findings[0].file == 'bad.v'
	assert report.findings[0].rule_id == 'VL000'
	assert report.findings[0].line == 2
	assert report.findings[1].file == 'flag.v'
	assert report.findings[1].rule_id == 'ffi-c-flag-hazard'
}

fn check_engine_observation(mut ctx drift_v.DriftContext, case_id string, obs string) ! {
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

fn engine_require_nonempty_contains(mut ctx drift_v.DriftContext, case_id string, key string) ! {
	raw := ctx.then_any(case_id, key)!
	m := raw.as_map()
	if c := m['contains'] {
		if c.as_array().len == 0 {
			return error('empty contains predicate for ${key}')
		}
	}
}

fn inject_zero_lint_report_frame(json_str string) string {
	return json_str[..json_str.len - 1] + ',"_frame":{"LINT_REPORT":{"writes":0}}}'
}

const input_test_config = 'version = 2\n[profile]\ngc_none = true\n[paths]\ninclude = ["**/*.v"]\nbuild_files = ["Makefile"]\n[rules]\nffi-c-flag-hazard = "error"\n'

fn test_files_mode_loads_configured_build_files_for_prod_context() {
	case_id := 'files-mode-loads-configured-build-files-for-prod-context'
	check := fn [case_id] (mut ctx drift_v.DriftContext) ! {
		assert ctx.when_str(case_id, 'operation')! == 'lint-files-prod-context'
		assert ctx.when_str(case_id, 'format')! == 'json'
		source := ctx.when_str(case_id, 'source')!
		assert source == 'prod_assert_target.v'
		root := os.join_path(os.getwd(), '.build', 'vlint-files-prod-${os.getpid()}')
		os.mkdir_all(root)!
		defer { os.rmdir_all(root) or { panic(err) } }
		cfg := os.join_path(root, 'vlint.toml')
		os.write_file(cfg, input_test_config + 'build-prod-assert-hazard = "warn"\n')!
		os.write_file(os.join_path(root, source), 'module demo\nfn check(n int) {\n\tassert n > 0\n}\n')!
		os.write_file(os.join_path(root, 'Makefile'), 'release:\n\tv -prod -o app cmd/app\n')!
		rep := run_on_files(root, cfg, '', [source])
		check_engine_observation(mut ctx, case_id, format_json(rep))!
		engine_require_nonempty_contains(mut ctx, case_id, 'rule_ids')!
	}
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	res := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'vlint-engine'
		test:     'vlint.engine.engine_test#test_files_mode_loads_configured_build_files_for_prod_context'
		cases:    [case_id]
		level:    'unit'
	}, check) or { panic(err) }
	assert res == 'passed'
}

fn test_unreadable_source_fails_closed() {
	case_id := 'unreadable-source-fails-closed'
	res := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'vlint-engine'
		test:     'vlint.engine.engine_test#test_unreadable_source_fails_closed'
		cases:    [case_id]
		level:    'unit'
	}, fn [case_id] (mut ctx drift_v.DriftContext) ! {
		source := ctx.when_str(case_id, 'source')!
		assert source == 'unreadable_file'
		root := os.join_path(os.getwd(), '.build', 'vlint-unreadable-${os.getpid()}')
		os.mkdir_all(root)!
		defer { os.rmdir_all(root) or { panic(err) } }
		cfg := os.join_path(root, 'vlint.toml')
		os.write_file(cfg, input_test_config)!
		assert run_on_dir(root, cfg, '').ok
		target := os.join_path(root, 'target.v')
		os.write_file(target, 'module demo\n')!
		assert run_on_files(root, cfg, '', ['target.v']).ok
		bad := os.join_path(root, '${source}.v')
		mut rep := RunReport{}
		$if windows {
			// A directory at a configured file path is unreadable as a file even with elevated privileges.
			os.mkdir(os.join_path(root, 'Makefile'))!
			rep = run_on_dir(root, cfg, '')
		} $else {
			os.write_file(bad, 'module demo\n')!
			os.chmod(bad, 0o000)!
			rep = run_on_dir(root, cfg, '')
			if rep.ok {
				// Root can read mode-000 files. An unreadable discovered link still exercises the same boundary.
				os.chmod(bad, 0o600)!
				os.rm(bad)!
				os.symlink(os.join_path(root, 'missing.v'), bad)!
				defer { os.rm(bad) or { panic(err) } }
				rep = run_on_dir(root, cfg, '')
				assert rep.error_message.contains(bad)
				assert rep.error_message.contains(os.posix_get_error_msg(C.ENOENT))
				assert run_on_files(root, cfg, '', ['target.v']).error_code == 'VL-E004'
			} else {
				defer { os.chmod(bad, 0o600) or { panic(err) } }
				assert run_on_files(root, cfg, '', ['target.v']).error_code == 'VL-E004'
			}
		}
		obs := inject_zero_lint_report_frame(format_json(rep))
		check_engine_observation(mut ctx, case_id, obs)!
	}) or { panic(err) }
	assert res == 'passed'
}

fn test_run_rejects_non_files_and_non_directories_as_inputs() {
	root := os.join_path(os.getwd(), '.build', 'vlint-input-kind-${os.getpid()}')
	os.mkdir_all(root) or { panic(err) }
	defer { os.rmdir_all(root) or { panic(err) } }
	cfg := os.join_path(root, 'vlint.toml')
	os.write_file(cfg, input_test_config) or { panic(err) }
	os.mkdir(os.join_path(root, 'Makefile')) or { panic(err) }
	assert run_on_dir(root, cfg, '').error_code == 'VL-E004'
	report := run_on_files(root, cfg, '', ['Makefile'])
	assert report.error_code == 'VL-E004'
	assert report.error_message.contains('Makefile: not a regular file')
	assert run_on_dir(cfg, cfg, '').error_code == 'VL-E004'
}

fn test_disk_parser_resolves_imported_generated_variants_from_lint_root() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	root := os.join_path(os.getwd(), '.build', 'vlint-parser-root-${os.getpid()}')
	pkg := os.join_path(root, 'pkg')
	os.mkdir_all(pkg) or { panic(err) }
	defer { os.rmdir_all(root) or { panic(err) } }
	cfg := os.join_path(root, 'vlint.toml')
	os.write_file(cfg, input_test_config) or { panic(err) }
	os.write_file(os.join_path(pkg, 'pkg.v'), '@[generated]\nmodule pkg\npub type _Event = Value(int) | Empty\n') or {
		panic(err)
	}
	os.write_file(os.join_path(root, 'test_variant_test.v'), 'import pkg\nfn test_variant() {\n\te := pkg._Event.Value(7)\n\tassert e is pkg._Event.Value\n}\n') or {
		panic(err)
	}
	assert run_on_dir(root, cfg, '').ok
	assert run_on_files(root, cfg, '', ['test_variant_test.v']).ok
}

fn test_streaming_comptime_guard_accepts_fallback_from_context_with_rule_off() {
	mut sources := {
		'demo/decl.v':     'module demo\n\$if feature ? { fn optional_fn() {} }\n'
		'demo/caller.v':   'module demo\nfn caller() { optional_fn() }\n'
		'demo/fallback.v': 'module demo\nfn optional_fn() {}\n'
	}
	policy := config.Policy{
		overrides: [
			config.PathOverride{
				glob:  'demo/caller.v'
				rules: {
					'build-comptime-guard-mismatch': config.Severity.error
				}
			},
		]
	}
	build_sources := map[string]string{}
	defer {
		unsafe {
			sources.free()
			build_sources.free()
			policy.overrides[0].rules.free()
			policy.overrides.free()
		}
	}
	with_fallback := run_on_memory(policy, sources, build_sources, '')
	defer { release_baseline_fixture_findings(with_fallback.findings) }
	assert with_fallback.ok
	sources.delete('demo/fallback.v')
	without_fallback := run_on_memory(policy, sources, build_sources, '')
	defer { release_baseline_fixture_findings(without_fallback.findings) }
	assert without_fallback.findings.len == 1
	assert without_fallback.findings[0].rule_id == 'build-comptime-guard-mismatch'
	assert without_fallback.findings[0].file == 'demo/caller.v'
}

fn test_clean_source_exits_zero() {
	res := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'vlint-engine'
		test:     'vlint.engine.engine_test#test_clean_source_exits_zero'
		cases:    ['clean-source-exits-zero']
		level:    'unit'
	}, fn (mut ctx drift_v.DriftContext) ! {
		src_name := ctx.when_str('clean-source-exits-zero', 'source')!
		rep := run_on_memory(engine_policy(.error), {
			src_name: 'module demo\nfn add(a int, b int) int { return a + b }\n'
		}, map[string]string{}, '')
		check_engine_observation(mut ctx, 'clean-source-exits-zero', format_json(rep))!
	}) or { panic(err) }
	assert res == 'passed'
}

fn test_syntax_error_emits_vl000_without_panic() {
	res := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'vlint-engine'
		test:     'vlint.engine.engine_test#test_syntax_error_emits_vl000_without_panic'
		cases:    ['syntax-error-emits-vl000-without-panic']
		level:    'unit'
	}, fn (mut ctx drift_v.DriftContext) ! {
		src_name := ctx.when_str('syntax-error-emits-vl000-without-panic', 'source')!
		rep := run_on_memory(engine_policy(.error), {
			src_name: 'module demo\nfn broken( { return }\n'
		}, map[string]string{}, '')
		obs := inject_zero_lint_report_frame(format_json(rep))
		check_engine_observation(mut ctx, 'syntax-error-emits-vl000-without-panic', obs)!
		engine_require_nonempty_contains(mut ctx, 'syntax-error-emits-vl000-without-panic',
			'rule_ids')!
	}) or { panic(err) }
	assert res == 'passed'
}

const motivated_loop_alloc_source = 'module demo\nfn cold(xs []string) int {\n\tmut n := 0\n\tfor s in xs {\n\t\t// vlint:allow(mem-loop-alloc): cold startup path\n\t\tn += s.split(",").len\n\t}\n\treturn n\n}\n'

fn test_motivated_inline_suppression_silences_line() {
	res := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'vlint-engine'
		test:     'vlint.engine.engine_test#test_motivated_inline_suppression_silences_line'
		cases:    ['motivated-inline-suppression-silences-line']
		level:    'unit'
	}, fn (mut ctx drift_v.DriftContext) ! {
		src_name := ctx.when_str('motivated-inline-suppression-silences-line', 'source')!
		rep := run_on_memory(engine_policy(.error), {
			src_name: motivated_loop_alloc_source
		}, map[string]string{}, '')
		check_engine_observation(mut ctx, 'motivated-inline-suppression-silences-line', format_json(rep))!
	}) or { panic(err) }
	assert res == 'passed'
}

fn test_legacy_inline_suppression_does_not_silence_loop_alloc() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	src := motivated_loop_alloc_source.replace('vlint:allow(mem-loop-alloc)', 'vlint:allow(VL002)')
	rep := run_on_memory(engine_policy(.error), {
		'legacy_allow.v': src
	}, map[string]string{}, '')
	assert rep.exit_code == 1
	assert rep.suppressed_count == 0
	assert rep.findings.len == 1
	assert rep.findings[0].rule_id == 'mem-loop-alloc'
}

fn test_bare_inline_suppression_without_reason_fails() {
	res := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'vlint-engine'
		test:     'vlint.engine.engine_test#test_bare_inline_suppression_without_reason_fails'
		cases:    ['bare-inline-suppression-without-reason-fails']
		level:    'unit'
	}, fn (mut ctx drift_v.DriftContext) ! {
		src_name := ctx.when_str('bare-inline-suppression-without-reason-fails', 'source')!
		src := 'module demo\n// vlint:allow(mem-loop-alloc)\nfn ok() {}\n'
		rep := run_on_memory(engine_policy(.error), {
			src_name: src
		}, map[string]string{}, '')
		obs := inject_zero_lint_report_frame(format_json(rep))
		check_engine_observation(mut ctx, 'bare-inline-suppression-without-reason-fails', obs)!
		engine_require_nonempty_contains(mut ctx, 'bare-inline-suppression-without-reason-fails',
			'rule_ids')!
	}) or { panic(err) }
	assert res == 'passed'
}

fn test_warn_only_finding_exits_zero() {
	res := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'vlint-engine'
		test:     'vlint.engine.engine_test#test_warn_only_finding_exits_zero'
		cases:    ['warn-only-finding-exits-zero']
		level:    'unit'
	}, fn (mut ctx drift_v.DriftContext) ! {
		src_name := ctx.when_str('warn-only-finding-exits-zero', 'source')!
		src := 'module demo\nfn work(xs []string) int {\n\tmut n := 0\n\tfor s in xs {\n\t\tn += s.split(",").len\n\t}\n\treturn n\n}\n'
		rep := run_on_memory(engine_policy(.warn), {
			src_name: src
		}, map[string]string{}, '')
		check_engine_observation(mut ctx, 'warn-only-finding-exits-zero', format_json(rep))!
		engine_require_nonempty_contains(mut ctx, 'warn-only-finding-exits-zero', 'severities')!
	}) or { panic(err) }
	assert res == 'passed'
}

fn test_error_finding_exits_one() {
	res := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'vlint-engine'
		test:     'vlint.engine.engine_test#test_error_finding_exits_one'
		cases:    ['error-finding-exits-one']
		level:    'unit'
	}, fn (mut ctx drift_v.DriftContext) ! {
		src_name := ctx.when_str('error-finding-exits-one', 'source')!
		src := 'module demo\n#flag -ldl\nfn ok() {}\n'
		rep := run_on_memory(engine_policy(.error), {
			src_name: src
		}, map[string]string{}, '')
		check_engine_observation(mut ctx, 'error-finding-exits-one', format_json(rep))!
		engine_require_nonempty_contains(mut ctx, 'error-finding-exits-one', 'severities')!
	}) or { panic(err) }
	assert res == 'passed'
}

fn test_baseline_ratchet_tolerates_pinned_legacy() {
	res := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'vlint-engine'
		test:     'vlint.engine.engine_test#test_baseline_ratchet_tolerates_pinned_legacy'
		cases:    ['baseline-ratchet-tolerates-pinned-legacy']
		level:    'unit'
	}, fn (mut ctx drift_v.DriftContext) ! {
		src_name := ctx.when_str('baseline-ratchet-tolerates-pinned-legacy', 'source')!
		src := 'module demo\n#flag -ldl\nfn ok() {}\n'
		initial := run_on_memory(engine_policy(.error), {
			src_name: src
		}, map[string]string{}, '')
		baseline := format_baseline_jsonl(initial.findings)
		rep := run_on_memory(engine_policy(.error), {
			src_name: src
		}, map[string]string{}, baseline)
		check_engine_observation(mut ctx, 'baseline-ratchet-tolerates-pinned-legacy', format_json(rep))!
	}) or { panic(err) }
	assert res == 'passed'
}

fn test_baseline_ratchet_fails_on_new_violation() {
	res := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'vlint-engine'
		test:     'vlint.engine.engine_test#test_baseline_ratchet_fails_on_new_violation'
		cases:    ['baseline-ratchet-fails-on-new-violation']
		level:    'unit'
	}, fn (mut ctx drift_v.DriftContext) ! {
		src_name := ctx.when_str('baseline-ratchet-fails-on-new-violation', 'source')!
		legacy_src := 'module demo\n#flag -ldl\nfn ok() {}\n'
		initial := run_on_memory(engine_policy(.error), {
			src_name: legacy_src
		}, map[string]string{}, '')
		baseline := format_baseline_jsonl(initial.findings)
		grown_src := 'module demo\n#flag -ldl\nfn work(xs []string) int {\n\tmut n := 0\n\tfor s in xs {\n\t\tn += s.split(",").len\n\t}\n\treturn n\n}\n'
		rep := run_on_memory(engine_policy(.error), {
			src_name: grown_src
		}, map[string]string{}, baseline)
		check_engine_observation(mut ctx, 'baseline-ratchet-fails-on-new-violation', format_json(rep))!
	}) or { panic(err) }
	assert res == 'passed'
}

fn test_baseline_budget_suppresses_two_identical_findings_but_not_a_third() {
	file := 'flags.v'
	two := 'module demo\n#flag -ldl\n#flag -ldl\n'
	three := 'module demo\n#flag -ldl\n#flag -ldl\n#flag -ldl\n'
	policy := engine_policy(.off)
	mut sources := {
		file: two
	}
	build_sources := map[string]string{}
	defer {
		unsafe {
			sources.free()
			build_sources.free()
			policy.rules.free()
			policy.include.free()
		}
	}
	initial := run_on_memory(policy, sources, build_sources, '')
	defer { release_baseline_fixture_findings(initial.findings) }
	assert initial.findings.len == 2
	assert initial.findings[0].fingerprint == initial.findings[1].fingerprint
	baseline := format_baseline_jsonl(initial.findings)
	defer { unsafe { baseline.free() } }

	unchanged := run_on_memory(policy, sources, build_sources, baseline)
	defer { release_baseline_fixture_findings(unchanged.findings) }
	assert unchanged.ok
	assert unchanged.exit_code == 0
	assert unchanged.findings.len == 0
	assert unchanged.baseline_suppressed_count == 2

	sources[file] = three
	grown := run_on_memory(policy, sources, build_sources, baseline)
	defer { release_baseline_fixture_findings(grown.findings) }
	assert !grown.ok
	assert grown.exit_code == 1
	assert grown.baseline_suppressed_count == 2
	assert grown.findings.len == 1
	assert grown.findings[0].rule_id == 'ffi-c-flag-hazard'
	assert grown.findings[0].line == 4
	assert grown.findings[0].fingerprint == initial.findings[0].fingerprint
}

fn release_baseline_fixture_findings(findings []config.Finding) {
	unsafe {
		for item in findings {
			item.fingerprint.free()
		}
		findings.free()
	}
}

fn test_loop_invariant_alloc_resolves_sibling_retention_independent_of_caller_filename() {
	caller := 'module main
struct Holder {
mut:
	paths []string
}
fn work(entries []string) {
	paths := []string{len: 1, init: "stable/path"}
	mut ctx := Holder{}
	load_sweep_root_code_texts(".", paths, mut ctx)
	for e in entries {
		ctx.paths[0] = e
		for f in paths {
			use(f.split("/"))
		}
	}
}
'
	retaining := 'module main
fn load_sweep_root_code_texts(root string, paths []string, mut ctx Holder) {
	ctx.paths = paths
}
'
	nonretaining := 'module main
fn load_sweep_root_code_texts(root string, paths []string, mut ctx Holder) {
	copy_first(paths, mut ctx)
}
fn copy_first(paths []string, mut ctx Holder) {
	if paths.len > 0 {
		ctx.paths = [paths[0]]
	}
}
'
	policy := config.Policy{
		rules: {
			'mem-loop-invariant-alloc': config.Severity.warn
		}
	}
	build_sources := map[string]string{}
	defer {
		unsafe {
			policy.rules.free()
			build_sources.free()
		}
	}
	for path in ['cmd/drift/plan_compile_edges.v', 'cmd/drift/other.v']! {
		helper := 'cmd/drift/helpers.v'
		mut sources := {
			path:   caller
			helper: retaining
		}
		rejected := run_on_memory(policy, sources, build_sources, '')
		assert rejected.findings.len == 0
		release_baseline_fixture_findings(rejected.findings)

		sources[helper] = nonretaining
		accepted := run_on_memory(policy, sources, build_sources, '')
		assert accepted.findings.len == 1
		assert accepted.findings[0].file == path
		assert accepted.findings[0].rule_id == 'mem-loop-invariant-alloc'
		release_baseline_fixture_findings(accepted.findings)

		sources.delete(helper)
		unresolved := run_on_memory(policy, sources, build_sources, '')
		assert unresolved.findings.len == 0
		release_baseline_fixture_findings(unresolved.findings)
		unsafe { sources.free() }
	}
}

fn test_baseline_decodes_json_escapes_and_ignores_bad_records() {
	rows := r'{"file":"p/quote\"slash\\\u03bb\uD83D\uDC36.v","rule_id":"ffi-c\u002dflag-hazard","fingerprint":"k"}
{"fingerprint":"k","rule_id":"ffi-c-flag-hazard","file":"p/quote\"slash\\λ🐶.v"}
{"file":"literal\\u0000.v","rule_id":"ffi-c-flag-hazard","fingerprint":"k"}
{"file":"wrong.v","rule_id":false,"fingerprint":"k"}
{"file":"missing.v","rule_id":"ffi-c-flag-hazard"}
{"file":"trailing.v","rule_id":"ffi-c-flag-hazard","fingerprint":"k"} x
{"file":"truncated.v","rule_id":"ffi-c-flag-hazard","fingerprint":"k"
{"file":"badhex.v\uXX00more","rule_id":"ffi-c-flag-hazard","fingerprint":"k"}
{"file":"literal\\u0000.v\u0000suffix","rule_id":"ffi-c-flag-hazard","fingerprint":"k"}
[]'
	unicode_key := baseline_key('p/quote"slash\\λ🐶.v', 'ffi-c-flag-hazard', 'k')
	backslash_key := baseline_key(r'literal\u0000.v', 'ffi-c-flag-hazard', 'k')
	defer {
		unsafe {
			unicode_key.free()
			backslash_key.free()
		}
	}
	// The verification script runs this loop alone under LeakSanitizer.
	for _ in 0 .. 8 {
		counts := parse_baseline_jsonl(rows)
		assert counts.len == 2
		assert counts[unicode_key] == 2
		assert counts[backslash_key] == 1
		unsafe { counts.free() }
	}
}

fn test_vl000_reports_parser_error_position() {
	src := 'module demo\nfn broken( {'
	rep := run_on_memory(engine_policy(.off), {
		'broken.v': src
	}, map[string]string{}, '')
	assert rep.exit_code == 1
	assert rep.findings.len == 1
	finding := rep.findings[0]
	assert finding.file == 'broken.v'
	assert finding.rule_id == 'VL000'
	assert finding.line == 2
	assert finding.col == 12
	assert finding.message != ''
	assert finding.fingerprint == config.make_fingerprint('broken.v', 'VL000', 'fn broken( {')
}

fn test_baseline_rejects_non_json_whitespace_and_number_tokens() {
	rows := '{"file":"control.v","rule_id":"ffi-c-flag-hazard","fingerprint":"k","n":[0,-12.5e+2,true,null,{"nested":1E-2}]}
{"file":"ff.v",\f"rule_id":"ffi-c-flag-hazard","fingerprint":"k"}
{"file":"leading-zero.v","rule_id":"ffi-c-flag-hazard","fingerprint":"k","n":01}
{"file":"empty-fraction.v","rule_id":"ffi-c-flag-hazard","fingerprint":"k","n":1.}
{"file":"empty-exponent.v","rule_id":"ffi-c-flag-hazard","fingerprint":"k","n":1e+}
{"file":"nested-malformed.v","rule_id":"ffi-c-flag-hazard","fingerprint":"k","n":[{"nested":-01}]}
{"file":"adjacent-literals.v","rule_id":"ffi-c-flag-hazard","fingerprint":"k","n":[truefalse]}'
	key := baseline_key('control.v', 'ffi-c-flag-hazard', 'k')
	defer { unsafe { key.free() } }
	for _ in 0 .. 8 {
		counts := parse_baseline_jsonl(rows)
		assert counts.len == 1
		assert counts[key] == 1
		unsafe { counts.free() }
	}
}

fn test_baseline_uses_the_last_case_sensitive_member() {
	rows := r'{"file":"a.v","rule_id":"mem-loop-alloc","fingerprint":"old","fi\u006ce":"b.v","FILE":"wrong.v","rule_id":"ffi-c-flag-hazard","fingerprint":"new"}
{"file":"rejected.v","rule_id":"ffi-c-flag-hazard","fingerprint":"new","file":false}'
	first_key := baseline_key('a.v', 'mem-loop-alloc', 'old')
	last_key := baseline_key('b.v', 'ffi-c-flag-hazard', 'new')
	defer {
		unsafe {
			first_key.free()
			last_key.free()
		}
	}
	for _ in 0 .. 8 {
		counts := parse_baseline_jsonl(rows)
		assert counts.len == 1
		assert counts[first_key] == 0
		assert counts[last_key] == 1
		unsafe { counts.free() }
	}
}

fn test_format_summary_mixed_severity_tiebreak() {
	rep := RunReport{
		exit_code:                 1
		ok:                        false
		error_code:                ''
		findings:                  [
			config.Finding{
				file:     'a.v'
				line:     1
				col:      1
				rule_id:  'mem-loop-alloc'
				severity: .warn
			},
			config.Finding{
				file:     'a.v'
				line:     2
				col:      1
				rule_id:  'mem-loop-alloc'
				severity: .warn
			},
			config.Finding{
				file:     'b.v'
				line:     1
				col:      1
				rule_id:  'mem-loop-alloc'
				severity: .error
			},
			config.Finding{
				file:     'b.v'
				line:     2
				col:      1
				rule_id:  'mem-loop-alloc'
				severity: .error
			},
			config.Finding{
				file:     'c.v'
				line:     1
				col:      1
				rule_id:  'VL000'
				severity: .error
			},
			config.Finding{
				file:     'c.v'
				line:     2
				col:      1
				rule_id:  'VL000'
				severity: .error
			},
			config.Finding{
				file:     'd.v'
				line:     1
				col:      1
				rule_id:  'mem-append-uncapped-alloc'
				severity: .warn
			},
			config.Finding{
				file:     'd.v'
				line:     2
				col:      1
				rule_id:  'mem-append-uncapped-alloc'
				severity: .warn
			},
			config.Finding{
				file:     'd.v'
				line:     3
				col:      1
				rule_id:  'mem-append-uncapped-alloc'
				severity: .warn
			},
			config.Finding{
				file:     'e.v'
				line:     1
				col:      1
				rule_id:  'ffi-c-flag-hazard'
				severity: .error
			},
		]
		suppressed_count:          2
		baseline_suppressed_count: 1
	}

	txt := format_summary_text(rep)
	expected_txt := '10 diagnostics (5 errors, 5 warnings) [suppressed: 2, baseline: 1]\nmem-append-uncapped-alloc  warn   3\nVL000  error  2\nmem-loop-alloc  error  2\nmem-loop-alloc  warn   2\nffi-c-flag-hazard  error  1\n'
	assert txt == expected_txt

	js := format_summary_json(rep)
	decoded := json2.decode[json2.Any](js) or { panic(err) }
	m := decoded.as_map()
	assert (m['exit_code'] or { json2.Null{} }).int() == 1
	assert (m['ok'] or { json2.Null{} }).bool() == false
	assert (m['diagnostic_count'] or { json2.Null{} }).int() == 10
	assert (m['error_count'] or { json2.Null{} }).int() == 5
	assert (m['warn_count'] or { json2.Null{} }).int() == 5
	assert (m['suppressed_count'] or { json2.Null{} }).int() == 2
	assert (m['baseline_suppressed_count'] or { json2.Null{} }).int() == 1
	rules_arr := (m['rules'] or { json2.Null{} }).as_array()
	assert rules_arr.len == 5

	r0 := rules_arr[0].as_map()
	assert (r0['rule_id'] or { json2.Null{} }).str() == 'mem-append-uncapped-alloc'
	assert (r0['severity'] or { json2.Null{} }).str() == 'warn'
	assert (r0['count'] or { json2.Null{} }).int() == 3

	r1 := rules_arr[1].as_map()
	assert (r1['rule_id'] or { json2.Null{} }).str() == 'VL000'
	assert (r1['severity'] or { json2.Null{} }).str() == 'error'
	assert (r1['count'] or { json2.Null{} }).int() == 2

	r2 := rules_arr[2].as_map()
	assert (r2['rule_id'] or { json2.Null{} }).str() == 'mem-loop-alloc'
	assert (r2['severity'] or { json2.Null{} }).str() == 'error'
	assert (r2['count'] or { json2.Null{} }).int() == 2

	r3 := rules_arr[3].as_map()
	assert (r3['rule_id'] or { json2.Null{} }).str() == 'mem-loop-alloc'
	assert (r3['severity'] or { json2.Null{} }).str() == 'warn'
	assert (r3['count'] or { json2.Null{} }).int() == 2

	r4 := rules_arr[4].as_map()
	assert (r4['rule_id'] or { json2.Null{} }).str() == 'ffi-c-flag-hazard'
	assert (r4['severity'] or { json2.Null{} }).str() == 'error'
	assert (r4['count'] or { json2.Null{} }).int() == 1

	clean_txt := format_summary_text(RunReport{
		exit_code: 0
		ok:        true
	})
	assert clean_txt == '0 diagnostics (0 errors, 0 warnings)\n'

	err_txt := format_summary_text(RunReport{
		exit_code:     2
		ok:            false
		error_code:    'VL-E001'
		error_message: 'VL-E001: policy file not found: vlint.toml'
	})
	assert err_txt == 'VL-E001: policy file not found: vlint.toml\n'
}

fn test_run_on_files_preserves_same_dir_float_guard_and_filters_siblings() {
	pid := os.getpid()
	tmp_root := os.join_path(os.temp_dir(), 'vlint_run_on_files_${pid}')
	os.rmdir_all(tmp_root) or { unsafe { err.free() } }
	pkg_dir := os.join_path(tmp_root, 'pkg')
	os.mkdir_all(pkg_dir) or { panic(err) }
	defer {
		os.rmdir_all(tmp_root) or { unsafe { err.free() } }
	}

	cfg_path := os.join_path(tmp_root, 'vlint.toml')
	cfg_toml := 'version = 2\n\n[profile]\ngc_none = true\n\n[paths]\ninclude = ["pkg/**/*.v"]\nexclude = ["pkg/excluded_*.v"]\n\n[rules]\nffi-c-flag-hazard = "error"\nmem-loop-alloc = "error"\nffi-float-cast-unchecked = "error"\n'
	os.write_file(cfg_path, cfg_toml) or { panic(err) }

	// A policy-eligible sibling (even _test.v) provides a float guard. Its c-flag
	// finding, bare inline allow (VL000), and suppressed finding must not count.
	guard_src := 'module pkg\n\nimport math\n\n#flag -ldl\n\n// vlint:allow(mem-loop-alloc)\nfn is_safe_float(x f64) bool {\n\treturn !math.is_nan(x) && !math.is_inf(x, 0)\n}\n\nfn sibling_suppressed(xs []string) int {\n\tmut n := 0\n\tfor s in xs {\n\t\t// vlint:allow(mem-loop-alloc): sibling suppressed must not leak into target counts\n\t\tn += s.split(",").len\n\t}\n\treturn n\n}\n'
	os.write_file(os.join_path(pkg_dir, 'guard_helper_test.v'), guard_src) or { panic(err) }

	// Sibling with syntax error (VL000) must also be filtered out before exit_code calculation.
	os.write_file(os.join_path(pkg_dir, 'broken_sibling.v'), 'module pkg\nfn broken( { return }\n') or {
		panic(err)
	}

	// Excluded sibling defines another guard that must NOT be loaded because pol.should_lint_path excludes it.
	excluded_src := 'module pkg\n\nimport math\n\nfn is_excluded_guard(x f64) bool {\n\treturn !math.is_nan(x) && !math.is_inf(x, 0)\n}\n'
	os.write_file(os.join_path(pkg_dir, 'excluded_guard.v'), excluded_src) or { panic(err) }

	target_src := 'module pkg\n\nfn to_int_checked(x f64) int {\n\tif !is_safe_float(x) {\n\t\treturn 0\n\t}\n\treturn int(x)\n}\n'
	os.write_file(os.join_path(pkg_dir, 'target.v'), target_src) or { panic(err) }

	rep := run_on_files(tmp_root, cfg_path, '', ['pkg/target.v'])
	assert rep.exit_code == 0
	assert rep.ok == true
	assert rep.error_code == ''
	assert rep.findings.len == 0
	assert rep.suppressed_count == 0
	assert rep.baseline_suppressed_count == 0

	// A guard in an excluded sibling cannot suppress ffi-float-cast-unchecked.
	unguarded_src := 'module pkg\n\nfn to_int_excluded_guard(x f64) int {\n\tif !is_excluded_guard(x) {\n\t\treturn 0\n\t}\n\treturn int(x)\n}\n'
	os.write_file(os.join_path(pkg_dir, 'target_unguarded.v'), unguarded_src) or { panic(err) }
	rep_unguarded := run_on_files(tmp_root, cfg_path, '', ['pkg/target_unguarded.v'])
	assert rep_unguarded.exit_code == 1
	assert rep_unguarded.ok == false
	assert rep_unguarded.findings.len == 1
	assert rep_unguarded.findings[0].rule_id == 'ffi-float-cast-unchecked'
	assert rep_unguarded.findings[0].file == 'pkg/target_unguarded.v'
	assert rep_unguarded.suppressed_count == 0

	// Fail-closed VL-E003 checks on empty list and missing path.
	rep_empty := run_on_files(tmp_root, cfg_path, '', []string{})
	assert rep_empty.exit_code == 2
	assert rep_empty.error_code == 'VL-E003'

	rep_missing := run_on_files(tmp_root, cfg_path, '', ['pkg/does_not_exist.v'])
	assert rep_missing.exit_code == 2
	assert rep_missing.error_code == 'VL-E003'
}

fn test_run_on_dir_unbaselined_ignores_existing_baseline() {
	tmp_root := os.join_path(os.temp_dir(), 'vlint-unbaselined-test-${os.getpid()}')
	pkg_dir := os.join_path(tmp_root, 'pkg')
	os.rmdir_all(tmp_root) or { unsafe { err.free() } }
	os.mkdir_all(pkg_dir) or { panic(err) }
	defer {
		os.rmdir_all(tmp_root) or { unsafe { err.free() } }
	}

	cfg_path := os.join_path(tmp_root, 'vlint.toml')
	base_path := os.join_path(tmp_root, '.vlint-baseline.jsonl')
	cfg_toml := 'version = 2\n\n[profile]\ngc_none = true\n\n[paths]\ninclude = ["pkg/**/*.v"]\n\n[baseline]\npath = ".vlint-baseline.jsonl"\n\n[rules]\nffi-c-flag-hazard = "error"\n'
	os.write_file(cfg_path, cfg_toml) or { panic(err) }
	os.write_file(os.join_path(pkg_dir, 'a.v'), 'module pkg\n#flag -ldl\nfn a() {}\n') or {
		panic(err)
	}

	first := run_on_dir_unbaselined(tmp_root, cfg_path)
	assert first.findings.len == 1
	os.write_file(base_path, format_baseline_jsonl(first.findings)) or { panic(err) }

	// Normal run suppresses the pinned finding via baseline.
	baselined := run_on_dir(tmp_root, cfg_path, '')
	assert baselined.exit_code == 0
	assert baselined.findings.len == 0
	assert baselined.baseline_suppressed_count == 1

	// Unbaselined run (used by --write-baseline) still sees the full finding set.
	regen := run_on_dir_unbaselined(tmp_root, cfg_path)
	assert regen.findings.len == 1
	assert regen.baseline_suppressed_count == 0
}

const ratchet_legacy_source = 'module demo\n#flag -ldl\n'
const ratchet_grown_source = 'module demo\n#flag -ldl\n#flag -O2\n'
const stale_allow_source = 'module demo\n// vlint:allow(ffi-c-flag-hazard): only needed for removed flag\nfn ok() {}\n'

fn test_write_baseline_refuses_parse_errors() {
	case_id := 'write-baseline-refuses-parse-errors'
	res := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'vlint-engine'
		test:     'vlint.engine.engine_test#test_write_baseline_refuses_parse_errors'
		cases:    [case_id]
		level:    'unit'
	}, fn [case_id] (mut ctx drift_v.DriftContext) ! {
		assert ctx.when_str(case_id, 'operation')! == 'write-baseline'
		assert ctx.when_str(case_id, 'format')! == 'json'
		source := ctx.when_str(case_id, 'source')!
		rep := run_on_memory(engine_policy(.error), {
			source: 'module demo\nfn broken( { return }\n'
		}, map[string]string{}, '')
		assert rep.findings[0].rule_id == 'VL000'
		obs := inject_zero_lint_report_frame(format_json(validate_baseline_write(rep)))
		check_engine_observation(mut ctx, case_id, obs)!
	}) or { panic(err) }
	assert res == 'passed'
}

fn test_check_baseline_flags_stale_entry() {
	case_id := 'check-baseline-flags-stale-entry'
	res := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'vlint-engine'
		test:     'vlint.engine.engine_test#test_check_baseline_flags_stale_entry'
		cases:    [case_id]
		level:    'unit'
	}, fn [case_id] (mut ctx drift_v.DriftContext) ! {
		assert ctx.when_str(case_id, 'operation')! == 'check-baseline'
		assert ctx.when_str(case_id, 'baseline')! == 'pinned-legacy'
		assert ctx.when_str(case_id, 'format')! == 'json'
		source := ctx.when_str(case_id, 'source')!
		pol := engine_policy(.off)
		legacy := run_on_memory(pol, {
			source: ratchet_legacy_source
		}, map[string]string{}, '')
		baseline := format_baseline_jsonl(legacy.findings)
		clean := run_on_memory(pol, {
			source: 'module demo\n'
		}, map[string]string{}, '')
		assert clean.ok
		rep := check_baseline_report(clean, baseline)
		assert rep.findings.all(it.file == source && it.message.starts_with('stale baseline entry for ffi-c-flag-hazard'))
		obs := inject_zero_lint_report_frame(format_json(rep))
		check_engine_observation(mut ctx, case_id, obs)!
	}) or { panic(err) }
	assert res == 'passed'
}

fn test_prune_baseline_intersects_without_adding_debt() {
	case_id := 'prune-baseline-intersects-without-adding-debt'
	res := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'vlint-engine'
		test:     'vlint.engine.engine_test#test_prune_baseline_intersects_without_adding_debt'
		cases:    [case_id]
		level:    'unit'
	}, fn [case_id] (mut ctx drift_v.DriftContext) ! {
		assert ctx.when_str(case_id, 'operation')! == 'prune-baseline'
		assert ctx.when_str(case_id, 'baseline')! == 'pinned-legacy-plus-stale'
		assert ctx.when_str(case_id, 'format')! == 'json'
		source := ctx.when_str(case_id, 'source')!
		root := os.join_path(os.getwd(), '.build', 'vlint-prune-${os.getpid()}')
		os.mkdir_all(root)!
		defer { os.rmdir_all(root) or { panic(err) } }
		cfg := os.join_path(root, 'vlint.toml')
		path := os.join_path(root, 'baseline.jsonl')
		os.write_file(cfg, input_test_config)!
		legacy := run_on_memory(engine_policy(.off), {
			source: ratchet_legacy_source
		},
			map[string]string{}, '')
		pinned := format_baseline_jsonl(legacy.findings)
		mut baseline := pinned + '{"file":"gone.v","rule_id":"ffi-c-flag-hazard","fingerprint":"stale"}\n'
		baseline += pinned // A second copy of the legacy row is stale too.
		os.write_file(path, baseline)!
		os.write_file(os.join_path(root, source), ratchet_grown_source)!
		assert run_on_dir_unbaselined(root, cfg).findings.len == 2
		rep, kept, pruned := prune_baseline_on_dir(root, cfg, 'baseline.jsonl', RunOptions{})!
		assert kept == 1
		assert pruned == 2
		assert os.read_file(path)! == pinned
		check_engine_observation(mut ctx, case_id, format_json(rep))!
	}) or { panic(err) }
	assert res == 'passed'
}

fn test_check_suppressions_flags_stale_allow_only_when_enabled() {
	case_id := 'check-suppressions-flags-stale-allow-only-when-enabled'
	res := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'vlint-engine'
		test:     'vlint.engine.engine_test#test_check_suppressions_flags_stale_allow_only_when_enabled'
		cases:    [case_id]
		level:    'unit'
	}, fn [case_id] (mut ctx drift_v.DriftContext) ! {
		assert ctx.when_str(case_id, 'operation')! == 'lint-check-suppressions'
		assert ctx.when_str(case_id, 'format')! == 'json'
		source := ctx.when_str(case_id, 'source')!
		sources := {
			source: stale_allow_source
		}
		pol := engine_policy(.off)
		assert run_on_memory(pol, sources, map[string]string{}, '').findings.len == 0
		rep := run_on_memory_with_options(pol, sources, map[string]string{}, '', RunOptions{
			check_suppressions: true
		})
		assert rep.findings.all(it.line == 2 && it.message.starts_with('stale inline suppression'))
		check_engine_observation(mut ctx, case_id, format_json(rep))!
		engine_require_nonempty_contains(mut ctx, case_id, 'rule_ids')!
	}) or { panic(err) }
	assert res == 'passed'
}

fn test_sarif_format_renders_findings() {
	case_id := 'sarif-format-renders-findings'
	res := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'vlint-engine'
		test:     'vlint.engine.engine_test#test_sarif_format_renders_findings'
		cases:    [case_id]
		level:    'unit'
	}, fn [case_id] (mut ctx drift_v.DriftContext) ! {
		assert ctx.when_str(case_id, 'operation')! == 'lint'
		assert ctx.when_str(case_id, 'format')! == 'sarif'
		source := ctx.when_str(case_id, 'source')!
		rep := run_on_memory(engine_policy(.off), {
			source: ratchet_legacy_source
		},
			map[string]string{}, '')
		decoded := json2.decode[json2.Any](format_sarif(rep))!
		payload := decoded.as_map()
		assert payload['version']!.str() == '2.1.0'
		runs := payload['runs']!.as_array()
		assert runs.len == 1
		run := runs[0].as_map()
		results := run['results']!.as_array()
		assert results.len >= 1
		assert results[0].as_map()['ruleId']!.str() == 'ffi-c-flag-hazard'
		obs := '{"exit_code":${rep.exit_code},"ok":${rep.ok},"diagnostic_count":${results.len}}'
		check_engine_observation(mut ctx, case_id, obs)!
	}) or { panic(err) }
	assert res == 'passed'
}

fn test_sarif_rule_origin_is_optional() ! {
	findings := [config.Finding{ rule_id: 'mem-loop-defer-hazard' },
		config.Finding{ rule_id: 'ffi-c-flag-hazard' },
		config.Finding{ rule_id: 'mem-posix-stat-leak' }]
	defer { unsafe { findings.free() } }
	sarif := format_sarif(RunReport{ findings: findings })
	defer { unsafe { sarif.free() } }
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	decoded := json2.decode[json2.Any](sarif)!
	run := decoded.as_map()['runs']!.as_array()[0].as_map()
	descriptors := run['tool']!.as_map()['driver']!.as_map()['rules']!.as_array()
	assert descriptors.len == 3
	invariant := descriptors[0].as_map()
	assert invariant['id']!.str() == 'ffi-c-flag-hazard'
	default_props := invariant['properties']!.as_map()
	assert 'origin' !in default_props
	assert 'upstream_issue' !in default_props
	compiler := descriptors[1].as_map()
	assert compiler['id']!.str() == 'mem-loop-defer-hazard'
	props := compiler['properties']!.as_map()
	assert props['category']!.str() == 'memory'
	assert props['origin']!.str() == 'compiler_bug'
	assert 'upstream_issue' !in props
	stat := descriptors[2].as_map()
	assert stat['id']!.str() == 'mem-posix-stat-leak'
	stat_props := stat['properties']!.as_map()
	assert stat_props['origin']!.str() == 'compiler_bug'
	assert stat_props['upstream_issue']!.str() == 'https://github.com/vlang/v/issues/33522'
}

fn test_baseline_atomic_write_does_not_replace_a_baseline_on_failure() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	root := os.join_path(os.getwd(), '.build', 'vlint-baseline-write-${os.getpid()}')
	os.mkdir_all(root) or { panic(err) }
	defer { os.rmdir_all(root) or { panic(err) } }
	path := os.join_path(root, 'baseline.jsonl')
	broken := run_on_memory(config.Policy{}, {
		'broken.v': 'module demo\nfn broken( { return }\n'
	}, map[string]string{}, '')
	invalid := write_baseline_atomic(path, broken) or {
		assert err.msg() == 'VL-E005: refusing to write baseline while parse/suppression errors (VL000) are present'
		unsafe { err.free() }
		-1
	}
	assert invalid == -1
	assert (os.ls(root) or { panic(err) }).len == 0

	rep := run_on_memory(engine_policy(.off), {
		'legacy.v': ratchet_legacy_source
	},
		map[string]string{}, '')
	want := format_baseline_jsonl(rep.findings)
	os.write_file(path, 'old baseline') or { panic(err) }
	assert (write_baseline_atomic(path, rep) or { panic(err) }) == 1
	assert (os.read_file(path) or { panic(err) }) == want
	assert (write_baseline_atomic(path, broken) or {
		unsafe { err.free() }
		-1
	}) == -1
	failed := fail_report('VL-E004', 'VL-E004: cannot read input')
	assert (write_baseline_atomic(path, failed) or {
		assert err.msg() == failed.error_message
		unsafe { err.free() }
		-1
	}) == -1
	assert (os.read_file(path) or { panic(err) }) == want
	subdir := os.join_path(root, 'existing-directory')
	os.mkdir(subdir) or { panic(err) }
	assert (write_baseline_atomic(subdir, rep) or {
		assert err.msg().starts_with('VL-E005:')
		unsafe { err.free() }
		-1
	}) == -1
	assert (os.ls(subdir) or { panic(err) }).len == 0
	assert (os.ls(root) or { panic(err) }).len == 2
}

fn test_strict_baseline_rejects_bad_rows_and_preserves_input_errors() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	clean := RunReport{ ok: true }
	for baseline in ['{', '{"file":"a.v","rule_id":"ffi-c-flag-hazard"}',
		'{"file":"a.v","rule_id":"ffi-c-flag-hazard","fingerprint":false}',
		'{"file":"a.v","rule_id":"VL000","fingerprint":"k"}']! {
		rep := check_baseline_report(clean, baseline)
		assert rep.exit_code == 2 && rep.error_code == 'VL-E005'
		assert rep.findings.len == 0
		_, kept, _ := prune_baseline_jsonl(clean, baseline) or {
			assert err.msg().starts_with('VL-E005:')
			unsafe { err.free() }
			'', -1, 0
		}
		assert kept == -1
	}
	assert check_baseline_report(clean, '\r\n\n').ok
	failed := fail_report('VL-E004', 'VL-E004: cannot read input')
	assert check_baseline_report(failed, '{').error_code == 'VL-E004'
}

fn test_disk_check_and_prune_never_modify_invalid_baseline() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	root := os.join_path(os.getwd(), '.build', 'vlint-strict-baseline-${os.getpid()}')
	os.mkdir_all(root) or { panic(err) }
	defer { os.rmdir_all(root) or { panic(err) } }
	cfg := os.join_path(root, 'vlint.toml')
	os.write_file(cfg, input_test_config + '\n[baseline]\npath = "baseline.jsonl"\n') or {
		panic(err)
	}
	path := os.join_path(root, 'baseline.jsonl')
	src := os.join_path(root, 'legacy.v')
	os.write_file(src, ratchet_legacy_source) or { panic(err) }
	opts := RunOptions{ max_jobs: 1 }
	assert check_baseline_on_dir(root, cfg, '', opts).error_code == 'VL-E005'
	_, kept, _ := prune_baseline_on_dir(root, cfg, path, opts) or {
		assert err.msg().starts_with('VL-E005:')
		unsafe { err.free() }
		RunReport{}, -1, 0
	}
	assert kept == -1 && !os.exists(path)
	rep := run_on_dir_unbaselined(root, cfg)
	pinned := format_baseline_jsonl(rep.findings)
	os.write_file(path, pinned + 'malformed\n') or { panic(err) }
	assert check_baseline_on_dir(root, cfg, '', opts).error_code == 'VL-E005'
	_, invalid_kept, _ := prune_baseline_on_dir(root, cfg, '', opts) or {
		assert err.msg().starts_with('VL-E005:')
		unsafe { err.free() }
		RunReport{}, -1, 0
	}
	assert invalid_kept == -1
	assert (os.read_file(path) or { panic(err) }) == pinned + 'malformed\n'
	os.write_file(path, pinned + pinned) or { panic(err) }
	stale := check_baseline_on_dir(root, cfg, '', opts)
	assert stale.exit_code == 1 && stale.findings.len == 1
	assert (os.read_file(path) or { panic(err) }) == pinned + pinned
	os.write_file(path, pinned) or { panic(err) }
	assert check_baseline_on_dir(root, cfg, '', opts).ok
	os.write_file(src, 'module demo\nfn broken( { return }\n') or { panic(err) }
	assert check_baseline_on_dir(root, cfg, '', opts).error_code == 'VL-E005'
	_, broken_kept, _ := prune_baseline_on_dir(root, cfg, path, opts) or {
		assert err.msg().starts_with('VL-E005:')
		unsafe { err.free() }
		RunReport{}, -1, 0
	}
	assert broken_kept == -1
	assert (os.read_file(path) or { panic(err) }) == pinned
}

fn test_audit_skips_off_gated_unknown_and_unparseable_directives() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	pol := config.Policy{
		v_range: config.parse_v_version_range('0.5.2') or { panic(err) }
		rules:   {
			'ffi-c-flag-hazard':         config.Severity.error
			'mem-arena-protocol-hazard': config.Severity.error
		}
	}
	opts := RunOptions{ check_suppressions: true }
	rep := run_on_memory_with_options(pol, {
		'ignored.v': 'module demo\n// vlint:allow(mem-arena-protocol-hazard): gated\n// vlint:allow(mem-loop-alloc): disabled\n// vlint:allow(mem-unknown-rule-bug): unknown\n// vlint:allow(): not an ID\n'
		'broken.v':  'module demo\n// vlint:allow(ffi-c-flag-hazard): cannot audit\nfn broken( { return }\n'
		'used.v':    'module demo\n// vlint:allow(ffi-c-flag-hazard): on next line\n#flag -O2\n#flag -ldl // vlint:allow(ffi-c-flag-hazard): on same line\n'
	}, map[string]string{}, '', opts)
	assert rep.suppressed_count == 2
	assert rep.findings.len == 1
	assert rep.findings[0].file == 'broken.v' && rep.findings[0].rule_id == 'VL000'
	assert !rep.findings[0].message.starts_with('stale inline suppression')
}

fn test_audit_with_files_excludes_sibling_directives() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	root := os.join_path(os.getwd(), '.build', 'vlint-audit-files-${os.getpid()}')
	os.mkdir_all(root) or { panic(err) }
	defer { os.rmdir_all(root) or { panic(err) } }
	cfg := os.join_path(root, 'vlint.toml')
	os.write_file(cfg, input_test_config) or { panic(err) }
	os.write_file(os.join_path(root, 'target.v'), 'module demo\n') or { panic(err) }
	os.write_file(os.join_path(root, 'sibling.v'), stale_allow_source) or { panic(err) }
	opts := RunOptions{ check_suppressions: true }
	rep := run_on_files_with_options(root, cfg, '', ['target.v'], opts)
	assert rep.ok && rep.findings.len == 0
	assert run_on_dir_with_options(root, cfg, '', opts).findings[0].file == 'sibling.v'
}

fn test_github_escapes_properties_and_workflow_command_data() {
	rep := RunReport{
		error_code:    'VL-E004'
		error_message: 'read\r\nfailed at 10%'
		findings:      [
			config.Finding{
				file:     'a:b,c%\n.v'
				line:     2
				col:      3
				end_line: 4
				end_col:  5
				rule_id:  'ffi-c-flag-hazard'
				severity: .warn
				message:  'bad %,:\r\n::error::not a command'
			},
		]
	}
	text := format_github(rep)
	defer { unsafe { text.free() } }
	assert text == '::error title=VL-E004::read%0D%0Afailed at 10%25\n::warning file=a%3Ab%2Cc%25%0A.v,line=2,col=3,endLine=4,endColumn=5,title=ffi-c-flag-hazard::bad %25,:%0D%0A::error::not a command\n'
}

fn test_json_and_sarif_render_ranges_and_sarif_reports_input_failure() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	point := config.Finding{
		file:     'pkg\\space #.v'
		line:     10
		col:      2
		rule_id:  'VL000'
		severity: .error
		message:  'bad\b syntax'
	}
	span := config.Finding{
		...point
		end_line: 11
		end_col:  3
		rule_id:  'ffi-c-flag-hazard'
		severity: .warn
	}
	rep := RunReport{ findings: [span, point, span] }
	flat_json := json2.decode[json2.Any](format_json(rep)) or { panic(err) }
	m := flat_json.as_map()
	assert (m['schema_version'] or { panic('missing schema version') }).int() == 1
	diags := (m['diagnostics'] or { panic('missing diagnostics') }).as_array()
	assert (diags[0].as_map()['end_col'] or { panic('missing range') }).int() == 3
	assert (diags[1].as_map()['end_line'] or { panic('missing point range') }).int() == 10
	sarif := format_sarif(rep)
	assert sarif.contains('"rules":[{"id":"VL000","name":"parse-or-directive-error"},{"id":"ffi-c-flag-hazard","name":"ffi-c-flag-hazard"')
	assert sarif.contains('"properties":{"category":"ffi","impact":"portability","risk":"high","tags":["ffi","portability","risk:high"]}')
	assert sarif.contains('"uri":"pkg/space%20%23.v"')
	assert sarif.contains('"startLine":10,"startColumn":2,"endLine":11,"endColumn":3')
	assert sarif.contains('"startLine":10,"startColumn":2,"endLine":10,"endColumn":2')
	assert sarif.contains('"level":"warning"')
	assert sarif.contains(r'"text":"bad\u0008 syntax"')
	failed := format_sarif(fail_report('VL-E004', 'VL-E004: cannot read input'))
	assert failed.contains('"executionSuccessful":false')
	assert failed.contains('"toolExecutionNotifications":[{"level":"error","descriptor":{"id":"VL-E004"}')
}

fn test_jobs_one_caps_workers_and_preserves_diagnostics() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	mut sources := map[string]string{}
	mut paths := []string{cap: 16}
	for i in 0 .. 16 {
		path := jobs_fixture_path(i)
		paths << path
		sources[path] = ratchet_legacy_source
	}
	mut shards, split := lint_shards(paths, sources, false, 1)
	defer {
		for mut shard in shards {
			shard.free()
		}
	}
	assert shards.len == 1 && !split
	pol := engine_policy(.off)
	single := run_on_memory_with_options(pol, sources, map[string]string{}, '', RunOptions{
		max_jobs: 1
	})
	automatic := run_on_memory(pol, sources, map[string]string{}, '')
	assert single.findings.len == 16
	assert format_json(single) == format_json(automatic)
}

fn jobs_fixture_path(i int) string {
	return 'dir${i % 4}/a${i}.v'
}

fn test_memory_lowering_depends_on_effective_rules_for_each_path() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	pol := config.Policy{
		v_range:   config.parse_v_version_range('0.5.2') or { panic(err) }
		rules:     {
			'ffi-c-flag-hazard':         config.Severity.error
			'mem-arena-protocol-hazard': config.Severity.error
		}
		overrides: [
			config.PathOverride{
				glob:  'memory.v'
				rules: {
					'mem-direct-array-oob': config.Severity.error
				}
			},
		]
	}
	assert !pol.any_rule_requires_lowering('ffi_only.v')
	assert pol.any_rule_requires_lowering('memory.v')
	source := 'module demo\n#flag -ldl\n@[direct_array_access]\nfn read(xs []int) {\n\tfor i in 0 .. xs.len {\n\t\t_ = xs[i + 1]\n\t}\n}\n'
	rep := run_on_memory(pol, {
		'ffi_only.v': source
		'memory.v':   source
	}, map[string]string{},
		'')
	assert rep.findings.len == 3
	assert rep.findings[0].file == 'ffi_only.v' && rep.findings[0].rule_id == 'ffi-c-flag-hazard'
	assert rep.findings[2].file == 'memory.v' && rep.findings[2].rule_id == 'mem-direct-array-oob'
}

fn test_count_matched_files_uses_tree_discovery_and_existing_build_paths() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	root := os.join_path(os.getwd(), '.build', 'vlint-count-inputs-${os.getpid()}')
	os.mkdir_all(os.join_path(root, 'pkg')) or { panic(err) }
	defer { os.rmdir_all(root) or { panic(err) } }
	pol := config.Policy{
		include:     ['pkg/**/*.v']
		exclude:     ['pkg/ignored.v']
		build_files: ['Makefile', 'missing.mk', 'Makefile']
	}
	assert (count_matched_files(root, pol) or { panic(err) }) == 0
	os.write_file(os.join_path(root, 'root.v'), '') or { panic(err) }
	os.write_file(os.join_path(root, 'pkg', 'ignored.v'), '') or { panic(err) }
	os.write_file(os.join_path(root, 'pkg', 'matched.v'), '') or { panic(err) }
	os.write_file(os.join_path(root, 'Makefile'), '') or { panic(err) }
	os.mkdir_all(os.join_path(root, '.build', 'pkg')) or { panic(err) }
	os.write_file(os.join_path(root, '.build', 'pkg', 'not-discovered.v'), '') or { panic(err) }
	assert (count_matched_files(root, pol) or { panic(err) }) == 2
}

const warn_only_loop_source = 'module demo\nfn work(xs []string) int {\n\tmut n := 0\n\tfor s in xs {\n\t\tn += s.split(",").len\n\t}\n\treturn n\n}\n'

fn test_fail_on_warn_exits_one_on_residual_warning() {
	case_id := 'fail-on-warn-exits-one-on-residual-warning'
	res := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'vlint-engine'
		test:     'vlint.engine.engine_test#test_fail_on_warn_exits_one_on_residual_warning'
		cases:    [case_id]
		level:    'unit'
	}, fn [case_id] (mut ctx drift_v.DriftContext) ! {
		assert ctx.when_str(case_id, 'operation')! == 'lint-fail-on-warn'
		assert ctx.when_str(case_id, 'format')! == 'json'
		src_name := ctx.when_str(case_id, 'source')!
		rep := run_on_memory_with_options(engine_policy(.warn), {
			src_name: warn_only_loop_source
		}, map[string]string{}, '', RunOptions{
			fail_on_warn: true
		})
		// Report severities stay warn/warning across all four renderers while exit_code is 1.
		assert format_text(rep).contains(': warn [mem-loop-alloc] ')
		assert format_github(rep).starts_with('::warning file=')
		assert format_sarif(rep).contains('"level":"warning"')
		assert format_summary_text(rep).contains('(0 errors, 1 warnings)')
		assert format_summary_json(rep).contains('"exit_code":1,"ok":false')
		check_engine_observation(mut ctx, case_id, format_json(rep))!
		engine_require_nonempty_contains(mut ctx, case_id, 'severities')!
	}) or { panic(err) }
	assert res == 'passed'
}

fn test_fail_on_warn_exits_zero_when_warnings_suppressed_or_baselined() {
	case_id := 'fail-on-warn-exits-zero-when-warnings-suppressed-or-baselined'
	res := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'vlint-engine'
		test:     'vlint.engine.engine_test#test_fail_on_warn_exits_zero_when_warnings_suppressed_or_baselined'
		cases:    [case_id]
		level:    'unit'
	}, fn [case_id] (mut ctx drift_v.DriftContext) ! {
		assert ctx.when_str(case_id, 'operation')! == 'lint-fail-on-warn'
		assert ctx.when_str(case_id, 'baseline')! == 'pinned-warn'
		assert ctx.when_str(case_id, 'format')! == 'json'
		src_name := ctx.when_str(case_id, 'source')!
		src := 'module demo\nfn work(xs []string) int {\n\tmut n := 0\n\tfor s in xs {\n\t\t// vlint:allow(mem-loop-alloc): cold path\n\t\tn += s.split(",").len\n\t\tn += s.split(";").len\n\t}\n\treturn n\n}\n'
		pol := engine_policy(.warn)
		initial := run_on_memory(pol, {
			src_name: src
		}, map[string]string{}, '')
		assert initial.findings.len == 1 && initial.suppressed_count == 1
		baseline := format_baseline_jsonl(initial.findings)
		rep := run_on_memory_with_options(pol, {
			src_name: src
		}, map[string]string{}, baseline, RunOptions{
			fail_on_warn: true
		})
		check_engine_observation(mut ctx, case_id, format_json(rep))!
	}) or { panic(err) }
	assert res == 'passed'
}

fn test_fail_on_warn_exits_zero_on_clean_source() {
	case_id := 'fail-on-warn-exits-zero-on-clean-source'
	res := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'vlint-engine'
		test:     'vlint.engine.engine_test#test_fail_on_warn_exits_zero_on_clean_source'
		cases:    [case_id]
		level:    'unit'
	}, fn [case_id] (mut ctx drift_v.DriftContext) ! {
		assert ctx.when_str(case_id, 'operation')! == 'lint-fail-on-warn'
		assert ctx.when_str(case_id, 'format')! == 'json'
		src_name := ctx.when_str(case_id, 'source')!
		rep := run_on_memory_with_options(engine_policy(.warn), {
			src_name: 'module demo\nfn add(a int, b int) int { return a + b }\n'
		}, map[string]string{}, '', RunOptions{
			fail_on_warn: true
		})
		check_engine_observation(mut ctx, case_id, format_json(rep))!
	}) or { panic(err) }
	assert res == 'passed'
}

fn test_fail_on_warn_preserves_exit_two_on_unreadable_source() {
	case_id := 'fail-on-warn-preserves-exit-two-on-unreadable-source'
	res := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'vlint-engine'
		test:     'vlint.engine.engine_test#test_fail_on_warn_preserves_exit_two_on_unreadable_source'
		cases:    [case_id]
		level:    'unit'
	}, fn [case_id] (mut ctx drift_v.DriftContext) ! {
		assert ctx.when_str(case_id, 'operation')! == 'lint-fail-on-warn'
		assert ctx.when_str(case_id, 'format')! == 'json'
		source := ctx.when_str(case_id, 'source')!
		root := os.join_path(os.getwd(), '.build', 'vlint-fow-unreadable-${os.getpid()}')
		os.mkdir_all(root)!
		defer { os.rmdir_all(root) or { panic(err) } }
		cfg := os.join_path(root, 'vlint.toml')
		os.write_file(cfg, input_test_config)!
		os.mkdir(os.join_path(root, 'Makefile'))!
		_ = source
		rep := run_on_dir_with_options(root, cfg, '', RunOptions{
			fail_on_warn: true
		})
		obs := inject_zero_lint_report_frame(format_json(rep))
		check_engine_observation(mut ctx, case_id, obs)!
	}) or { panic(err) }
	assert res == 'passed'
}

fn test_transitive_generic_fixed_array_leak_via_engine_and_files() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	root := os.join_path(os.getwd(), '.build', 'vlint-transitive-tensor-${os.getpid()}')
	tdir := os.join_path(root, 'tensor')
	os.mkdir_all(tdir) or { panic(err) }
	defer { os.rmdir_all(root) or { panic(err) } }
	cfg := os.join_path(root, 'vlint.toml')
	os.write_file(cfg, 'version = 2\n[profile]\ngc_none = true\nv_version = "0.5.3"\n[paths]\ninclude = ["**/*.v"]\n[rules.memory]\nmem-generic-fixed-array-leak = "error"\n') or {
		panic(err)
	}
	os.write_file(os.join_path(tdir, 'shape.v'), 'module tensor\npub struct Shape {\n\tdims [16]i64\n\tndim int\n}\n') or {
		panic(err)
	}
	os.write_file(os.join_path(tdir, 'layout.v'), 'module tensor\npub struct TensorLayout {\n\tshp Shape\n\toff i64\n}\n') or {
		panic(err)
	}
	os.write_file(os.join_path(tdir, 'tensor.v'), 'module tensor\npub struct Tensor[T] {\n\tlayout TensorLayout\n\tval    T\n}\n') or {
		panic(err)
	}
	os.write_file(os.join_path(tdir, 'ops.v'), 'module tensor\npub fn (mut t Tensor[T]) set(v T) {\n\tt.val = v\n}\n') or {
		panic(err)
	}

	dir_rep := run_on_dir(root, cfg, '')
	assert dir_rep.exit_code == 1
	assert dir_rep.findings.len == 1
	assert dir_rep.findings[0].file == 'tensor/tensor.v'
	assert dir_rep.findings[0].rule_id == 'mem-generic-fixed-array-leak'
	assert dir_rep.findings[0].message.contains('TensorLayout -> Shape')

	// --files on tensor.v loads same-directory siblings so transitive traversal still fires.
	file_rep := run_on_files(root, cfg, '', ['tensor/tensor.v'])
	assert file_rep.exit_code == 1
	assert file_rep.findings.len == 1
	assert file_rep.findings[0].file == 'tensor/tensor.v'
	assert file_rep.findings[0].rule_id == 'mem-generic-fixed-array-leak'
}

fn test_build_test_global_and_monolith_main_end_to_end() {
	pol := config.Policy{
		version:                   2
		monolith_main_max_files:   1
		monolith_main_max_imports: 1
		rules:                     {
			'build-test-global-hazard': config.Severity.warn
			'build-monolith-main-perf': config.Severity.warn
		}
	}
	v_sources := {
		'cmd/app/main.v':   'module main\nimport pkg.one\nfn main() {}\n'
		'cmd/app/extra.v':  'module main\nimport pkg.two\nfn extra() {}\n'
		'cmd/app/a_test.v': 'module main\nimport os\nfn test_env() {\n\tos.setenv("X", "1", true)\n}\n'
		'pkg/one/one.v':    'module one\n'
		'pkg/two/two.v':    'module two\n'
	}
	rep := run_on_memory(pol, v_sources, map[string]string{}, '')
	assert rep.exit_code == 0
	assert rep.ok
	assert rep.findings.len == 2
	assert rep.findings[0].rule_id == 'build-test-global-hazard'
	assert rep.findings[0].file == 'cmd/app/a_test.v'
	assert rep.findings[1].rule_id == 'build-monolith-main-perf'
	assert rep.findings[1].file == 'cmd/app/main.v'
	assert rep.findings[1].message.contains('2 non-test .v files (threshold 1)')
	assert rep.findings[1].message.contains('2 internal imports (threshold 1)')
}

fn test_baseline_parser_malformed_inputs_fail_closed() {
	clean := RunReport{
		ok:        true
		exit_code: 0
	}
	malformed := [
		'{not json}\n',
		'{"file":"a.v","rule_id":"mem-loop-alloc","fingerprint":"abcd\n',
		'{"file":"a.v","rule_id":"mem-loop-alloc","fingerprint":"\\q"}\n',
		'{"file":"a.v","rule_id":"VL000","fingerprint":"0000000000000001"}\n',
		'["not","an","object"]\n',
		'{"file":"a.v","rule_id":"mem-loop-alloc","fingerprint":"01","extra":1e+}\n',
		'{"file":"a\x00.v","rule_id":"mem-loop-alloc","fingerprint":"01"}\n',
		'{"file":"a.v","rule_id":"","fingerprint":"01"}\n',
	]
	for raw in malformed {
		rep := check_baseline_report(clean, raw)
		assert rep.exit_code == 2, 'check_baseline_report accepted malformed baseline: ${raw}'
		assert rep.error_code == 'VL-E005'
		if _, _, _ := prune_baseline_jsonl(clean, raw) {
			assert false, 'prune_baseline_jsonl accepted malformed baseline: ${raw}'
		} else {
			msg := err.msg()
			unsafe { err.free() }
			assert msg.starts_with('VL-E005:')
		}
	}
}
