module engine

import arena
import drift_v
import os
import x.json2
import vlint.config

const matrix_assert_source = 'module demo\nfn check(n int) {\n\tassert n > 0\n}\n'

const matrix_loop_source = 'module demo\nfn work(xs []string) int {\n\tmut n := 0\n\tfor s in xs {\n\t\tn += s.split(",").len\n\t}\n\treturn n\n}\n'

const matrix_tos_source = 'module demo\nfn show(p &u8, n int) {\n\tC.puts(unsafe { tos(p, n) }.str)\n}\n'

const matrix_alias_source = 'module demo\ntype First = int\ntype Second = int\ntype Value = First | Second | string\n'

const matrix_broken_source = 'module demo\nfn broken( {\n'

const matrix_gc_entries = '[[matrix]]\nname = "gc"\ngc_none = false\n[[matrix]]\nname = "manual"\ngc_none = true\n'

const matrix_prod_entries = '[[matrix]]\nname = "dev"\nprod = false\n[[matrix]]\nname = "release"\nprod = true\n'

struct MatrixFixture {
	policy string
	files  map[string]string
}

fn matrix_policy_text(rules_toml string, entries string) string {
	return 'version = 2\n[profile]\ngc_none = true\n[paths]\ninclude = ["**/*.v"]\nbuild_files = ["Makefile"]\n' +
		rules_toml + entries
}

// matrix_fixture returns the policy and files behind one contract source name.
fn matrix_fixture(source string) !MatrixFixture {
	tos_rules := '[rules.ffi]\nffi-tos-c-call-hazard = "error"\n'
	loop_rules := '[rules.memory]\nmem-loop-alloc = "error"\n'
	assert_rules := '[rules.build]\nbuild-prod-assert-hazard = "warn"\n'
	tos_files := {
		'a.v': matrix_tos_source
	}
	loop_files := {
		'a.v': matrix_loop_source
	}
	assert_files := {
		'a.v': matrix_assert_source
	}
	return match source {
		'gc-independent-error-with-gc-and-manual' {
			MatrixFixture{matrix_policy_text(tos_rules, matrix_gc_entries), tos_files}
		}
		'gc-none-only-error-with-gc-and-manual' {
			MatrixFixture{matrix_policy_text(loop_rules, matrix_gc_entries), loop_files}
		}
		'v053-only-error-with-v053-and-v054' {
			MatrixFixture{matrix_policy_text('[rules.build]\nbuild-sum-alias-hazard = "error"\n', '[[matrix]]\nname = "v053"\nv_version = "0.5.3"\n[[matrix]]\nname = "v054"\nv_version = "0.5.4"\n'), {
				'a.v': matrix_alias_source
			}}
		}
		'assert-with-dev-and-release' {
			MatrixFixture{matrix_policy_text(assert_rules, matrix_prod_entries), assert_files}
		}
		'broken-file-with-gc-and-manual' {
			MatrixFixture{matrix_policy_text(loop_rules, matrix_gc_entries), {
				'a.v': matrix_broken_source
			}}
		}
		'policy-without-matrix-entries' {
			MatrixFixture{matrix_policy_text(tos_rules, ''), tos_files}
		}
		'policy-with-duplicate-entry-name' {
			MatrixFixture{matrix_policy_text(tos_rules, '[[matrix]]\nname = "gc"\n[[matrix]]\nname = "gc"\n'), tos_files}
		}
		'assert-with-dev-and-release-and-clean-profile' {
			MatrixFixture{matrix_policy_text(assert_rules + loop_rules, matrix_prod_entries), {
				'a.v': matrix_assert_source
				'b.v': matrix_loop_source
			}}
		}
		else {
			error('unknown fixture source ${source}')
		}
	}
}

fn matrix_temp_root(label string, fixture MatrixFixture) !string {
	root := os.join_path(os.temp_dir(), 'vlint-matrix-${os.getpid()}-${label}')
	os.mkdir_all(root)!
	os.write_file(os.join_path(root, 'vlint.toml'), fixture.policy)!
	for name, content in fixture.files {
		path := os.join_path(root, name)
		os.mkdir_all(os.dir(path))!
		os.write_file(path, content)!
	}
	return root
}

fn observe_matrix_case(mut ctx drift_v.DriftContext, case_id string) ! {
	operation := ctx.when_str(case_id, 'operation')!
	source := ctx.when_str(case_id, 'source')!
	format := ctx.when_str(case_id, 'format')!
	assert operation in ['lint', 'lint-matrix']
	assert format in ['json', 'sarif']
	root := matrix_temp_root(case_id, matrix_fixture(source)!)!
	defer { os.rmdir_all(root) or { panic(err) } }
	policy_path := os.join_path(root, 'vlint.toml')
	rep := if operation == 'lint-matrix' {
		run_matrix(root, policy_path, RunOptions{})
	} else {
		run_on_dir(root, policy_path, '')
	}
	mut payload := if format == 'sarif' { format_sarif(rep) } else { format_json(rep) }
	failed := rep.error_code != ''
	if failed {
		// A rejected matrix run declares writes = []: it must carry no matrix section.
		assert !payload.contains('"matrix":')
		assert rep.findings.len == 0
		payload = payload[..payload.len - 1] + ',"_frame":{"LINT_REPORT#matrix":{"writes":0}}}'
	}
	ctx.check_projection(case_id, payload)!
	if ctx.in_mutation {
		return
	}
	// DRIFT observations reserve "$" keys, so the SARIF schema key is escaped.
	observed := json2.decode[json2.Any](payload.replace(r'"$schema":', r'"$$schema":'))!
	if failed {
		ctx.record_observation_with_writes(case_id, observed, []string{})
	} else {
		ctx.record_observation(case_id, observed)
	}
}

fn run_matrix_case(case_id string, test_name string) {
	// V registers closures in a process-wide map, so create this one outside the arena.
	body := fn [case_id] (mut ctx drift_v.DriftContext) ! {
		observe_matrix_case(mut ctx, case_id)!
	}
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	res := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'vlint-engine-matrix'
		test:     'vlint.engine.matrix_test#${test_name}'
		cases:    [case_id]
		level:    'unit'
	}, body) or { panic(err) }
	assert res == 'passed'
}

fn test_finding_in_every_entry_is_reported_once() {
	run_matrix_case('finding-in-every-entry-is-reported-once',
		'test_finding_in_every_entry_is_reported_once')
}

fn test_manual_memory_rule_names_the_unchecked_gc_entry() {
	run_matrix_case('manual-memory-rule-names-the-unchecked-gc-entry',
		'test_manual_memory_rule_names_the_unchecked_gc_entry')
}

fn test_version_gated_rule_names_the_unchecked_version() {
	run_matrix_case('version-gated-rule-names-the-unchecked-version',
		'test_version_gated_rule_names_the_unchecked_version')
}

fn test_prod_finding_is_clean_not_unchecked_in_dev() {
	run_matrix_case('prod-finding-is-clean-not-unchecked-in-dev',
		'test_prod_finding_is_clean_not_unchecked_in_dev')
}

fn test_parse_error_is_reported_once() {
	run_matrix_case('parse-error-is-reported-once', 'test_parse_error_is_reported_once')
}

fn test_matrix_without_entries_fails_closed() {
	run_matrix_case('matrix-without-entries-fails-closed',
		'test_matrix_without_entries_fails_closed')
}

fn test_duplicate_entry_name_fails_closed() {
	run_matrix_case('duplicate-entry-name-fails-closed', 'test_duplicate_entry_name_fails_closed')
}

fn test_ordinary_lint_ignores_matrix_entries() {
	run_matrix_case('ordinary-lint-ignores-matrix-entries',
		'test_ordinary_lint_ignores_matrix_entries')
}

fn test_matrix_sarif_lists_entries_in_properties() {
	run_matrix_case('matrix-sarif-lists-entries-in-properties',
		'test_matrix_sarif_lists_entries_in_properties')
}

fn matrix_memory_policy(rules_toml string, entries string) config.Policy {
	return config.parse_policy(matrix_policy_text(rules_toml, entries)) or { panic(err) }
}

fn matrix_marks(f config.Finding) string {
	return '${f.file}:${f.line} ${f.rule_id} ${f.profiles.join(',')}|${f.not_checked.join(',')}'
}

const matrix_all_rules = '[rules.build]\nbuild-prod-assert-hazard = "warn"\n[rules.memory]\nmem-loop-alloc = "error"\n'

fn test_entries_and_their_names_keep_declaration_order() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	pol := matrix_memory_policy(matrix_all_rules, '[[matrix]]\nname = "z"\n[[matrix]]\nname = "gc"\ngc_none = false\n[[matrix]]\nname = "a"\n')
	rep := run_matrix_on_memory(pol, {
		'a.v': matrix_loop_source
	}, {}, '', RunOptions{})
	assert rep.matrix.map(it.name) == ['z', 'gc', 'a']
	assert rep.matrix.map(it.gc_none) == [true, false, true]
	assert rep.findings.map(matrix_marks(it)) == ['a.v:5 mem-loop-alloc z,a|gc']
	assert format_text(rep).ends_with(' [profiles: z, a; not checked: gc]\n')
	assert format_github(rep).ends_with(' [profiles: z, a; not checked: gc]\n')
}

fn test_prod_is_decided_per_entry() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	pol := matrix_memory_policy(matrix_all_rules, '[[matrix]]\nname = "dev"\nprod = false\n[[matrix]]\nname = "detected"\n[[matrix]]\nname = "release"\nprod = true\n')
	sources := {
		'a.v': matrix_assert_source
	}
	build := {
		'Makefile': 'build:\n\tv -prod -o app .\n'
	}
	rep := run_matrix_on_memory(pol, sources, build, '', RunOptions{})
	assert rep.matrix.map(it.prod) == [false, true, true]
	assert rep.findings.filter(it.rule_id == 'build-prod-assert-hazard').map(matrix_marks(it)) == [
		'a.v:3 build-prod-assert-hazard detected,release|',
	]
	assert rep.exit_code == 0
	strict := run_matrix_on_memory(pol, sources, build, '', RunOptions{
		fail_on_warn: true
	})
	assert strict.exit_code == 1
	assert !strict.ok
	// Without any -prod recipe only the declared release entry is a prod build.
	quiet := run_matrix_on_memory(pol, sources, {}, '', RunOptions{})
	assert quiet.matrix.map(it.prod) == [false, false, true]
	assert quiet.findings.map(it.profiles.join(',')) == ['release']
}

fn test_dev_entry_overrides_a_prod_profile() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	text := 'version = 2\n[profile]\ngc_none = true\nprod = true\n[paths]\ninclude = ["**/*.v"]\n[rules.build]\nbuild-prod-assert-hazard = "warn"\n[[matrix]]\nname = "inherited"\n[[matrix]]\nname = "dev"\nprod = false\n'
	pol := config.parse_policy(text) or { panic(err) }
	rep := run_matrix_on_memory(pol, {
		'a.v': matrix_assert_source
	}, {}, '', RunOptions{})
	assert rep.matrix.map(it.prod) == [true, false]
	assert rep.findings.map(matrix_marks(it)) == ['a.v:3 build-prod-assert-hazard inherited|']
}

fn test_one_entry_reports_what_ordinary_lint_reports() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	pol := matrix_memory_policy(matrix_all_rules, '[[matrix]]\nname = "only"\n')
	sources := {
		'b/b.v': matrix_loop_source
		'a.v':   matrix_assert_source
		'c.v':   matrix_broken_source
	}
	build := {
		'Makefile': 'build:\n\tv -prod -o app .\n'
	}
	plain := run_on_memory(pol, sources, build, '')
	rep := run_matrix_on_memory(pol, sources, build, '', RunOptions{})
	assert rep.exit_code == plain.exit_code
	assert format_baseline_jsonl(rep.findings) == format_baseline_jsonl(plain.findings)
	assert format_text(rep).replace(' [profiles: only]', '') == format_text(plain)
}

fn test_declared_entries_leave_ordinary_output_unchanged() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	sources := {
		'a.v': matrix_assert_source
		'b.v': matrix_loop_source
	}
	build := {
		'Makefile': 'build:\n\tv -prod -o app .\n'
	}
	declared := run_on_memory(matrix_memory_policy(matrix_all_rules, matrix_gc_entries), sources,
		build, '')
	absent := run_on_memory(matrix_memory_policy(matrix_all_rules, ''), sources, build, '')
	assert declared.findings.len == 2
	assert format_text(declared) == format_text(absent)
	assert format_json(declared) == format_json(absent)
	assert format_sarif(declared) == format_sarif(absent)
	assert format_github(declared) == format_github(absent)
}

fn test_findings_pair_one_to_one_by_occurrence() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	twice := config.Finding{
		file:     'a.v'
		line:     1
		col:      1
		rule_id:  'mem-loop-alloc'
		severity: .error
		message:  'same'
	}
	other := config.Finding{
		...twice
		message: 'different'
	}
	mut merged := []MergedFinding{}
	mut index := map[string][]int{}
	merge_entry_findings(0, [twice, twice], mut merged, mut index)
	merge_entry_findings(1, [other, twice], mut merged, mut index)
	assert merged.map(it.finding.message) == ['same', 'same', 'different']
	assert merged.map(it.reported) == [[0, 1], [0], [1]]
}

fn test_suppressions_and_baseline_apply_per_entry_and_counts_are_the_maximum() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	pol := matrix_memory_policy(matrix_all_rules, matrix_gc_entries)
	suppressed := matrix_assert_source.replace('\tassert', '\t// vlint:allow(build-prod-assert-hazard): startup only\n\tassert')
	sources := {
		'a.v': suppressed
		'b.v': matrix_loop_source
		'c.v': matrix_assert_source
	}
	build := {
		'Makefile': 'build:\n\tv -prod -o app .\n'
	}
	baseline := '{"file":"b.v","rule_id":"mem-loop-alloc","fingerprint":"' +
		config.make_fingerprint('b.v', 'mem-loop-alloc', 'n += s.split(",").len') + '"}\n'
	rep := run_matrix_on_memory(pol, sources, build, baseline, RunOptions{})
	// Each entry suppresses one assert; only the manual entry has a finding to baseline.
	assert rep.suppressed_count == 1
	assert rep.baseline_suppressed_count == 1
	assert rep.findings.map(matrix_marks(it)) == ['c.v:3 build-prod-assert-hazard gc,manual|']
}

fn test_run_matrix_applies_the_policy_baseline() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	fingerprint := config.make_fingerprint('a.v', 'mem-loop-alloc', 'n += s.split(",").len')
	root := matrix_temp_root('baseline', MatrixFixture{
		policy: matrix_policy_text(matrix_all_rules, matrix_gc_entries +
			'[baseline]\npath = "base.jsonl"\n')
		files:  {
			'a.v':        matrix_loop_source
			'base.jsonl': '{"file":"a.v","rule_id":"mem-loop-alloc","fingerprint":"' + fingerprint +
				'"}\n'
		}
	}) or { panic(err) }
	defer { os.rmdir_all(root) or { panic(err) } }
	rep := run_matrix(root, os.join_path(root, 'vlint.toml'), RunOptions{})
	assert rep.exit_code == 0
	assert rep.findings.len == 0
	assert rep.baseline_suppressed_count == 1
	assert format_json(rep).contains(',"matrix":[{"name":"gc","gc_none":false,"v_version":"","prod":false},')
}

fn test_run_matrix_refuses_a_suppression_audit() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	rep := run_matrix_on_memory(matrix_memory_policy(matrix_all_rules, matrix_gc_entries), {},
		{}, '', RunOptions{
			check_suppressions: true
		})
	assert rep.exit_code == 2
	assert rep.error_code == 'VL-E003'
}

fn test_matrix_trace_explains_findings_and_keeps_their_marks() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	pol := matrix_memory_policy(matrix_all_rules, matrix_prod_entries)
	sources := {
		'a.v': matrix_assert_source
	}
	build := {
		'Makefile': 'build:\n\tv -prod -o app .\n\t./pack.sh\n'
	}
	plain := run_matrix_on_memory(pol, sources, build, '', RunOptions{})
	traced := run_matrix_on_memory(pol, sources, build, '', RunOptions{
		trace: true
	})
	assert format_baseline_jsonl(traced.findings) == format_baseline_jsonl(plain.findings)
	assert traced.findings.map(matrix_marks(it)) == plain.findings.map(matrix_marks(it))
	assert traced.findings.len == 1
	assert traced.findings[0].reason == 'build-file'
	assert traced.findings[0].related.len == 1
	assert traced.trace_limits.map(it.code) == ['external-script']
	text := format_text(traced).split_into_lines()
	assert text[0].ends_with(' [profiles: release]')
	assert text[1] == '    Makefile:2: -prod is set here'
	assert format_github(traced).contains(' [profiles: release]%0AMakefile:2: ')
	assert !format_json(plain).contains('trace_limits')
	dev_only := run_matrix_on_memory(matrix_memory_policy(matrix_all_rules,
		'[[matrix]]\nname = "dev"\nprod = false\n'), sources, build, '', RunOptions{
		trace: true
	})
	assert dev_only.findings.len == 0
	// Only prod activation is off: the build analysis limits are still listed.
	assert dev_only.trace_limits.map(it.code) == ['external-script']
	assert format_json(dev_only).contains('"trace_limits":[{"code":"external-script"')
}

fn test_early_matrix_failures_keep_trace_limits_in_json() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	root := matrix_temp_root('traced-failure', matrix_fixture('policy-without-matrix-entries') or {
		panic(err)
	}) or { panic(err) }
	defer { os.rmdir_all(root) or { panic(err) } }
	policy_path := os.join_path(root, 'vlint.toml')
	traced := RunOptions{
		trace: true
	}
	no_entries := matrix_memory_policy(matrix_all_rules, '')
	failures := [
		run_matrix(root, policy_path, traced),
		run_matrix(root, os.join_path(root, 'absent.toml'), traced),
		run_matrix_on_memory(no_entries, {}, {}, '', traced),
	]
	assert failures.map(it.error_code) == ['VL-E003', 'VL-E001', 'VL-E003']
	for rep in failures {
		assert rep.exit_code == 2
		assert format_json(rep).contains(',"trace_limits":[]')
	}
	assert !format_json(run_matrix(root, policy_path, RunOptions{})).contains('trace_limits')
}

fn test_dev_entry_turns_off_only_the_assert_rule() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	pol := matrix_memory_policy('[rules.build]\nbuild-prod-assert-hazard = "warn"\nbuild-prod-fp-contract-hazard = "warn"\nbuild-prod-lto-perf = "warn"\n',
		matrix_prod_entries)
	rep := run_matrix_on_memory(pol, {
		'a.v': matrix_assert_source
	}, {
		'Makefile': 'build:\n\tv -prod -o app .\n'
	}, '', RunOptions{})
	// The other two judge the recipe itself, whatever the entry declares.
	assert rep.findings.map(matrix_marks(it)) == [
		'Makefile:2 build-prod-fp-contract-hazard dev,release|',
		'Makefile:2 build-prod-lto-perf dev,release|',
		'a.v:3 build-prod-assert-hazard release|',
	]
}

fn test_matrix_output_is_identical_with_one_and_four_jobs() {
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
	pol := matrix_memory_policy(matrix_all_rules, matrix_gc_entries + matrix_prod_entries.replace('"release"', '"prod"'))
	mut sources := map[string]string{}
	for dir in ['alpha', 'beta', 'delta', 'gamma'] {
		for name in ['a', 'b', 'c', 'd'] {
			sources['${dir}/${name}.v'] = if name < 'c' {
				matrix_assert_source
			} else {
				matrix_loop_source
			}
		}
	}
	build := {
		'Makefile': 'build:\n\tv -prod -o app .\n'
	}
	serial := run_matrix_on_memory(pol, sources, build, '', RunOptions{
		max_jobs: 1
		trace:    true
	})
	parallel := run_matrix_on_memory(pol, sources, build, '', RunOptions{
		max_jobs: 4
		trace:    true
	})
	assert serial.findings.len == 16
	assert format_json(parallel) == format_json(serial)
	assert format_text(parallel) == format_text(serial)
	assert format_sarif(parallel) == format_sarif(serial)
	assert format_github(parallel) == format_github(serial)
}
