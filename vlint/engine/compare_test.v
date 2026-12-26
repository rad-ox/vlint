module engine

// Every contract case runs on two real directories below .build/ and observes the
// real formatter output. The V sources repeat the ones in scenarios_test.v and
// golden_test.v, which V does not compile into this file.
import arena
import drift_v
import os
import strings
import time
import v.pref
import x.json2
import vlint.config
import vlint.rules as origin_rules

const cmp_loop_source = 'module demo\nfn work(xs []string) int {\n\tmut n := 0\n\tfor s in xs {\n\t\tn += s.split(",").len\n\t}\n\treturn n\n}\n'

const cmp_again_source = 'fn again(xs []string) int {\n\tmut n := 0\n\tfor s in xs {\n\t\tn += s.split(",").len\n\t}\n\treturn n\n}\n'

const cmp_assert_source = 'module demo\nfn check(n int) {\n\tassert n > 0\n}\n'

const cmp_two_asserts_source = 'module demo\nfn first(n int) {\n\tassert n > 0\n}\n\nfn second(n int) {\n\tassert n > 0\n}\n'

const cmp_flag_source = 'module demo\n#flag -O2\n'

const cmp_dev_makefile = 'release:\n\tv -o app .\n'

const cmp_prod_makefile = 'release:\n\tv -prod -o app .\n'

fn cmp_clean_loop_source() string {
	return cmp_loop_source.replace('n += s.split(",").len', 'n += s.len')
}

fn cmp_allowed_loop_source() string {
	return cmp_loop_source.replace('\t\tn +=',
		'\t\t// vlint:allow(mem-loop-alloc): cold path\n\t\tn +=')
}

// cmp_policy returns a vlint.toml enabling the given `rule=severity` entries.
fn cmp_policy(rules ...string) string {
	mut text := strings.new_builder(256)
	defer { unsafe { text.free() } }
	text.write_string('version = 2\n[profile]\ngc_none = true\n[paths]\ninclude = ["**/*.v"]\nbuild_files = ["Makefile"]\n')
	for section in ['build', 'ffi', 'mem'] {
		mut titled := false
		for rule in rules {
			if rule.all_before('-') != section {
				continue
			}
			if !titled {
				text.writeln(if section == 'mem' {
					'[rules.memory]'
				} else {
					'[rules.' + section + ']'
				})
				titled = true
			}
			text.write_string(rule.all_before('='))
			text.write_string(' = "')
			text.write_string(rule.all_after('='))
			text.writeln('"')
		}
	}
	return text.str()
}

struct CmpFixture {
mut:
	base    map[string]string
	head    map[string]string
	no_base bool
}

// cmp_pair builds two sides that share one policy.
fn cmp_pair(rule string, base map[string]string, head map[string]string) CmpFixture {
	policy := cmp_policy(rule)
	mut fixture := CmpFixture{
		base: base.clone()
		head: head.clone()
	}
	if 'vlint.toml' !in base {
		fixture.base['vlint.toml'] = policy
	}
	if 'vlint.toml' !in head {
		fixture.head['vlint.toml'] = policy
	}
	return fixture
}

// cmp_fixture returns the trees behind one contract source name.
fn cmp_fixture(source string) !CmpFixture {
	prod_rule := 'build-prod-assert-hazard=warn'
	loop_rule := 'mem-loop-alloc=error'
	loop_off := 'mem-loop-alloc=off'
	loop := {
		'work.v': cmp_loop_source
	}
	clean := {
		'work.v': cmp_clean_loop_source()
	}
	return match source {
		'makefile-gains-prod-with-two-asserts' {
			cmp_pair(prod_rule, {
				'src/order.v': cmp_two_asserts_source
				'Makefile':    cmp_dev_makefile
			}, {
				'src/order.v': cmp_two_asserts_source
				'Makefile':    cmp_prod_makefile
			})
		}
		'assert-and-prod-added-together' {
			cmp_pair(prod_rule, {
				'check.v':  'module demo\nfn check(n int) {\n\t_ := n\n}\n'
				'Makefile': cmp_dev_makefile
			}, {
				'check.v':  cmp_assert_source
				'Makefile': cmp_prod_makefile
			})
		}
		'loop-alloc-added' {
			cmp_pair(loop_rule, clean, loop)
		}
		'finding-moved-down' {
			cmp_pair(loop_rule, loop, {
				'work.v': cmp_loop_source.replace('module demo\n',
					'module demo\n\n// work counts fields.\n\n')
			})
		}
		'file-renamed' {
			cmp_pair(loop_rule, {
				'old/work.v': cmp_loop_source
			}, {
				'new/work.v': cmp_loop_source
			})
		}
		'duplicate-line-in-second-function' {
			cmp_pair(loop_rule, loop, {
				'work.v': cmp_loop_source + cmp_again_source
			})
		}
		'flag-directive-in-different-file' {
			cmp_pair('ffi-c-flag-hazard=error', {
				'flag.v': cmp_flag_source
			}, {
				'link.v': cmp_flag_source
			})
		}
		'rule-enabled-on-unchanged-code' {
			cmp_pair(loop_rule, {
				'work.v':     cmp_loop_source
				'vlint.toml': cmp_policy(loop_off)
			}, loop)
		}
		'rule-enabled-and-violation-added' {
			cmp_pair(loop_rule, {
				'work.v':     cmp_clean_loop_source()
				'vlint.toml': cmp_policy(loop_off)
			}, loop)
		}
		'inline-allow-removed' {
			cmp_pair(loop_rule, {
				'work.v': cmp_allowed_loop_source()
			}, loop)
		}
		'inline-allow-added' {
			cmp_pair(loop_rule, loop, {
				'work.v': cmp_allowed_loop_source()
			})
		}
		'rule-turned-off' {
			cmp_pair(loop_rule, loop, {
				'work.v':     cmp_loop_source
				'vlint.toml': cmp_policy(loop_off)
			})
		}
		'finding-fixed' {
			cmp_pair(loop_rule, loop, clean)
		}
		'base-does-not-parse' {
			cmp_pair(loop_rule, {
				'work.v': cmp_loop_source + 'fn broken( {\n'
			}, loop)
		}
		'head-does-not-parse' {
			cmp_pair(loop_rule, loop, {
				'work.v': cmp_loop_source + 'fn broken( {\n'
			})
		}
		'base-directory-missing' {
			CmpFixture{
				...cmp_pair(loop_rule, loop, loop)
				no_base: true
			}
		}
		else {
			error('unknown fixture source ${source}')
		}
	}
}

fn cmp_write_tree(dir string, files map[string]string) ! {
	for path, content in files {
		full := os.join_path(dir, path)
		os.mkdir_all(os.dir(full))!
		os.write_file(full, content)!
	}
}

// cmp_trees writes both sides below .build/ and returns their parent directory.
fn cmp_trees(name string, fixture CmpFixture) !string {
	root := os.join_path(os.getwd(), '.build', 'vlint-compare-${os.getpid()}', name)
	if os.exists(root) {
		os.rmdir_all(root)!
	}
	cmp_write_tree(os.join_path(root, 'head'), fixture.head)!
	if !fixture.no_base {
		cmp_write_tree(os.join_path(root, 'base'), fixture.base)!
	}
	return root
}

fn cmp_run(root string, opts RunOptions) RunReport {
	return run_compare(os.join_path(root, 'base'), os.join_path(root, 'head'), '', opts)
}

fn observe_compare_case(mut ctx drift_v.DriftContext, case_id string) ! {
	operation := ctx.when_str(case_id, 'operation')!
	source := ctx.when_str(case_id, 'source')!
	format := ctx.when_str(case_id, 'format')!
	assert operation == 'lint-compare'
	assert format in ['json', 'sarif']
	root := cmp_trees(case_id, cmp_fixture(source)!)!
	defer { os.rmdir_all(root) or {} }
	rep := cmp_run(root, RunOptions{})
	mut payload := if format == 'sarif' { format_sarif(rep) } else { format_json(rep) }
	failed := rep.error_code != ''
	if failed {
		// A failed comparison declares writes = []: it must carry no comparison section.
		assert !payload.contains('"compare":')
		assert rep.findings.len == 0
		payload = payload[..payload.len - 1] + ',"_frame":{"LINT_REPORT#compare":{"writes":0}}}'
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

fn run_compare_case(case_id string, test_name string) {
	// V registers closures in a process-wide map, so create this one outside the arena.
	body := fn [case_id] (mut ctx drift_v.DriftContext) ! {
		observe_compare_case(mut ctx, case_id)!
	}
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	res := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'vlint-engine-compare'
		test:     'vlint.engine.compare_test#${test_name}'
		cases:    [case_id]
		level:    'unit'
	}, body) or { panic(err) }
	assert res == 'passed'
}

fn test_compare_build_change_yields_one_result_on_the_build_line() {
	run_compare_case('build-change-yields-one-result-on-the-build-line',
		'test_compare_build_change_yields_one_result_on_the_build_line')
}

fn test_compare_build_change_sarif_anchors_on_the_build_line() {
	run_compare_case('build-change-sarif-anchors-on-the-build-line',
		'test_compare_build_change_sarif_anchors_on_the_build_line')
}

fn test_compare_assert_and_prod_added_together_name_both_causes() {
	run_compare_case('assert-and-prod-added-together-name-both-causes',
		'test_compare_assert_and_prod_added_together_name_both_causes')
}

fn test_compare_new_error_in_code_exits_one() {
	run_compare_case('new-error-in-code-exits-one', 'test_compare_new_error_in_code_exits_one')
}

fn test_compare_moved_line_is_existing() {
	run_compare_case('moved-line-is-existing', 'test_compare_moved_line_is_existing')
}

fn test_compare_renamed_file_is_existing() {
	run_compare_case('renamed-file-is-existing', 'test_compare_renamed_file_is_existing')
}

fn test_compare_same_line_in_another_function_is_new() {
	run_compare_case('same-line-in-another-function-is-new',
		'test_compare_same_line_in_another_function_is_new')
}

fn test_compare_module_level_match_in_another_file_is_uncertain() {
	run_compare_case('module-level-match-in-another-file-is-uncertain',
		'test_compare_module_level_match_in_another_file_is_uncertain')
}

fn test_compare_enabled_rule_on_old_code_is_policy() {
	run_compare_case('enabled-rule-on-old-code-is-policy',
		'test_compare_enabled_rule_on_old_code_is_policy')
}

fn test_compare_enabled_rule_on_new_code_is_new() {
	run_compare_case('enabled-rule-on-new-code-is-new',
		'test_compare_enabled_rule_on_new_code_is_new')
}

fn test_compare_removed_suppression_is_policy() {
	run_compare_case('removed-suppression-is-policy', 'test_compare_removed_suppression_is_policy')
}

fn test_compare_added_suppression_is_hidden_not_resolved() {
	run_compare_case('added-suppression-is-hidden-not-resolved',
		'test_compare_added_suppression_is_hidden_not_resolved')
}

fn test_compare_disabled_rule_is_hidden_not_resolved() {
	run_compare_case('disabled-rule-is-hidden-not-resolved',
		'test_compare_disabled_rule_is_hidden_not_resolved')
}

fn test_compare_fixed_finding_is_resolved() {
	run_compare_case('fixed-finding-is-resolved', 'test_compare_fixed_finding_is_resolved')
}

fn test_compare_parse_error_in_base_fails_closed() {
	run_compare_case('parse-error-in-base-fails-closed',
		'test_compare_parse_error_in_base_fails_closed')
}

fn test_compare_parse_error_in_head_fails_closed() {
	run_compare_case('parse-error-in-head-fails-closed',
		'test_compare_parse_error_in_head_fails_closed')
}

fn test_compare_missing_base_directory_fails_closed() {
	run_compare_case('missing-base-directory-fails-closed',
		'test_compare_missing_base_directory_fails_closed')
}

// cmp_report writes the trees and compares them; the caller holds an arena.
fn cmp_report(name string, fixture CmpFixture, opts RunOptions) RunReport {
	root := cmp_trees(name, fixture) or { panic(err) }
	defer { os.rmdir_all(root) or {} }
	return cmp_run(root, opts)
}

fn cmp_counts(rep RunReport) []int {
	c := rep.compare
	return [c.added, c.policy, c.uncertain, c.existing, c.resolved, c.hidden]
}

fn test_compare_second_identical_line_in_one_function_is_one_new() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	twice := cmp_loop_source.replace('\t\tn += s.split(",").len\n',
		'\t\tn += s.split(",").len\n\t\tn += s.split(",").len\n')
	rep := cmp_report('identical-lines', cmp_pair('mem-loop-alloc=error', {
		'work.v': cmp_loop_source
	}, {
		'work.v': twice
	}), RunOptions{})
	assert cmp_counts(rep) == [1, 0, 0, 1, 0, 0], format_text(rep)
	assert rep.exit_code == 1
	assert rep.findings.len == 1
	assert rep.findings[0].cause_code
	assert !rep.findings[0].cause_build
}

// A suppressed occurrence must not absorb a new active one with the same key.
fn test_compare_new_line_beside_a_suppressed_one_is_new() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	allowed := cmp_allowed_loop_source()
	head := allowed.replace('\tfor s in xs {\n',
		'\tfor s in xs {\n\t\tn += s.split(",").len\n\t\tn += 0\n')
	rep := cmp_report('suppressed-twin', cmp_pair('mem-loop-alloc=error', {
		'work.v': allowed
	}, {
		'work.v': head
	}), RunOptions{})
	assert cmp_counts(rep) == [1, 0, 0, 0, 0, 0], format_text(rep)
	assert rep.findings[0].line == 5
	assert rep.suppressed_count == 1
}

fn test_compare_baseline_of_each_side_silences_its_findings() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	policy := cmp_policy('mem-loop-alloc=error') + '[baseline]\npath = "baseline.jsonl"\n'
	row := '{"file":"work.v","rule_id":"mem-loop-alloc","fingerprint":"' +
		config.make_fingerprint('work.v', 'mem-loop-alloc', 'n += s.split(",").len') + '"}\n'
	recorded := {
		'work.v':         cmp_loop_source
		'vlint.toml':     policy
		'baseline.jsonl': row
	}
	plain := {
		'work.v':     cmp_loop_source
		'vlint.toml': policy
	}
	added := cmp_report('baseline-removed', cmp_pair('mem-loop-alloc=error', recorded, plain),
		RunOptions{})
	assert cmp_counts(added) == [0, 1, 0, 0, 0, 0], format_text(added)
	assert added.exit_code == 0
	recorded_now := cmp_report('baseline-added', cmp_pair('mem-loop-alloc=error', plain,
		recorded), RunOptions{})
	assert cmp_counts(recorded_now) == [0, 0, 0, 0, 0, 1], format_text(recorded_now)
	assert recorded_now.baseline_suppressed_count == 1
}

// The rule is enabled and the build gains -prod in one change: the code is old.
fn test_compare_rule_and_build_changed_together_name_only_the_build() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	rep := cmp_report('rule-and-build', cmp_pair('build-prod-assert-hazard=error', {
		'check.v':    cmp_assert_source
		'Makefile':   cmp_dev_makefile
		'vlint.toml': cmp_policy('build-prod-assert-hazard=off')
	}, {
		'check.v':  cmp_assert_source
		'Makefile': cmp_prod_makefile
	}), RunOptions{})
	assert cmp_counts(rep) == [1, 0, 0, 0, 0, 0], format_text(rep)
	assert rep.exit_code == 1
	assert rep.findings[0].cause_build
	assert !rep.findings[0].cause_code
}

fn test_compare_groups_by_build_line_and_lists_the_recipe() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	fixture := cmp_pair('build-prod-assert-hazard=warn', {
		'order.v':  cmp_two_asserts_source
		'Makefile': cmp_dev_makefile
	}, {
		'order.v':  cmp_two_asserts_source
		'Makefile': 'FLAGS = -prod\nrelease:\n\tv $(FLAGS) -o app .\nbench:\n\tv -prod -o bench .\n'
	})
	plain := cmp_report('two-build-lines', fixture, RunOptions{})
	assert cmp_counts(plain) == [2, 0, 0, 0, 0, 0], format_text(plain)
	assert plain.findings.map(it.line) == [1, 5]
	// The variable on line 1 controls the recipe on line 3; the literal flag none.
	assert plain.findings[0].related.map(it.role) == ['affected', 'affected', 'recipe']
	assert plain.findings[0].related[2].line == 3
	assert plain.findings[1].related.map(it.role) == ['affected', 'affected']
	for f in plain.findings {
		assert f.reason == 'build-file'
	}
	assert format_json(plain).contains('"related":[{"role":"affected","file":"order.v","line":3,')
	assert !format_json(plain).contains('"reason"')
	assert format_text(plain).ends_with('\ncompare: 2 new, 0 policy, 0 uncertain, 0 existing, 0 resolved, 0 hidden\n')

	traced := cmp_report('two-build-lines', fixture, RunOptions{
		trace:        true
		fail_on_warn: true
	})
	assert cmp_counts(traced) == cmp_counts(plain)
	assert traced.exit_code == 1
	assert format_json(traced).contains('"reason":"build-file","related":[')
}

fn test_compare_each_flag_variable_lists_only_its_own_recipes() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	rep := cmp_report('two-variables', cmp_pair('build-prod-assert-hazard=warn', {
		'check.v':  cmp_assert_source
		'Makefile': cmp_dev_makefile
	}, {
		'check.v':  cmp_assert_source
		'Makefile': 'FLAGS = -prod\nbuild:\n\tv $(FLAGS) -o app .\nOTHER = -prod\nbench:\n\tv $(OTHER) -o bench .\n'
	}), RunOptions{})
	assert cmp_counts(rep) == [2, 0, 0, 0, 0, 0], format_text(rep)
	assert rep.findings.map(it.line) == [1, 4]
	for i, recipe in [3, 6]! {
		related := rep.findings[i].related
		assert related.map(it.role) == ['affected', 'recipe']
		assert related[1].line == recipe
	}
}

// Build-file diagnostics are anchored on the flag line, not on their recipes.
fn test_compare_shared_flag_of_two_recipes_is_one_group() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	makefile := 'FLAGS = -g\nbuild:\n\tv $(FLAGS) -o app .\nbench:\n\tv $(FLAGS) -o bench .\n'
	fixture := cmp_pair('build-prod-lto-perf=error', {
		'Makefile': makefile
	}, {
		'Makefile': makefile.replace('-g', '-prod')
	})
	rep := cmp_report('shared-flag', fixture, RunOptions{})
	assert cmp_counts(rep) == [1, 0, 0, 0, 0, 0], format_text(rep)
	assert rep.exit_code == 1
	json := format_json(rep)
	assert json.contains('"file":"Makefile","line":1,"col":9,')
	assert json.contains('"causes":["build"]'), json
	assert json.contains('"related":[{"role":"affected","file":"Makefile","line":3,')
	assert json.contains('{"role":"affected","file":"Makefile","line":5,')
	// Each recipe is affected and also takes the flag: listed once in each role.
	affected := ',"col":1,"end_line":5,"end_col":1,"message":"affected by this build flag"}'
	recipe := ',"col":4,"end_line":3,"end_col":12,"message":"this v recipe takes -prod from a variable"}'
	assert json.contains('{"role":"affected","file":"Makefile","line":5' + affected +
		',{"role":"recipe","file":"Makefile","line":3' + recipe +
		',{"role":"recipe","file":"Makefile","line":5,'), json
	sarif := format_sarif(rep)
	assert sarif.contains('"startLine":1,'), sarif
	assert sarif.contains('"relatedLocations":[{"id":1,')
	for id, line in [3, 5, 3, 5] {
		// vlint:allow(mem-loop-alloc): released with the scratch arena
		location := '{"id":${id + 1},"physicalLocation":{"artifactLocation":{"uri":"Makefile"},"region":{"startLine":${line},'
		assert sarif.contains(location), sarif
	}
	assert !sarif.contains('{"id":5,')
	related := rep.findings[0].related
	assert related.map(it.role) == ['affected', 'affected', 'recipe', 'recipe']
	assert related.map(it.line) == [3, 5, 3, 5]
}

fn test_compare_shared_fast_math_flag_lists_both_recipes() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	makefile := 'FLAGS = -g\nbuild:\n\tv $(FLAGS) -o app .\nbench:\n\tv $(FLAGS) -o bench .\n'
	rep := cmp_report('shared-fast-math', cmp_pair('build-fast-math-fp-conflict=warn', {
		'Makefile': makefile
	}, {
		'Makefile': makefile.replace('-g', '-ffast-math')
	}), RunOptions{})
	assert cmp_counts(rep) == [1, 0, 0, 0, 0, 0], format_text(rep)
	related := rep.findings[0].related
	assert related.map(it.role) == ['affected', 'affected', 'recipe', 'recipe']
	assert related.map(it.line) == [3, 5, 3, 5]
	json := format_json(rep)
	recipe := ',"col":4,"end_line":3,"end_col":12,"message":"this recipe takes fast-math from a variable"}'
	assert json.contains('{"role":"affected","file":"Makefile","line":3,'), json
	assert json.contains('{"role":"recipe","file":"Makefile","line":3' + recipe +
		',{"role":"recipe","file":"Makefile","line":5,'), json
	sarif := format_sarif(rep)
	for id, line in [3, 5, 3, 5] {
		// vlint:allow(mem-loop-alloc): released with the scratch arena
		location := '{"id":${id + 1},"physicalLocation":{"artifactLocation":{"uri":"Makefile"},"region":{"startLine":${line},'
		assert sarif.contains(location), sarif
	}
	assert !sarif.contains('{"id":5,')
}

// A -prod flag and a fast-math flag on one line keep their own recipes, also through
// nested, target-specific and unreferenced variables.
fn test_compare_recipes_follow_the_flag_of_their_rule() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	makefile := 'BASE = -g\nFLAGS = $(BASE)\nbuild:\n\tv -cflags "$(FLAGS)" -o app .\nbench: CFLAGS = -g\nbench:\n\t@v -o bench .\n'
	rep := cmp_report('recipes-by-flag', cmp_pair('build-fast-math-fp-conflict=warn', {
		'Makefile': makefile
	}, {
		'Makefile': makefile.replace('-g', '-ffast-math')
	}), RunOptions{})
	assert cmp_counts(rep) == [2, 0, 0, 0, 0, 0], format_text(rep)
	assert rep.findings.map(it.line) == [1, 5]
	for i, line in [4, 7]! {
		related := rep.findings[i].related
		assert related.map(it.role) == ['affected', 'recipe'], format_json(rep)
		assert related.map(it.line) == [line, line]
	}
	// `$(FLAGS)` inside quotes, then the v that reads CFLAGS by itself.
	assert [rep.findings[0].related[1].col, rep.findings[0].related[1].end_col] == [
		13,
		21,
	]
	assert [rep.findings[1].related[1].col, rep.findings[1].related[1].end_col] == [3, 4]
}

// Grouping maps each build file once, so its cost grows with the number of recipes.
fn test_compare_many_recipes_gaining_prod_are_grouped_in_time() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	recipes := 400
	mut makefile := strings.new_builder(recipes * 32)
	for i in 0 .. recipes {
		// vlint:allow(mem-loop-alloc): released with the scratch arena
		makefile.writeln('r${i}:\n\tv -prod -o app${i} .')
	}
	head := makefile.str()
	fixture := cmp_pair('build-prod-assert-hazard=warn', {
		'check.v':    cmp_assert_source
		'Makefile':   head.replace(' -prod', '')
		'vlint.toml': cmp_policy('build-prod-assert-hazard=warn', 'build-prod-lto-perf=warn')
	}, {
		'check.v':    cmp_assert_source
		'Makefile':   head
		'vlint.toml': cmp_policy('build-prod-assert-hazard=warn', 'build-prod-lto-perf=warn')
	})
	watch := time.new_stopwatch()
	rep := cmp_report('many-recipes', fixture, RunOptions{})
	elapsed := watch.elapsed()
	assert elapsed < cmp_time_limit, elapsed.str()
	// One assert group and one LTO group on every flag line.
	assert cmp_counts(rep) == [2 * recipes, 0, 0, 0, 0, 0]
	assert rep.findings.len == 2 * recipes
	assert rep.findings.count(it.rule_id == 'build-prod-assert-hazard') == recipes
	for i, f in rep.findings {
		assert f.line == 2 * (i / 2) + 2
		assert f.related.map(it.role) == ['affected']
	}
}

// A long shared assignment block is not read again for every recipe.
fn test_compare_shared_assignment_block_is_grouped_in_time() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	recipes := 400
	mut shared := strings.new_builder(recipes * 32)
	mut makefile := strings.new_builder(recipes * 48)
	for i in 0 .. recipes {
		// vlint:allow(mem-loop-alloc): released with the scratch arena
		shared.writeln('CFLAGS += -DOPT${i}')
		// vlint:allow(mem-loop-alloc): released with the scratch arena
		makefile.writeln('r${i}:\n\tv -prod -cflags "$(CFLAGS)" -o app${i} .')
	}
	head := shared.str() + makefile.str()
	policy := cmp_policy('build-prod-assert-hazard=warn', 'build-prod-lto-perf=warn')
	fixture := cmp_pair('build-prod-assert-hazard=warn', {
		'check.v':    cmp_assert_source
		'Makefile':   head.replace(' -prod', '')
		'vlint.toml': policy
	}, {
		'check.v':    cmp_assert_source
		'Makefile':   head
		'vlint.toml': policy
	})
	watch := time.new_stopwatch()
	rep := cmp_report('shared-block', fixture, RunOptions{})
	elapsed := watch.elapsed()
	assert elapsed < cmp_time_limit, elapsed.str()
	assert cmp_counts(rep) == [2 * recipes, 0, 0, 0, 0, 0]
	assert rep.findings.len == 2 * recipes
	for i, f in rep.findings {
		assert f.line == recipes + 2 * (i / 2) + 2
		assert f.related.map(it.role) == ['affected']
	}
}

// cmp_time_limit only stops runaway growth. It is wide because loaded machines and
// sanitizer builds take several times longer than an idle development build.
const cmp_time_limit = 120 * time.second

// cmp_timed_rebuild compares two Makefiles beside one assert under both -prod rules,
// within the generous limit of the grouping tests.
fn cmp_timed_rebuild(name string, base string, head string) RunReport {
	policy := cmp_policy('build-prod-assert-hazard=warn', 'build-prod-lto-perf=warn')
	fixture := cmp_pair('build-prod-assert-hazard=warn', {
		'check.v':    cmp_assert_source
		'Makefile':   base
		'vlint.toml': policy
	}, {
		'check.v':    cmp_assert_source
		'Makefile':   head
		'vlint.toml': policy
	})
	watch := time.new_stopwatch()
	rep := cmp_report(name, fixture, RunOptions{})
	elapsed := watch.elapsed()
	assert elapsed < cmp_time_limit, elapsed.str()
	return rep
}

// Flags named in comments cost no run: every recipe keeps its own group.
fn test_compare_commented_flags_are_not_mapped() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	recipes := 400
	mut shared := strings.new_builder(recipes * 48)
	mut makefile := strings.new_builder(recipes * 48)
	for i in 0 .. recipes {
		// vlint:allow(mem-loop-alloc): released with the scratch arena
		shared.writeln('CFLAGS += -DOPT${i} # only for -prod')
		// vlint:allow(mem-loop-alloc): released with the scratch arena
		makefile.writeln('r${i}:\n\tv -prod -cflags "$(CFLAGS)" -o app${i} .')
	}
	head := shared.str() + makefile.str()
	rep := cmp_timed_rebuild('commented-flags', head.replace('v -prod', 'v'), head)
	assert cmp_counts(rep) == [2 * recipes, 0, 0, 0, 0, 0]
	assert rep.findings.len == 2 * recipes
	for i, f in rep.findings {
		assert f.line == recipes + 2 * (i / 2) + 2
		assert f.related.map(it.role) == ['affected']
	}
}

// Every shared line reaches every recipe, so each needs a batch of its own: the lines
// past the bound form no group, and the findings are grouped under the mapped ones.
fn test_compare_shared_flag_lines_are_mapped_up_to_the_batch_bound() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	recipes := 400
	mut shared := strings.new_builder(recipes * 32)
	mut makefile := strings.new_builder(recipes * 48)
	for i in 0 .. recipes {
		// vlint:allow(mem-loop-alloc): released with the scratch arena
		shared.writeln('CFLAGS += -DOPT${i} -prod')
		// vlint:allow(mem-loop-alloc): released with the scratch arena
		makefile.writeln('r${i}:\n\tv $(CFLAGS) -o app${i} .')
	}
	head := shared.str() + makefile.str()
	rep := cmp_timed_rebuild('shared-flags', head.replace(' -prod', ''), head)
	assert cmp_counts(rep) == [2 * max_flag_batches, 0, 0, 0, 0, 0]
	for i, f in rep.findings {
		assert f.line == i / 2 + 1
		affected := if f.rule_id == 'build-prod-lto-perf' { recipes } else { 1 }
		assert f.related.count(it.role == 'affected') == affected
		assert f.related.count(it.role == 'recipe') == recipes
	}
}

// cmp_past_shared_flags adds -prod to a recipe below `shared` CFLAGS lines that
// already have it and that the recipe does not use.
fn cmp_past_shared_flags(shared int) RunReport {
	head := 'CFLAGS += -prod\n'.repeat(shared) + 'build:\n\tv -prod -o app .\n'
	policy := cmp_policy('build-prod-assert-hazard=warn', 'build-prod-lto-perf=error')
	return cmp_report('batch-bound', cmp_pair('build-prod-assert-hazard=warn', {
		'check.v':    cmp_assert_source
		'Makefile':   head.replace('v -prod', 'v')
		'vlint.toml': policy
	}, {
		'check.v':    cmp_assert_source
		'Makefile':   head
		'vlint.toml': policy
	}), RunOptions{})
}

// The recipe's own -prod shares no batch with the CFLAGS lines, so after
// max_flag_batches of them it is not mapped. Its findings are still reported.
fn test_compare_finding_past_the_batch_bound_is_reported_ungrouped() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	recipe := max_flag_batches + 1
	mapped := cmp_past_shared_flags(max_flag_batches - 1)
	assert cmp_counts(mapped) == [2, 0, 0, 0, 0, 0], format_text(mapped)
	assert mapped.exit_code == 1
	assert mapped.findings.map(it.file) == ['Makefile', 'Makefile']
	assert mapped.findings.map(it.line) == [recipe, recipe]
	assert mapped.findings.all(it.grouped && it.related.map(it.role) == ['affected'])

	past := cmp_past_shared_flags(max_flag_batches)
	assert cmp_counts(past) == [2, 0, 0, 0, 0, 0], format_text(past)
	assert past.exit_code == 1
	assert past.findings.map(it.rule_id) == ['build-prod-lto-perf', 'build-prod-assert-hazard']
	assert past.findings.map(it.file) == ['Makefile', 'check.v']
	assert past.findings.map(it.line) == [recipe + 1, 3]
	assert past.findings.all(it.status == .added && it.cause_build && !it.cause_code)
	assert past.findings.all(!it.grouped && it.related.len == 0)
}

// A comment is no flag origin, even where a rule reads it: the finding stays on its
// recipe. A quoted `#` starts no comment.
fn test_compare_text_in_build_comments_is_no_flag_origin() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	fp := cmp_report('comment-origin', cmp_pair('build-prod-fp-contract-hazard=error', {
		'Makefile': 'build:\n\techo ok\n'
	}, {
		'Makefile': 'build:\n\tv -o app . # -prod\n'
	}), RunOptions{})
	assert cmp_counts(fp) == [1, 0, 0, 0, 0, 0], format_text(fp)
	assert [fp.findings[0].line, fp.findings[0].col] == [2, 1]
	recipe := '\t@echo "#"; v -prod -o app .;# -prod\n'
	lto := cmp_report('quoted-hash', cmp_pair('build-prod-lto-perf=error', {
		'Makefile': 'build:\n\techo ok\n'
	}, {
		'Makefile': 'build:\n' + recipe
	}), RunOptions{})
	assert cmp_counts(lto) == [1, 0, 0, 0, 0, 0], format_text(lto)
	assert lto.findings[0].line == 2
	assert lto.findings[0].col == recipe.index_after_('-prod', 0) + 1
}

// The trailing comment must not credit the CFLAGS lines that the recipe does not use:
// its own -prod is past the batch bound, so the finding stays alone on the recipe.
fn test_compare_comment_past_the_batch_bound_credits_no_flag_line() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	head := 'CFLAGS += -prod\n'.repeat(max_flag_batches) + 'build:\n\tv -prod -o app . # -prod\n'
	rep := cmp_report('comment-past-bound', cmp_pair('build-prod-fp-contract-hazard=error', {
		'Makefile': head.replace('v -prod -o app . # -prod', 'v -o app .')
	}, {
		'Makefile': head
	}), RunOptions{})
	assert cmp_counts(rep) == [1, 0, 0, 0, 0, 0], format_text(rep)
	assert rep.exit_code == 1
	found := rep.findings[0]
	assert [found.line, found.col] == [max_flag_batches + 2, 1]
	assert !found.grouped && found.related.len == 0
}

// A V file selected as a build file too still has its asserts grouped on the flag line.
fn test_compare_assert_in_a_build_input_is_grouped_on_the_flag_line() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	policy := cmp_policy('build-prod-assert-hazard=error').replace('["Makefile"]',
		'["Makefile", "build.v"]')
	source := 'module main\nfn main() {\n\tassert 2 > 0\n\tassert 3 > 0\n}\n'
	rep := cmp_report('assert-in-build-input', cmp_pair('build-prod-assert-hazard=error', {
		'build.v':    source
		'Makefile':   'build:\n\tv -o app .\n'
		'vlint.toml': policy
	}, {
		'build.v':    source
		'Makefile':   'build:\n\tv -prod -o app .\n'
		'vlint.toml': policy
	}), RunOptions{})
	assert cmp_counts(rep) == [1, 0, 0, 0, 0, 0], format_text(rep)
	found := rep.findings[0]
	assert found.file == 'Makefile'
	assert found.line == 2
	affected := found.related.filter(it.role == 'affected')
	assert affected.map(it.file) == ['build.v', 'build.v']
	assert affected.map(it.line) == [3, 4]
}

fn test_compare_build_file_diagnostics_are_grouped_by_their_flag() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	// fast-math comes from a variable on line 1.
	fast := cmp_report('fast-math', cmp_pair('build-fast-math-fp-conflict=error', {
		'Makefile': 'CFLAGS = -O2\nbuild:\n\tv -cflags "$(CFLAGS)" -o app .\n'
	}, {
		'Makefile': 'CFLAGS = -ffast-math\nbuild:\n\tv -cflags "$(CFLAGS)" -o app .\n'
	}), RunOptions{})
	assert cmp_counts(fast) == [1, 0, 0, 0, 0, 0], format_text(fast)
	assert fast.findings[0].line == 1
	assert fast.findings[0].related.map(it.role) == ['affected', 'recipe']
	assert fast.findings[0].related.map(it.line) == [3, 3]
	// A rule without a flag is anchored on its own recipe.
	vet := cmp_report('vet', cmp_pair('build-vet-stdout-unchecked=error', {
		'Makefile': 'check:\n\tv fmt .\n'
	}, {
		'Makefile': 'check:\n\tv vet .\n'
	}), RunOptions{})
	assert cmp_counts(vet) == [1, 0, 0, 0, 0, 0], format_text(vet)
	assert vet.findings[0].line == 2
	assert vet.findings[0].related.map(it.role) == ['affected']
}

// A suppressed occurrence keeps its base twin when the rule is only now enabled.
fn test_compare_new_line_beside_a_suppressed_one_is_new_when_the_rule_is_enabled() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	allowed := cmp_allowed_loop_source()
	line := '\t\tn += s.split(",").len\n'
	head := allowed.replace(line, line + '\t\tn += 0\n' + line)
	rep := cmp_report('suppressed-twin-enabled', cmp_pair('mem-loop-alloc=error', {
		'work.v':     allowed
		'vlint.toml': cmp_policy('mem-loop-alloc=off')
	}, {
		'work.v': head
	}), RunOptions{})
	assert cmp_counts(rep) == [1, 0, 0, 0, 0, 1], format_text(rep)
	assert rep.exit_code == 1
	assert rep.findings[0].line == 8
}

// The same when the head baseline, not an inline comment, silences the old line.
fn test_compare_new_line_beside_a_baselined_one_is_new_when_the_rule_is_enabled() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	line := '\t\tn += s.split(",").len\n'
	row := '{"file":"work.v","rule_id":"mem-loop-alloc","fingerprint":"' +
		config.make_fingerprint('work.v', 'mem-loop-alloc', 'n += s.split(",").len') + '"}\n'
	rep := cmp_report('baselined-twin-enabled', cmp_pair('mem-loop-alloc=error', {
		'work.v':     cmp_loop_source
		'vlint.toml': cmp_policy('mem-loop-alloc=off')
	}, {
		'work.v':     cmp_loop_source.replace(line, line + line)
		'vlint.toml': cmp_policy('mem-loop-alloc=error') + '[baseline]\npath = "debt.jsonl"\n'
		'debt.jsonl': row
	}), RunOptions{})
	assert cmp_counts(rep) == [1, 0, 0, 0, 0, 1], format_text(rep)
	assert rep.exit_code == 1
	assert rep.findings[0].line == 6
}

fn test_compare_new_assert_beside_a_suppressed_one_names_both_causes() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	allowed := cmp_assert_source.replace('\tassert',
		'\t// vlint:allow(build-prod-assert-hazard): cold path\n\tassert')
	rep := cmp_report('suppressed-assert', cmp_pair('build-prod-assert-hazard=error', {
		'check.v':  allowed
		'Makefile': cmp_dev_makefile
	}, {
		'check.v':  allowed.replace('n > 0\n', 'n > 0\n\t_ := n\n\tassert n > 0\n')
		'Makefile': cmp_prod_makefile
	}), RunOptions{})
	assert cmp_counts(rep) == [1, 0, 0, 0, 0, 1], format_text(rep)
	assert format_json(rep).contains('"causes":["build","code"]'), format_json(rep)
}

// A file where the old directory was does not make the renamed file two-sided.
fn test_compare_renamed_file_below_a_replaced_directory_is_existing() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	mut fixture := cmp_fixture('file-renamed') or { panic(err) }
	fixture.head['old'] = 'not a directory\n'
	rep := cmp_report('replaced-directory', fixture, RunOptions{})
	assert cmp_counts(rep) == [0, 0, 0, 1, 0, 0], format_text(rep)
	assert rep.exit_code == 0
	// The same when a directory takes the place of the file.
	mut moved := cmp_pair('mem-loop-alloc=error', {
		'old': cmp_loop_source
	}, {
		'new/work.v': cmp_loop_source
	})
	moved.base['work.v'] = moved.base['old']
	moved.base.delete('old')
	moved.head['work.v/keep'] = ''
	replaced := cmp_report('replaced-file', moved, RunOptions{})
	assert cmp_counts(replaced) == [0, 0, 0, 1, 0, 0], format_text(replaced)
}

fn test_compare_unreadable_baseline_fails_closed() {
	$if windows {
		return
	}
	if os.geteuid() == 0 {
		return
	}
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	policy := cmp_policy('mem-loop-alloc=error') + '[baseline]\npath = "debt.jsonl"\n'
	row := '{"file":"work.v","rule_id":"mem-loop-alloc","fingerprint":"' +
		config.make_fingerprint('work.v', 'mem-loop-alloc', 'n += s.split(",").len') + '"}\n'
	for side in ['base', 'head'] {
		// vlint:allow(mem-loop-alloc): two sides, released with the test arena
		mut fixture := cmp_pair('mem-loop-alloc=error', {
			'work.v': cmp_loop_source
		}, {
			'work.v': cmp_loop_source
		})
		if side == 'base' {
			fixture.base['vlint.toml'] = policy
			fixture.base['debt.jsonl'] = row
		} else {
			fixture.head['vlint.toml'] = policy
			fixture.head['debt.jsonl'] = row
		}
		root := cmp_trees('unreadable-baseline', fixture) or { panic(err) }
		defer { os.rmdir_all(root) or {} }
		path := os.join_path(root, side, 'debt.jsonl')
		os.chmod(path, 0) or { panic(err) }
		rep := cmp_run(root, RunOptions{})
		os.chmod(path, 0o600) or { panic(err) }
		assert rep.exit_code == 2, format_text(rep)
		assert rep.error_code == 'VL-E004'
		assert rep.error_message.contains('debt.jsonl')
		assert cmp_run(root, RunOptions{}).exit_code == 0
	}
}

fn test_compare_output_without_trace_has_no_trace_of_other_findings() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	// The rule is enabled on old code that already builds with -prod: a traced
	// finding that is not grouped.
	fixture := cmp_pair('build-prod-assert-hazard=warn', {
		'check.v':    cmp_assert_source
		'Makefile':   cmp_prod_makefile
		'vlint.toml': cmp_policy('build-prod-assert-hazard=off')
	}, {
		'check.v':  cmp_assert_source
		'Makefile': cmp_prod_makefile
	})
	plain := cmp_report('policy-trace', fixture, RunOptions{})
	assert cmp_counts(plain) == [0, 1, 0, 0, 0, 0], format_text(plain)
	assert !format_json(plain).contains('related')
	assert !format_text(plain).contains('Makefile')
	assert format_sarif(plain).contains('"baselineState":"unchanged"')
	traced := cmp_report('policy-trace', fixture, RunOptions{
		trace: true
	})
	assert cmp_counts(traced) == cmp_counts(plain)
	assert traced.findings[0].related.len == 1
}

fn test_compare_shared_config_replaces_both_side_policies() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	root := cmp_trees('shared-config', cmp_fixture('rule-enabled-on-unchanged-code') or {
		panic(err)
	}) or { panic(err) }
	defer { os.rmdir_all(root) or {} }
	rep := run_compare(os.join_path(root, 'base'), os.join_path(root, 'head'), os.join_path(root,
		'head', 'vlint.toml'), RunOptions{})
	assert cmp_counts(rep) == [0, 0, 0, 1, 0, 0], format_text(rep)
	missing := run_compare(os.join_path(root, 'base'), os.join_path(root, 'head'), os.join_path(root,
		'none.toml'), RunOptions{})
	assert missing.exit_code == 2
	assert missing.error_code == 'VL-E001'
}

fn test_compare_parse_failure_names_side_file_and_line() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	for side in ['base', 'head'] {
		// vlint:allow(mem-loop-alloc): two sides, released with the test arena
		rep := cmp_report('parse-message', cmp_fixture('${side}-does-not-parse') or { panic(err) },
			RunOptions{})
		// vlint:allow(mem-loop-alloc): two sides, released with the test arena
		assert rep.error_message.starts_with('VL-E006: cannot compare, the ${side} side has a parse or directive error at work.v:9: ')
		assert rep.findings.len == 0
	}
}

fn test_compare_output_is_identical_with_one_and_four_jobs() {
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
	mut base := map[string]string{}
	mut head := map[string]string{}
	for dir in ['alpha', 'beta', 'delta', 'gamma'] {
		base[os.join_path(dir, 'a.v')] = cmp_loop_source
		base[os.join_path(dir, 'b.v')] = cmp_two_asserts_source
		base[os.join_path(dir, 'c.v')] = cmp_allowed_loop_source()
		base[os.join_path(dir, 'moved.v')] = cmp_flag_source + cmp_loop_source.all_after('module demo\n')
		head[os.join_path(dir, 'a.v')] = cmp_loop_source + cmp_again_source
		head[os.join_path(dir, 'b.v')] = cmp_two_asserts_source
		head[os.join_path(dir, 'c.v')] = cmp_loop_source
		head[os.join_path(dir, 'renamed.v')] = cmp_flag_source + cmp_loop_source.all_after('module demo\n')
	}
	base['Makefile'] = cmp_dev_makefile
	head['Makefile'] = cmp_prod_makefile
	rules := cmp_policy('mem-loop-alloc=error', 'ffi-c-flag-hazard=warn',
		'build-prod-assert-hazard=warn')
	base['vlint.toml'] = rules
	head['vlint.toml'] = rules
	mut paths := head.keys().filter(it.ends_with('.v'))
	paths.sort()
	mut shards, _ := lint_shards(paths, head, false, 4)
	assert shards.len == 4
	for mut shard in shards {
		shard.free()
	}
	fixture := CmpFixture{
		base: base
		head: head
	}
	serial := cmp_report('jobs', fixture, RunOptions{
		max_jobs: 1
	})
	parallel := cmp_report('jobs', fixture, RunOptions{
		max_jobs: 4
	})
	assert serial.compare.added > 0 && serial.compare.existing > 0 && serial.compare.uncertain > 0
		&& serial.compare.policy > 0, format_text(serial)
	assert format_json(parallel) == format_json(serial)
	assert format_text(parallel) == format_text(serial)
	assert format_sarif(parallel) == format_sarif(serial)
	assert format_github(parallel) == format_github(serial)
}

fn test_compare_function_spans_cover_methods_closures_and_comptime_branches() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	mut prefs := pref.new_preferences()
	prefs.is_fmt = true
	prefs.preserve_comptime_conditionals = true
	source := 'module demo
fn C.puts(s &char) i32

struct Box {}

fn (b Box) open(n int) int {
	f := fn (x int) int {
		return x
	}
	return f(n)
}

$if linux {
	fn linux_only() {
	}
}

const limit = 3
'
	spans := function_spans(prefs, '', 'spans.v', source)
	assert spans.map('${it.name}:${it.first}-${it.last}') == ['Box.open:6-11', 'linux_only:14-15']
}

// The trace limit is a note about the head build, printed only when tracing.
fn test_compare_prints_trace_limits_only_with_trace() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	fixture := cmp_pair('mem-loop-alloc=error', {
		'work.v':   cmp_loop_source
		'Makefile': 'build:\n\t./build.sh\n'
	}, {
		'work.v':   cmp_loop_source
		'Makefile': 'build:\n\t./build.sh\n'
	})
	plain := cmp_report('limits', fixture, RunOptions{})
	assert format_text(plain) == 'compare: 0 new, 0 policy, 0 uncertain, 1 existing, 0 resolved, 0 hidden\n'
	assert !format_json(plain).contains('trace_limits')
	traced := cmp_report('limits', fixture, RunOptions{
		trace: true
	})
	assert format_text(traced).contains('trace-limit [external-script]')
}

// Every recipe gains -prod through its own variable, and a long shared variable gains
// -ffast-math, above functions whose findings all move. A developer build stays well
// under two seconds; sanitizer runs are several times slower and keep the wide limit.
fn test_compare_variable_heavy_build_change_is_classified_within_two_seconds() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	recipes := 300
	functions := 100
	mut shared := strings.new_builder(recipes * 32)
	mut makefile := strings.new_builder(recipes * 64)
	mut source := strings.new_builder(recipes * 128)
	source.writeln('module demo\nfn check(n int) {\n\tassert n > 0\n}')
	for i in 0 .. recipes {
		// vlint:allow(mem-loop-alloc): released with the scratch arena
		shared.writeln('CFLAGS += -DOPT${i}')
		// vlint:allow(mem-loop-alloc): released with the scratch arena
		makefile.writeln('F${i} = -prod\nr${i}:\n\tv $(F${i}) -cflags "$(CFLAGS)" -o app${i} .')
	}
	for i in 0 .. functions {
		// vlint:allow(mem-loop-alloc): released with the scratch arena
		source.writeln('fn work${i}(xs []string) int {\n\tmut n := 0\n\tfor s in xs {\n\t\tn += s.split(",").len\n\t}\n\treturn n\n}')
	}
	shared.writeln('CFLAGS += -ffast-math')
	head := shared.str() + makefile.str()
	code := source.str()
	policy := cmp_policy('build-fast-math-fp-conflict=warn', 'build-prod-assert-hazard=warn',
		'build-prod-lto-perf=error', 'mem-loop-alloc=error')
	fixture := cmp_pair('build-prod-assert-hazard=warn', {
		'work.v':     code
		'Makefile':   head.replace('-prod', '-g').replace('-ffast-math', '-g')
		'vlint.toml': policy
	}, {
		'work.v':     code.replace('module demo\n', 'module demo\n\n')
		'Makefile':   head
		'vlint.toml': policy
	})
	sanitized := os.getenv('ASAN_OPTIONS') != '' || os.getenv('TSAN_OPTIONS') != ''
	limit := if sanitized { cmp_time_limit } else { 2 * time.second }
	watch := time.new_stopwatch()
	rep := cmp_report('variable-heavy', fixture, RunOptions{})
	elapsed := watch.elapsed()
	assert elapsed < limit, elapsed.str()
	// Two groups per -prod line, one for fast-math; the moved loops stay existing.
	assert cmp_counts(rep) == [2 * recipes + 1, 0, 0, functions, 0, 0]
	assert rep.exit_code == 1
	assert rep.findings.len == 2 * recipes + 1
	assert rep.findings.all(it.grouped && it.status == .added && it.cause_build && !it.cause_code)
	fast := rep.findings[0]
	assert fast.rule_id == 'build-fast-math-fp-conflict'
	assert fast.line == recipes + 1
	assert fast.related.len == 2 * recipes
	for i in 0 .. recipes {
		// The recipe of variable i, below the shared block.
		line := recipes + 1 + 3 * i + 3
		affected := fast.related[i]
		taken := fast.related[recipes + i]
		assert affected.role == 'affected' && affected.line == line
		assert taken.role == 'recipe' && taken.line == line
		// `$(CFLAGS)` inside quotes, after `v $(F<i>) -cflags "`.
		col := 19 + int(i >= 10) + int(i >= 100)
		assert taken.col == col && taken.end_col == col + '$(CFLAGS)'.len
	}
	mut rules_seen := map[string]int{}
	for i, f in rep.findings[1..] {
		rules_seen[f.rule_id]++
		line := recipes + 1 + 3 * (i / 2) + 1
		assert f.line == line
		asserted := f.rule_id == 'build-prod-assert-hazard'
		affected := f.related[0]
		recipe := f.related[1]
		assert f.related.len == 2
		assert affected.role == 'affected' && recipe.role == 'recipe'
		assert affected.file == if asserted { 'work.v' } else { 'Makefile' }
		assert affected.line == if asserted { 4 } else { line + 2 }
		assert recipe.file == 'Makefile' && recipe.line == line + 2
	}
	for rule in ['build-prod-assert-hazard', 'build-prod-lto-perf'] {
		assert rules_seen[rule] == recipes
	}
}

// cmp_origin_makefile generates build lines of the constructs that the origin pass reads.
fn cmp_origin_makefile(mut state []u32, lines int) string {
	names := ['A', 'B', 'V', 'VFLAGS', 'CFLAGS', 'MODE_FLAGS']
	ops := ['=', ':=', '::=', '+=', '+=', '+=', '?=']
	words := ['-prod', '-prod', '-prod', '-g', '-cflags', '-ldflags', '-o', '-path', 'run', 'test',
		'$(A)', '\${B}', '$(A)', '$(B)', '$(VFLAGS)', '$(CFLAGS)', '"-prod"', "'$(A)'", '"$(B) -prod"',
		'"', "'", '\\', '#', ';', '&&', '|', '>&', 'x-prod', '-prod-x', '.', '$(', ')', 'v', '\r']
	starts := ['v', 'v', 'v', './v', '/usr/bin/v', '$(V)', '\${V}', '@v', '-v', '+v', 'env v',
		'ccache v', 'FOO=1 v', "FOO='a b' v", 'FOO="a \\" b" v', 'echo v', 'cc', 'v vet', 'v fmt',
		'v run', 'cd x && v', 'true; v', '# v']
	mut out := strings.new_builder(lines * 32)
	defer { unsafe { out.free() } }
	for _ in 0 .. lines {
		kind := cmp_next(mut state, 10)
		if kind < 4 {
			prefix := ['', '', '', 't1: ', 't2: ', 't1:', 'export ', 'override ', ' ', '\t'][cmp_next(mut state, 10)]
			out.write_string(prefix)
			out.write_string(names[cmp_next(mut state, names.len)])
			out.write_string([' ', ''][cmp_next(mut state, 2)])
			out.write_string(ops[cmp_next(mut state, ops.len)])
		} else if kind < 8 {
			out.write_string(['\t', '\t', '\t@', '', 't1: dep; ', '  '][cmp_next(mut state, 6)])
			out.write_string(starts[cmp_next(mut state, starts.len)])
		} else if kind == 8 {
			out.write_string(['t1:', 't2:', 't3: dep', 't1 : ', '', '#', '\r'][cmp_next(mut state, 7)])
		}
		for _ in 0 .. cmp_next(mut state, 5) {
			out.write_string([' ', ' ', ' ', '\t', ''][cmp_next(mut state, 5)])
			out.write_string(words[cmp_next(mut state, words.len)])
		}
		out.write_string(['\n', '\n', '\n', '\n', ' \\\n', '\r\n'][cmp_next(mut state, 6)])
	}
	return out.str()
}

fn cmp_next(mut state []u32, limit int) int {
	state[0] = state[0] * 1664525 + 1013904223
	return int((state[0] >> 8) % u32(limit))
}

// cmp_assert_origins checks that the comparison names the -prod lines and recipe words
// that rules names, and returns the number of recipe words.
fn cmp_assert_origins(content string) int {
	mut newlines := []int{cap: content.len}
	for i, c in content {
		if c == `\n` {
			newlines << i
		}
	}
	origins := prod_origins(content)
	mut flags := map[int]bool{}
	for offset, _ in origins.flags {
		flags[line_of_offset(newlines, offset)] = true
	}
	mut got := flags.keys()
	got.sort()
	mut recipes := []string{cap: origins.recipes.len}
	for word in origins.recipes {
		line := line_of_offset(newlines, word.offset)
		col := word.offset - if line > 1 { newlines[line - 2] } else { -1 }
		// vlint:allow(mem-loop-alloc): released with the scratch arena
		recipes << '${line}:${col}:${col + word.len}:${prod_variable_message}'
	}
	named := origin_rules.analyze_build_prod({
		'Makefile': content
	}).origins
	mut want := []int{cap: named.len}
	mut want_recipes := []string{cap: named.len}
	for loc in named {
		if loc.role == prod_flag_role {
			want << loc.line
		} else {
			// vlint:allow(mem-loop-alloc): released with the scratch arena
			want_recipes << '${loc.line}:${loc.col}:${loc.end_col}:${loc.message}'
		}
	}
	assert got == want, content
	assert recipes == want_recipes, content
	return recipes.len
}

// The comparison places -prod through its own indexed pass: it must name the lines and
// recipe words that rules names.
fn test_compare_prod_origins_match_the_rules() {
	mut state := [u32(1)]
	defer { unsafe { state.free() } }
	mut found := 0
	for round in 0 .. 3000 {
		mut scratch := arena.new()
		scratch.push()
		found += cmp_assert_origins(cmp_origin_makefile(mut state, 4 + round % 24))
		scratch.pop()
		scratch.free()
	}
	assert found > 3000 / 10
}

// cmp_value_words writes words of a shared value: mostly references and -prod, and with
// the share of percent the words that change how the others are read.
fn cmp_value_words(mut state []u32, mut out strings.Builder, percent int, max int) {
	names := ['A', 'B', 'C', 'S', 'VFLAGS', 'CFLAGS']
	plain := ['-prod', '-prod', '-g', '-d', 'x', '.']
	odd := ['-cflags', '-o', '-path', 'run', 'test', '"', "'", '"-prod"', ';', '#', '\\', "'$(A)'",
		'"$(B) -prod"']
	for _ in 0 .. cmp_next(mut state, max) {
		out.write_string(' ')
		kind := cmp_next(mut state, 100)
		if kind < percent {
			out.write_string(odd[cmp_next(mut state, odd.len)])
		} else if kind < 55 {
			out.write_string(['$(', '$(', '"$('][cmp_next(mut state, 3)])
			out.write_string(names[cmp_next(mut state, names.len)])
			out.write_string(')')
		} else {
			out.write_string(plain[cmp_next(mut state, plain.len)])
		}
	}
}

// cmp_shared_makefile generates long shared values under targets that assign some of
// their names; a large one passes the expansion limit, and a deep one the depth limit.
fn cmp_shared_makefile(mut state []u32, round int) string {
	names := ['A', 'B', 'C', 'S', 'VFLAGS', 'CFLAGS']
	ops := ['+=', '+=', '+=', '=', ':=', '?=']
	percent := [0, 1, 3, 10][round % 4]
	large := round % 50 == 0
	mut out := strings.new_builder(8192)
	defer { unsafe { out.free() } }
	if large {
		out.writeln('S = -d y')
	}
	if round % 7 == 0 {
		for i in 0 .. 20 {
			// vlint:allow(mem-loop-alloc): released with the scratch arena
			out.writeln('X${i} += $(X${i + 1})' + ['', ' -prod'][cmp_next(mut state, 2)])
		}
		// vlint:allow(mem-loop-alloc): released with the scratch arena
		out.writeln('X20 = -prod\nA += $(X${cmp_next(mut state, 10)})')
	}
	targets := 1 + cmp_next(mut state, 6)
	for _ in 0 .. 4 + cmp_next(mut state, if large { 90 } else { 40 }) {
		kind := cmp_next(mut state, 20)
		if kind < 11 {
			name := if large && cmp_next(mut state, 3) > 0 {
				'VFLAGS'
			} else {
				names[cmp_next(mut state, names.len)]
			}
			out.write_string(name)
			out.write_string(' +=')
			cmp_value_words(mut state, mut out, percent, 5)
			if large {
				for _ in 0 .. cmp_next(mut state, 30) {
					out.write_string(' $(S)')
				}
			}
		} else if kind < 14 {
			// vlint:allow(mem-loop-alloc): released with the scratch arena
			out.write_string('t${cmp_next(mut state, targets)}: ')
			out.write_string(names[cmp_next(mut state, names.len)])
			out.write_string(' ')
			out.write_string(ops[cmp_next(mut state, ops.len)])
			cmp_value_words(mut state, mut out, percent, 4)
		} else {
			if cmp_next(mut state, 2) == 0 {
				// vlint:allow(mem-loop-alloc): released with the scratch arena
				out.writeln('t${cmp_next(mut state, targets)}:')
			}
			out.write_string('\tv')
			cmp_value_words(mut state, mut out, percent, 7)
		}
		out.write_string(['\n', '\n', '\n', ' \\\n'][cmp_next(mut state, 4)])
	}
	return out.str()
}

// Targets share the reads of a long value: what a target assigns, a quoted word that
// spans assignments and the expansion limit must still read as rules reads them.
fn test_compare_shared_prod_origins_match_the_rules() {
	mut state := [u32(7)]
	defer { unsafe { state.free() } }
	mut found := 0
	for round in 0 .. 300 {
		mut scratch := arena.new()
		scratch.push()
		found += cmp_assert_origins(cmp_shared_makefile(mut state, round))
		scratch.pop()
		scratch.free()
	}
	assert found > 300
}

// cmp_scaling_limit is for work that takes a tenth of it or less, and many times it
// when done again for every recipe or variable. Sanitizers are several times slower.
fn cmp_scaling_limit() time.Duration {
	sanitized := os.getenv('ASAN_OPTIONS') != '' || os.getenv('TSAN_OPTIONS') != ''
	return if sanitized { cmp_time_limit } else { 1500 * time.millisecond }
}

// Thousands of targets add to a long shared value, or assign a name it reads, and one
// target has thousands of recipes: the shared part is read once for all of them.
fn test_compare_prod_origins_read_a_shared_value_once() {
	count := 3000
	for shape in ['own-value', 'read-name', 'one-target'] {
		mut scratch := arena.new()
		scratch.push()
		mut shared := strings.new_builder(count * 48)
		mut recipes := strings.new_builder(count * 48)
		for i in 0 .. count {
			match shape {
				'own-value' {
					shared.writeln('VFLAGS += -d feature')
					// vlint:allow(mem-loop-alloc): three shapes, released with the scratch arena
					recipes.writeln('r${i}: VFLAGS += -prod\nr${i}:\n\tv -o app .')
				}
				'read-name' {
					// vlint:allow(mem-loop-alloc): released with the scratch arena
					shared.writeln('O${i} = -d f${i}\nVFLAGS += $(O${i})')
					// vlint:allow(mem-loop-alloc): released with the scratch arena
					recipes.writeln('r${i}: O${i % 100} = -prod\nr${i}:\n\tv -o app .')
				}
				else {
					shared.writeln('VFLAGS += -d feature')
					recipes.writeln('all: VFLAGS += -prod\n\tv -o app .')
				}
			}
		}
		content := shared.str() + 'all:\n' + recipes.str()
		watch := time.new_stopwatch()
		origins := prod_origins(content)
		elapsed := watch.elapsed()
		limit := cmp_scaling_limit()
		found := origins.recipes.len
		lines := origins.flags.len
		scratch.pop()
		scratch.free()
		assert elapsed < limit, '${shape}: ${elapsed}'
		assert found == count, shape
		assert lines == if shape == 'read-name' { 100 * (count / 100) } else { count }, shape
	}
}

// cmp_first_free_lanes is batch_flags written from its rule: each flag line takes the
// first lane that no flag line reached by one of its readers has taken.
fn cmp_first_free_lanes(reach Reach, count int) []int {
	reached := reach.readers.map(fn [reach] (r FlagReader) []int {
		mut flags := r.own.clone()
		for set in r.sets {
			flags << reach.sets[set]
		}
		return flags
	})
	mut lanes := []int{len: count, init: -1}
	for flag in 0 .. count {
		mut taken := map[int]bool{}
		for flags in reached {
			if flag in flags {
				for other in flags {
					taken[lanes[other]] = true
				}
			}
		}
		for lane in 0 .. max_flag_batches {
			if lane !in taken {
				lanes[flag] = lane
				break
			}
		}
	}
	return lanes
}

// Lanes are the first free ones in flag order, and thousands of sets in one reader are
// not paired with each other.
fn test_compare_batch_flags_takes_the_first_free_lane() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	mut state := [u32(3)]
	for round in 0 .. 2000 {
		count := 1 + cmp_next(mut state, 30)
		mut reach := Reach{}
		for _ in 0 .. cmp_next(mut state, 8) {
			mut set := []int{cap: count}
			for flag in 0 .. count {
				if cmp_next(mut state, 4) == 0 {
					set << flag
				}
			}
			reach.sets << set
		}
		for r in 0 .. 1 + cmp_next(mut state, 10) {
			mut sets := []int{cap: reach.sets.len}
			for set in 0 .. reach.sets.len {
				if cmp_next(mut state, 3) == 0 {
					sets << set
				}
			}
			// A flag line is written by one command.
			own := if r < count && cmp_next(mut state, 2) == 0 { [r] } else { []int{} }
			reach.readers << FlagReader{own, sets}
		}
		assert batch_flags(reach, count) == cmp_first_free_lanes(reach, count), round.str()
	}
	count := 4000
	mut wide := Reach{
		sets: [][]int{len: count, init: [index]}
	}
	wide.readers << FlagReader{[]int{}, []int{len: count, init: index}}
	watch := time.new_stopwatch()
	lanes := batch_flags(wide, count)
	elapsed := watch.elapsed()
	assert elapsed < cmp_scaling_limit(), elapsed.str()
	assert lanes == []int{len: count, init: if index < max_flag_batches { index } else { -1 }}
}

// A recipe with many references in front of its flag variable searches the flag lines
// of each, it does not scan them.
fn test_compare_fast_recipe_searches_long_flag_sets() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	count := 12000
	mut makefile := strings.new_builder(count * 32)
	makefile.writeln('FAST = -ffast-math')
	for _ in 0 .. count {
		makefile.writeln('OTHER += -Ofast')
	}
	others := '$(OTHER) '.repeat(count)
	makefile.writeln('all:\n\tv ${others}$(FAST) .')
	file := index_build_file(makefile.str())
	words := flag_words(file.code, flag_tokens(fast_math_rule))
	locs := flag_lines('Makefile', words)
	mut own := map[int][]int{}
	for i, loc in locs {
		own[file.line_of[loc.line - 1]] << i
	}
	mut index := file.variable_index(own)
	recipe := file.line_of[count + 2]
	watch := time.new_stopwatch()
	mut found := []config.RelatedLocation{cap: 3}
	for _ in 0 .. 3 {
		found << file.fast_recipe('Makefile', recipe, locs, 1, mut index)
	}
	elapsed := watch.elapsed()
	assert elapsed < cmp_scaling_limit(), elapsed.str()
	col := '\tv '.len + others.len + 1
	assert found.all(it.line == count + 3 && it.col == col && it.end_col == col + '$(FAST)'.len)
}

// A shared variable is walked only along what leads to a flag line, however many
// variables it names, and target additions stay outside that shared walk.
fn test_compare_variable_index_leaves_out_variables_without_flags() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	mut makefile := strings.new_builder(2048)
	for i in 0 .. 20 {
		// vlint:allow(mem-loop-alloc): released with the scratch arena
		makefile.writeln('OPT${i} = -DOPT${i}\nCFLAGS += $(OPT${i})')
	}
	makefile.writeln('CFLAGS += -ffast-math')
	for i in 0 .. 20 {
		// vlint:allow(mem-loop-alloc): released with the scratch arena
		makefile.writeln('r${i}: CFLAGS += -Ofast\nr${i}:\n\tv -cflags "$(CFLAGS)" -o app .')
	}
	file := index_build_file(makefile.str())
	words := flag_words(file.code, flag_tokens(fast_math_rule))
	mut own := map[int][]int{}
	for i, loc in flag_lines('Makefile', words) {
		own[file.line_of[loc.line - 1]] << i
	}
	mut index := file.variable_index(own)
	reach := file.reach(own, mut index)
	assert index.walks.len == 1
	assert index.walks[0].names.len == 1
	// The shared line and, per target, its own one.
	assert reach.sets.all(it.len == 1)
	batch_of := batch_flags(reach, words.len)
	assert batch_of[0] >= 0 && batch_of[1..].all(it >= 0 && it != batch_of[0])
}
