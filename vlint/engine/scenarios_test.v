module engine

// Characterization of before/after source pairs: how today's engine behaves on a
// base and a head input, as the baseline for a later directory comparison.
import arena
import vlint.config
import vlint.rules

struct ScenarioSide {
	policy        config.Policy
	v_sources     map[string]string
	build_sources map[string]string
}

fn run_scenario_side(side ScenarioSide) RunReport {
	return run_on_memory_with_options(side.policy, side.v_sources, side.build_sources, '',
		RunOptions{})
}

fn scenario_policy(rule_id string, sev config.Severity) config.Policy {
	return config.Policy{
		version: 2
		gc_none: true
		rules:   {
			rule_id: sev
		}
	}
}

fn assert_scenario_finding(f config.Finding, file string, line int, rule_id string, line_text string) {
	assert f.file == file
	assert f.line == line
	assert f.rule_id == rule_id
	assert f.fingerprint == config.make_fingerprint(file, rule_id, line_text)
}

const scenario_split_line = 'n += s.split(",").len'
const scenario_loop_source = 'module demo\nfn work(xs []string) int {\n\tmut n := 0\n\tfor s in xs {\n\t\tn += s.split(",").len\n\t}\n\treturn n\n}\n'
const scenario_assert_source = 'module demo\nfn check(n int) {\n\tassert n > 0\n}\n'
const scenario_dev_makefile = 'build:\n\tv -gc none -o app cmd/app\n'

fn test_scenario_build_change_only_adds_prod_assert_findings() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	base := ScenarioSide{
		policy:        scenario_policy('build-prod-assert-hazard', .error)
		v_sources:     {
			'pkg/check.v':        'module pkg\nfn low(n int) {\n\tassert n > 0\n}\nfn high(n int) {\n\tassert n < 10\n}\n'
			'pkg/check_test.v':   'module pkg\nfn test_low() {\n\tassert true\n}\n'
			'pkg/check_test.c.v': 'module pkg\nfn test_c() {\n\tassert true\n}\n'
			'pkg/other.v':        'module pkg\nfn other(n int) {\n\tassert n != 3\n}\n'
		}
		build_sources: {
			'Makefile': scenario_dev_makefile
		}
	}
	head := ScenarioSide{
		...base
		build_sources: {
			'Makefile': 'build:\n\tv -prod -gc none -o app cmd/app\n'
		}
	}

	before := run_scenario_side(base)
	assert before.findings.len == 0
	assert before.suppressed_count == 0
	assert before.exit_code == 0

	after := run_scenario_side(head)
	assert after.exit_code == 1
	assert after.suppressed_count == 0
	assert after.findings.len == 3
	assert_scenario_finding(after.findings[0], 'pkg/check.v', 3, 'build-prod-assert-hazard',
		'assert n > 0')
	assert_scenario_finding(after.findings[1], 'pkg/check.v', 6, 'build-prod-assert-hazard',
		'assert n < 10')
	assert_scenario_finding(after.findings[2], 'pkg/other.v', 3, 'build-prod-assert-hazard',
		'assert n != 3')
}

fn test_scenario_line_move_keeps_fingerprint() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	base := ScenarioSide{
		policy:    scenario_policy('mem-loop-alloc', .error)
		v_sources: {
			'work.v': scenario_loop_source
		}
	}
	head := ScenarioSide{
		...base
		v_sources: {
			'work.v': scenario_loop_source.replace('module demo\n',
				'module demo\n\n// work counts fields.\n\n')
		}
	}

	before := run_scenario_side(base)
	after := run_scenario_side(head)
	assert before.findings.len == 1
	assert after.findings.len == 1
	assert_scenario_finding(before.findings[0], 'work.v', 5, 'mem-loop-alloc', scenario_split_line)
	assert_scenario_finding(after.findings[0], 'work.v', 8, 'mem-loop-alloc', scenario_split_line)
	assert after.findings[0].fingerprint == before.findings[0].fingerprint
	assert before.suppressed_count == 0
	assert after.suppressed_count == 0
}

fn test_scenario_file_rename_changes_fingerprint() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	base := ScenarioSide{
		policy:    scenario_policy('mem-loop-alloc', .error)
		v_sources: {
			'old/work.v': scenario_loop_source
		}
	}
	head := ScenarioSide{
		...base
		v_sources: {
			'new/work.v': scenario_loop_source
		}
	}

	before := run_scenario_side(base)
	after := run_scenario_side(head)
	assert before.findings.len == 1
	assert after.findings.len == 1
	assert_scenario_finding(before.findings[0], 'old/work.v', 5, 'mem-loop-alloc',
		scenario_split_line)
	assert_scenario_finding(after.findings[0], 'new/work.v', 5, 'mem-loop-alloc',
		scenario_split_line)
	assert after.findings[0].fingerprint != before.findings[0].fingerprint
	assert before.suppressed_count == 0
	assert after.suppressed_count == 0
}

fn test_scenario_duplicate_line_shares_fingerprint() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	base := ScenarioSide{
		policy:    scenario_policy('mem-loop-alloc', .error)
		v_sources: {
			'work.v': scenario_loop_source
		}
	}
	head := ScenarioSide{
		...base
		v_sources: {
			'work.v': scenario_loop_source +
				'fn again(xs []string) int {\n\tmut n := 0\n\tfor s in xs {\n\t\tn += s.split(",").len\n\t}\n\treturn n\n}\n'
		}
	}

	before := run_scenario_side(base)
	after := run_scenario_side(head)
	assert before.findings.len == 1
	assert after.findings.len == 2
	assert_scenario_finding(before.findings[0], 'work.v', 5, 'mem-loop-alloc', scenario_split_line)
	assert_scenario_finding(after.findings[0], 'work.v', 5, 'mem-loop-alloc', scenario_split_line)
	assert_scenario_finding(after.findings[1], 'work.v', 12, 'mem-loop-alloc', scenario_split_line)
	assert after.findings[0].fingerprint == after.findings[1].fingerprint
	assert after.findings[0].fingerprint == before.findings[0].fingerprint
	assert before.suppressed_count == 0
	assert after.suppressed_count == 0
}

fn test_scenario_policy_change_only_activates_finding() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	base := ScenarioSide{
		policy:    scenario_policy('mem-loop-alloc', .off)
		v_sources: {
			'work.v': scenario_loop_source
		}
	}
	head := ScenarioSide{
		...base
		policy: scenario_policy('mem-loop-alloc', .error)
	}

	before := run_scenario_side(base)
	assert before.findings.len == 0
	assert before.suppressed_count == 0
	assert before.exit_code == 0

	after := run_scenario_side(head)
	assert after.exit_code == 1
	assert after.suppressed_count == 0
	assert after.findings.len == 1
	assert after.findings[0].severity == .error
	assert_scenario_finding(after.findings[0], 'work.v', 5, 'mem-loop-alloc', scenario_split_line)
}

fn test_scenario_suppression_removed_activates_finding() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	base := ScenarioSide{
		policy:    scenario_policy('mem-loop-alloc', .error)
		v_sources: {
			'work.v': scenario_loop_source.replace('\t\tn +=',
				'\t\t// vlint:allow(mem-loop-alloc): cold path\n\t\tn +=')
		}
	}
	head := ScenarioSide{
		...base
		v_sources: {
			'work.v': scenario_loop_source
		}
	}

	before := run_scenario_side(base)
	assert before.findings.len == 0
	assert before.suppressed_count == 1
	assert before.exit_code == 0

	after := run_scenario_side(head)
	assert after.suppressed_count == 0
	assert after.exit_code == 1
	assert after.findings.len == 1
	assert_scenario_finding(after.findings[0], 'work.v', 5, 'mem-loop-alloc', scenario_split_line)
}

fn test_scenario_resolved_finding_disappears() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	base := ScenarioSide{
		policy:    scenario_policy('mem-loop-alloc', .error)
		v_sources: {
			'work.v': scenario_loop_source
		}
	}
	head := ScenarioSide{
		...base
		v_sources: {
			'work.v': scenario_loop_source.replace(scenario_split_line, 'n += s.len')
		}
	}

	before := run_scenario_side(base)
	assert before.exit_code == 1
	assert before.suppressed_count == 0
	assert before.findings.len == 1
	assert_scenario_finding(before.findings[0], 'work.v', 5, 'mem-loop-alloc', scenario_split_line)

	after := run_scenario_side(head)
	assert after.findings.len == 0
	assert after.suppressed_count == 0
	assert after.exit_code == 0
}

fn test_scenario_head_parse_error_reports_only_vl000_for_that_file() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	ok_source := 'module demo\n// vlint:allow(ffi-c-flag-hazard): legacy link\n#flag -ldl\n#flag -O2\n'
	// Both engine paths: single pass, and cross-file preparation.
	float_policy := config.Policy{
		version: 2
		gc_none: true
		rules:   {
			'ffi-c-flag-hazard':        config.Severity.warn
			'ffi-float-cast-unchecked': .warn
		}
	}
	policies := [scenario_policy('ffi-c-flag-hazard', .warn), float_policy]
	assert !rules.needs_cross_file_prepare(policies[0])
	assert rules.needs_cross_file_prepare(policies[1])

	for policy in policies {
		base := ScenarioSide{
			policy:    policy
			v_sources: {
				'broken.v': ok_source
				'flag.v':   'module demo\n#flag -O2\n'
			}
		}
		head := ScenarioSide{
			...base
			v_sources: {
				'broken.v': ok_source + 'fn broken( {\n'
				'flag.v':   'module demo\n#flag -O2\n'
			}
		}

		before := run_scenario_side(base)
		assert before.exit_code == 0
		assert before.ok
		assert before.suppressed_count == 1
		assert before.findings.len == 2
		assert_scenario_finding(before.findings[0], 'broken.v', 4, 'ffi-c-flag-hazard', '#flag -O2')
		assert_scenario_finding(before.findings[1], 'flag.v', 2, 'ffi-c-flag-hazard', '#flag -O2')

		// The unparsed file loses its active and suppressed findings; siblings keep theirs.
		after := run_scenario_side(head)
		assert after.exit_code == 1
		assert !after.ok
		assert after.error_code == ''
		assert after.error_message == ''
		assert after.suppressed_count == 0
		assert after.baseline_suppressed_count == 0
		assert after.findings.len == 2
		parse := after.findings[0]
		assert_scenario_finding(parse, 'broken.v', 5, 'VL000', 'fn broken( {')
		assert parse.col == 12
		assert parse.severity == .error
		assert parse.message == 'unexpected eof, expecting `)`'
		assert_scenario_finding(after.findings[1], 'flag.v', 2, 'ffi-c-flag-hazard', '#flag -O2')
	}
}

struct ScenarioRecipe {
	makefile  string
	prod_seen bool
}

fn test_scenario_build_recipe_prod_detection_and_known_limits() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	base := ScenarioSide{
		policy:        scenario_policy('build-prod-assert-hazard', .error)
		v_sources:     {
			'check.v': scenario_assert_source
		}
		build_sources: {
			'Makefile': scenario_dev_makefile
		}
	}
	before := run_scenario_side(base)
	assert before.findings.len == 0
	assert before.suppressed_count == 0
	assert before.exit_code == 0

	recipes := [
		// Known limit: make functions are not evaluated, so this conditional -prod is missed.
		ScenarioRecipe{'FLAGS = $(if $(RELEASE),-prod,)\nbuild:\n\tv $(FLAGS) -o app cmd/app\n', false},
		// Known limit: scripts called by a recipe are not read.
		ScenarioRecipe{'build:\n\t./build.sh\n', false},
		// Differs from a strict "make if is unresolved": a space-delimited -prod inside
		// $(if ...) is read as a literal word, whatever the condition evaluates to.
		ScenarioRecipe{'FLAGS = $(if $(RELEASE), -prod ,)\nbuild:\n\tv $(FLAGS) -o app cmd/app\n', true},
		ScenarioRecipe{'FLAGS = -prod\nbuild:\n\tv $(FLAGS) -o app cmd/app\n', true},
		ScenarioRecipe{'VFLAGS = -prod\nbuild:\n\tv $(VFLAGS) -o app cmd/app\n', true},
		// VFLAGS applies to a v recipe even without an explicit reference.
		ScenarioRecipe{'VFLAGS = -prod\nbuild:\n\tv -o app cmd/app\n', true},
		ScenarioRecipe{'release: MODE_FLAGS := -prod\nrelease:\n\tv $(MODE_FLAGS) -o app cmd/app\n', true},
		// A target-scoped variable does not leak into another target's recipe.
		ScenarioRecipe{'release: MODE_FLAGS := -prod\nbuild:\n\tv $(MODE_FLAGS) -o app cmd/app\n', false},
	]
	for recipe in recipes {
		after := run_scenario_side(ScenarioSide{
			...base
			build_sources: {
				'Makefile': recipe.makefile
			}
		})
		assert after.suppressed_count == 0
		if recipe.prod_seen {
			assert after.exit_code == 1, recipe.makefile
			assert after.findings.len == 1, recipe.makefile
			assert_scenario_finding(after.findings[0], 'check.v', 3, 'build-prod-assert-hazard',
				'assert n > 0')
		} else {
			assert after.exit_code == 0, recipe.makefile
			assert after.findings.len == 0, recipe.makefile
		}
	}
}
