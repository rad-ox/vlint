module rules

import v.flat
import v.parser
import v.pref
import vlint.config

fn parse_build_test_fixture(path string, src string) &flat.FlatAst {
	prefs := &pref.Preferences{
		is_fmt:                         true
		preserve_comptime_conditionals: true
	}
	mut p := parser.Parser.new(prefs)
	ast := p.parse_text(path, src)
	assert p.diagnostics.len == 0, '${path}: ${p.diagnostics}'
	return ast
}

fn test_build_test_global_hazard_flags_process_global_mutations_in_tests() {
	src := 'module demo
import os

fn test_env_and_cwd() {
	os.chdir("/tmp") or {}
	os.setenv("FOO", "1", true)
	os.unsetenv("FOO")
}
'
	ast := parse_build_test_fixture('demo/env_test.v', src)
	pol := config.Policy{
		version: 2
		rules:   {
			'build-test-global-hazard': config.Severity.warn
		}
	}
	defer { unsafe { pol.rules.free() } }

	findings := check_test_global_mutations('demo/env_test.v', src, ast, pol)
	defer {
		unsafe {
			for f in findings {
				f.fingerprint.free()
			}
			findings.free()
		}
	}
	assert findings.len == 3
	assert findings[0].rule_id == 'build-test-global-hazard'
	assert findings[0].line == 5
	assert findings[0].message.contains('p.set_work_folder')
	assert findings[1].line == 6
	assert findings[1].message.contains('p.set_environment')
	assert findings[2].line == 7
	assert findings[2].message.contains('p.set_environment')

	c_test_findings := check_test_global_mutations('demo/env_test.c.v', src, ast, pol)
	defer {
		unsafe {
			for f in c_test_findings {
				f.fingerprint.free()
			}
			c_test_findings.free()
		}
	}
	assert c_test_findings.len == 3

	non_test_findings := check_test_global_mutations('demo/env.v', src, ast, pol)
	defer { unsafe { non_test_findings.free() } }
	assert non_test_findings.len == 0
}

fn test_build_test_global_hazard_handles_aliases_and_ignores_other_receivers() {
	alias_src := 'module demo
import os as myos

fn helper() {
	myos.setenv("K", "V", true)
}
'
	alias_ast := parse_build_test_fixture('demo/alias_test.v', alias_src)
	sel_src := 'module demo
import os { chdir, unsetenv }

fn test_sel() {
	chdir("/tmp") or {}
	unsetenv("K")
}
'
	sel_ast := parse_build_test_fixture('demo/sel_test.v', sel_src)
	clean_src := 'module demo
import os

struct Custom {}
fn (c Custom) chdir(dir string) {}
fn (c Custom) setenv(k string, v string, o bool) {}

fn test_clean() {
	c := Custom{}
	c.chdir("/tmp")
	c.setenv("K", "V", true)
	mut p := os.new_process("/bin/true")
	p.set_work_folder("/tmp")
	p.set_environment({"K": "V"})
}
'
	clean_ast := parse_build_test_fixture('demo/clean_test.v', clean_src)
	pol := config.Policy{
		version: 2
		rules:   {
			'build-test-global-hazard': config.Severity.warn
		}
	}
	defer { unsafe { pol.rules.free() } }

	alias_findings := check_test_global_mutations('demo/alias_test.v', alias_src, alias_ast, pol)
	defer {
		unsafe {
			for f in alias_findings {
				f.fingerprint.free()
			}
			alias_findings.free()
		}
	}
	assert alias_findings.len == 1
	assert alias_findings[0].line == 5

	sel_findings := check_test_global_mutations('demo/sel_test.v', sel_src, sel_ast, pol)
	defer {
		unsafe {
			for f in sel_findings {
				f.fingerprint.free()
			}
			sel_findings.free()
		}
	}
	assert sel_findings.len == 2

	clean_findings := check_test_global_mutations('demo/clean_test.v', clean_src, clean_ast, pol)
	defer { unsafe { clean_findings.free() } }
	assert clean_findings.len == 0
}

fn test_build_monolith_main_perf_thresholds_and_dedup() {
	main_src := 'module main
import os
import pkg.alpha
import pkg.beta

fn main() {}
'
	a_src := 'module main
import strings
import pkg.alpha

fn helper_a() {}
'
	b_src := 'module main
import pkg.gamma

fn helper_b() {}
'
	t_src := 'module main
import pkg.alpha

fn test_ok() {}
'
	lib_src := 'module alpha
pub fn ok() {}
'
	mut v_sources := map[string]string{}
	defer { unsafe { v_sources.free() } }
	v_sources['cmd/app/main.v'] = main_src
	v_sources['cmd/app/a.v'] = a_src
	v_sources['cmd/app/b.v'] = b_src
	v_sources['cmd/app/app_test.v'] = t_src
	v_sources['pkg/alpha/alpha.v'] = lib_src
	v_sources['pkg/beta/beta.v'] = 'module beta\n'
	v_sources['pkg/gamma/gamma.v'] = 'module gamma\n'

	mut idx := MainModuleIndex{}
	defer { idx.free() }
	for path, src in v_sources {
		ast := parse_build_test_fixture(path, src)
		idx.collect(path, src, ast)
	}

	// Unconfigured thresholds (0, 0) emit nothing.
	unconf := config.Policy{
		version: 2
		rules:   {
			'build-monolith-main-perf': config.Severity.warn
		}
	}
	defer { unsafe { unconf.rules.free() } }
	none_findings := check_monolith_main_modules(&idx, v_sources, unconf)
	defer { unsafe { none_findings.free() } }
	assert none_findings.len == 0

	// 3 non-test files (app_test.v excluded) > max_files 2, and 3 distinct internal imports > 2
	// (os and strings excluded, duplicate pkg.alpha deduplicated).
	both := config.Policy{
		version:                   2
		monolith_main_max_files:   2
		monolith_main_max_imports: 2
		rules:                     {
			'build-monolith-main-perf': config.Severity.warn
		}
	}
	defer { unsafe { both.rules.free() } }
	findings := check_monolith_main_modules(&idx, v_sources, both)
	defer {
		unsafe {
			for f in findings {
				f.file.free()
				f.message.free()
				f.fingerprint.free()
			}
			findings.free()
		}
	}
	assert findings.len == 1
	assert findings[0].rule_id == 'build-monolith-main-perf'
	assert findings[0].file == 'cmd/app/main.v'
	assert findings[0].line == 1
	assert findings[0].message.contains('3 non-test .v files (threshold 2)')
	assert findings[0].message.contains('3 internal imports (threshold 2)')

	// Exact thresholds (3, 3) do not trigger.
	exact := config.Policy{
		version:                   2
		monolith_main_max_files:   3
		monolith_main_max_imports: 3
		rules:                     {
			'build-monolith-main-perf': config.Severity.warn
		}
	}
	defer { unsafe { exact.rules.free() } }
	exact_findings := check_monolith_main_modules(&idx, v_sources, exact)
	defer { unsafe { exact_findings.free() } }
	assert exact_findings.len == 0

	// Imports-only threshold triggers even when file count is unconfigured.
	imports_only := config.Policy{
		version:                   2
		monolith_main_max_imports: 2
		rules:                     {
			'build-monolith-main-perf': config.Severity.warn
		}
	}
	defer { unsafe { imports_only.rules.free() } }
	imp_findings := check_monolith_main_modules(&idx, v_sources, imports_only)
	defer {
		unsafe {
			for f in imp_findings {
				f.file.free()
				f.message.free()
				f.fingerprint.free()
			}
			imp_findings.free()
		}
	}
	assert imp_findings.len == 1
	assert imp_findings[0].message.contains('3 distinct internal imports (threshold 2)')

	// Override turning off the rule for cmd/app/** suppresses the finding.
	overridden := config.Policy{
		version:                   2
		monolith_main_max_files:   1
		monolith_main_max_imports: 1
		rules:                     {
			'build-monolith-main-perf': config.Severity.warn
		}
		overrides:                 [
			config.PathOverride{
				glob:  'cmd/app/**'
				rules: {
					'build-monolith-main-perf': config.Severity.off
				}
			},
		]
	}
	defer {
		unsafe {
			for ov in overridden.overrides {
				ov.rules.free()
			}
			overridden.overrides.free()
			overridden.rules.free()
		}
	}
	ov_findings := check_monolith_main_modules(&idx, v_sources, overridden)
	defer { unsafe { ov_findings.free() } }
	assert ov_findings.len == 0
}
