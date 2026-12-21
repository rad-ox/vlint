module rules

import v.flat
import v.parser
import v.pref
import vlint.config

fn parse_build_source_test(path string, src string) &flat.FlatAst {
	prefs := &pref.Preferences{
		is_fmt:                         true
		preserve_comptime_conditionals: true
	}
	mut p := parser.Parser.new(prefs)
	ast := p.parse_text(path, src)
	assert p.diagnostics.len == 0, '${path}: ${p.diagnostics}'
	return ast
}

fn test_build_sources_use_prod_detects_prod_flag() {
	mut dev_only := map[string]string{}
	defer { unsafe { dev_only.free() } }
	dev_only['Makefile'] = 'build:\n\tv -gc none -o app-prod cmd/app # -prod\n'
	assert !build_sources_use_prod(dev_only)

	mut with_abs_prod := map[string]string{}
	defer { unsafe { with_abs_prod.free() } }
	with_abs_prod['Makefile'] = 'release:\n\t/opt/v/v -prod -o app cmd/app\n'
	assert build_sources_use_prod(with_abs_prod)

	mut with_var_prod := map[string]string{}
	defer { unsafe { with_var_prod.free() } }
	with_var_prod['Makefile'] = 'rel: MODE_FLAGS := -prod -cflags -fno-lto\nrel:\n\t\$(V) \$(MODE_FLAGS) -o app cmd/app\n'
	assert build_sources_use_prod(with_var_prod)
}

fn test_build_prod_assert_hazard_flags_prod_and_skips_tests() {
	src := 'module demo
fn check(x int) {
	assert x > 0
}
'
	ast := parse_build_source_test('demo/prod.v', src)
	pol := config.Policy{
		version: 2
		rules:   {
			'build-prod-assert-hazard': config.Severity.warn
		}
	}
	defer { unsafe { pol.rules.free() } }

	prod_findings := check_prod_asserts('demo/prod.v', src, ast, pol, true)
	defer {
		unsafe {
			for f in prod_findings {
				f.fingerprint.free()
			}
			prod_findings.free()
		}
	}
	assert prod_findings.len == 1
	assert prod_findings[0].rule_id == 'build-prod-assert-hazard'
	assert prod_findings[0].line == 3

	dev_findings := check_prod_asserts('demo/prod.v', src, ast, pol, false)
	defer { unsafe { dev_findings.free() } }
	assert dev_findings.len == 0

	test_findings := check_prod_asserts('demo/prod_test.v', src, ast, pol, true)
	defer { unsafe { test_findings.free() } }
	assert test_findings.len == 0
}

fn test_build_sum_alias_hazard_flags_equivalent_variants_and_is_expr() {
	other_src := 'module other
pub type RemoteInt = int
'
	types_src := 'module demo
import pkg.other as o
type UserId = int
type Base = int
type AliasA = Base
type AliasB = Base
type Good = UserId | string
type Bad = AliasA | AliasB | string
type CrossBad = o.RemoteInt | int
'
	use_src := 'module demo
fn probe(b Bad, g Good) bool {
	if b is AliasA {
		return true
	}
	if g is UserId {
		return false
	}
	if g is string {
		return false
	}
	return false
}
'
	other_ast := parse_build_source_test('pkg/other/other.v', other_src)
	types_ast := parse_build_source_test('demo/types.v', types_src)
	use_ast := parse_build_source_test('demo/use.v', use_src)
	mut aliases := TypeAliases{}
	defer { aliases.free() }
	aliases.collect('pkg/other/other.v', other_src, other_ast)
	aliases.collect('demo/types.v', types_src, types_ast)
	aliases.collect('demo/use.v', use_src, use_ast)
	aliases.finalize()

	pol := config.Policy{
		version:   2
		v_version: '0.5.3'
		v_range:   config.parse_v_version_range('0.5.3') or { panic(err) }
		rules:     {
			'build-sum-alias-hazard': config.Severity.error
		}
	}
	defer { unsafe { pol.rules.free() } }

	decl_findings := check_sum_type_aliases('demo/types.v', types_src, types_ast, pol, &aliases)
	defer {
		unsafe {
			for f in decl_findings {
				f.fingerprint.free()
			}
			decl_findings.free()
		}
	}
	assert decl_findings.len == 2, 'expected 2 sum-type collision findings (Bad + CrossBad), got ${decl_findings.len}'
	assert decl_findings[0].rule_id == 'build-sum-alias-hazard'
	assert decl_findings[0].line == 8
	assert decl_findings[1].line == 9

	use_findings := check_sum_type_aliases('demo/use.v', use_src, use_ast, pol, &aliases)
	defer {
		unsafe {
			for f in use_findings {
				f.fingerprint.free()
			}
			use_findings.free()
		}
	}
	assert use_findings.len == 1, 'expected 1 `is AliasA` finding (and 0 for non-colliding UserId), got ${use_findings.len}'
	assert use_findings[0].rule_id == 'build-sum-alias-hazard'
	assert use_findings[0].line == 3
}

fn test_build_sum_alias_hazard_skips_v054() {
	src := 'module demo
type A = int
type B = int
type Sum = A | B
'
	ast := parse_build_source_test('demo/v054.v', src)
	pol := config.Policy{
		version:   2
		v_version: '0.5.4'
		v_range:   config.parse_v_version_range('0.5.4') or { panic(err) }
		rules:     {
			'build-sum-alias-hazard': config.Severity.error
		}
	}
	defer { unsafe { pol.rules.free() } }
	findings := check_sum_type_aliases('demo/v054.v', src, ast, pol, unsafe { nil })
	defer { unsafe { findings.free() } }
	assert findings.len == 0
}
