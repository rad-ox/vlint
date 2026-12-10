module rules

import arena
import drift_v
import v.flat
import v.parser
import v.pref
import vlint.config
import x.json2

fn parse_ffi_numeric_fixture(path string, src string) &flat.FlatAst {
	mut prefs := pref.new_preferences()
	prefs.is_fmt = true
	prefs.preserve_comptime_conditionals = true
	mut p := parser.Parser.new(prefs)
	a := p.parse_text(path, src)
	for d in p.diagnostics {
		assert d.severity in ['warning:', 'notice:'], d.message
	}
	return a
}

fn ffi_numeric_policy() config.Policy {
	return config.Policy{
		version: 2
		gc_none: true
		rules:   {
			'ffi-float-product-sign-bug': config.Severity.warn
			'ffi-div64-hi-unchecked':     config.Severity.error
			'ffi-local-header-hazard':    config.Severity.error
		}
	}
}

fn ffi_numeric_obs_json(findings []config.Finding) string {
	mut capacity := 2
	for f in findings {
		capacity += f.rule_id.len + 3
	}
	mut ids := []u8{cap: capacity}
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
	defer { unsafe { ids_str.free() } }
	unsafe { ids.free() }
	exit_code := if has_err { 1 } else { 0 }
	ok_str := if has_err { 'false' } else { 'true' }
	return '{"exit_code":${exit_code},"ok":${ok_str},"rule_ids":${ids_str},"diagnostic_count":${findings.len}}'
}

fn ffi_numeric_require_nonempty_contains(mut ctx drift_v.DriftContext, case_id string, findings []config.Finding) ! {
	raw := ctx.then_any(case_id, 'rule_ids')!
	m := raw.as_map()
	if c := m['contains'] {
		arr := c.as_array()
		if arr.len == 0 {
			return error('empty contains predicate for rule_ids')
		}
		for f in findings {
			mut covered := false
			for item in arr {
				if item is string && item == f.rule_id {
					covered = true
					break
				}
			}
			if !covered {
				return error('contains predicate for rule_ids omits emitted rule ${f.rule_id}')
			}
		}
	}
}

fn ffi_numeric_fixture_src(name string) !string {
	return match name {
		'ffi-float-product-sign-bug_boundary.v' {
			'module demo
fn bracket(fa f64, fb f64) bool {
	if fa * fb > 0.0 { return false }
	if 0.0 >= fa * fb { return true }
	if fa * 2.0 > 0.0 { return true }
	if (fa > 0.0 && fb > 0.0) || (fa < 0.0 && fb < 0.0) { return false }
	return true
}
'
		}
		'ffi-div64-hi-unchecked_boundary.v' {
			'module demo
import math.bits as mbits
fn div_checks(hi u64, lo u64, d u64) u64 {
	q0, _ := mbits.div_64(hi, lo, d)
	if hi < d {
		q1, _ := mbits.div_64(hi, lo, d)
		_ = q1
	}
	rem := hi % d
	q2, _ := mbits.div_64(rem, lo, d)
	q3, _ := mbits.div_64(0, lo, d)
	if hi >= d {
		return q0 + q2 + q3
	}
	q4, _ := mbits.div_64(hi, lo, d)
	mut bad := hi + 1
	q5, _ := mbits.div_64(bad, lo, d)
	return q4 + q5
}
'
		}
		else {
			return error('unknown numeric FFI fixture ${name}')
		}
	}
}

fn check_ffi_numeric_header_fixture(pol config.Policy) []config.Finding {
	path := 'probe.v'
	v_src := 'module demo\n#include "@DIR/probe.h"\nfn ok() {}\n'
	a := parse_ffi_numeric_fixture(path, v_src)
	bad_hdr := '#include <immintrin.h>\nstatic inline void f(void) { GetLogicalProcessorInformationEx(RelationAll, 0, 0); }\n'
	good_hdr := '#ifdef _MSC_VER\n#include <intrin.h>\n#endif\n#if defined(__x86_64__)\n#include <immintrin.h>\n#endif\n#if defined(_WIN32) && !defined(__TINYC__) && defined(_WIN32_WINNT) && (_WIN32_WINNT >= 0x0601)\nstatic inline void f(void) { GetLogicalProcessorInformationEx(RelationAll, 0, 0); }\n#endif\n'
	mut inc_pos := a.node(flat.NodeId(0)).pos
	for raw_id in a.file_node_ids {
		for cid in a.children_of(a.node(flat.NodeId(raw_id))) {
			if a.node(cid).kind == .directive {
				inc_pos = a.node(cid).pos
			}
		}
	}
	sev := pol.effective_severity('ffi-local-header-hazard', path)
	assert check_local_c_header_source(path, v_src, inc_pos, a, good_hdr, sev).len == 0
	return check_local_c_header_source(path, v_src, inc_pos, a, bad_hdr, sev)
}

fn run_ffi_numeric_case(case_id string, test_name string) {
	// V keeps its captured callback registry outside the test arena.
	check := fn [case_id] (mut ctx drift_v.DriftContext) ! {
		src_name := ctx.when_str(case_id, 'source')!
		pol := ffi_numeric_policy()
		findings := if src_name == 'ffi-local-header-hazard_header_probe' {
			check_ffi_numeric_header_fixture(pol)
		} else {
			src := ffi_numeric_fixture_src(src_name)!
			check_ffi_rules(src_name, src, parse_ffi_numeric_fixture(src_name, src), pol)
		}
		if src_name == 'ffi-div64-hi-unchecked_boundary.v' {
			assert findings.map(it.line) == [4, 17]
		}
		obs := ffi_numeric_obs_json(findings)
		ctx.check_projection(case_id, obs)!
		if !ctx.in_mutation {
			ctx.record_observation(case_id, json2.decode[json2.Any](obs)!)
		}
		ffi_numeric_require_nonempty_contains(mut ctx, case_id, findings)!
	}
	mut memory := arena.new(chunk_size: 1024 * 1024)
	memory.push()
	payload := flat.begin_payload_scope()
	defer {
		flat.end_payload_scope(payload)
		memory.pop()
		memory.free()
	}
	res := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'vlint-rules-ffi-numeric'
		test:     'vlint.rules.ffi_numeric_rules_test#${test_name}'
		cases:    [case_id]
		level:    'unit'
	}, check) or { panic(err) }
	assert res == 'passed'
}

fn test_ffi_float_product_sign_bug_flags_float_product_sign_check() {
	run_ffi_numeric_case('ffi-float-product-sign-bug-flags-float-product-sign-check',
		'test_ffi_float_product_sign_bug_flags_float_product_sign_check')
}

fn test_ffi_div64_hi_unchecked_flags_unchecked_div64_hi() {
	run_ffi_numeric_case('ffi-div64-hi-unchecked-flags-unchecked-div64-hi',
		'test_ffi_div64_hi_unchecked_flags_unchecked_div64_hi')
}

fn test_ffi_local_header_hazard_flags_unguarded_local_c_header() {
	run_ffi_numeric_case('ffi-local-header-hazard-flags-unguarded-local-c-header',
		'test_ffi_local_header_hazard_flags_unguarded_local_c_header')
}
