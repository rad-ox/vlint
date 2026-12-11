module rules

import arena
import drift_v
import v.flat
import v.parser
import v.pref
import vlint.config
import x.json2

fn ffi_portability_fixture_src(name string) !string {
	return match name {
		'ffi-win-macro-conflict_bad.v' {
			'module demo
struct Sample {
	s_addr u32
}
fn probe(s_host int) int {
	s_imp := s_host + 1
	for s_net in 0 .. 2 {
		_ = s_net
	}
	return s_imp
}
'
		}
		'ffi-win-macro-conflict_good.v' {
			'module demo
struct C.in_addr {
	s_addr u32
}
struct Sample {
	addr u32
}
fn probe(host_id int) int {
	imp := host_id + 1
	return imp
}
'
		}
		'ffi-win-proto-conflict_bad.v' {
			'module demo
$if windows {
	#flag windows -lbcrypt
	fn C.FlushFileBuffers(hFile voidptr) bool
	fn C.GetCurrentProcessId() u32
	fn C.GetTickCount64() u64
}
'
		}
		'ffi-win-proto-conflict_good.v' {
			'module demo
$if windows {
	fn C.CreateFileW(lpFileName &u16, dwDesiredAccess u32, dwShareMode u32, lpSecurityAttributes voidptr, dwCreationDisposition u32, dwFlagsAndAttributes u32, hTemplateFile voidptr) voidptr
	fn C.CloseHandle(hObject voidptr) bool
	fn C.GetTickCount() u32
	fn C.my_custom_helper(x i32) i32
}
fn flush_file_buffers() {}
'
		}
		else {
			error('unknown ffi_portability fixture: ${name}')
		}
	}
}

fn ffi_portability_obs(findings []config.Finding) string {
	mut ids := []u8{cap: findings.len * 32 + 2}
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
	defer { unsafe { ids_str.free() } }
	exit_code := if has_err { 1 } else { 0 }
	ok_str := if has_err { 'false' } else { 'true' }
	return '{"exit_code":${exit_code},"ok":${ok_str},"rule_ids":${ids_str},"diagnostic_count":${findings.len}}'
}

fn run_ffi_portability_case(case_id string, test_name string, check_contains bool) {
	check := fn [case_id, check_contains] (mut ctx drift_v.DriftContext) ! {
		src_name := ctx.when_str(case_id, 'source')!
		src := ffi_portability_fixture_src(src_name)!
		version := ctx.when_str(case_id, 'v_version') or {
			msg := err.msg()
			unsafe {
				err.free()
				msg.free()
			}
			''
		}
		range := if version == '' {
			config.VersionRange{}
		} else {
			config.parse_v_version_range(version)!
		}
		mut prefs := pref.new_preferences()
		prefs.is_fmt = true
		prefs.preserve_comptime_conditionals = true
		mut p := parser.Parser.new(prefs)
		ast := p.parse_text(src_name, src)
		assert p.diagnostics.len == 0, '${p.diagnostics}'
		pol := config.Policy{
			version:   2
			gc_none:   true
			v_version: version
			v_range:   range
			rules:     {
				'ffi-win-macro-conflict': config.Severity.error
				'ffi-win-proto-conflict': config.Severity.error
			}
		}
		findings := check_ffi_portability_rules(src_name, src, ast, pol)
		defer {
			unsafe {
				pol.rules.free()
				for f in findings {
					f.fingerprint.free()
				}
				findings.free()
			}
		}
		obs := ffi_portability_obs(findings)
		defer { unsafe { obs.free() } }
		ctx.check_projection(case_id, obs)!
		ctx.record_observation(case_id, json2.decode[json2.Any](obs)!)
		if check_contains {
			raw := ctx.then_any(case_id, 'rule_ids')!
			m := raw.as_map()
			c := m['contains'] or { return error('rule_ids must have a contains predicate') }
			if c.as_array().len != 1 {
				return error('rule_ids contains predicate must cover one rule')
			}
		}
	}
	mut scratch := arena.new(chunk_size: 4 * 1024 * 1024)
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	payload := flat.begin_payload_scope()
	defer { flat.end_payload_scope(payload) }
	res := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'vlint-rules-ffi-portability'
		test:     'vlint.rules.ffi_portability_rules_test#${test_name}'
		cases:    [case_id]
		level:    'unit'
	}, check) or { panic(err) }
	assert res == 'passed'
}

fn test_win_macro_conflict_flags_on_v053() {
	run_ffi_portability_case('ffi-win-macro-conflict-flags-winsock-macro-identifiers-on-v053',
		'test_win_macro_conflict_flags_on_v053', true)
}

fn test_win_macro_conflict_allows_clean_names_and_c_structs() {
	run_ffi_portability_case('ffi-win-macro-conflict-allows-clean-names-and-c-structs',
		'test_win_macro_conflict_allows_clean_names_and_c_structs', false)
}

fn test_win_macro_conflict_excludes_v054() {
	run_ffi_portability_case('ffi-win-macro-conflict-excludes-v054',
		'test_win_macro_conflict_excludes_v054', false)
}

fn test_win_proto_conflict_flags_on_v053() {
	run_ffi_portability_case('ffi-win-proto-conflict-flags-omitted-winapi-on-v053',
		'test_win_proto_conflict_flags_on_v053', true)
}

fn test_win_proto_conflict_allows_covered_winapi_and_custom_c() {
	run_ffi_portability_case('ffi-win-proto-conflict-allows-covered-winapi-and-custom-c',
		'test_win_proto_conflict_allows_covered_winapi_and_custom_c', false)
}

fn test_win_proto_conflict_excludes_v054() {
	run_ffi_portability_case('ffi-win-proto-conflict-excludes-v054',
		'test_win_proto_conflict_excludes_v054', false)
}
