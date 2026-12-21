module rules

import v.flat
import v.parser
import v.pref
import vlint.config

fn parse_ffi_io_test(path string, src string) &flat.FlatAst {
	prefs := &pref.Preferences{
		is_fmt:                         true
		preserve_comptime_conditionals: true
	}
	mut p := parser.Parser.new(prefs)
	ast := p.parse_text(path, src)
	assert p.diagnostics.len == 0, '${path}: ${p.diagnostics}'
	return ast
}

fn ffi_io_test_policy(banned_globs []string) config.Policy {
	return config.Policy{
		version:         2
		banned_io_globs: banned_globs
		rules:           {
			'ffi-open-missing-cloexec':  config.Severity.error
			'ffi-open-missing-nofollow': config.Severity.warn
			'ffi-open-creat-hazard':     config.Severity.warn
			'ffi-banned-io-hazard':      config.Severity.warn
		}
	}
}

fn free_ffi_io_findings(findings []config.Finding) {
	unsafe {
		for f in findings {
			f.fingerprint.free()
		}
		findings.free()
	}
}

fn test_ffi_open_flags_rules() {
	src := 'module demo
fn C.open(&char, i32, u32) i32
fn C.openat(i32, &char, i32, u32) i32
fn C.creat(&char, u32) i32
const bad_const_flags = C.O_CREAT | C.O_RDWR
fn bad_dynamic(p string, mode u32) i32 {
	return C.open(&char(p.str), bad_const_flags, mode)
}
fn bad_literal(mode u32) i32 {
	return C.open(&char("/tmp/fixed".str), C.O_RDONLY, mode)
}
fn good_creat_excl(p string, mode u32) i32 {
	return C.open(&char(p.str), C.O_CREAT | C.O_EXCL | C.O_CLOEXEC | C.O_RDWR, mode)
}
fn good_lower_openat(dirfd i32, p string, mode u32) i32 {
	return C.openat(dirfd, &char(p.str), fcntl.o_cloexec | fcntl.o_nofollow | fcntl.o_rdonly, mode)
}
fn unknown_param_flags(p string, flags i32, mode u32) i32 {
	return C.open(&char(p.str), flags, mode)
}
fn unknown_mut_flags(p string, mode u32) i32 {
	mut f := C.O_RDONLY
	f |= C.O_CLOEXEC
	return C.open(&char(p.str), f, mode)
}
fn bad_creat_call(p string, mode u32) i32 {
	return C.creat(&char(p.str), mode)
}
fn local_resolved_bad(p string, mode u32) i32 {
	fl := C.O_RDWR | C.O_NOFOLLOW
	return C.open(&char(p.str), fl, mode)
}
'
	ast := parse_ffi_io_test('demo/io.c.v', src)
	pol := ffi_io_test_policy([])
	defer { unsafe { pol.rules.free() } }
	findings := check_ffi_rules('demo/io.c.v', src, ast, pol)
	defer { free_ffi_io_findings(findings) }
	mut cloexec := 0
	mut nofollow := 0
	mut creat := 0
	for f in findings {
		match f.rule_id {
			'ffi-open-missing-cloexec' { cloexec++ }
			'ffi-open-missing-nofollow' { nofollow++ }
			'ffi-open-creat-hazard' { creat++ }
			else {}
		}
	}
	// cloexec: bad_dynamic, bad_literal, bad_creat_call, local_resolved_bad (4)
	// nofollow: bad_dynamic, good_creat_excl, bad_creat_call (3)
	// creat: bad_dynamic, bad_creat_call (2)
	// unknown_param_flags, unknown_mut_flags, good_lower_openat: 0 findings
	assert cloexec == 4, 'expected 4 cloexec findings, got ${cloexec}'
	assert nofollow == 3, 'expected 3 nofollow findings, got ${nofollow}'
	assert creat == 2, 'expected 2 creat findings, got ${creat}'
}

fn test_ffi_banned_io_globs() {
	src := 'module demo
import os as sysos
import os { read_file, truncate }
fn load(p string) ! {
	_ = sysos.read_file(p)!
	_ = sysos.read_bytes(p)!
	_ = sysos.read_lines(p)!
	sysos.write_file(p, "x")!
	sysos.write_file_array(p, []u8{})!
	_ = sysos.open(p)!
	_ = sysos.create(p)!
	_ = sysos.open_file(p, "r")!
	_ = sysos.open_append(p)!
	sysos.cp(p, p)!
	sysos.mv(p, p)!
	_ = read_file(p)!
	truncate(p, 0)!
	_ = sysos.exists(p)
}
'
	ast := parse_ffi_io_test('kernel/loader.v', src)
	pol_hit := ffi_io_test_policy(['kernel/**'])
	defer { unsafe { pol_hit.rules.free() } }
	hit := check_ffi_rules('kernel/loader.v', src, ast, pol_hit)
	defer { free_ffi_io_findings(hit) }
	assert hit.len == 13, 'expected 13 banned os io findings, got ${hit.len}'
	for f in hit {
		assert f.rule_id == 'ffi-banned-io-hazard'
	}

	pol_miss := ffi_io_test_policy(['other/**'])
	defer { unsafe { pol_miss.rules.free() } }
	miss := check_ffi_rules('kernel/loader.v', src, ast, pol_miss)
	defer { free_ffi_io_findings(miss) }
	assert miss.len == 0
}
