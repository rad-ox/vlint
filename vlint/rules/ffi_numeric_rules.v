module rules

import os
import v.flat
import v.token
import vlint.config

// check_float_product_sign evaluates ffi-float-product-sign-bug on relational comparisons (>, >=, <, <=)
// between a product of two non-constant floats and zero.
fn (mut fc FfiChecker) check_float_product_sign(n &flat.Node, vars &FfiBindings) {
	if n.kind != .infix || n.op !in [.gt, .ge, .lt, .le] || n.children_count < 2 {
		return
	}
	sev := fc.severity('ffi-float-product-sign-bug')
	if sev == .off {
		return
	}
	a := fc.ast
	left := unwrap_ffi_expr(a, a.child_node(n, 0))
	right := unwrap_ffi_expr(a, a.child_node(n, 1))
	prod := if is_numeric_zero_expr(a, right) {
		left
	} else if is_numeric_zero_expr(a, left) {
		right
	} else {
		return
	}
	if prod.kind != .infix || prod.op != .mul || prod.children_count < 2 {
		return
	}
	ml := unwrap_ffi_expr(a, a.child_node(prod, 0))
	mr := unwrap_ffi_expr(a, a.child_node(prod, 1))
	if expr_is_float(a, ml, vars.float_vars) && expr_is_float(a, mr, vars.float_vars)
		&& finite_float_constant(a, ml) == none && finite_float_constant(a, mr) == none {
		fc.emit('ffi-float-product-sign-bug', sev, n.pos,
			'multiplying two floats to check sign can underflow to 0.0 or overflow; compare operand signs directly')
	}
}

fn is_numeric_zero_expr(a &flat.FlatAst, raw &flat.Node) bool {
	n := unwrap_ffi_expr(a, raw)
	match n.kind {
		.int_literal {
			if val := ffi_int_literal(n.value_text()) {
				return val.magnitude == 0
			}
			return false
		}
		.float_literal {
			return n.value_text().f64() == 0.0
		}
		.prefix {
			return n.op in [.minus, .plus] && is_numeric_zero_expr(a, a.child_node(n, 0))
		}
		.cast_expr {
			return is_float_type(n.value_text()) && is_numeric_zero_expr(a, a.child_node(n, 0))
		}
		.call {
			callee := a.child_node(n, 0)
			return callee.kind == .ident && n.children_count == 2 && is_float_type(callee.value)
				&& is_numeric_zero_expr(a, a.child_node(n, 1))
		}
		else {
			return false
		}
	}
}

fn is_math_bits_div64_call(a &flat.FlatAst, callee &flat.Node, aliases map[string]string) bool {
	if callee.kind != .selector || callee.value != 'div_64' || callee.children_count < 1 {
		return false
	}
	recv := a.child_node(callee, 0)
	if recv.kind != .ident {
		return false
	}
	target := aliases[recv.value] or { return false }
	return target == 'bits'
}

fn ffi_simple_expr_key(a &flat.FlatAst, raw &flat.Node) string {
	n := unwrap_ffi_expr(a, raw)
	match n.kind {
		.ident {
			return n.value
		}
		.selector {
			if n.children_count == 1 {
				base := ffi_simple_expr_key(a, a.child_node(n, 0))
				if base != '' {
					return base
				}
			}
		}
		else {}
	}
	return ''
}

fn ffi_mod_divisor_key(a &flat.FlatAst, raw &flat.Node) string {
	n := unwrap_ffi_expr(a, raw)
	if n.kind == .infix && n.op == .mod && n.children_count >= 2 {
		return ffi_simple_expr_key(a, a.child_node(n, 1))
	}
	return ''
}

fn (fc &FfiChecker) check_div64_guard_cond(cond &flat.Node, hi_key string, div_key string, want_less bool) bool {
	a := fc.ast
	n := unwrap_ffi_expr(a, cond)
	if n.kind == .infix {
		if n.op == .logical_and && want_less {
			return fc.check_div64_guard_cond(a.child_node(n, 0), hi_key, div_key, true)
				|| fc.check_div64_guard_cond(a.child_node(n, 1), hi_key, div_key, true)
		}
		if n.op == .logical_or && !want_less {
			return fc.check_div64_guard_cond(a.child_node(n, 0), hi_key, div_key, false)
				|| fc.check_div64_guard_cond(a.child_node(n, 1), hi_key, div_key, false)
		}
		lk := ffi_simple_expr_key(a, a.child_node(n, 0))
		rk := ffi_simple_expr_key(a, a.child_node(n, 1))
		if want_less {
			return (n.op == .lt && lk == hi_key && rk == div_key)
				|| (n.op == .gt && lk == div_key && rk == hi_key)
		}
		return (n.op == .ge && lk == hi_key && rk == div_key)
			|| (n.op == .le && lk == div_key && rk == hi_key)
	}
	return false
}

fn (fc &FfiChecker) record_div64_guards_from_if(cond &flat.Node, want_less bool, mut dst map[string]string) {
	a := fc.ast
	n := unwrap_ffi_expr(a, cond)
	if n.kind != .infix || n.children_count < 2 {
		return
	}
	if n.op == .logical_and && want_less {
		fc.record_div64_guards_from_if(a.child_node(n, 0), true, mut dst)
		fc.record_div64_guards_from_if(a.child_node(n, 1), true, mut dst)
		return
	}
	if n.op == .logical_or && !want_less {
		fc.record_div64_guards_from_if(a.child_node(n, 0), false, mut dst)
		fc.record_div64_guards_from_if(a.child_node(n, 1), false, mut dst)
		return
	}
	lk := ffi_simple_expr_key(a, a.child_node(n, 0))
	rk := ffi_simple_expr_key(a, a.child_node(n, 1))
	if lk == '' || rk == '' {
		return
	}
	if want_less {
		if n.op == .lt {
			dst[lk] = rk
		} else if n.op == .gt {
			dst[rk] = lk
		}
	} else {
		if n.op == .ge {
			dst[lk] = rk
		} else if n.op == .le {
			dst[rk] = lk
		}
	}
}

fn (mut fc FfiChecker) check_div64_call(call &flat.Node, callee &flat.Node, vars &FfiBindings) {
	if call.children_count != 4
		|| !is_math_bits_div64_call(fc.ast, callee, fc.float_guards.import_aliases) {
		return
	}
	sev := fc.severity('ffi-div64-hi-unchecked')
	if sev == .off {
		return
	}
	a := fc.ast
	hi_arg := unwrap_ffi_expr(a, a.child_node(call, 1))
	div_arg := unwrap_ffi_expr(a, a.child_node(call, 3))
	if is_numeric_zero_expr(a, hi_arg) {
		return
	}
	div_key := ffi_simple_expr_key(a, div_arg)
	if div_key != '' {
		if ffi_mod_divisor_key(a, hi_arg) == div_key {
			return
		}
		hi_key := ffi_simple_expr_key(a, hi_arg)
		if hi_key != '' && vars.div64_safe_hi[hi_key] == div_key {
			return
		}
	}
	fc.emit('ffi-div64-hi-unchecked', sev, call.pos,
		'math.bits.div_64(hi, lo, y) panics with hardware #DE when hi >= y; prove hi < y before calling')
}

struct HeaderGuardFrame {
	arch_guard  bool
	msvc_guard  bool
	tcc_guard   bool
	winnt_guard bool
}

fn header_line_has_arch_guard(cond string) bool {
	return cond.contains('__x86_64__') || cond.contains('_M_X64') || cond.contains('__amd64__')
		|| cond.contains('__aarch64__') || cond.contains('_M_ARM64') || cond.contains('__ARM_NEON')
		|| cond.contains('__i386__') || cond.contains('_M_IX86') || cond.contains('__riscv')
}

fn header_line_has_msvc_guard(cond string) bool {
	return cond.contains('_MSC_VER') && !cond.contains('!defined(_MSC_VER)')
}

fn header_line_has_tcc_guard(cond string) bool {
	return cond.contains('!defined(__TINYC__)') || cond.contains('! defined(__TINYC__)')
		|| cond.contains('__TINYC__') && cond.contains('!')
}

fn header_line_has_winnt_guard(cond string) bool {
	return cond.contains('_WIN32_WINNT')
		&& (cond.contains('0x0600') || cond.contains('0x0601') || cond.contains('0x0602')
			|| cond.contains('0x0603') || cond.contains('0x0A00') || cond.contains('0x0a00')
			|| cond.contains('0x600') || cond.contains('0x601'))
}

fn header_line_isa_include(line string) (bool, bool) {
	if !line.starts_with('#') {
		return false, false
	}
	rest := trim_ascii_spaces(unsafe { line.substr_unsafe(1, line.len) })
	if !rest.starts_with('include') {
		return false, false
	}
	inc_arg := trim_ascii_spaces(unsafe { rest.substr_unsafe(7, rest.len) })
	if !is_isa_include(inc_arg) {
		return false, false
	}
	return true, inc_arg.contains('intrin.h') && !inc_arg.contains('immintrin.h')
		&& !inc_arg.contains('x86intrin.h') && !inc_arg.contains('emmintrin.h')
		&& !inc_arg.contains('xmmintrin.h') && !inc_arg.contains('pmmintrin.h')
		&& !inc_arg.contains('tmmintrin.h') && !inc_arg.contains('smmintrin.h')
		&& !inc_arg.contains('nmmintrin.h') && !inc_arg.contains('wmmintrin.h')
		&& !inc_arg.contains('avxintrin.h') && !inc_arg.contains('avx2intrin.h')
		&& !inc_arg.contains('avx512fintrin.h') && !inc_arg.contains('bmiintrin.h')
		&& !inc_arg.contains('bmi2intrin.h')
}

fn header_line_win32_vista_api(line string) bool {
	for sym in ['GetLogicalProcessorInformationEx', 'SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX',
		'PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX', 'RelationAll', 'GetQueuedCompletionStatusEx',
		'SetFileCompletionNotificationModes']! {
		if line.contains(sym) {
			return true
		}
	}
	return false
}

fn header_strip_line_comment(line string) string {
	for i := 0; i + 1 < line.len; i++ {
		if line[i] == `/` && line[i + 1] == `/` {
			return trim_ascii_spaces(unsafe { line.substr_unsafe(0, i) })
		}
	}
	return line
}

fn header_guard_summary(stack []HeaderGuardFrame) (bool, bool, bool, bool) {
	mut arch := false
	mut msvc := false
	mut tcc := false
	mut winnt := false
	for f in stack {
		if f.arch_guard {
			arch = true
		}
		if f.msvc_guard {
			msvc = true
		}
		if f.tcc_guard {
			tcc = true
		}
		if f.winnt_guard {
			winnt = true
		}
	}
	return arch, msvc, tcc, winnt
}

// check_local_c_header_source scans the text of a local C header included at pos for ffi-local-header-hazard.
pub fn check_local_c_header_source(file_path string, src string, pos token.Pos, ast &flat.FlatAst, header_src string, sev config.Severity) []config.Finding {
	if sev == .off || header_src == '' {
		return []config.Finding{}
	}
	mut out := []config.Finding{cap: 2}
	unsafe { out.flags.set(.noslices) }
	mut stack := []HeaderGuardFrame{cap: 16}
	unsafe { stack.flags.set(.noslices) }
	defer { unsafe { stack.free() } }
	mut reported_isa := false
	mut reported_win := false
	mut in_block_comment := false
	mut p := 0
	for p < header_src.len {
		mut end := p
		for end < header_src.len && header_src[end] != `\n` {
			end++
		}
		raw_line := unsafe { header_src.substr_unsafe(p, end) }
		p = end + 1
		trimmed := trim_ascii_spaces(raw_line)
		if trimmed == '' {
			continue
		}
		if in_block_comment {
			if ci := trimmed.index('*/') {
				in_block_comment = false
				_ = ci
			}
			continue
		}
		if trimmed.starts_with('/*') {
			if !trimmed.contains('*/') {
				in_block_comment = true
			}
			continue
		}
		line := header_strip_line_comment(trimmed)
		if line == '' {
			continue
		}
		if line[0] == `#` {
			dir := trim_ascii_spaces(unsafe { line.substr_unsafe(1, line.len) })
			if dir.starts_with('ifdef ') || dir.starts_with('ifndef ') || dir.starts_with('if ')
				|| dir.starts_with('if(') {
				is_ifndef := dir.starts_with('ifndef ')
				frame := HeaderGuardFrame{
					arch_guard:  !is_ifndef && header_line_has_arch_guard(dir)
					msvc_guard:  !is_ifndef && header_line_has_msvc_guard(dir)
					tcc_guard:   (is_ifndef && dir.contains('__TINYC__'))
						|| (!is_ifndef && header_line_has_tcc_guard(dir))
					winnt_guard: !is_ifndef && header_line_has_winnt_guard(dir)
				}
				stack << frame
				continue
			} else if dir.starts_with('elif ') || dir.starts_with('elif(') {
				if stack.len > 0 {
					stack[stack.len - 1] = HeaderGuardFrame{
						arch_guard:  header_line_has_arch_guard(dir)
						msvc_guard:  header_line_has_msvc_guard(dir)
						tcc_guard:   header_line_has_tcc_guard(dir)
						winnt_guard: header_line_has_winnt_guard(dir)
					}
				}
				continue
			} else if dir == 'else' || dir.starts_with('else ') || dir.starts_with('else/') {
				if stack.len > 0 {
					stack[stack.len - 1] = HeaderGuardFrame{}
				}
				continue
			} else if dir == 'endif' || dir.starts_with('endif ') || dir.starts_with('endif/') {
				if stack.len > 0 {
					stack.delete_last()
				}
				continue
			}
		}
		arch_ok, msvc_ok, tcc_ok, winnt_ok := header_guard_summary(stack)
		is_isa_inc, is_msvc_intrin := header_line_isa_include(line)
		if !reported_isa && is_isa_inc && !arch_ok && !(is_msvc_intrin && msvc_ok) {
			reported_isa = true
			line0, col0 := flat_pos_line_col(ast, src, pos)
			line_text := config.line_at(src, line0 + 1)
			out << config.Finding{
				file:        file_path
				line:        line0 + 1
				col:         col0 + 1
				rule_id:     'ffi-local-header-hazard'
				severity:    sev
				message:     'included local C header pulls in an ISA intrinsic header without an architecture #if guard'
				fingerprint: config.make_fingerprint(file_path, 'ffi-local-header-hazard', line_text)
			}
			unsafe { line_text.free() }
		}
		if !reported_win && !(tcc_ok && winnt_ok) && header_line_win32_vista_api(line) {
			reported_win = true
			line0, col0 := flat_pos_line_col(ast, src, pos)
			line_text := config.line_at(src, line0 + 1)
			out << config.Finding{
				file:        file_path
				line:        line0 + 1
				col:         col0 + 1
				rule_id:     'ffi-local-header-hazard'
				severity:    sev
				message:     'included local C header uses Win32 Vista+/Win7+ API without !defined(__TINYC__) and _WIN32_WINNT guard'
				fingerprint: config.make_fingerprint(file_path, 'ffi-local-header-hazard', line_text)
			}
			unsafe { line_text.free() }
		}
	}
	return out
}

fn resolve_local_header_path(root string, file_path string, directive string) string {
	s := trim_ascii_spaces(directive)
	if s.len < 3 || s[0] != `"` {
		return ''
	}
	mut close := -1
	for i in 1 .. s.len {
		if s[i] == `"` {
			close = i
			break
		}
	}
	if close <= 1 {
		return ''
	}
	raw := unsafe { s.substr_unsafe(1, close) }
	if !raw.ends_with('.h') {
		return ''
	}
	if raw.starts_with('@VMODROOT/') {
		rel := unsafe { raw.substr_unsafe(10, raw.len) }
		return os.join_path(root, rel)
	}
	if raw.starts_with('@DIR/') {
		rel := unsafe { raw.substr_unsafe(5, raw.len) }
		dir := os.dir(os.join_path(root, file_path))
		defer { unsafe { dir.free() } }
		return os.join_path(dir, rel)
	}
	if raw.starts_with('/') || raw.starts_with('@') {
		return ''
	}
	dir := os.dir(os.join_path(root, file_path))
	defer { unsafe { dir.free() } }
	return os.join_path(dir, raw)
}

// check_local_c_headers evaluates ffi-local-header-hazard on local quoted C headers included by ast.
pub fn check_local_c_headers(root string, file_path string, src string, ast &flat.FlatAst, pol config.Policy) []config.Finding {
	sev := pol.effective_severity('ffi-local-header-hazard', file_path)
	if sev == .off || root == '' {
		return []config.Finding{}
	}
	mut out := []config.Finding{cap: 2}
	unsafe { out.flags.set(.noslices) }
	for raw_id in ast.file_node_ids {
		collect_local_c_header_findings(root, file_path, src, ast, flat.NodeId(raw_id), sev, mut
			out)
	}
	return out
}

fn collect_local_c_header_findings(root string, file_path string, src string, ast &flat.FlatAst, id flat.NodeId, sev config.Severity, mut out []config.Finding) {
	if id < 0 {
		return
	}
	n := ast.node(id)
	if n.kind == .directive && n.value == 'include' {
		resolved := resolve_local_header_path(root, file_path, n.typ_text())
		if resolved != '' {
			defer { unsafe { resolved.free() } }
			if config.path_is_file(resolved) {
				hdr := os.read_file(resolved) or {
					unsafe { err.free() }
					return
				}
				defer { unsafe { hdr.free() } }
				found := check_local_c_header_source(file_path, src, n.pos, ast, hdr, sev)
				for f in found {
					out << f
				}
				unsafe { found.free() }
			}
		}
		return
	}
	if n.kind in [.file, .block, .comptime_if] {
		for child in ast.children_of(n) {
			collect_local_c_header_findings(root, file_path, src, ast, child, sev, mut out)
		}
	}
}
