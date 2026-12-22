module rules

import math
import v.flat
import v.token
import vlint.config

struct AbiBinding {
	name   string
	is_int bool
}

struct FfiBindings {
mut:
	tos_vars           map[string]bool
	tos_origins        map[string]token.Pos // Latest tos assignment per variable, traced runs only.
	float_vars         map[string]bool
	guarded_float_vars map[string]bool
	div64_safe_hi      map[string]string
}

fn (vars &FfiBindings) release() {
	unsafe {
		vars.tos_vars.free()
		vars.tos_origins.free()
		vars.float_vars.free()
		vars.guarded_float_vars.free()
		vars.div64_safe_hi.free()
	}
}

struct FfiChecker {
	file_path          string
	src                string
	ast                &flat.FlatAst
	pol                config.Policy
	local_memdup_align bool
	float_guards       FloatGuardScope
	trace              bool // Keep reasons and related locations on findings.
mut:
	arrays       []AbiBinding
	arrays_start int
	aliases      map[string]string
	findings     []config.Finding
}

struct FfiDirectiveScope {
	os   bool
	arch bool
}

struct FloatGuardScope {
	module_name    string
	import_aliases map[string]string
	helpers        map[string]bool
}

fn ffi_module_name(a &flat.FlatAst) string {
	for file_id in a.file_node_ids {
		for id in a.children_of(a.node(flat.NodeId(file_id))) {
			n := a.node(id)
			if n.kind == .module_decl {
				return n.value
			}
		}
	}
	return 'main'
}

fn ffi_import_aliases(a &flat.FlatAst) map[string]string {
	mut aliases := map[string]string{}
	for file_id in a.file_node_ids {
		for id in a.children_of(a.node(flat.NodeId(file_id))) {
			n := a.node(id)
			if n.kind == .import_decl {
				target := short_fn_name(n.value)
				alias := n.typ_text()
				aliases[if alias == '' { target } else { alias }] = target
			}
		}
	}
	return aliases
}

fn ffi_float_guard_key(mod string, name string) string {
	return '${mod}.${name}'
}

// collect_float_guard_helpers pre-scans parsed units for module-qualified float guard predicates.
pub fn collect_float_guard_helpers(units []ParsedUnit) map[string]bool {
	mut helpers := map[string]bool{}
	for u in units {
		collect_file_float_guard_helpers(u.ast, mut helpers)
	}
	return helpers
}

fn collect_file_float_guard_helpers(a &flat.FlatAst, mut helpers map[string]bool) {
	mod := ffi_module_name(a)
	for raw_id in a.file_node_ids {
		for id in a.children_of(a.node(flat.NodeId(raw_id))) {
			decl := a.node(id)
			if decl.kind != .fn_decl || decl.typ_text() != 'bool' || decl.value.starts_with('C:')
				|| decl.value.starts_with('JS:') {
				continue
			}

			param := a.child_node(decl, 0)
			if param.kind == .param && param.op != .dot && is_float_type(param.typ_text())
				&& a.child_node(decl, 1).kind != .param
				&& stmts_guard_float_param(a, a.children_of(decl)[1..], param.value) {
				key := ffi_float_guard_key(mod, short_fn_name(decl.value))
				helpers[key] = true
				unsafe { key.free() }
			}
		}
	}
}

// file_float_guard_helpers returns the module-qualified float predicate names defined in this file.
pub fn file_float_guard_helpers(a &flat.FlatAst) map[string]bool {
	mut helpers := map[string]bool{}
	collect_file_float_guard_helpers(a, mut helpers)
	return helpers
}

// check_ffi_rules evaluates the FFI rules on a parsed V file.
pub fn check_ffi_rules(file_path string, src string, ast &flat.FlatAst, pol config.Policy) []config.Finding {
	helpers := map[string]bool{}
	defer { unsafe { helpers.free() } }
	return check_ffi_rules_with_guards(file_path, src, ast, pol, helpers)
}

// check_ffi_rules_with_guards includes the supplied cross-file float-guard helpers.
pub fn check_ffi_rules_with_guards(file_path string, src string, ast &flat.FlatAst, pol config.Policy, extra_float_guards map[string]bool) []config.Finding {
	return check_ffi_rules_traced(file_path, src, ast, pol, extra_float_guards, false)
}

// check_ffi_rules_traced is check_ffi_rules_with_guards with optional finding traces.
pub fn check_ffi_rules_traced(file_path string, src string, ast &flat.FlatAst, pol config.Policy, extra_float_guards map[string]bool, trace bool) []config.Finding {
	mut helpers := extra_float_guards.clone()
	defer { unsafe { helpers.free() } }
	collect_file_float_guard_helpers(ast, mut helpers)
	import_aliases := ffi_import_aliases(ast)
	defer { unsafe { import_aliases.free() } }
	mut fc := FfiChecker{
		trace:              trace
		file_path:          file_path
		src:                src
		ast:                ast
		pol:                pol
		local_memdup_align: pol.effective_severity('ffi-const-align-abi', file_path) != .off
			&& file_declares_memdup_align(ast)
		float_guards:       FloatGuardScope{
			module_name:    ffi_module_name(ast)
			import_aliases: import_aliases
			helpers:        helpers
		}
		arrays:             []AbiBinding{cap: 8}
		findings:           []config.Finding{cap: 8}
	}
	unsafe {
		fc.arrays.flags.set(.noslices)
		fc.findings.flags.set(.noslices)
	}
	mut vars := FfiBindings{}
	defer {
		vars.release()
		unsafe {
			fc.arrays.free()
			fc.aliases.free()
		}
	}
	if fc.severity('ffi-int-ptr-abi') != .off {
		for raw_id in ast.file_node_ids {
			fc.collect_abi_aliases(ast.node(flat.NodeId(raw_id)))
		}
	}
	scope := FfiDirectiveScope{
		os:   fc.severity('ffi-c-flag-hazard') != .off && is_os_scoped_v_file(file_path)
		arch: fc.severity('ffi-isa-header-hazard') != .off && is_arch_scoped_v_file(file_path)
	}
	for raw_id in ast.file_node_ids {
		fc.walk(flat.NodeId(raw_id), scope, mut vars)
	}
	append_ffi_portability_rules(file_path, src, ast, pol, mut fc.findings)
	append_ffi_io_rules(file_path, src, ast, pol, mut fc.findings)
	return check_pointer_pairs(file_path, src, ast, fc.severity('ffi-aligned-alloc-hazard'),
		fc.severity('ffi-libc-v-free-mismatch'), fc.findings)
}

fn (fc &FfiChecker) severity(rule_id string) config.Severity {
	return fc.pol.effective_severity(rule_id, fc.file_path)
}

fn (mut fc FfiChecker) emit(rule_id string, sev config.Severity, pos token.Pos, msg string) {
	fc.emit_traced(rule_id, sev, pos, msg, '', []config.RelatedLocation{}, false)
}

// emit_traced also records why the rule fired. It takes ownership of related: the
// finding keeps it in a traced run, and otherwise it is released here.
fn (mut fc FfiChecker) emit_traced(rule_id string, sev config.Severity, pos token.Pos, msg string, reason string, related []config.RelatedLocation, ordered bool) {
	if sev == .off || !fc.trace {
		config.free_related(related)
	}
	if sev == .off {
		return
	}
	line0, col0 := flat_pos_line_col(fc.ast, fc.src, pos)
	line_text := config.line_at(fc.src, line0 + 1)
	defer { unsafe { line_text.free() } }
	fc.findings << config.Finding{
		file:            fc.file_path
		line:            line0 + 1
		col:             col0 + 1
		rule_id:         rule_id
		severity:        sev
		message:         msg
		fingerprint:     config.make_fingerprint(fc.file_path, rule_id, line_text)
		reason:          if fc.trace { reason } else { '' }
		related:         if fc.trace { related } else { []config.RelatedLocation{} }
		related_ordered: fc.trace && ordered
	}
}

fn (mut fc FfiChecker) walk(id flat.NodeId, scope FfiDirectiveScope, mut vars FfiBindings) {
	if id < 0 {
		return
	}
	a := fc.ast
	n := a.node(id)
	match n.kind {
		.directive {
			fc.check_directive(n, scope)
		}
		.struct_decl {
			if n.value.starts_with('C.') {
				sev := fc.severity('ffi-int-ptr-abi')
				if sev != .off {
					fc.check_c_fields(n, sev)
				}
			}
		}
		.c_fn_decl {
			if n.value.starts_with('C:') && fc.pol.is_vlib_c_symbol(short_fn_name(n.value)) {
				fc.emit('ffi-c-fn-vlib-conflict', fc.severity('ffi-c-fn-vlib-conflict'), n.pos,
					'C function declaration collides with policy vlib_c_symbols')
			}
			abi_sev := fc.severity('ffi-int-ptr-abi')
			if abi_sev != .off && n.value.starts_with('C:') {
				for child in a.children_of(n) {
					p := a.node(child)
					if p.kind == .param {
						ptyp := p.typ_text()
						if is_variadic_voidptr_param(ptyp) {
							fc.emit('ffi-int-ptr-abi', abi_sev, p.pos,
								'C variadic parameter ...voidptr bypasses argument width checks; use a typed parameter or fixed-width wrapper')
						} else if fc.is_unsafe_c_signature_type(ptyp) {
							fc.emit('ffi-int-ptr-abi', abi_sev, p.pos,
								'C parameter must use fixed-width integers instead of word-sized aliases or pointers')
						}
					}
				}
				if fc.is_unsafe_c_signature_type(n.typ_text()) {
					fc.emit('ffi-int-ptr-abi', abi_sev, n.pos,
						'C return type must use fixed-width integers instead of word-sized aliases or pointers')
				}
			}
		}
		.fn_decl, .fn_literal {
			abi_sev := fc.severity('ffi-int-ptr-abi')
			old_start := fc.arrays_start
			fc.arrays_start = fc.arrays.len
			mut locals := FfiBindings{}
			for child in a.children_of(n) {
				p := a.node(child)
				if p.kind == .param {
					if is_float_type(p.typ_text()) {
						locals.float_vars[p.value] = true
					}
					if abi_sev != .off && p.value != '' {
						fc.arrays << AbiBinding{p.value, fc.is_word_array(p.typ_text())}
					}
				} else {
					fc.walk(child, scope, mut locals)
				}
			}
			locals.release()
			fc.arrays.trim(fc.arrays_start)
			fc.arrays_start = old_start
		}
		.block, .for_stmt, .for_in_stmt, .match_branch, .defer_stmt {
			mark := fc.arrays.len
			if fc.severity('ffi-float-cast-unchecked') != .off {
				before := vars.guarded_float_vars.clone()
				defer { unsafe { before.free() } }
				fc.walk_children(n, scope, mut vars)
				prune_float_guards(before, mut vars)
			} else {
				fc.walk_children(n, scope, mut vars)
			}
			fc.arrays.trim(mark)
		}
		.comptime_if {
			for i in 0 .. 2 {
				taken := i == 0
				branch_scope := FfiDirectiveScope{
					os:   scope.os || (fc.severity('ffi-c-flag-hazard') != .off
						&& is_scoped_comptime_condition(n.value, taken, is_os_tag))
					arch: scope.arch || (fc.severity('ffi-isa-header-hazard') != .off
						&& is_scoped_comptime_condition(n.value, taken, is_arch_tag))
				}
				fc.walk(a.child(n, i), branch_scope, mut vars)
			}
		}
		.if_expr {
			if fc.severity('ffi-float-cast-unchecked') != .off
				|| fc.severity('ffi-div64-hi-unchecked') != .off {
				fc.walk_float_if(n, scope, mut vars)
			} else {
				fc.walk_children(n, scope, mut vars)
			}
		}
		.infix {
			fc.check_float_product_sign(n, vars)
			fc.walk_children(n, scope, mut vars)
		}
		.assign, .decl_assign {
			fc.walk_children(n, scope, mut vars)
			fc.track_assignment(n, mut vars)
		}
		.call {
			callee := a.child_node(n, 0)
			align_sev := fc.severity('ffi-const-align-abi')
			if align_sev != .off {
				fc.check_alignment(n, callee, align_sev)
			}
			fc.check_div64_call(n, callee, vars)
			if callee.kind == .selector && callee.value == 'aligned_alloc'
				&& n.children_count == 3 && a.child_node(callee, 0).kind == .ident
				&& a.child_node(callee, 0).value == 'C' {
				sev := fc.severity('ffi-aligned-alloc-hazard')
				if sev != .off {
					fc.check_aligned_alloc_size(n, sev)
				}
			}
			if callee.kind == .selector && a.child_node(callee, 0).value == 'C'
				&& a.child_node(callee, 0).kind == .ident {
				tos_sev := fc.severity('ffi-tos-c-call-hazard')
				abi_sev := fc.severity('ffi-int-ptr-abi')
				for i in 1 .. n.children_count {
					arg := a.child_node(n, i)
					if tos_sev != .off
						&& !c_arg_has_explicit_length(callee.value, i - 1, n.children_count - 1)
						&& fc.expr_is_tos_view_or_ptr(arg, vars) {
						fc.emit_traced('ffi-tos-c-call-hazard', tos_sev, n.pos,
							'non-NUL-terminated tos view passed directly to C function', 'tos-view',
							fc.tos_view_origin(arg, vars), false)
					}
					if abi_sev != .off && fc.expr_is_word_array_ptr(arg) {
						fc.emit('ffi-int-ptr-abi', abi_sev, arg.pos,
							'C array pointer argument must use fixed-width integer elements instead of int or uint')
					}
				}
			}
			if callee.kind == .ident && n.children_count == 2 {
				fc.check_cast(callee.value, a.child_node(n, 1), n.pos, vars)
			}
			fc.walk_children(n, scope, mut vars)
		}
		.cast_expr {
			fc.check_cast(n.value_text(), a.child_node(n, 0), n.pos, vars)
			fc.walk_children(n, scope, mut vars)
		}
		else {
			fc.walk_children(n, scope, mut vars)
		}
	}
}

fn (mut fc FfiChecker) walk_children(n &flat.Node, scope FfiDirectiveScope, mut vars FfiBindings) {
	for child in fc.ast.children_of(n) {
		fc.walk(child, scope, mut vars)
	}
}

fn (mut fc FfiChecker) track_assignment(n &flat.Node, mut vars FfiBindings) {
	a := fc.ast
	lhs_count := if n.value != '' { n.value.int() } else { 1 }
	mark := fc.arrays.len
	div64_enabled := fc.severity('ffi-div64-hi-unchecked') != .off
	track_abi := n.kind == .decl_assign && fc.severity('ffi-int-ptr-abi') != .off
	for i in 0 .. lhs_count {
		lhs := a.child_node(n, i)
		if lhs.kind != .ident || lhs.value == '_' {
			continue
		}
		rhs := a.child_node(n, lhs_count + i)
		vars.guarded_float_vars.delete(lhs.value)
		vars.div64_safe_hi.delete(lhs.value)
		if div64_enabled {
			mod_div := ffi_mod_divisor_key(a, rhs)
			if mod_div != '' {
				vars.div64_safe_hi[lhs.value] = mod_div
			}
		}
		if expr_creates_tos_view(a, rhs) {
			vars.tos_vars[lhs.value] = true
			if fc.trace {
				vars.tos_origins[lhs.value] = lhs.pos
			}
		}
		if expr_is_float(a, rhs, vars.float_vars) {
			vars.float_vars[lhs.value] = true
		}
		if track_abi {
			fc.arrays << AbiBinding{lhs.value, fc.expr_is_word_array(rhs, mark)}
		}
	}
}

fn (mut fc FfiChecker) check_c_fields(n &flat.Node, sev config.Severity) {
	for id in fc.ast.children_of(n) {
		field := fc.ast.node(id)
		if field.kind == .field_decl {
			typ := field.typ_text()
			if fc.resolves_word_integer(strip_abi_pointers(typ)) || fc.is_word_array(typ) {
				fc.emit('ffi-int-ptr-abi', sev, field.pos,
					'C struct field must use fixed-width integers instead of int or uint')
			}
		} else if field.kind in [.block, .comptime_if] {
			fc.check_c_fields(field, sev)
		}
	}
}

fn is_word_integer(typ string) bool {
	return typ == 'int' || typ == 'uint'
}

fn (mut fc FfiChecker) collect_abi_aliases(n &flat.Node) {
	for id in fc.ast.children_of(n) {
		child := fc.ast.node(id)
		if child.kind == .type_decl {
			fc.aliases[child.value_text()] = child.typ_text()
		} else if child.kind in [.block, .comptime_if] {
			fc.collect_abi_aliases(child)
		}
	}
}

fn (fc &FfiChecker) resolves_word_integer(typ string) bool {
	mut current := typ
	for _ in 0 .. fc.aliases.len + 1 {
		if is_word_integer(current) {
			return true
		}
		current = fc.aliases[current] or { return false }
	}
	return false
}

fn strip_abi_pointers(typ string) string {
	mut start := 0
	for start < typ.len && typ[start] == `&` {
		start++
	}
	return unsafe { typ.substr_unsafe(start, typ.len) }
}

fn is_variadic_voidptr_param(typ string) bool {
	t := trim_ascii_spaces(typ)
	return t == '...voidptr' || t == '... voidptr'
}

fn (fc &FfiChecker) is_unsafe_c_signature_type(typ string) bool {
	// V3 lowers bare C value params and returns to C int, unlike V aliases/pointees.
	return !is_word_integer(typ) && fc.resolves_word_integer(strip_abi_pointers(typ))
}

fn (fc &FfiChecker) is_word_array(raw_type string) bool {
	typ := strip_abi_pointers(raw_type)
	if typ.len == 0 || typ[0] != `[` {
		return false
	}
	mut end := 1
	mut depth := 1
	for end < typ.len {
		if typ[end] == `[` {
			depth++
		} else if typ[end] == `]` {
			depth--
			if depth == 0 {
				elem := trim_ascii_spaces(unsafe { typ.substr_unsafe(end + 1, typ.len) })
				return fc.resolves_word_integer(strip_abi_pointers(elem))
			}
		}
		end++
	}
	return false
}

fn (fc &FfiChecker) is_word_array_binding(name string, end int) bool {
	for i := end - 1; i >= fc.arrays_start; i-- {
		if fc.arrays[i].name == name {
			return fc.arrays[i].is_int
		}
	}
	return false
}

fn (fc &FfiChecker) expr_is_word_array(n &flat.Node, bindings_end int) bool {
	a := fc.ast
	return match n.kind {
		.array_init { fc.is_word_array(n.typ_text()) }
		.ident { fc.is_word_array_binding(n.value, bindings_end) }
		.paren { fc.expr_is_word_array(a.child_node(n, 0), bindings_end) }
		.postfix { n.op == .not && fc.expr_is_word_array(a.child_node(n, 0), bindings_end) }
		.array_literal { fc.array_literal_has_word_elements(n) }
		.cast_expr { fc.is_word_array(n.value_text()) }
		else { false }
	}
}

fn (fc &FfiChecker) array_literal_has_word_elements(n &flat.Node) bool {
	a := fc.ast
	elem := unwrap_ffi_expr(a, a.child_node(n, 0))
	callee := a.child_node(elem, 0)
	return elem.kind == .int_literal
		|| (elem.kind == .cast_expr && fc.resolves_word_integer(elem.value_text()))
		|| (elem.kind == .call && callee.kind == .ident && fc.resolves_word_integer(callee.value_text()))
		|| (elem.kind == .prefix && elem.op == .minus && a.child_node(elem, 0).kind == .int_literal)
}

fn (fc &FfiChecker) expr_is_word_array_ptr(expr &flat.Node) bool {
	a := fc.ast
	n := unwrap_ffi_expr(a, expr)
	if n.kind == .prefix && n.op == .amp {
		arg := unwrap_ffi_expr(a, a.child_node(n, 0))
		if arg.kind == .index {
			receiver := unwrap_ffi_expr(a, a.child_node(arg, 0))
			return receiver.kind == .ident
				&& fc.is_word_array_binding(receiver.value, fc.arrays.len)
		}
	}
	if n.kind == .selector && n.value == 'data' {
		receiver := unwrap_ffi_expr(a, a.child_node(n, 0))
		return receiver.kind == .ident
			&& fc.is_word_array_binding(receiver.value, fc.arrays.len)
	}
	return false
}

fn unwrap_ffi_expr(a &flat.FlatAst, n &flat.Node) &flat.Node {
	if n.kind in [.paren, .expr_stmt] || (n.kind == .block && n.value == 'unsafe'
		&& n.children_count == 1) {
		return unwrap_ffi_expr(a, a.child_node(n, 0))
	}
	return n
}

fn (fc &FfiChecker) expr_is_tos_view_or_ptr(expr &flat.Node, vars &FfiBindings) bool {
	a := fc.ast
	n := unwrap_ffi_expr(a, expr)
	return match n.kind {
		.call { is_tos_view_call(a, n) }
		.ident { n.value in vars.tos_vars }
		.cast_expr, .prefix { fc.expr_is_tos_view_or_ptr(a.child_node(n, 0), vars) }
		.selector { n.value == 'str' && fc.expr_is_tos_view_or_ptr(a.child_node(n, 0), vars) }
		else { false }
	}
}

fn expr_creates_tos_view(a &flat.FlatAst, expr &flat.Node) bool {
	n := unwrap_ffi_expr(a, expr)
	return n.kind == .call && is_tos_view_call(a, n)
}

fn is_tos_view_call(a &flat.FlatAst, n &flat.Node) bool {
	callee := a.child_node(n, 0)
	if callee.kind != .ident || callee.value != 'tos' {
		return false
	}
	return !(n.children_count >= 3 && expr_is_strlen_len(a, a.child_node(n, 2)))
}

fn expr_is_strlen_len(a &flat.FlatAst, raw &flat.Node) bool {
	n := unwrap_ffi_expr(a, raw)
	if n.kind == .cast_expr && n.children_count > 0 {
		return expr_is_strlen_len(a, a.child_node(n, 0))
	}
	if n.kind != .call || n.children_count != 2 {
		return false
	}
	callee := a.child_node(n, 0)
	if callee.kind == .ident {
		if callee.value == 'vstrlen' {
			return true
		}
		if callee.value in ['int', 'i32', 'i64', 'u32', 'u64', 'uint', 'usize', 'isize'] {
			return expr_is_strlen_len(a, a.child_node(n, 1))
		}
		return false
	}
	return callee.kind == .selector && callee.value == 'strlen'
		&& a.child_node(callee, 0).kind == .ident && a.child_node(callee, 0).value == 'C'
}

fn c_arg_has_explicit_length(name string, arg int, count int) bool {
	return match name {
		'memcpy', 'memmove', 'memcmp', 'strncmp', 'bcmp', 'bcopy' { arg < 2 && count >= 3 }
		'memchr' { arg == 0 && count >= 3 }
		'write', 'send' { arg == 1 && count >= 3 }
		'pwrite' { arg == 1 && count >= 4 }
		'sendto' { (arg == 1 && count >= 3) || (arg == 4 && count >= 6) }
		'fwrite' { arg == 0 && count >= 4 }
		'strnlen' { arg == 0 && count >= 2 }
		else { false }
	}
}

fn file_declares_memdup_align(a &flat.FlatAst) bool {
	for raw_id in a.file_node_ids {
		if declares_memdup_align(a, a.node(flat.NodeId(raw_id))) {
			return true
		}
	}
	return false
}

fn declares_memdup_align(a &flat.FlatAst, n &flat.Node) bool {
	if n.kind == .fn_decl {
		return short_fn_name(n.value) == 'memdup_align' && a.child_node(n, 0).op != .dot
	}
	if n.kind in [.file, .block, .comptime_if] {
		for id in a.children_of(n) {
			if declares_memdup_align(a, a.node(id)) {
				return true
			}
		}
	}
	return false
}

fn (mut fc FfiChecker) check_alignment(call &flat.Node, callee &flat.Node, sev config.Severity) {
	a := fc.ast
	mut min_alignment := u64(1)
	mut arg := 0
	if callee.kind == .ident && callee.value == 'memdup_align' && !fc.local_memdup_align
		&& call.children_count == 4 {
		arg = 3
	} else if callee.kind == .selector {
		receiver := a.child_node(callee, 0)
		if receiver.kind != .ident {
			return
		}
		if receiver.value == 'builtin' && callee.value == 'memdup_align' && call.children_count == 4 {
			arg = 3
		} else if receiver.value == 'C' && callee.value == 'aligned_alloc' && call.children_count == 3 {
			arg = 1
		} else if receiver.value == 'C' && callee.value == '_aligned_malloc' && call.children_count == 3 {
			arg = 2
		} else if receiver.value == 'C' && callee.value == 'posix_memalign' && call.children_count == 4 {
			arg = 2
			// POSIX also requires a multiple of sizeof(void*); 4 is the 32/64-bit floor.
			min_alignment = 4
		}
	}
	if arg == 0 {
		return
	}
	alignment := a.child_node(call, arg)
	value := ffi_int_constant(a, alignment) or { return }
	if !value.valid_alignment(min_alignment) {
		fc.emit('ffi-const-align-abi', sev, alignment.pos,
			'alignment argument must be a positive power of two')
	}
}

fn (mut fc FfiChecker) check_aligned_alloc_size(call &flat.Node, sev config.Severity) {
	a := fc.ast
	alignment := ffi_int_constant(a, a.child_node(call, 1)) or { return }
	if !alignment.valid_alignment(1) {
		return
	}
	size_expr := a.child_node(call, 2)
	size := ffi_int_constant(a, size_expr) or { return }
	if size.magnitude % alignment.magnitude != 0 {
		fc.emit('ffi-aligned-alloc-hazard', sev, size_expr.pos,
			'C.aligned_alloc size must be a multiple of the alignment')
	}
}

struct FfiInteger {
	magnitude u64
	negative  bool
}

fn (n FfiInteger) valid_alignment(min u64) bool {
	return !n.negative && n.magnitude >= min && (n.magnitude & (n.magnitude - 1)) == 0
}

fn ffi_int_constant(a &flat.FlatAst, expr &flat.Node) ?FfiInteger {
	n := unwrap_ffi_expr(a, expr)
	match n.kind {
		.int_literal {
			return ffi_int_literal(n.value_text())
		}
		.prefix {
			if n.op == .plus || n.op == .minus {
				value := ffi_int_constant(a, a.child_node(n, 0))?
				return FfiInteger{value.magnitude, value.magnitude != 0 && value.negative != (n.op == .minus)}
			}
		}
		.cast_expr {
			value := ffi_int_constant(a, a.child_node(n, 0))?
			return ffi_int_cast(n.value_text(), value)
		}
		.call {
			callee := a.child_node(n, 0)
			if callee.kind == .ident && n.children_count == 2 && is_int_type_name(callee.value) {
				value := ffi_int_constant(a, a.child_node(n, 1))?
				return ffi_int_cast(callee.value, value)
			}
		}
		else {}
	}
	return none
}

fn ffi_int_literal(text string) ?FfiInteger {
	mut value := u64(0)
	mut i := 0
	mut base := u64(10)
	negative := text != '' && text[0] == `-`
	if text != '' && text[0] in [`-`, `+`] {
		i++
	}
	if i + 1 < text.len && text[i] == `0` {
		base = match text[i + 1] {
			`x`, `X` { u64(16) }
			`o`, `O` { u64(8) }
			`b`, `B` { u64(2) }
			else { u64(10) }
		}
		if base != 10 {
			i += 2
		}
	}
	mut saw_digit := false
	for i < text.len {
		b := text[i]
		i++
		if b == `_` {
			continue
		}
		digit := match b {
			`0`...`9` { u64(b - `0`) }
			`a`...`f` { u64(b - `a` + 10) }
			`A`...`F` { u64(b - `A` + 10) }
			else { return none }
		}
		if digit >= base || value > (~u64(0) - digit) / base {
			return none
		}
		value = value * base + digit
		saw_digit = true
	}
	if !saw_digit {
		return none
	}
	return FfiInteger{value, negative && value != 0}
}

fn ffi_int_cast(typ string, value FfiInteger) ?FfiInteger {
	match typ {
		'i8', 'u8' { return ffi_int_narrow(value, 8, typ[0] == `i`) }
		'i16', 'u16' { return ffi_int_narrow(value, 16, typ[0] == `i`) }
		'i32', 'u32' { return ffi_int_narrow(value, 32, typ[0] == `i`) }
		'i64', 'u64' { return ffi_int_narrow(value, 64, typ[0] == `i`) }
		'i128' { return value }
		'u128' {
			if !value.negative {
				return value
			}
		}
		'int', 'uint', 'isize', 'usize' {
			signed := typ[0] == `i`
			wide := ffi_int_narrow(value, 64, signed)
			if wide == ffi_int_narrow(value, 32, signed) {
				return wide
			}
		}
		else {}
	}
	return none
}

fn ffi_int_narrow(value FfiInteger, bits int, signed bool) FfiInteger {
	mask := ~u64(0) >> (64 - bits)
	raw := (if value.negative { ~value.magnitude + 1 } else { value.magnitude }) & mask
	if signed && raw >> (bits - 1) != 0 {
		return FfiInteger{(~raw & mask) + 1, true}
	}
	return FfiInteger{raw, false}
}

fn (mut fc FfiChecker) check_directive(n &flat.Node, scope FfiDirectiveScope) {
	isa_sev := fc.severity('ffi-isa-header-hazard')
	if n.value == 'flag' {
		if isa_sev != .off && flag_raises_isa(n.typ_text()) {
			fc.emit('ffi-isa-header-hazard', isa_sev, n.pos,
				'ISA-raising #flag applies to the entire translation unit and can cause SIGILL before runtime CPU dispatch; confine to a dedicated kernel or [[override]]')
		} else {
			flag_sev := fc.severity('ffi-c-flag-hazard')
			if flag_sev != .off && !scope.os && !flag_starts_with_os_qualifier(n.typ_text())
				&& !flag_is_portable(n.typ_text()) {
				fc.emit('ffi-c-flag-hazard', flag_sev, n.pos,
					'#flag directive must be OS-scoped (e.g. linux, darwin, windows)')
			}
		}
	} else if n.value == 'include' && isa_sev != .off && !scope.arch
		&& is_isa_include(n.typ_text()) {
		fc.emit('ffi-isa-header-hazard', isa_sev, n.pos,
			'ISA-specific C header include must be guarded by an architecture \$if or arch filename suffix')
	}
}

fn is_isa_include(directive string) bool {
	s := trim_ascii_spaces(directive)
	if s.len < 3 || s[0] !in [`<`, `"`] {
		return false
	}
	close := if s[0] == `<` { u8(`>`) } else { u8(`"`) }
	mut start := 1
	for i in 1 .. s.len {
		if s[i] == close {
			header := unsafe { s.substr_unsafe(start, i) }
			return header in ['immintrin.h', 'emmintrin.h', 'xmmintrin.h', 'pmmintrin.h', 'tmmintrin.h',
				'smmintrin.h', 'nmmintrin.h', 'wmmintrin.h', 'x86intrin.h', 'avxintrin.h',
				'avx2intrin.h', 'avx512fintrin.h', 'bmiintrin.h', 'bmi2intrin.h', 'intrin.h',
				'arm_neon.h', 'arm_sve.h', 'arm_acle.h']
		}
		if s[i] in [`/`, `\\`] {
			start = i + 1
		}
	}
	return false
}

fn flag_raises_isa(s string) bool {
	mut i := 0
	mut skip_operand := false
	for i < s.len {
		if s[i] == ` ` || s[i] == `\t` {
			i++
			continue
		}
		end := flag_token_end(s, i)
		if end < 0 {
			break
		}
		part := unquote_flag_path(unsafe { s.substr_unsafe(i, end) })
		i = end
		if skip_operand {
			skip_operand = false
			continue
		}
		if part in ['-D', '-U', '-I', '-L', '-isystem', '-include', '-Xlinker'] {
			skip_operand = true
			continue
		}
		if is_isa_flag(part) {
			return true
		}
	}
	return false
}

fn is_isa_flag(flag string) bool {
	return flag in ['-march=native', '-mcpu=native', '-mavx', '-mavx2', '-mbmi', '-mbmi2', '-mfma',
		'-mf16c', '-mpopcnt', '-mlzcnt', '-msse4', '-msse4.1', '-msse4.2', '-msse3', '-mssse3',
		'-msve', '-msve2', '-march=haswell', '-march=skylake', '-march=skylake-avx512']
		|| flag.starts_with('-mavx512') || flag.starts_with('-march=armv8.')
		|| flag.starts_with('-march=x86-64-v') || flag.starts_with('-march=znver')
		|| flag.starts_with('/arch:AVX')
}

fn flag_starts_with_os_qualifier(directive string) bool {
	s := trim_ascii_spaces(directive)
	mut i := 0
	for i < s.len && s[i] != ` ` && s[i] != `\t` {
		i++
	}
	return is_os_tag(unsafe { s.substr_unsafe(0, i) })
}

fn is_os_tag(tok string) bool {
	return tok in ['linux', 'darwin', 'macos', 'windows', 'freebsd', 'openbsd', 'netbsd', 'solaris',
		'android', 'ios', 'dragonfly', 'nix', 'posix', 'haiku', 'serenity', 'termux',
		'wasm32_emscripten']
}

fn is_arch_tag(tok string) bool {
	return tok in ['amd64', 'x64', 'x86_64', 'x86', 'i386', 'i486', 'i586', 'i686', 'x32', 'x86_32',
		'arm64', 'aarch64', 'arm32', 'riscv32', 'riscv64', 'rv32', 'rv64', 'ppc', 'ppc64', 'ppc64le',
		's390x', 'loongarch64', 'sparc64', 'wasm32']
}

fn is_arch_scoped_v_file(path string) bool {
	if !path.ends_with('.v') {
		return false
	}
	end := path.len - if path.ends_with('.c.v') { 4 } else { 2 }
	for i := end - 1; i >= 0; i-- {
		if path[i] in [`/`, `\\`] {
			break
		}
		if path[i] == `_` && is_arch_tag(unsafe { path.substr_unsafe(i + 1, end) }) {
			return true
		}
	}
	return false
}

fn is_os_scoped_v_file(path string) bool {
	if !path.ends_with('.v') {
		return false
	}
	end := path.len - if path.ends_with('.c.v') { 4 } else { 2 }
	for i := end - 1; i >= 0; i-- {
		if path[i] == `/` || path[i] == `\\` {
			break
		}
		if path[i] == `_` {
			return is_os_tag(unsafe { path.substr_unsafe(i + 1, end) })
		}
	}
	return false
}

fn flag_token_end(s string, start int) int {
	mut quote := u8(0)
	mut i := start
	for i < s.len {
		b := s[i]
		if b == `\\` && i + 1 < s.len {
			i += 2
			continue
		}
		if quote != 0 {
			if b == quote {
				quote = 0
			}
		} else if b == `"` || b == `'` {
			quote = b
		} else if b == ` ` || b == `\t` {
			break
		}
		i++
	}
	return if quote == 0 { i } else { -1 }
}

fn flag_is_portable(directive string) bool {
	s := trim_ascii_spaces(directive)
	mut i := 0
	mut operand := u8(0)
	for i < s.len {
		if s[i] == ` ` || s[i] == `\t` {
			i++
			continue
		}
		end := flag_token_end(s, i)
		if end < 0 {
			return false
		}
		part := unsafe { s.substr_unsafe(i, end) }
		i = end
		if operand == 0 && (part == '-I' || part == '-D') {
			operand = part[1]
			continue
		}
		if operand == `D` || (operand == 0 && part.starts_with('-D')) {
			start := if operand == `D` { 0 } else { 2 }
			if start >= part.len || (!part[start].is_letter() && part[start] != `_`) {
				return false
			}
		} else if operand == `I` {
			if !flag_is_v_root_path(part) {
				return false
			}
		} else if part.starts_with('-I') {
			if !flag_is_v_root_path(unsafe { part.substr_unsafe(2, part.len) }) {
				return false
			}
		} else if !flag_is_bundled_c_input(part) {
			return false
		}
		operand = 0
	}
	return s.len > 0 && operand == 0
}

fn unquote_flag_path(path string) string {
	return if path.len > 1 && path[0] in [`"`, `'`] && path[path.len - 1] == path[0] {
		unsafe { path.substr_unsafe(1, path.len - 1) }
	} else {
		path
	}
}

fn flag_is_v_root_path(path string) bool {
	s := unquote_flag_path(path)
	return s in ['@VMODROOT', '@VEXEROOT'] || s.starts_with('@VMODROOT/')
		|| s.starts_with('@VEXEROOT/')
}

fn flag_is_bundled_c_input(path string) bool {
	s := unquote_flag_path(path)
	return flag_is_v_root_path(s)
		&& (s.ends_with('.c') || s.ends_with('.cc') || s.ends_with('.cpp')
			|| s.ends_with('.cxx') || s.ends_with('.o') || s.ends_with('.obj'))
}

fn is_scoped_comptime_condition(cond string, taken bool, is_scope fn (string) bool) bool {
	s := trim_ascii_spaces(cond)
	for op in [`|`, `&`] {
		if i := split_condition(s, op) {
			left := is_scoped_comptime_condition(unsafe { s.substr_unsafe(0, i) }, taken, is_scope)
			right := is_scoped_comptime_condition(unsafe { s.substr_unsafe(i + 2, s.len) }, taken,
				is_scope)
			return if (op == `&`) == taken { left || right } else { left && right }
		}
	}
	if s.len > 1 && s[0] == `(` && s[s.len - 1] == `)` {
		return is_scoped_comptime_condition(unsafe { s.substr_unsafe(1, s.len - 1) }, taken, is_scope)
	}
	if s.len > 1 && s[0] == `!` {
		return is_scoped_comptime_condition(unsafe { s.substr_unsafe(1, s.len) }, !taken, is_scope)
	}
	return is_scope(s)
}

fn is_float_type(name string) bool {
	return name == 'f32' || name == 'f64'
}

fn expr_is_float(a &flat.FlatAst, expr &flat.Node, float_vars map[string]bool) bool {
	n := unwrap_ffi_expr(a, expr)
	return match n.kind {
		.float_literal { true }
		.ident { n.value in float_vars }
		.cast_expr { is_float_type(n.value_text()) }
		.call {
			callee := a.child_node(n, 0)
			callee.kind == .ident && is_float_type(callee.value)
		}
		.infix {
			expr_is_float(a, a.child_node(n, 0), float_vars)
				|| expr_is_float(a, a.child_node(n, 1), float_vars)
		}
		.prefix {
			n.op in [.minus, .plus] && expr_is_float(a, a.child_node(n, 0), float_vars)
		}
		else { false }
	}
}

fn finite_float_constant(a &flat.FlatAst, expr &flat.Node) ?f64 {
	n := unwrap_ffi_expr(a, expr)
	value := match n.kind {
		.float_literal {
			n.value_text().f64()
		}
		.prefix {
			if n.op !in [.minus, .plus] {
				return none
			}
			arg := finite_float_constant(a, a.child_node(n, 0))?
			if n.op == .minus { -arg } else { arg }
		}
		.infix {
			left := finite_float_constant(a, a.child_node(n, 0))?
			right := finite_float_constant(a, a.child_node(n, 1))?
			match n.op {
				.plus { left + right }
				.minus { left - right }
				.mul { left * right }
				.div {
					if right == 0.0 {
						return none
					}
					left / right
				}
				else { return none }
			}
		}
		else {
			return none
		}
	}
	if math.is_finite(value) {
		return value
	}
	return none
}

fn is_finite_bound(a &flat.FlatAst, expr &flat.Node) bool {
	n := unwrap_ffi_expr(a, expr)
	if n.kind == .int_literal {
		return true
	}
	if n.kind == .prefix && n.op in [.minus, .plus] {
		return is_finite_bound(a, a.child_node(n, 0))
	}
	_ := finite_float_constant(a, n) or { return false }
	return true
}

fn (mut fc FfiChecker) check_cast(target string, arg &flat.Node, pos token.Pos, vars &FfiBindings) {
	if !is_int_type_name(target) {
		return
	}
	sev := fc.severity('ffi-float-cast-unchecked')
	if sev != .off && expr_is_float(fc.ast, arg, vars.float_vars) {
		if _ := finite_float_constant(fc.ast, arg) {
			return
		}
		found, guarded := scan_cast_float_idents(fc.ast, arg, vars)
		if !found || !guarded {
			fc.emit('ffi-float-cast-unchecked', sev, pos,
				'unchecked float-to-integer cast without is_nan/is_inf or range guard')
		}
	}
}

fn scan_cast_float_idents(a &flat.FlatAst, expr &flat.Node, vars &FfiBindings) (bool, bool) {
	n := unwrap_ffi_expr(a, expr)
	if n.kind == .ident && n.value in vars.float_vars {
		return true, n.value in vars.guarded_float_vars
	}
	mut found := false
	mut guarded := true
	if n.kind in [.prefix, .infix] {
		for id in a.children_of(n) {
			has_float, is_guarded := scan_cast_float_idents(a, a.node(id), vars)
			found = found || has_float
			guarded = guarded && is_guarded
		}
	}
	return found, guarded
}

struct FloatChecks {
mut:
	direct map[string]bool
	lo     map[string]bool
	hi     map[string]bool
}

fn (checks &FloatChecks) release() {
	unsafe {
		checks.direct.free()
		checks.lo.free()
		checks.hi.free()
	}
}

fn guard_ident(a &flat.FlatAst, expr &flat.Node) string {
	n := unwrap_ffi_expr(a, expr)
	return if n.kind == .ident { n.value } else { '' }
}

fn call_short_name(a &flat.FlatAst, call &flat.Node) string {
	callee := a.child_node(call, 0)
	return if callee.kind in [.selector, .ident] { short_fn_name(callee.value) } else { '' }
}

fn abs_ident(a &flat.FlatAst, expr &flat.Node) string {
	n := unwrap_ffi_expr(a, expr)
	if n.kind == .call && n.children_count == 2 && call_short_name(a, n) == 'abs' {
		callee := a.child_node(n, 0)
		if callee.kind == .ident || is_imported_receiver(a, callee) {
			return guard_ident(a, a.child_node(n, 1))
		}
	}
	return ''
}

fn (scope &FloatGuardScope) is_helper_call(a &flat.FlatAst, call &flat.Node) bool {
	if scope.helpers.len == 0 {
		return false
	}
	callee := a.child_node(call, 0)
	mod := match callee.kind {
		.ident {
			scope.module_name
		}
		.selector {
			receiver := a.child_node(callee, 0)
			if receiver.kind != .ident {
				return false
			}
			scope.import_aliases[receiver.value] or { return false }
		}
		else {
			return false
		}
	}
	key := ffi_float_guard_key(mod, callee.value)
	defer { unsafe { key.free() } }
	return key in scope.helpers
}

fn collect_float_checks(a &flat.FlatAst, expr &flat.Node, taken bool, scope &FloatGuardScope, mut checks FloatChecks) {
	n := unwrap_ffi_expr(a, expr)
	if n.kind == .prefix && n.op == .not {
		collect_float_checks(a, a.child_node(n, 0), !taken, scope, mut checks)
		return
	}
	if n.kind == .infix && ((taken && n.op == .logical_and) || (!taken && n.op == .logical_or)) {
		for id in a.children_of(n) {
			collect_float_checks(a, a.node(id), taken, scope, mut checks)
		}
		return
	}
	if n.kind == .call {
		name := call_short_name(a, n)
		if (!taken && (name == 'is_nan' || name == 'is_inf')) || (taken && scope.is_helper_call(a, n)) {
			id := guard_ident(a, a.child_node(n, 1))
			if id != '' {
				checks.direct[id] = true
			}
		}
	} else if taken && n.kind == .infix && n.op in [.lt, .le, .gt, .ge] {
		// Only a comparison known to be true rules out NaN.
		left := a.child_node(n, 0)
		right := a.child_node(n, 1)
		left_is_lower := n.op == .lt || n.op == .le
		if is_finite_bound(a, right) {
			record_float_bound(a, left, left_is_lower, mut checks)
		}
		if is_finite_bound(a, left) {
			record_float_bound(a, right, !left_is_lower, mut checks)
		}
	}
}

fn record_float_bound(a &flat.FlatAst, expr &flat.Node, upper bool, mut checks FloatChecks) {
	id := guard_ident(a, expr)
	if id != '' {
		if upper {
			checks.hi[id] = true
		} else {
			checks.lo[id] = true
		}
	} else if upper {
		abs := abs_ident(a, expr)
		if abs != '' {
			checks.direct[abs] = true
		}
	}
}

fn (fc &FfiChecker) record_if_float_guards(cond &flat.Node, taken bool, mut vars FfiBindings) {
	mut checks := FloatChecks{}
	defer { checks.release() }
	collect_float_checks(fc.ast, cond, taken, &fc.float_guards, mut checks)
	for k, _ in checks.direct {
		if k in vars.float_vars {
			vars.guarded_float_vars[k] = true
		}
	}
	for k, _ in checks.lo {
		if k in checks.hi && k in vars.float_vars {
			vars.guarded_float_vars[k] = true
		}
	}
}

fn block_ends_in_return(a &flat.FlatAst, n &flat.Node) bool {
	return n.kind == .block && a.child_node(n, n.children_count - 1).kind == .return_stmt
}

fn (mut fc FfiChecker) walk_float_if(n &flat.Node, scope FfiDirectiveScope, mut vars FfiBindings) {
	a := fc.ast
	float_cast_enabled := fc.severity('ffi-float-cast-unchecked') != .off
	div64_enabled := fc.severity('ffi-div64-hi-unchecked') != .off
	cond := a.child_node(n, 0)
	fc.walk(a.child(n, 0), scope, mut vars)
	before := vars.guarded_float_vars.clone()
	before_div64 := vars.div64_safe_hi.clone()
	defer {
		unsafe {
			before.free()
			before_div64.free()
		}
	}

	if float_cast_enabled {
		fc.record_if_float_guards(cond, true, mut vars)
	}
	if div64_enabled {
		fc.record_div64_guards_from_if(cond, true, mut vars.div64_safe_hi)
	}
	fc.walk(a.child(n, 1), scope, mut vars)
	then_guards := vars.guarded_float_vars.move()
	then_div64 := vars.div64_safe_hi.move()
	defer {
		unsafe {
			then_guards.free()
			then_div64.free()
		}
	}

	vars.guarded_float_vars = before.clone()
	vars.div64_safe_hi = before_div64.clone()
	if float_cast_enabled {
		fc.record_if_float_guards(cond, false, mut vars)
	}
	if div64_enabled {
		fc.record_div64_guards_from_if(cond, false, mut vars.div64_safe_hi)
	}
	fc.walk(a.child(n, 2), scope, mut vars)
	if block_ends_in_return(a, a.child_node(n, 1)) {
		return
	}
	if block_ends_in_return(a, a.child_node(n, 2)) {
		unsafe {
			vars.guarded_float_vars.free()
			vars.div64_safe_hi.free()
		}
		vars.guarded_float_vars = then_guards.clone()
		vars.div64_safe_hi = then_div64.clone()
		return
	}
	// Facts at the join must hold on both continuing paths.
	prune_float_guards(then_guards, mut vars)
	prune_div64_guards(then_div64, mut vars)
}

fn prune_div64_guards(allowed map[string]string, mut vars FfiBindings) {
	if vars.div64_safe_hi.len == 0 {
		return
	}
	current := vars.div64_safe_hi.clone()
	defer { unsafe { current.free() } }
	for k, v in current {
		if allowed[k] != v {
			vars.div64_safe_hi.delete(k)
		}
	}
}

fn prune_float_guards(allowed map[string]bool, mut vars FfiBindings) {
	if vars.guarded_float_vars.len == 0 {
		return
	}
	current := vars.guarded_float_vars.clone()
	defer { unsafe { current.free() } }
	for id, _ in current {
		if id !in allowed {
			vars.guarded_float_vars.delete(id)
		}
	}
}

fn stmts_guard_float_param(a &flat.FlatAst, stmts []flat.NodeId, param string) bool {
	empty_scope := FloatGuardScope{}
	mut checks := FloatChecks{}
	defer { checks.release() }
	for id in stmts {
		n := unwrap_ffi_expr(a, a.node(id))
		if n.kind == .return_stmt {
			collect_float_checks(a, a.child_node(n, 0), true, &empty_scope, mut checks)
			return param in checks.direct || (param in checks.lo && param in checks.hi)
		}
		if n.kind == .if_expr && n.children_count == 2 {
			body := a.child_node(n, 1)
			ret := a.child_node(body, 0)
			value := a.child_node(ret, 0)
			if body.kind == .block && body.children_count == 1 && ret.kind == .return_stmt
				&& value.kind == .bool_literal && value.value == 'false' {
				collect_float_checks(a, a.child_node(n, 0), false, &empty_scope, mut checks)
				continue
			}
		}
		return false
	}
	return false
}

fn is_int_type_name(name string) bool {
	return name in ['int', 'uint', 'i8', 'i16', 'i32', 'i64', 'i128', 'u8', 'u16', 'u32', 'u64',
		'u128', 'isize', 'usize']
}
