module rules

import v.flat
import vlint.config

struct OwnedLocalAlloc {
	name     string
	pos      MemFlatPos
	deferred bool
mut:
	released bool
	reported bool
}

fn check_kernels_memory_rules(tree &MemFlatTree, mut mc MemoryChecker) {
	anon_slice_arg_sev := mc.gc_none_severity('mem-anon-slice-arg-leak')
	fixed_array_slice_sev := mc.gc_none_severity('mem-fixed-array-slice-leak')
	noscan_generic_sev := mc.severity('mem-noscan-generic-hazard')
	error_return_sev := mc.gc_none_severity('mem-error-return-leak')
	signed_add_sev := mc.severity('mem-signed-add-overflow')
	if anon_slice_arg_sev == .off && fixed_array_slice_sev == .off && noscan_generic_sev == .off
		&& error_return_sev == .off && signed_add_sev == .off {
		return
	}
	if noscan_generic_sev != .off {
		check_noscan_generic_hazard(tree, noscan_generic_sev, mut mc)
	}
	for stmt in tree.root.stmts {
		if stmt.kind == .fn_decl && !stmt.no_body {
			if anon_slice_arg_sev != .off || fixed_array_slice_sev != .off {
				check_anon_slice_stmts(stmt.stmts, anon_slice_arg_sev, fixed_array_slice_sev, mut mc)
			}
			if error_return_sev != .off && stmt.return_type.has_option_or_result() {
				check_error_return_leak_block(stmt.stmts, error_return_sev, mut mc)
			}
			if signed_add_sev != .off {
				check_signed_add_overflow_stmts(stmt.stmts, signed_add_sev, mut mc)
			}
		}
	}
}

fn is_fixed_array_expr(tree &MemFlatTree, raw &MemFlatNode, fuel int) bool {
	if isnil(raw) || fuel <= 0 {
		return false
	}
	expr := unwrap_par_expr(raw)
	if expr.kind == .array_init {
		return expr.is_fixed
	}
	if is_fixed_array_type_text(tree.memory_expr_type(expr, 8).idx()) {
		return true
	}
	if expr.kind == .ident {
		if voidptr(expr.expr) != voidptr(tree.empty) && is_fixed_array_expr(tree, expr.expr, fuel - 1) {
			return true
		}
		if b := expr.bound_var() {
			if is_fixed_array_expr(tree, b, fuel - 1) {
				return true
			}
		}
	}
	return false
}

fn is_fixed_array_slice_arg(tree &MemFlatTree, raw &MemFlatNode) bool {
	expr := unwrap_par_expr(raw)
	if expr.kind != .index_expr || isnil(expr.index) || expr.index.kind != .range_expr {
		return false
	}
	return is_fixed_array_expr(tree, expr.left, 4)
}

fn is_anon_heap_slice_arg(tree &MemFlatTree, raw &MemFlatNode) bool {
	expr := unwrap_par_expr(raw)
	if expr.kind == .array_init {
		if expr.is_fixed {
			return false
		}
		return expr.exprs.len > 0 || expr.has_len || expr.has_cap
	}
	if expr.kind == .call_expr && expr.is_method && expr.name == 'bytes' && expr.args.len == 0
		&& expr.or_block.kind == .absent {
		left := unwrap_par_expr(expr.left)
		return left.kind == .string_literal || left.kind == .string_inter_literal
			|| tree.memory_expr_type(left, 8).idx() == 'string'
	}
	return false
}

fn is_anon_slice_exempt_callee(call &MemFlatNode) bool {
	if !call.is_method {
		return call.name in ['sizeof', 'typeof', 'isreftype', 'dump']!
	}
	return false
}

fn check_anon_slice_stmts(stmts []&MemFlatNode, anon_sev config.Severity, fixed_sev config.Severity, mut mc MemoryChecker) {
	for stmt in stmts {
		check_anon_slice_node(stmt, anon_sev, fixed_sev, mut mc)
	}
}

fn check_anon_slice_node(raw &MemFlatNode, anon_sev config.Severity, fixed_sev config.Severity, mut mc MemoryChecker) {
	if isnil(raw) {
		return
	}
	match raw.kind {
		.call_expr {
			if !is_anon_slice_exempt_callee(raw) {
				for arg in raw.args {
					aexpr := if !isnil(arg.expr) { arg.expr } else { arg }
					if anon_sev != .off && is_anon_heap_slice_arg(mc.tree, aexpr) {
						mc.emit('mem-anon-slice-arg-leak', anon_sev, aexpr.pos.line_nr,
							aexpr.pos.col,
							'anonymous slice literal or .bytes() argument allocates on the heap and leaks under -gc none; bind to a variable and free it')
					} else {
						check_anon_slice_node(aexpr, anon_sev, fixed_sev, mut mc)
					}
				}
			}
			check_anon_slice_node(raw.left, anon_sev, fixed_sev, mut mc)
			check_anon_slice_stmts(raw.or_block.stmts, anon_sev, fixed_sev, mut mc)
		}
		.expr_stmt, .return_stmt, .assert_stmt, .par_expr, .postfix_expr,
		.cast_expr, .as_cast, .dump_expr, .likely, .selector_expr {
			check_anon_slice_node(raw.expr, anon_sev, fixed_sev, mut mc)
			check_anon_slice_stmts(raw.exprs, anon_sev, fixed_sev, mut mc)
		}
		.prefix_expr {
			check_anon_slice_node(raw.right, anon_sev, fixed_sev, mut mc)
			check_anon_slice_stmts(raw.or_block.stmts, anon_sev, fixed_sev, mut mc)
		}
		.assign_stmt {
			check_anon_slice_stmts(raw.lefts, anon_sev, fixed_sev, mut mc)
			check_anon_slice_stmts(raw.rights, anon_sev, fixed_sev, mut mc)
		}
		.infix_expr {
			check_anon_slice_node(raw.left, anon_sev, fixed_sev, mut mc)
			check_anon_slice_node(raw.right, anon_sev, fixed_sev, mut mc)
		}
		.index_expr {
			if fixed_sev != .off && is_fixed_array_slice_arg(mc.tree, raw) {
				mc.emit('mem-fixed-array-slice-leak', fixed_sev, raw.pos.line_nr, raw.pos.col,
					'slicing a fixed-size array heap-copies via new_array_from_c_array and leaks under -gc none (even if bound and freed, because .is_slice makes .free() a no-op); use a borrowed view with .nofree | .nogrow, copy explicitly into []T{len: n}, or pass by value')
			}
			check_anon_slice_node(raw.left, anon_sev, fixed_sev, mut mc)
			check_anon_slice_node(raw.index, anon_sev, fixed_sev, mut mc)
			check_anon_slice_stmts(raw.or_expr.stmts, anon_sev, fixed_sev, mut mc)
		}
		.range_expr {
			check_anon_slice_node(raw.low, anon_sev, fixed_sev, mut mc)
			check_anon_slice_node(raw.high, anon_sev, fixed_sev, mut mc)
		}
		.array_init {
			check_anon_slice_stmts(raw.exprs, anon_sev, fixed_sev, mut mc)
			check_anon_slice_node(raw.len_expr, anon_sev, fixed_sev, mut mc)
			check_anon_slice_node(raw.cap_expr, anon_sev, fixed_sev, mut mc)
			check_anon_slice_node(raw.init_expr, anon_sev, fixed_sev, mut mc)
		}
		.struct_init {
			check_anon_slice_node(raw.update_expr, anon_sev, fixed_sev, mut mc)
			for f in raw.init_fields {
				check_anon_slice_node(f.expr, anon_sev, fixed_sev, mut mc)
			}
		}
		.map_init {
			check_anon_slice_stmts(raw.keys, anon_sev, fixed_sev, mut mc)
			check_anon_slice_stmts(raw.vals, anon_sev, fixed_sev, mut mc)
		}
		.if_expr {
			for b in raw.branches {
				check_anon_slice_node(b.cond, anon_sev, fixed_sev, mut mc)
				check_anon_slice_stmts(b.stmts, anon_sev, fixed_sev, mut mc)
			}
		}
		.if_guard_expr {
			check_anon_slice_node(raw.expr, anon_sev, fixed_sev, mut mc)
		}
		.match_expr {
			check_anon_slice_node(raw.cond, anon_sev, fixed_sev, mut mc)
			for b in raw.branches {
				check_anon_slice_stmts(b.exprs, anon_sev, fixed_sev, mut mc)
				check_anon_slice_stmts(b.stmts, anon_sev, fixed_sev, mut mc)
			}
		}
		.for_in_stmt {
			check_anon_slice_node(raw.cond, anon_sev, fixed_sev, mut mc)
			check_anon_slice_node(raw.high, anon_sev, fixed_sev, mut mc)
			check_anon_slice_stmts(raw.stmts, anon_sev, fixed_sev, mut mc)
		}
		.for_c_stmt {
			check_anon_slice_node(raw.init, anon_sev, fixed_sev, mut mc)
			check_anon_slice_node(raw.cond, anon_sev, fixed_sev, mut mc)
			check_anon_slice_node(raw.inc, anon_sev, fixed_sev, mut mc)
			check_anon_slice_stmts(raw.stmts, anon_sev, fixed_sev, mut mc)
		}
		.for_stmt {
			check_anon_slice_node(raw.cond, anon_sev, fixed_sev, mut mc)
			check_anon_slice_stmts(raw.stmts, anon_sev, fixed_sev, mut mc)
		}
		.block, .unsafe_expr, .defer_stmt, .lock_expr, .lambda_expr {
			check_anon_slice_node(raw.expr, anon_sev, fixed_sev, mut mc)
			check_anon_slice_stmts(raw.stmts, anon_sev, fixed_sev, mut mc)
		}
		.or_expr {
			check_anon_slice_node(raw.expr, anon_sev, fixed_sev, mut mc)
			check_anon_slice_stmts(raw.stmts, anon_sev, fixed_sev, mut mc)
		}
		.string_inter_literal {
			check_anon_slice_stmts(raw.exprs, anon_sev, fixed_sev, mut mc)
		}
		else {}
	}
}

fn is_owned_alloc_rhs(raw &MemFlatNode) bool {
	expr := unwrap_par_expr(raw)
	if expr.kind == .unsafe_expr && expr.stmts.len == 1 && expr.stmts[0].kind == .expr_stmt {
		return is_owned_alloc_rhs(expr.stmts[0].expr)
	}
	if expr.kind == .array_init {
		return !expr.is_fixed && (expr.has_len || expr.has_cap || expr.exprs.len > 0)
	}
	if expr.kind == .call_expr && !expr.is_method && expr.or_block.kind == .absent {
		return expr.name in ['malloc', 'malloc_noscan', 'vcalloc', 'vcalloc_noscan', 'C.malloc',
			'C.calloc', 'C._aligned_malloc', 'C.aligned_alloc']!
	}
	return false
}

fn unwrap_free_target_ident(raw &MemFlatNode) string {
	if isnil(raw) {
		return ''
	}
	cur := unwrap_par_expr(raw)
	if cur.kind == .ident {
		return cur.name
	}
	if cur.kind == .cast_expr {
		return unwrap_free_target_ident(cur.expr)
	}
	if cur.kind == .prefix_expr {
		return unwrap_free_target_ident(cur.right)
	}
	if cur.kind == .call_expr && !cur.is_method && cur.args.len == 1 {
		a0 := if !isnil(cur.args[0].expr) { cur.args[0].expr } else { cur.args[0] }
		return unwrap_free_target_ident(a0)
	}
	return ''
}

// mark_release_helper_args treats a result-less `free_x(v)` / `destroy_x(v)` statement as
// releasing its direct arguments, so rollback defers may delegate to a cleanup helper.
fn mark_release_helper_args(call &MemFlatNode, mut names map[string]bool) {
	if call.kind != .call_expr || !(call.name.starts_with('free_')
		|| call.name.starts_with('destroy_') || call.name.contains('.free_')
		|| call.name.contains('.destroy_')) {
		return
	}
	for a in call.args {
		aexpr := unwrap_par_expr(if !isnil(a.expr) { a.expr } else { a })
		// A nested call passes its result, not the variable, to the helper.
		if aexpr.kind == .call_expr {
			continue
		}
		name := unwrap_free_target_ident(aexpr)
		if name != '' {
			names[name] = true
		}
	}
}

fn collect_freed_names_in_node(raw &MemFlatNode, mut names map[string]bool) {
	if isnil(raw) {
		return
	}
	if raw.kind == .expr_stmt && !isnil(raw.expr) {
		mark_release_helper_args(raw.expr, mut names)
	}
	if raw.kind == .call_expr {
		if raw.is_method && raw.name in ['free', 'destroy', 'close']! {
			name := unwrap_free_target_ident(raw.left)
			if name != '' {
				names[name] = true
			}
		} else if !raw.is_method && raw.name in ['free', 'C.free', 'C._aligned_free']!
			&& raw.args.len == 1 {
			a0 := if !isnil(raw.args[0].expr) { raw.args[0].expr } else { raw.args[0] }
			name := unwrap_free_target_ident(a0)
			if name != '' {
				names[name] = true
			}
		}
	}
	collect_freed_names_in_node(raw.expr, mut names)
	collect_freed_names_in_node(raw.left, mut names)
	collect_freed_names_in_node(raw.right, mut names)
	collect_freed_names_in_node(raw.cond, mut names)
	for s in raw.stmts {
		collect_freed_names_in_node(s, mut names)
	}
	for e in raw.exprs {
		collect_freed_names_in_node(e, mut names)
	}
	for a in raw.args {
		aexpr := if !isnil(a.expr) { a.expr } else { a }
		collect_freed_names_in_node(aexpr, mut names)
	}
	for b in raw.branches {
		collect_freed_names_in_node(b.cond, mut names)
		for s in b.stmts {
			collect_freed_names_in_node(s, mut names)
		}
	}
	for s in raw.or_block.stmts {
		collect_freed_names_in_node(s, mut names)
	}
	for s in raw.or_expr.stmts {
		collect_freed_names_in_node(s, mut names)
	}
}

fn node_propagates_early_exit(raw &MemFlatNode) bool {
	if isnil(raw) {
		return false
	}
	if raw.kind == .call_expr && raw.or_block.kind == .propagate {
		return true
	}
	if raw.kind == .index_expr && raw.or_expr.kind == .propagate {
		return true
	}
	if raw.kind == .or_expr && raw.or_mode == .propagate {
		return true
	}
	if raw.kind in [.defer_stmt, .lambda_expr] {
		return false
	}
	if node_propagates_early_exit(raw.expr) || node_propagates_early_exit(raw.left)
		|| node_propagates_early_exit(raw.right) || node_propagates_early_exit(raw.cond)
		|| node_propagates_early_exit(raw.index) {
		return true
	}
	for a in raw.args {
		aexpr := if !isnil(a.expr) { a.expr } else { a }
		if node_propagates_early_exit(aexpr) {
			return true
		}
	}
	for r in raw.rights {
		if node_propagates_early_exit(r) {
			return true
		}
	}
	for l in raw.lefts {
		if node_propagates_early_exit(l) {
			return true
		}
	}
	for e in raw.exprs {
		if node_propagates_early_exit(e) {
			return true
		}
	}
	for f in raw.init_fields {
		if node_propagates_early_exit(f.expr) {
			return true
		}
	}
	for s in raw.stmts {
		if node_propagates_early_exit(s) {
			return true
		}
	}
	for b in raw.branches {
		if node_propagates_early_exit(b.cond) {
			return true
		}
		for s in b.stmts {
			if node_propagates_early_exit(s) {
				return true
			}
		}
	}
	return false
}

fn check_error_return_leak_block(stmts []&MemFlatNode, sev config.Severity, mut mc MemoryChecker) {
	mut deferred := map[string]bool{}
	defer { unsafe { deferred.free() } }
	for stmt in stmts {
		if stmt.kind == .defer_stmt {
			collect_freed_names_in_node(stmt, mut deferred)
		}
	}
	mut allocs := []OwnedLocalAlloc{cap: 4}
	unsafe { allocs.flags.set(.noslices) }
	defer { unsafe { allocs.free() } }
	for stmt in stmts {
		if stmt.kind == .defer_stmt {
			continue
		}
		if node_propagates_early_exit(stmt) {
			for i in 0 .. allocs.len {
				if !allocs[i].deferred && !allocs[i].released && !allocs[i].reported {
					allocs[i].reported = true
					mc.emit('mem-error-return-leak', sev, allocs[i].pos.line_nr, allocs[i].pos.col,
						'owned allocation can leak on a later fallible !/? return under -gc none; add a rollback defer before propagating')
				}
			}
		}
		if stmt.kind == .assign_stmt && stmt.op == .decl_assign && stmt.lefts.len == 1
			&& stmt.rights.len == 1 {
			lhs := unwrap_par_expr(stmt.lefts[0])
			if lhs.kind == .ident && lhs.name != '' && lhs.name != '_'
				&& is_owned_alloc_rhs(stmt.rights[0]) {
				allocs << OwnedLocalAlloc{
					name:     lhs.name
					pos:      lhs.pos
					deferred: deferred[lhs.name]
				}
			}
		}
		mut freed_now := map[string]bool{}
		collect_freed_names_in_node(stmt, mut freed_now)
		for i in 0 .. allocs.len {
			if freed_now[allocs[i].name] {
				allocs[i].released = true
			}
		}
		unsafe { freed_now.free() }
		if stmt.kind == .return_stmt {
			for i in 0 .. allocs.len {
				allocs[i].released = true
			}
		}
		unwrapped := if stmt.kind == .expr_stmt && !isnil(stmt.expr) { stmt.expr } else { stmt }
		if unwrapped.kind == .if_expr {
			for b in unwrapped.branches {
				check_error_return_leak_block(b.stmts, sev, mut mc)
			}
		} else if unwrapped.kind == .match_expr {
			for b in unwrapped.branches {
				check_error_return_leak_block(b.stmts, sev, mut mc)
			}
		} else if unwrapped.kind in [.for_stmt, .for_c_stmt, .for_in_stmt, .block] {
			check_error_return_leak_block(unwrapped.stmts, sev, mut mc)
		}
	}
}

fn is_unsigned_type_name(t string) bool {
	return t in ['u8', 'u16', 'u32', 'u64', 'uint', 'usize']!
}

fn parse_pos_int_ge2(raw &MemFlatNode) bool {
	n := unwrap_par_expr(raw)
	if n.kind != .integer_literal {
		return false
	}
	if val := ffi_int_literal(n.val) {
		return !val.negative && val.magnitude >= 2
	}
	return false
}

fn is_signed_add_ge2(tree &MemFlatTree, raw &MemFlatNode) bool {
	n := unwrap_par_expr(raw)
	if n.kind != .infix_expr || n.op != .plus {
		return false
	}
	lhs := unwrap_par_expr(n.left)
	rhs := unwrap_par_expr(n.right)
	idx_node := if lhs.kind == .ident && parse_pos_int_ge2(rhs) {
		lhs
	} else if rhs.kind == .ident && parse_pos_int_ge2(lhs) {
		rhs
	} else {
		return false
	}
	typ := tree.memory_expr_type(idx_node, 8).idx()
	return !is_unsigned_type_name(typ)
}

fn is_len_bound_expr(raw &MemFlatNode, in_for_cond bool) bool {
	n := unwrap_par_expr(raw)
	if n.kind == .selector_expr && n.field_name == 'len' {
		return true
	}
	if in_for_cond && n.kind == .ident && n.name in ['len', 'n', 'end', 'limit', 'buf_len', 'size']! {
		return true
	}
	return false
}

fn check_signed_add_overflow_cond(raw &MemFlatNode, in_for_cond bool, sev config.Severity, mut mc MemoryChecker) {
	if isnil(raw) {
		return
	}
	n := unwrap_par_expr(raw)
	if n.kind == .infix_expr {
		if n.op in [.and, .logical_or] {
			check_signed_add_overflow_cond(n.left, in_for_cond, sev, mut mc)
			check_signed_add_overflow_cond(n.right, in_for_cond, sev, mut mc)
			return
		}
		if n.op in [.le, .lt, .ge, .gt] {
			if (is_signed_add_ge2(mc.tree, n.left) && is_len_bound_expr(n.right, in_for_cond))
				|| (is_len_bound_expr(n.left, in_for_cond) && is_signed_add_ge2(mc.tree, n.right)) {
				mc.emit('mem-signed-add-overflow', sev, n.pos.line_nr, n.pos.col,
					'signed integer addition in bounds check (i + K <= len) can overflow near max_int; compare remaining length (len - i >= K)')
			}
		}
	}
}

fn check_signed_add_overflow_stmts(stmts []&MemFlatNode, sev config.Severity, mut mc MemoryChecker) {
	for stmt in stmts {
		check_signed_add_overflow_node(stmt, sev, mut mc)
	}
}

fn check_signed_add_overflow_node(raw &MemFlatNode, sev config.Severity, mut mc MemoryChecker) {
	if isnil(raw) {
		return
	}
	match raw.kind {
		.expr_stmt, .return_stmt, .par_expr, .assert_stmt {
			check_signed_add_overflow_node(raw.expr, sev, mut mc)
			check_signed_add_overflow_stmts(raw.exprs, sev, mut mc)
		}
		.assign_stmt {
			check_signed_add_overflow_stmts(raw.rights, sev, mut mc)
		}
		.for_stmt, .for_c_stmt {
			check_signed_add_overflow_cond(raw.cond, true, sev, mut mc)
			check_signed_add_overflow_stmts(raw.stmts, sev, mut mc)
		}
		.for_in_stmt {
			check_signed_add_overflow_stmts(raw.stmts, sev, mut mc)
		}
		.if_expr {
			for b in raw.branches {
				check_signed_add_overflow_cond(b.cond, false, sev, mut mc)
				check_signed_add_overflow_stmts(b.stmts, sev, mut mc)
			}
		}
		.match_expr {
			for b in raw.branches {
				check_signed_add_overflow_stmts(b.stmts, sev, mut mc)
			}
		}
		.block, .unsafe_expr, .defer_stmt, .lock_expr, .lambda_expr {
			check_signed_add_overflow_node(raw.expr, sev, mut mc)
			check_signed_add_overflow_stmts(raw.stmts, sev, mut mc)
		}
		else {}
	}
}

fn is_ident_byte(b u8) bool {
	return (b >= `a` && b <= `z`) || (b >= `A` && b <= `Z`) || (b >= `0` && b <= `9`) || b == `_`
}

fn type_text_contains_generic_param(text string, gparams []string) bool {
	if text == '' || gparams.len == 0 {
		return false
	}
	mut i := 0
	for i < text.len {
		if !is_ident_byte(text[i]) {
			i++
			continue
		}
		start := i
		for i < text.len && is_ident_byte(text[i]) {
			i++
		}
		tok := unsafe { text.substr_unsafe(start, i) }
		if tok in gparams {
			return true
		}
	}
	return false
}

fn flat_subtree_has_generic_sizeof(ast &flat.FlatAst, id flat.NodeId, gparams []string) bool {
	n := ast.node(id)
	if n.kind == .sizeof_expr {
		if type_text_contains_generic_param(n.value_text(), gparams)
			|| type_text_contains_generic_param(n.typ_text(), gparams) {
			return true
		}
		for cid in ast.children_of(n) {
			cn := ast.node(cid)
			if type_text_contains_generic_param(cn.value_text(), gparams)
				|| type_text_contains_generic_param(cn.typ_text(), gparams) {
				return true
			}
			if flat_subtree_has_generic_sizeof(ast, cid, gparams) {
				return true
			}
		}
		return false
	}
	for cid in ast.children_of(n) {
		if flat_subtree_has_generic_sizeof(ast, cid, gparams) {
			return true
		}
	}
	return false
}

fn flat_is_generic_ptr_cast(n &flat.Node, gparams []string) bool {
	if n.kind !in [.cast_expr, .as_expr] {
		return false
	}
	t1 := n.typ_text()
	t2 := n.value_text()
	return (t1.starts_with('&') && type_text_contains_generic_param(t1, gparams))
		|| (t2.starts_with('&') && type_text_contains_generic_param(t2, gparams))
}

fn check_noscan_generic_node(tree &MemFlatTree, id flat.NodeId, gparams []string, in_generic_ptr_cast bool, sev config.Severity, mut mc MemoryChecker) {
	ast := tree.ast
	n := ast.node(id)
	if n.kind == .call && n.children_count >= 1 {
		callee := ast.child_node(n, 0)
		if callee.kind == .ident && callee.value in ['malloc_noscan', 'vcalloc_noscan']! {
			mut has_generic_sizeof := false
			children := ast.children_of(n)
			for i := 1; i < children.len; i++ {
				if flat_subtree_has_generic_sizeof(ast, children[i], gparams) {
					has_generic_sizeof = true
					break
				}
			}
			if has_generic_sizeof || in_generic_ptr_cast {
				pos := tree.source_pos(n.pos)
				mc.emit('mem-noscan-generic-hazard', sev, pos.line_nr, pos.col,
					'allocating generic type with ${callee.value} hides heap pointers from Boehm GC; use GC-scanned malloc or vcalloc')
			}
		}
	}
	next_cast := if flat_is_generic_ptr_cast(n, gparams) {
		true
	} else if n.kind in [.paren, .block] {
		in_generic_ptr_cast
	} else {
		false
	}
	for cid in ast.children_of(n) {
		check_noscan_generic_node(tree, cid, gparams, next_cast, sev, mut mc)
	}
}

fn check_noscan_generic_hazard(tree &MemFlatTree, sev config.Severity, mut mc MemoryChecker) {
	if isnil(tree.ast) || tree.ast.file_node_ids.len == 0 {
		return
	}
	root := tree.ast.node(flat.NodeId(tree.ast.file_node_ids.last()))
	for id in tree.ast.children_of(root) {
		n := tree.ast.node(id)
		if n.kind != .fn_decl {
			continue
		}
		gparams := n.generic_params()
		if gparams.len == 0 {
			continue
		}
		for cid in tree.ast.children_of(n) {
			check_noscan_generic_node(tree, cid, gparams, false, sev, mut mc)
		}
	}
}
