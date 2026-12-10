module rules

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
	error_return_sev := mc.gc_none_severity('mem-error-return-leak')
	signed_add_sev := mc.severity('mem-signed-add-overflow')
	if anon_slice_arg_sev == .off && error_return_sev == .off && signed_add_sev == .off {
		return
	}
	for stmt in tree.root.stmts {
		if stmt.kind == .fn_decl && !stmt.no_body {
			if anon_slice_arg_sev != .off {
				check_vl050_stmts(stmt.stmts, anon_slice_arg_sev, mut mc)
			}
			if error_return_sev != .off && stmt.return_type.has_option_or_result() {
				check_vl051_block(stmt.stmts, error_return_sev, mut mc)
			}
			if signed_add_sev != .off {
				check_vl052_stmts(stmt.stmts, signed_add_sev, mut mc)
			}
		}
	}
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

fn is_vl050_exempt_callee(call &MemFlatNode) bool {
	if !call.is_method {
		return call.name in ['sizeof', 'typeof', 'isreftype', 'dump']!
	}
	return false
}

fn check_vl050_stmts(stmts []&MemFlatNode, sev config.Severity, mut mc MemoryChecker) {
	for stmt in stmts {
		check_vl050_node(stmt, sev, mut mc)
	}
}

fn check_vl050_node(raw &MemFlatNode, sev config.Severity, mut mc MemoryChecker) {
	if isnil(raw) {
		return
	}
	match raw.kind {
		.call_expr {
			if !is_vl050_exempt_callee(raw) {
				for arg in raw.args {
					aexpr := if !isnil(arg.expr) { arg.expr } else { arg }
					if is_anon_heap_slice_arg(mc.tree, aexpr) {
						mc.emit('mem-anon-slice-arg-leak', sev, aexpr.pos.line_nr, aexpr.pos.col,
							'anonymous slice literal or .bytes() argument allocates on the heap and leaks under -gc none; bind to a variable and free it')
					} else {
						check_vl050_node(aexpr, sev, mut mc)
					}
				}
			}
			check_vl050_node(raw.left, sev, mut mc)
			check_vl050_stmts(raw.or_block.stmts, sev, mut mc)
		}
		.expr_stmt, .return_stmt, .assert_stmt, .par_expr, .prefix_expr, .postfix_expr,
		.cast_expr, .as_cast, .dump_expr, .likely, .selector_expr {
			check_vl050_node(raw.expr, sev, mut mc)
			check_vl050_stmts(raw.exprs, sev, mut mc)
		}
		.assign_stmt {
			check_vl050_stmts(raw.lefts, sev, mut mc)
			check_vl050_stmts(raw.rights, sev, mut mc)
		}
		.infix_expr {
			check_vl050_node(raw.left, sev, mut mc)
			check_vl050_node(raw.right, sev, mut mc)
		}
		.index_expr {
			check_vl050_node(raw.left, sev, mut mc)
			check_vl050_node(raw.index, sev, mut mc)
			check_vl050_stmts(raw.or_expr.stmts, sev, mut mc)
		}
		.range_expr {
			check_vl050_node(raw.low, sev, mut mc)
			check_vl050_node(raw.high, sev, mut mc)
		}
		.array_init {
			check_vl050_stmts(raw.exprs, sev, mut mc)
			check_vl050_node(raw.len_expr, sev, mut mc)
			check_vl050_node(raw.cap_expr, sev, mut mc)
			check_vl050_node(raw.init_expr, sev, mut mc)
		}
		.struct_init {
			check_vl050_node(raw.update_expr, sev, mut mc)
			for f in raw.init_fields {
				check_vl050_node(f.expr, sev, mut mc)
			}
		}
		.map_init {
			check_vl050_stmts(raw.keys, sev, mut mc)
			check_vl050_stmts(raw.vals, sev, mut mc)
		}
		.if_expr {
			for b in raw.branches {
				check_vl050_node(b.cond, sev, mut mc)
				check_vl050_stmts(b.stmts, sev, mut mc)
			}
		}
		.if_guard_expr {
			check_vl050_node(raw.expr, sev, mut mc)
		}
		.match_expr {
			check_vl050_node(raw.cond, sev, mut mc)
			for b in raw.branches {
				check_vl050_stmts(b.exprs, sev, mut mc)
				check_vl050_stmts(b.stmts, sev, mut mc)
			}
		}
		.for_in_stmt {
			check_vl050_node(raw.cond, sev, mut mc)
			check_vl050_node(raw.high, sev, mut mc)
			check_vl050_stmts(raw.stmts, sev, mut mc)
		}
		.for_c_stmt {
			check_vl050_node(raw.init, sev, mut mc)
			check_vl050_node(raw.cond, sev, mut mc)
			check_vl050_node(raw.inc, sev, mut mc)
			check_vl050_stmts(raw.stmts, sev, mut mc)
		}
		.for_stmt {
			check_vl050_node(raw.cond, sev, mut mc)
			check_vl050_stmts(raw.stmts, sev, mut mc)
		}
		.block, .unsafe_expr, .defer_stmt, .lock_expr, .lambda_expr {
			check_vl050_node(raw.expr, sev, mut mc)
			check_vl050_stmts(raw.stmts, sev, mut mc)
		}
		.or_expr {
			check_vl050_node(raw.expr, sev, mut mc)
			check_vl050_stmts(raw.stmts, sev, mut mc)
		}
		.string_inter_literal {
			check_vl050_stmts(raw.exprs, sev, mut mc)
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

fn collect_freed_names_in_node(raw &MemFlatNode, mut names map[string]bool) {
	if isnil(raw) {
		return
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

fn check_vl051_block(stmts []&MemFlatNode, sev config.Severity, mut mc MemoryChecker) {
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
				check_vl051_block(b.stmts, sev, mut mc)
			}
		} else if unwrapped.kind == .match_expr {
			for b in unwrapped.branches {
				check_vl051_block(b.stmts, sev, mut mc)
			}
		} else if unwrapped.kind in [.for_stmt, .for_c_stmt, .for_in_stmt, .block] {
			check_vl051_block(unwrapped.stmts, sev, mut mc)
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

fn check_vl052_cond(raw &MemFlatNode, in_for_cond bool, sev config.Severity, mut mc MemoryChecker) {
	if isnil(raw) {
		return
	}
	n := unwrap_par_expr(raw)
	if n.kind == .infix_expr {
		if n.op in [.and, .logical_or] {
			check_vl052_cond(n.left, in_for_cond, sev, mut mc)
			check_vl052_cond(n.right, in_for_cond, sev, mut mc)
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

fn check_vl052_stmts(stmts []&MemFlatNode, sev config.Severity, mut mc MemoryChecker) {
	for stmt in stmts {
		check_vl052_node(stmt, sev, mut mc)
	}
}

fn check_vl052_node(raw &MemFlatNode, sev config.Severity, mut mc MemoryChecker) {
	if isnil(raw) {
		return
	}
	match raw.kind {
		.expr_stmt, .return_stmt, .par_expr, .assert_stmt {
			check_vl052_node(raw.expr, sev, mut mc)
			check_vl052_stmts(raw.exprs, sev, mut mc)
		}
		.assign_stmt {
			check_vl052_stmts(raw.rights, sev, mut mc)
		}
		.for_stmt, .for_c_stmt {
			check_vl052_cond(raw.cond, true, sev, mut mc)
			check_vl052_stmts(raw.stmts, sev, mut mc)
		}
		.for_in_stmt {
			check_vl052_stmts(raw.stmts, sev, mut mc)
		}
		.if_expr {
			for b in raw.branches {
				check_vl052_cond(b.cond, false, sev, mut mc)
				check_vl052_stmts(b.stmts, sev, mut mc)
			}
		}
		.match_expr {
			for b in raw.branches {
				check_vl052_stmts(b.stmts, sev, mut mc)
			}
		}
		.block, .unsafe_expr, .defer_stmt, .lock_expr, .lambda_expr {
			check_vl052_node(raw.expr, sev, mut mc)
			check_vl052_stmts(raw.stmts, sev, mut mc)
		}
		else {}
	}
}
