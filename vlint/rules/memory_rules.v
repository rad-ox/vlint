module rules

import arena
import v.flat
import v.token
import vlint.config

struct MemoryChecker {
	tree              &MemFlatTree
	file_path         string
	src               string
	pol               config.Policy
	aligned_alloc_sev config.Severity // Set only by the FFI pass.
	libc_v_free_sev   config.Severity // Set only by the FFI pass.
	local_free        bool
	local_vcalloc     bool
mut:
	loop_depth        int
	guard_depth       int
	in_cold_exit      bool
	stat_excluded     bool
	no_cap_decl_depth map[string]int
	findings          []config.Finding
}

fn (mc &MemoryChecker) has_pointer_pair_checks() bool {
	return mc.aligned_alloc_sev != .off || mc.libc_v_free_sev != .off
}

fn (mc &MemoryChecker) severity(rule_id string) config.Severity {
	return mc.pol.effective_severity(rule_id, mc.file_path)
}

fn (mc &MemoryChecker) gc_none_severity(rule_id string) config.Severity {
	return if mc.pol.gc_none { mc.pol.effective_severity(rule_id, mc.file_path) } else { .off }
}

// check_memory_rules evaluates the memory rules on a parsed V AST file.
pub fn check_memory_rules(file_path string, src string, ast_file &flat.FlatAst, pol config.Policy) []config.Finding {
	return check_memory_rules_with_layouts(file_path, src, ast_file, pol, unsafe { nil })
}

// check_memory_rules_with_layouts evaluates the memory rules using an optional intra-module struct layout index.
pub fn check_memory_rules_with_layouts(file_path string, src string, ast_file &flat.FlatAst, pol config.Policy, layouts &StructLayouts) []config.Finding {
	mut tree := mem_flat_tree(ast_file)
	defer { tree.release() }
	return check_memory_tree_with_layouts(file_path, src, tree, pol, layouts)
}

fn check_memory_tree(file_path string, src string, tree &MemFlatTree, pol config.Policy) []config.Finding {
	return check_memory_tree_with_layouts(file_path, src, tree, pol, unsafe { nil })
}

fn check_memory_tree_with_layouts(file_path string, src string, tree &MemFlatTree, pol config.Policy, layouts &StructLayouts) []config.Finding {
	mut mc := MemoryChecker{
		tree:              tree
		file_path:         file_path
		src:               src
		pol:               pol
		local_free:        pol.gc_none && pol.effective_severity('mem-to-wide-buf-leak', file_path) != .off
			&& pointer_builtin_shadowed(tree.root.stmts, 'free')
		stat_excluded:     file_path.ends_with('_windows.v') || file_path.ends_with('_windows.c.v')
		no_cap_decl_depth: map[string]int{}
		findings:          []config.Finding{cap: 8}
	}
	unsafe { mc.findings.flags.set(.noslices) }
	mc.walk_stmts(tree.root.stmts)
	check_lifetime_rules(tree, mut mc)
	check_hardware_rules(tree, mut mc)
	check_kernels_memory_rules(tree, mut mc)
	check_collections_memory_rules(tree, mut mc, layouts)
	check_tasks_memory_rules(tree, mut mc)
	unsafe {
		mc.findings.flags.clear(.noslices)
		mc.no_cap_decl_depth.free()
	}
	return mc.findings
}

fn mem_flat_line_at(src string, line int) string {
	mut current := 1
	mut start := 0
	for i, b in src {
		if b != `\n` { continue }
		if current == line {
			end := if i > start && src[i - 1] == `\r` { i - 1 } else { i }
			return unsafe { src.substr_unsafe(start, end) }
		}
		current++
		start = i + 1
	}
	return if current == line { unsafe { src.substr_unsafe(start, src.len) } } else { '' }
}

fn (mut mc MemoryChecker) emit(rule_id string, sev config.Severity, line0 int, col0 int, msg string) {
	if sev == .off {
		return
	}
	line := line0 + 1
	col := col0 + 1
	line_txt := mem_flat_line_at(mc.src, line)
	mc.findings << config.Finding{
		file:        mc.file_path
		line:        line
		col:         col
		rule_id:     rule_id
		severity:    sev
		message:     msg
		fingerprint: config.make_fingerprint(mc.file_path, rule_id, line_txt)
	}
}

fn (mut mc MemoryChecker) walk_stmts(stmts []&MemFlatNode) {
	mc.walk_stmts_value(stmts, false)
}

fn (mut mc MemoryChecker) walk_stmts_value(stmts []&MemFlatNode, value_tail bool) {
	prev_cold := mc.in_cold_exit
	if mc.loop_depth == 1 && block_ends_with_cold_exit(stmts) {
		mc.in_cold_exit = true
	}
	for i, stmt in stmts {
		if stmt.kind == .assign_stmt && (mc.has_pointer_pair_checks()
			|| mc.gc_none_severity('mem-to-wide-buf-leak') != .off) {
			mc.check_pointer_assignment(stmt, stmts[i + 1..])
		}
		if value_tail && i == stmts.len - 1 && stmt.kind == .expr_stmt {
			mc.walk_expr(stmt.expr)
			continue
		}
		if value_tail && i == stmts.len - 1 && stmt.kind == .block && stmt.is_unsafe {
			mc.walk_stmts_value(stmt.stmts, true)
			continue
		}
		if stmt.kind == .assign_stmt {
			mc.walk_assign_stmt(stmt, stmts[i + 1..])
			continue
		}
		mc.walk_stmt(stmt)
	}
	mc.in_cold_exit = prev_cold
}

fn block_ends_with_cold_exit(stmts []&MemFlatNode) bool {
	if stmts.len == 0 {
		return false
	}
	last := stmts[stmts.len - 1]
	match last.kind {
		.return_stmt {
			return true
		}
		.branch_stmt {
			return last.op == .key_break && last.label == ''
		}
		.expr_stmt {
			if last.expr.kind == .call_expr && !last.expr.is_method
				&& (last.expr.name == 'panic' || last.expr.name == 'exit') {
				return true
			}
		}
		.block {
			return block_ends_with_cold_exit(last.stmts)
		}
		else {}
	}

	return false
}

fn (mut mc MemoryChecker) walk_stmt(stmt &MemFlatNode) {
	match stmt.kind {
		.fn_decl {
			mut saved := mc.no_cap_decl_depth.move()
			prev_cold := mc.in_cold_exit
			mc.in_cold_exit = false
			mc.walk_stmts(stmt.stmts)
			mc.in_cold_exit = prev_cold
			unsafe { mc.no_cap_decl_depth.free() }
			mc.no_cap_decl_depth = saved.move()
			unsafe { saved.free() }
		}
		.assign_stmt {
			mc.walk_assign_stmt(stmt, []&MemFlatNode{})
		}
		.for_in_stmt {
			mc.walk_expr(stmt.cond)
			mc.loop_depth++
			prev_guard := mc.guard_depth
			prev_cold := mc.in_cold_exit
			mc.guard_depth = 0
			mc.in_cold_exit = false
			mc.walk_stmts(stmt.stmts)
			mc.in_cold_exit = prev_cold
			mc.guard_depth = prev_guard
			mc.loop_depth--
		}
		.for_stmt {
			mc.walk_expr(stmt.cond)
			mc.loop_depth++
			prev_guard := mc.guard_depth
			prev_cold := mc.in_cold_exit
			mc.guard_depth = 0
			mc.in_cold_exit = false
			mc.walk_stmts(stmt.stmts)
			mc.in_cold_exit = prev_cold
			mc.guard_depth = prev_guard
			mc.loop_depth--
		}
		.for_c_stmt {
			if stmt.has_init {
				mc.walk_stmt(stmt.init)
			}
			if stmt.has_cond {
				mc.walk_expr(stmt.cond)
			}
			mc.loop_depth++
			prev_guard := mc.guard_depth
			prev_cold := mc.in_cold_exit
			mc.guard_depth = 0
			mc.in_cold_exit = false
			mc.walk_stmts(stmt.stmts)
			mc.in_cold_exit = prev_cold
			mc.guard_depth = prev_guard
			mc.loop_depth--
		}
		.expr_stmt {
			mc.check_discarded_wide(stmt.expr)
			if stmt.expr.kind in [.if_expr, .match_expr, .select_expr]
				&& mc.gc_none_severity('mem-to-wide-buf-leak') != .off {
				mc.walk_control_expr(stmt.expr, false)
			} else {
				mc.walk_expr(stmt.expr)
			}
		}
		.return_stmt {
			for ex in stmt.exprs {
				mc.walk_expr(ex)
			}
		}
		.block {
			if stmt.branches.len > 0 && mc.gc_none_severity('mem-posix-stat-leak') != .off {
				before := mc.stat_excluded
				for i, branch in stmt.branches {
					mc.stat_excluded = before || stat_excluded_branch(stmt.val, i == 0)
					mc.walk_stmt(branch)
				}
				mc.stat_excluded = before
			} else {
				mc.walk_stmts(stmt.stmts)
			}
		}
		.defer_stmt {
			mc.walk_stmts(stmt.stmts)
		}
		.assert_stmt {
			mc.walk_expr(stmt.expr)
		}
		else {}
	}
}

fn stmt_frees_local(stmt &MemFlatNode, name string) bool {
	match stmt.kind {
		.defer_stmt, .block {
			for s in stmt.stmts {
				if stmt_frees_local(s, name) {
					return true
				}
			}
		}
		.expr_stmt {
			ex := stmt.expr
			if !isnil(ex) && ex.kind == .call_expr && ex.is_method && ex.name == 'free'
				&& ex.args.len == 0 && !isnil(ex.left) && ex.left.kind == .ident
				&& ex.left.name == name {
				return true
			}
		}
		else {}
	}
	return false
}

fn stmt_may_exit_block(stmt &MemFlatNode) bool {
	match stmt.kind {
		.return_stmt, .branch_stmt {
			return true
		}
		.block {
			for s in stmt.stmts {
				if stmt_may_exit_block(s) {
					return true
				}
			}
		}
		.expr_stmt {
			if !isnil(stmt.expr) && stmt.expr.kind in [.if_expr, .match_expr] {
				return expr_may_exit_block(stmt.expr)
			}
			if !isnil(stmt.expr) && stmt.expr.kind == .call_expr && !stmt.expr.is_method
				&& stmt.expr.name in ['panic', 'exit'] {
				return true
			}
		}
		else {}
	}
	return false
}

fn expr_may_exit_block(expr &MemFlatNode) bool {
	for br in expr.branches {
		for s in br.stmts {
			if stmt_may_exit_block(s) {
				return true
			}
		}
	}
	return false
}

fn block_frees_local(rest []&MemFlatNode, name string) bool {
	if name == '' || name == '_' {
		return false
	}
	for s in rest {
		if stmt_frees_local(s, name) {
			return true
		}
		if stmt_may_exit_block(s) {
			return false
		}
	}
	return false
}

fn (mut mc MemoryChecker) walk_assign_stmt(stmt &MemFlatNode, rest []&MemFlatNode) {
	if stmt.op == .decl_assign {
		if stmt.lefts.len == stmt.rights.len {
			for i, lhs in stmt.lefts {
				if lhs.kind == .ident {
					rhs := stmt.rights[i]
					if rhs.kind == .array_init && !rhs.has_cap && !rhs.has_len && !rhs.is_fixed
						&& rhs.exprs.len == 0 {
						mc.no_cap_decl_depth[lhs.name] = mc.loop_depth
					} else {
						mc.no_cap_decl_depth.delete(lhs.name)
					}
				}
			}
		} else {
			for lhs in stmt.lefts {
				if lhs.kind == .ident {
					mc.no_cap_decl_depth.delete(lhs.name)
				}
			}
		}
	} else if stmt.lefts.len == stmt.rights.len {
		for i, lhs in stmt.lefts {
			if lhs.kind == .ident {
				rhs := stmt.rights[i]
				if rhs.kind == .array_init && (rhs.has_cap || rhs.has_len) {
					mc.no_cap_decl_depth.delete(lhs.name)
				}
			}
		}
	}
	if mc.loop_depth > 0 && !mc.in_cold_exit && stmt.op == .decl_assign
		&& stmt.lefts.len == stmt.rights.len {
		for i, rhs in stmt.rights {
			lhs := stmt.lefts[i]
			alloc_exempt := lhs.kind == .ident && block_frees_local(rest, lhs.name)
			mc.walk_expr_with_exemptions(rhs, false, alloc_exempt, false)
		}
		return
	}
	for rhs in stmt.rights {
		mc.walk_expr(rhs)
	}
}

fn (mut mc MemoryChecker) walk_expr(expr &MemFlatNode) {
	mc.walk_expr_with_exemptions(expr, false, false, false)
}

fn (mut mc MemoryChecker) walk_control_expr(expr &MemFlatNode, value_tail bool) {
	mc.walk_expr(expr.cond)
	for br in expr.branches {
		mc.walk_expr(br.cond)
		if mc.loop_depth > 0 {
			mc.guard_depth++
		}
		mc.walk_stmts_value(br.stmts, value_tail)
		if mc.loop_depth > 0 {
			mc.guard_depth--
		}
	}
}

fn (mut mc MemoryChecker) walk_expr_with_exemptions(expr &MemFlatNode, trim_exempt bool, alloc_exempt bool, clone_exempt bool) {
	match expr.kind {
		.string_inter_literal {
			if mc.loop_depth > 0 && !mc.in_cold_exit && !alloc_exempt {
				mc.emit('mem-loop-alloc', mc.gc_none_severity('mem-loop-alloc'), expr.pos.line_nr,
					expr.pos.col,
					'string interpolation allocates inside loop under -gc none')
			}
			for ex in expr.exprs {
				mc.walk_expr(ex)
			}
		}
		.call_expr {
			mc.check_pointer_call(expr)
			mc.walk_expr(expr.left)
			for arg in expr.args {
				mc.walk_expr(arg.expr)
			}
			if mc.loop_depth > 0 && !mc.in_cold_exit && expr.is_method && !trim_exempt
				&& !alloc_exempt && is_allocating_loop_method(expr.name) {
				mc.emit('mem-loop-alloc', mc.gc_none_severity('mem-loop-alloc'), expr.pos.line_nr,
					expr.pos.col,
					'allocating method call inside loop under -gc none')
			}
			if mc.loop_depth > 0 && mc.guard_depth == 0 && expr.is_method
				&& expr.name == 'clone' && !clone_exempt {
				mc.emit('mem-loop-clone-alloc', mc.severity('mem-loop-clone-alloc'), expr.pos.line_nr,
					expr.pos.col,
					'unconditional .clone() inside loop; guard or hoist before cloning')
			}
			if expr.or_block.kind == .block {
				mc.check_or_block(expr.or_block)
				mc.walk_stmts(expr.or_block.stmts)
			}
		}
		.infix_expr {
			if mc.loop_depth > 0 && !mc.in_cold_exit && expr.op == .left_shift {
				// Map-indexed buckets cannot take an inline slice capacity. Only locals apply.
				if expr.left.kind == .ident {
					if decl_depth := mc.no_cap_decl_depth[expr.left.name] {
						if decl_depth < mc.loop_depth {
							mc.emit('mem-append-uncapped-alloc', mc.severity('mem-append-uncapped-alloc'),
								expr.pos.line_nr, expr.pos.col,
								'slice appended with << in loop without preallocated cap')
						}
					}
				}
			}
			if mc.loop_depth > 0 && mc.pol.v_caps().fused_trim_space_lit_eq {
				if fused := mc.tree.fused_literal_comparison_call(expr, 'trim_space') {
					left := unwrap_par_expr(expr.left)
					right := unwrap_par_expr(expr.right)
					mc.walk_expr_with_exemptions(left, left == fused, false, false)
					mc.walk_expr_with_exemptions(right, right == fused, false, false)
					return
				}
			}
			mc.walk_expr(expr.left)
			if mc.loop_depth > 0 && expr.op == .left_shift {
				rhs := unwrap_par_expr(expr.right)
				if rhs.kind == .call_expr && rhs.is_method && rhs.name == 'clone' {
					mc.walk_expr_with_exemptions(rhs, false, false, true)
					return
				}
			}
			mc.walk_expr(expr.right)
		}
		.if_expr, .match_expr {
			mc.walk_control_expr(expr, mc.gc_none_severity('mem-to-wide-buf-leak') != .off)
		}
		.select_expr {
			track_wide := mc.gc_none_severity('mem-to-wide-buf-leak') != .off
			if track_wide || mc.has_pointer_pair_checks()
				|| mc.gc_none_severity('mem-posix-stat-leak') != .off {
				mc.walk_control_expr(expr, track_wide)
			}
		}
		.par_expr {
			mc.walk_expr(expr.expr)
		}
		.selector_expr {
			mc.walk_expr(expr.expr)
		}
		.index_expr {
			mc.walk_expr(expr.left)
			mc.walk_expr(expr.index)
		}
		.prefix_expr {
			mc.walk_expr(expr.right)
		}
		.cast_expr {
			mc.walk_expr(expr.expr)
		}
		.unsafe_expr {
			if mc.has_pointer_pair_checks() || mc.gc_none_severity('mem-to-wide-buf-leak') != .off
				|| mc.gc_none_severity('mem-posix-stat-leak') != .off {
				mc.walk_stmts_value(expr.stmts, true)
			} else {
				mc.walk_expr(expr.expr)
			}
		}
		.block {
			if expr.is_unsafe && (mc.has_pointer_pair_checks()
				|| mc.gc_none_severity('mem-to-wide-buf-leak') != .off
				|| mc.gc_none_severity('mem-posix-stat-leak') != .off) {
				mc.walk_stmts_value(expr.stmts, true)
			}
		}
		.array_init {
			for ex in expr.exprs {
				mc.walk_expr(ex)
			}
		}
		.struct_init {
			for f in expr.init_fields {
				mc.walk_expr(f.expr)
			}
		}
		.anon_fn {
			mut saved_no_cap := mc.no_cap_decl_depth.move()
			prev_cold := mc.in_cold_exit
			prev_loop := mc.loop_depth
			prev_guard := mc.guard_depth
			mc.in_cold_exit = false
			mc.loop_depth = 0
			mc.guard_depth = 0
			mc.walk_stmts(expr.decl.stmts)
			mc.guard_depth = prev_guard
			mc.loop_depth = prev_loop
			mc.in_cold_exit = prev_cold
			unsafe { mc.no_cap_decl_depth.free() }
			mc.no_cap_decl_depth = saved_no_cap.move()
			unsafe { saved_no_cap.free() }
		}
		else {}
	}
}

fn (t &MemFlatTree) fused_literal_comparison_call(expr &MemFlatNode, method string) ?&MemFlatNode {
	if expr.op != .eq && expr.op != .ne {
		return none
	}
	left := unwrap_par_expr(expr.left)
	right := unwrap_par_expr(expr.right)
	call := if left.kind == .string_literal {
		right
	} else if right.kind == .string_literal {
		left
	} else {
		return none
	}
	if t.is_fusible_string_call(call, method) {
		return call
	}
	return none
}

fn (t &MemFlatTree) is_fusible_string_call(call &MemFlatNode, method string) bool {
	if call.kind != .call_expr || !call.is_method || call.name != method || call.args.len != 0
		|| call.or_block.kind != .absent {
		return false
	}
	recv := unwrap_par_expr(call.left)
	return (recv.kind == .string_literal || t.is_addressable_string_place(recv))
		&& t.memory_expr_type(recv, 12) == MemFlatType('string')
}

fn (t &MemFlatTree) is_addressable_string_place(raw &MemFlatNode) bool {
	expr := unwrap_par_expr(raw)
	match expr.kind {
		.ident { return true }
		.selector_expr {
			return t.memory_expr_type(expr.expr, 12).is_any_kind_of_pointer()
				|| t.is_addressable_string_place(expr.expr)
		}
		.index_expr {
			return expr.index.kind != .range_expr && t.is_addressable_string_place(expr.left)
		}
		else { return false }
	}
}

// mem-or-err-leak intentionally requires `err` to be referenced inside the or-block.
// In parser-only `v.flat` ASTs, `call() or { return }` / `or { continue }` / `or { break }`
// is syntactically identical for Option (`?T`, zero-alloc `none`) and Result (`!T`, `IError`),
// and Result functions may also return non-owned static/sentinel `IError` values.
fn (mut mc MemoryChecker) check_or_block(ob MemFlatOr) {
	sev := mc.gc_none_severity('mem-or-err-leak')
	if sev == .off {
		return
	}
	uses_err := ob.err_used || stmts_use_ident(ob.stmts, 'err')
	if !uses_err {
		return
	}
	if stmts_free_or_propagate_err(ob.stmts) {
		return
	}
	mc.emit('mem-or-err-leak', sev, ob.pos.line_nr, ob.pos.col,
		'or {} block uses err without err.free() or propagation under -gc none')
}

fn is_allocating_loop_method(name string) bool {
	return name == 'split' || name == 'split_into_lines' || name == 'filter' || name == 'substr'
		|| name == 'trim_space'
}

fn stmts_use_ident(stmts []&MemFlatNode, target string) bool {
	for stmt in stmts {
		if stmt_uses_ident(stmt, target) {
			return true
		}
	}
	return false
}

fn stmt_uses_ident(stmt &MemFlatNode, target string) bool {
	match stmt.kind {
		.expr_stmt {
			return expr_uses_ident(stmt.expr, target)
		}
		.assign_stmt {
			for r in stmt.rights {
				if expr_uses_ident(r, target) {
					return true
				}
			}
		}
		.return_stmt {
			for e in stmt.exprs {
				if expr_uses_ident(e, target) {
					return true
				}
			}
		}
		.block {
			return stmts_use_ident(stmt.stmts, target)
		}
		.defer_stmt {
			return stmts_use_ident(stmt.stmts, target)
		}
		else {}
	}

	return false
}

fn expr_uses_ident(expr &MemFlatNode, target string) bool {
	match expr.kind {
		.ident {
			return expr.name == target
		}
		.call_expr {
			if expr_uses_ident(expr.left, target) {
				return true
			}
			for a in expr.args {
				if expr_uses_ident(a.expr, target) {
					return true
				}
			}
		}
		.selector_expr {
			return expr_uses_ident(expr.expr, target)
		}
		.infix_expr {
			return expr_uses_ident(expr.left, target) || expr_uses_ident(expr.right, target)
		}
		.string_inter_literal {
			for e in expr.exprs {
				if expr_uses_ident(e, target) {
					return true
				}
			}
		}
		.unsafe_expr {
			return expr_uses_ident(expr.expr, target)
		}
		.par_expr {
			return expr_uses_ident(expr.expr, target)
		}
		.prefix_expr {
			return expr_uses_ident(expr.right, target)
		}
		else {}
	}

	return false
}

fn stmts_free_or_propagate_err(stmts []&MemFlatNode) bool {
	return stmts_free_or_propagate_err_in(stmts, stmts)
}

fn stmts_free_or_propagate_err_in(stmts []&MemFlatNode, or_stmts []&MemFlatNode) bool {
	for stmt in stmts {
		match stmt.kind {
			.block {
				if stmts_free_or_propagate_err_in(stmt.stmts, or_stmts) {
					return true
				}
			}
			.defer_stmt {
				if stmts_free_or_propagate_err_in(stmt.stmts, or_stmts) {
					return true
				}
			}
			.expr_stmt {
				if expr_frees_or_panics_err(stmt.expr) {
					return true
				}
			}
			.assign_stmt {
				if stmt.op == .assign && stmt.lefts.len == stmt.rights.len {
					for i, lhs in stmt.lefts {
						if is_outer_err_assign_target(lhs, or_stmts)
							&& expr_is_err_value_transfer(stmt.rights[i]) {
							return true
						}
					}
				}
			}
			.return_stmt {
				for e in stmt.exprs {
					if expr_transfers_err(e) {
						return true
					}
				}
			}
			else {}
		}
	}
	return false
}

fn stmts_contain_node(stmts []&MemFlatNode, target &MemFlatNode) bool {
	for stmt in stmts {
		if voidptr(stmt) == voidptr(target) {
			return true
		}
		match stmt.kind {
			.assign_stmt {
				for lhs in stmt.lefts {
					if voidptr(lhs) == voidptr(target) {
						return true
					}
				}
			}
			.block, .defer_stmt, .unsafe_expr, .lock_expr {
				if stmts_contain_node(stmt.stmts, target) {
					return true
				}
			}
			.if_expr, .match_expr {
				for b in stmt.branches {
					if stmts_contain_node(b.stmts, target) {
						return true
					}
				}
			}
			.for_in_stmt, .for_c_stmt, .for_stmt {
				if stmts_contain_node(stmt.stmts, target) {
					return true
				}
			}
			else {}
		}
	}
	return false
}

fn is_outer_err_assign_target(raw &MemFlatNode, or_stmts []&MemFlatNode) bool {
	lhs := unwrap_par_expr(raw)
	if lhs.is_blank_ident() {
		return false
	}
	if lhs.kind == .selector_expr || lhs.kind == .index_expr {
		return true
	}
	if lhs.kind == .ident {
		if b := lhs.bound_var() {
			return !stmts_contain_node(or_stmts, b)
		}
		return true
	}
	return false
}

fn expr_is_err_value_transfer(expr &MemFlatNode) bool {
	match expr.kind {
		.ident {
			return expr.name == 'err'
		}
		.par_expr, .unsafe_expr, .cast_expr {
			return expr_is_err_value_transfer(expr.expr)
		}
		.struct_init {
			for f in expr.init_fields {
				if expr_is_err_value_transfer(f.expr) {
					return true
				}
			}
		}
		else {}
	}
	return false
}

fn expr_transfers_err(expr &MemFlatNode) bool {
	match expr.kind {
		.ident {
			return expr.name == 'err'
		}
		.par_expr {
			return expr_transfers_err(expr.expr)
		}
		.unsafe_expr {
			return expr_transfers_err(expr.expr)
		}
		.cast_expr {
			return expr_transfers_err(expr.expr)
		}
		.call_expr {
			for a in expr.args {
				if expr_transfers_err(a.expr) {
					return true
				}
			}
		}
		.struct_init {
			for f in expr.init_fields {
				if expr_transfers_err(f.expr) {
					return true
				}
			}
		}
		else {}
	}

	return false
}

struct StorageFunction {
	id    int
	path  string
	decl  &MemFlatNode
	table &MemFlatTree
}

pub struct StorageDecl {
	name   string
	module string
	node   flat.NodeId
	slots  int
}

struct IndexedStorageFunction {
	id    int
	path  string
	decl  StorageDecl
	slots []StorageSummary
}

struct StorageDependency {
	name  string
	mod   string
	index int
}

struct StorageSummary {
mut:
	eligible     bool
	locally_safe bool
	proven       bool
	dependencies []StorageDependency
}

// StorageProgram holds borrowed parser nodes for storage-effect proofs. Callers
// register all parsed files before querying it; no declarations are inferred
// from file names or from unresolved call spellings.
pub struct StorageProgram {
mut:
	trees        []&MemFlatTree
	functions    map[string][]StorageFunction
	proven       map[u64]bool
	next_id      int
	index        map[string][]IndexedStorageFunction
	summaries    &arena.Arena = unsafe { nil }
	capturing    bool
	dependencies []StorageDependency
}

// storage_declarations indexes the same free functions as semantic lowering.
pub fn storage_declarations(a &flat.FlatAst) []StorageDecl {
	mut out := []StorageDecl{cap: 8}
	unsafe { out.flags.set(.noslices) }
	if a.file_node_ids.len == 0 { return out }
	ids := a.children_of(a.node(flat.NodeId(a.file_node_ids.last())))
	mut module_name := ''
	for id in ids {
		n := a.node(id)
		if n.kind == .module_decl { module_name = n.value_text() }
	}
	for id in ids {
		index_storage_decl(a, id, module_name, mut out)
	}
	return out
}

fn index_storage_decl(a &flat.FlatAst, id flat.NodeId, module_name string, mut out []StorageDecl) {
	n := a.node(id)
	if n.kind == .block || n.kind == .comptime_if {
		for child in a.children_of(n) {
			index_storage_decl(a, child, module_name, mut out)
		}
	} else if n.kind == .fn_decl && !n.value_text().starts_with('JS.')
		&& n.value_text() != 'missing_body' && !n.is_mut && n.value_text() !in a.disabled_fns
		&& !n.is_static_type_method() {
		first := a.child_node(n, 0)
		if first.kind == .param && first.op == .dot { return }
		mut slots := 0
		for child in a.children_of(n) {
			if a.node(child).kind != .param { break }
			slots++
		}
		out << StorageDecl{scoped_short_name(n.value_text()), module_name, id, slots}
	}
}

// index_declarations copies the compact file index out of the parser's scope.
pub fn (mut p StorageProgram) index_declarations(path string, summaries &arena.Arena, decls []StorageDecl) {
	p.summaries = summaries
	if decls.len == 0 { return }
	module_name := decls[0].module.clone()
	for decl in decls {
		if decl.name !in p.index {
			mut candidates := []IndexedStorageFunction{cap: 2}
			unsafe { candidates.flags.set(.noslices) }
			p.index[decl.name] = candidates
		}
		p.next_id++
		unsafe {
			p.index[decl.name] << IndexedStorageFunction{
				id:    p.next_id
				path:  path
				decl:  StorageDecl{ ...decl, name: '', module: module_name }
				slots: []StorageSummary{len: decl.slots * 2}
			}
		}
	}
}

// summarize_storage lowers the file's declared proof providers while the
// parser scope is still live. The batch keeps only ordered proof dependencies.
pub fn (mut p StorageProgram) summarize_storage(path string, ast &flat.FlatAst, decls []StorageDecl) {
	mut table := new_mem_flat_tree(ast)
	for declaration in decls {
		if declaration.slots == 0 { continue }
		candidates := p.index[declaration.name]
		for f in candidates {
			if f.path != path || f.decl.node != declaration.node { continue }
			mut body := table.node(declaration.node)
			for index in 0 .. declaration.slots {
				for effect in [StorageEffect.non_retaining, .read_only] {
					slot := index * 2 + int(effect)
					mut summary := unsafe { &StorageSummary(f.slots.data) + slot }
					p.summarize_slot(table, body, f.path, index, effect, mut summary)
				}
			}
			break
		}
	}
}

// merge_prepared borrows immutable declarations and their not-yet-replayed slots.
// The source arenas must remain live, and only the merged program may replay them.
pub fn (mut p StorageProgram) merge_prepared(other &StorageProgram) {
	if !isnil(other.summaries) {
		p.summaries = other.summaries
	}
	for name, functions in other.index {
		mut candidates := p.index[name]
		unsafe { candidates.flags.set(.noslices) }
		for f in functions {
			p.next_id++
			candidates << IndexedStorageFunction{
				...f
				id: p.next_id
			}
		}
		p.index[name] = candidates
	}
}

// order_prepared restores source order after sibling preparation was split across workers.
pub fn (mut p StorageProgram) order_prepared() {
	for _, mut candidates in p.index {
		candidates.sort(a.path < b.path)
	}
}

// check_file_memory shares a read-only semantic tree across all memory rule families.
pub fn check_file_memory(file string, src string, ast &flat.FlatAst, pol config.Policy, mut storage StorageProgram, layouts &StructLayouts) []config.Finding {
	mut tree := mem_flat_tree(ast)
	defer { tree.release() }
	mut scoped := check_scoped_alloc_tree(file, src, tree, pol, mut storage)
	mem := check_memory_tree_with_layouts(file, src, tree, pol, layouts)
	alloc := check_alloc_tree(file, src, tree, pol)
	unsafe { scoped.flags.set(.noslices) }
	append_owned_findings(mut scoped, mem)
	append_owned_findings(mut scoped, alloc)
	return scoped
}

fn append_owned_findings(mut dst []config.Finding, src []config.Finding) {
	dst << src
	unsafe { src.free() }
}

// add_file registers the free-function declarations from one parsed file.
pub fn (mut p StorageProgram) add_file(path string, file &flat.FlatAst) {
	mut tree := mem_flat_tree(file)
	unsafe { p.trees.flags.set(.noslices) }
	p.trees << tree
	p.add_tree(path, tree)
}

fn (mut p StorageProgram) add_tree(path string, tree &MemFlatTree) {
	for stmt in tree.root.stmts {
		p.add_mem_flat_decl(path, tree, stmt)
	}
}

fn (mut p StorageProgram) add_mem_flat_decl(path string, tree &MemFlatTree, stmt &MemFlatNode) {
	if stmt.kind == .block {
		for inner in stmt.stmts { p.add_mem_flat_decl(path, tree, inner) }
	} else if stmt.kind == .fn_decl && stmt.language == .v && !stmt.is_method
		&& !stmt.is_static_type_method && !stmt.no_body {
		if stmt.short_name !in p.functions {
			mut candidates := []StorageFunction{cap: 2}
			unsafe { candidates.flags.set(.noslices) }
			p.functions[stmt.short_name] = candidates
		}
		p.next_id++
		unsafe { p.functions[stmt.short_name] << StorageFunction{p.next_id, path, stmt, tree} }
	}
}

// release frees the semantic views, index and proof cache, not the parser ASTs.
pub fn (mut p StorageProgram) release() {
	unsafe {
		for _, candidates in p.functions {
			candidates.free()
		}
		p.functions.free()
		p.proven.free()
		for mut tree in p.trees { tree.release() }
		p.trees.free()
		p.trees = []&MemFlatTree{}
		p.functions = map[string][]StorageFunction{}
		p.proven = map[u64]bool{}
		p.next_id = 0
	}
}

fn scoped_directory(path string) string {
	return unsafe { path.substr_unsafe(0, path.last_index_u8(47) + 1) }
}

fn (p &StorageProgram) resolve(call &MemFlatNode, path string) ?StorageFunction {
	if call.language != .v || call.is_method || call.is_static_method
		|| call.has_local_callee {
		return none
	}
	if call.name !in p.functions {
		return none
	}
	candidates := unsafe { p.functions[call.name] }
	dir := scoped_directory(path)
	mut found := -1
	for i, f in candidates {
		if f.decl.mod == call.mod && scoped_directory(f.path) == dir {
			if found != -1 {
				return none
			}
			found = i
		}
	}
	if found == -1 {
		return none
	}
	return candidates[found]
}

fn scoped_scalar_storage(table &MemFlatTree, typ MemFlatType) bool {
	if typ.idx() == '' || typ.has_option_or_result() {
		return false
	}
	value := table.fully_unaliased_type(typ)
	return !value.is_any_kind_of_pointer() && (value.is_number()
		|| value == MemFlatType('bool') || value == MemFlatType('string')
		|| table.sym(value).kind == .enum_)
}

fn scoped_flat_array(table &MemFlatTree, typ MemFlatType) bool {
	if typ.idx() == '' || typ.has_option_or_result() {
		return false
	}
	info := table.sym(table.fully_unaliased_type(typ))
	if info.kind == .array {
		return scoped_scalar_storage(table, info.elem_type)
	}
	return false
}

enum StorageEffect {
	non_retaining
	read_only
}

struct StorageProof {
	key         u64
	path        string
	declaration int
	flat_array  bool
	effect      StorageEffect
}

fn (proof StorageProof) is_parameter(raw &MemFlatNode) bool {
	expr := unwrap_par_expr(raw)
	if expr.kind == .ident && expr.or_expr.kind == .absent {
		if v := expr.bound_var() {
			return v.pos.pos == proof.declaration
		}
	}
	return false
}

fn (proof StorageProof) is_rooted_in_parameter(raw &MemFlatNode) bool {
	if ident := scoped_place(raw) {
		if v := ident.bound_var() {
			return v.pos.pos == proof.declaration
		}
	}
	return false
}

// Non-retention allows direct reads, in-place writes, and forwarding to
// another proven slot. The stronger read-only proof disallows writes and
// requires a non-mut parameter. Unsupported uses fail either proof.
fn (mut p StorageProgram) proves_storage_effect(call &MemFlatNode, index int, path string, effect StorageEffect, current u64, fuel int) bool {
	if fuel <= 0 {
		return false
	}
	if !isnil(p.summaries) {
		return p.proves_indexed_storage(call, index, path, effect, current, fuel)
	}
	f := p.resolve(call, path) or { return false }
	if index >= f.decl.params.len || f.decl.is_variadic {
		return false
	}
	param := f.decl.params[index]
	if effect == .read_only && (param.is_mut || call.args[index].is_mut) {
		return false
	}
	key := (u64(f.id) << 33) | (u64(index) << 1) | u64(effect)
	// A recursive call may forward the same slot under the same proof.
	if key == current || p.proven[key] {
		return true
	}
	proof := StorageProof{key, f.path, param.pos.pos, scoped_flat_array(f.table, param.typ), effect}
	if !p.safe_stmts(f.decl.stmts, proof, fuel - 1) {
		return false
	}
	p.proven[key] = true
	return true
}

fn (mut p StorageProgram) proves_indexed_storage(call &MemFlatNode, index int, path string, effect StorageEffect, current u64, fuel int) bool {
	if call.language != .v || call.is_method || call.is_static_method || call.has_local_callee
		|| (effect == .read_only && call.args[index].is_mut) {
		return false
	}
	dependency := StorageDependency{call.name, call.mod, index}
	if p.capturing {
		p.dependencies << dependency
		return true
	}
	return p.proves_slot(dependency, path, effect, current, fuel)
}

fn (mut p StorageProgram) proves_slot(dependency StorageDependency, path string, effect StorageEffect, current u64, fuel int) bool {
	if fuel <= 0 { return false }
	candidates := p.index[dependency.name]
	dir := scoped_directory(path)
	mut found := -1
	for i, candidate in candidates {
		if candidate.decl.module == dependency.mod && scoped_directory(candidate.path) == dir {
			if found != -1 { return false }
			found = i
		}
	}
	if found == -1 { return false }
	f := candidates[found]
	index := dependency.index
	if index >= f.decl.slots { return false }
	slot := index * 2 + int(effect)
	mut summary := unsafe { &StorageSummary(f.slots.data) + slot }
	key := (u64(f.id) << 33) | u64(slot)
	if !summary.eligible { return false }
	if key == current || summary.proven { return true }
	// Replay the original short-circuit order, including dependencies visited
	// before a local failure: earlier successful proofs remain cached.
	for child in summary.dependencies {
		if !p.proves_slot(child, f.path, effect, key, fuel - 1) { return false }
	}
	if summary.locally_safe {
		summary.proven = true
	}
	return summary.locally_safe
}

fn (mut p StorageProgram) summarize_slot(table &MemFlatTree, decl &MemFlatNode, path string, index int, effect StorageEffect, mut summary StorageSummary) {
	if decl.is_variadic || index >= decl.params.len
		|| (effect == .read_only && decl.params[index].is_mut) {
		return
	}
	summary.eligible = true
	param := decl.params[index]
	proof := StorageProof{0, path, param.pos.pos, scoped_flat_array(table, param.typ), effect}
	p.capturing = true
	p.dependencies = []StorageDependency{}
	unsafe { p.dependencies.flags.set(.noslices) }
	summary.locally_safe = p.safe_stmts(decl.stmts, proof, 1)
	p.capturing = false
	if p.dependencies.len > 0 {
		p.summaries.push()
		mut dependencies := []StorageDependency{cap: p.dependencies.len}
		for d in p.dependencies {
			dependencies << copy_storage_dependency(d)
		}
		summary.dependencies = dependencies
		p.summaries.pop()
	}
	p.dependencies = []StorageDependency{}
}

fn copy_storage_dependency(d StorageDependency) StorageDependency {
	return StorageDependency{d.name.clone(), d.mod.clone(), d.index}
}

fn (mut p StorageProgram) safe_stmts(stmts []&MemFlatNode, proof StorageProof, fuel int) bool {
	for stmt in stmts {
		if !p.safe_stmt(stmt, proof, fuel) {
			return false
		}
	}
	return true
}

fn (mut p StorageProgram) safe_exprs(exprs []&MemFlatNode, proof StorageProof, fuel int) bool {
	for expr in exprs {
		if !p.safe_expr(expr, proof, fuel) {
			return false
		}
	}
	return true
}

fn (mut p StorageProgram) safe_stmt(stmt &MemFlatNode, proof StorageProof, fuel int) bool {
	match stmt.kind {
		.assign_stmt {
			if proof.effect == .read_only {
				for lhs in stmt.lefts {
					if proof.is_rooted_in_parameter(lhs) {
						return false
					}
				}
			}
			return p.safe_exprs(stmt.lefts, proof, fuel) && p.safe_exprs(stmt.rights, proof, fuel)
		}
		.return_stmt {
			return p.safe_exprs(stmt.exprs, proof, fuel)
		}
		.expr_stmt {
			return p.safe_expr(stmt.expr, proof, fuel)
		}
		.assert_stmt {
			return p.safe_expr(stmt.expr, proof, fuel) && p.safe_expr(stmt.extra, proof, fuel)
		}
		.block, .defer_stmt {
			return p.safe_stmts(stmt.stmts, proof, fuel)
		}
		.for_in_stmt {
			return ((!stmt.is_range && !stmt.val_is_mut && proof.flat_array
				&& proof.is_parameter(stmt.cond))
				|| p.safe_expr(stmt.cond, proof, fuel))
				&& (!stmt.is_range || p.safe_expr(stmt.high, proof, fuel))
				&& p.safe_stmts(stmt.stmts, proof, fuel)
		}
		.for_stmt {
			return (stmt.is_inf || p.safe_expr(stmt.cond, proof, fuel))
				&& p.safe_stmts(stmt.stmts, proof, fuel)
		}
		.for_c_stmt {
			return (!stmt.has_init || p.safe_stmt(stmt.init, proof, fuel))
				&& (!stmt.has_cond || p.safe_expr(stmt.cond, proof, fuel))
				&& (!stmt.has_inc || p.safe_stmt(stmt.inc, proof, fuel))
				&& p.safe_stmts(stmt.stmts, proof, fuel)
		}
		.branch_stmt, .empty_stmt, .semicolon_stmt {
			return true
		}
		else {
			return false
		}
	}
}

fn (mut p StorageProgram) safe_expr(expr &MemFlatNode, proof StorageProof, fuel int) bool {
	match expr.kind {
		.ident {
			if v := expr.bound_var() {
				if v.pos.pos == proof.declaration {
					return false
				}
			}
			return p.safe_stmts(expr.or_expr.stmts, proof, fuel)
		}
		.empty_expr, .at_expr, .bool_literal, .char_literal, .comment, .enum_val,
		.float_literal, .integer_literal, .nil, .none, .string_literal, .type_node {
			return true
		}
		.node_error {
			return false
		}
		.selector_expr {
			return ((proof.is_parameter(expr.expr) && proof.flat_array && (expr.field_name == 'len'
				|| expr.field_name == 'cap')) || p.safe_expr(expr.expr, proof, fuel))
				&& p.safe_stmts(expr.or_block.stmts, proof, fuel)
		}
		.index_expr {
			if !(proof.flat_array && expr.index.kind != .range_expr && expr.indices.len <= 1
				&& proof.is_parameter(expr.left)) && !p.safe_expr(expr.left, proof, fuel) {
				return false
			}
			return (if expr.indices.len > 0 {
				p.safe_exprs(expr.indices, proof, fuel)
			} else {
				p.safe_expr(expr.index, proof, fuel)
			}) && p.safe_stmts(expr.or_expr.stmts, proof, fuel)
		}
		.range_expr {
			return (!expr.has_low || p.safe_expr(expr.low, proof, fuel))
				&& (!expr.has_high || p.safe_expr(expr.high, proof, fuel))
		}
		.infix_expr {
			if proof.effect == .read_only && expr.op == .left_shift
				&& proof.is_rooted_in_parameter(expr.left) {
				return false
			}
			return ((expr.op == .left_shift && proof.flat_array && proof.is_parameter(expr.left))
				|| p.safe_expr(expr.left, proof, fuel)) && p.safe_expr(expr.right, proof, fuel)
		}
		.call_expr {
			if !p.safe_expr(expr.left, proof, fuel) {
				return false
			}
			for i, arg in expr.args {
				if proof.is_parameter(arg.expr) {
					if !p.proves_storage_effect(expr, i, proof.path, proof.effect, proof.key, fuel) {
						return false
					}
				} else if (arg.is_mut && proof.is_rooted_in_parameter(arg.expr))
					|| !p.safe_expr(arg.expr, proof, fuel) {
					return false
				}
			}
			return p.safe_stmts(expr.or_block.stmts, proof, fuel)
		}
		.if_expr {
			for branch in expr.branches {
				if !p.safe_expr(branch.cond, proof, fuel)
					|| !p.safe_stmts(branch.stmts, proof, fuel) {
					return false
				}
			}
			return true
		}
		.match_expr {
			if !p.safe_expr(expr.cond, proof, fuel) {
				return false
			}
			for branch in expr.branches {
				if !p.safe_exprs(branch.exprs, proof, fuel)
					|| !p.safe_stmts(branch.stmts, proof, fuel) {
					return false
				}
			}
			return true
		}
		.par_expr, .if_guard_expr, .as_cast, .dump_expr, .likely {
			return p.safe_expr(expr.expr, proof, fuel)
		}
		.unsafe_expr {
			return proof.effect != .read_only && p.safe_expr(expr.expr, proof, fuel)
		}
		.postfix_expr {
			return (proof.effect != .read_only || !proof.is_rooted_in_parameter(expr.expr))
				&& p.safe_expr(expr.expr, proof, fuel)
		}
		.prefix_expr {
			return !(expr.op == .amp && proof.is_rooted_in_parameter(expr.right))
				&& p.safe_expr(expr.right, proof, fuel)
				&& p.safe_stmts(expr.or_block.stmts, proof, fuel)
		}
		.cast_expr {
			return p.safe_expr(expr.expr, proof, fuel)
				&& (!expr.has_arg || p.safe_expr(expr.arg, proof, fuel))
		}
		.string_inter_literal {
			return p.safe_exprs(expr.exprs, proof, fuel)
				&& p.safe_exprs(expr.fwidth_exprs, proof, fuel)
				&& p.safe_exprs(expr.precision_exprs, proof, fuel)
		}
		.array_init {
			return p.safe_exprs(expr.exprs, proof, fuel)
				&& (!expr.has_cap || p.safe_expr(expr.cap_expr, proof, fuel))
				&& (!expr.has_len || p.safe_expr(expr.len_expr, proof, fuel))
				&& (!expr.has_init || p.safe_expr(expr.init_expr, proof, fuel))
				&& (!expr.has_update_expr || p.safe_expr(expr.update_expr, proof, fuel))
		}
		.map_init {
			return p.safe_exprs(expr.keys, proof, fuel) && p.safe_exprs(expr.vals, proof, fuel)
				&& (!expr.has_update_expr || p.safe_expr(expr.update_expr, proof, fuel))
		}
		.struct_init {
			for field in expr.init_fields {
				if !p.safe_expr(field.expr, proof, fuel) {
					return false
				}
			}
			return !expr.has_update_expr || p.safe_expr(expr.update_expr, proof, fuel)
		}
		// In particular, closures, launches and unsupported executable nodes
		// cannot establish a non-retention proof.
		else {
			return false
		}
	}
}

enum AllocScan {
	returns
	writes
	findings
	hot_path
}

struct AllocLoop {
	start       int
	end         int
	key_pos     int = -1
	value_pos   int = -1
	independent bool
}

struct StorageWrite {
	at          int
	typ         MemFlatType
	fresh_array int = -1
}

struct ScopedAllocChecker {
	file     string
	src      string
	table    &MemFlatTree
	fns      []&MemFlatNode
	consts   map[string]bool
	severity [5]config.Severity
mut:
	storage          &StorageProgram
	scan             AllocScan
	owned_returns    map[int]bool
	loop_types       map[int]MemFlatType
	writes           map[int][]int
	argument_writes  []StorageWrite
	exposed_storage  map[int]int
	loops            []AllocLoop
	buckets          []BucketUse
	bucket_appends   map[int]&MemFlatNode
	findings         []config.Finding
	saw_range_return bool
	saw_other_return bool
	hot              HotPathRules
}

// check_scoped_alloc_rules uses lexical bindings and declared types, without
// running the V checker or using information from other files.
pub fn check_scoped_alloc_rules(file string, src string, parsed &flat.FlatAst, pol config.Policy) []config.Finding {
	mut tree := mem_flat_tree(parsed)
	defer { tree.release() }
	mut storage := StorageProgram{}
	defer { storage.release() }
	if pol.effective_severity('mem-loop-invariant-alloc', file) != .off {
		storage.add_tree(file, tree)
	}
	return check_scoped_alloc_tree(file, src, tree, pol, mut storage)
}

// check_scoped_alloc_rules_with_storage reuses the parsed program's sibling proofs.
pub fn check_scoped_alloc_rules_with_storage(file string, src string, parsed &flat.FlatAst, pol config.Policy, mut storage StorageProgram) []config.Finding {
	mut tree := mem_flat_tree(parsed)
	defer { tree.release() }
	return check_scoped_alloc_tree(file, src, tree, pol, mut storage)
}

fn check_scoped_alloc_tree(file string, src string, table &MemFlatTree, pol config.Policy, mut storage StorageProgram) []config.Finding {
	sev := [
		pol.effective_severity('mem-linear-slice-perf', file),
		pol.effective_severity('mem-range-result-leak', file),
		pol.effective_severity('mem-range-probe-alloc', file),
		pol.effective_severity('mem-loop-invariant-alloc', file),
		pol.effective_severity('mem-sort-join-alloc', file),
	]!
	if sev[0] == .off && sev[1] == .off && sev[2] == .off && sev[3] == .off && sev[4] == .off {
		return []config.Finding{}
	}
	mut fns := []&MemFlatNode{cap: table.root.stmts.len}
	mut consts := map[string]bool{}
	defer {
		unsafe {
			fns.free()
			consts.free()
		}
	}
	for stmt in table.root.stmts {
		if stmt.kind == .fn_decl && stmt.language == .v {
			fns << stmt
		} else if sev[3] != .off && stmt.kind == .const_decl {
			for field in stmt.fields {
				consts[field.name] = true
				consts[scoped_short_name(field.name)] = true
			}
		}
	}
	mut c := ScopedAllocChecker{
		file:     file
		src:      src
		table:    table
		fns:      fns
		consts:   consts
		severity: sev
		storage:  storage
		findings: []config.Finding{cap: 8}
	}
	// These buffers are never sliced while collecting. V only frees the old
	// buffer during growth under -gc none when that fact is explicit.
	unsafe {
		c.loops.flags.set(.noslices)
		c.argument_writes.flags.set(.noslices)
		c.buckets.flags.set(.noslices)
		c.findings.flags.set(.noslices)
	}
	defer {
		unsafe {
			c.owned_returns.free()
			c.loop_types.free()
			for _, positions in c.writes {
				positions.free()
			}
			c.writes.free()
			c.argument_writes.free()
			c.exposed_storage.free()
			c.loops.free()
			c.buckets.free()
			c.bucket_appends.free()
		}
	}
	if sev[1] != .off {
		c.scan = .returns
		for decl in fns {
			if decl.return_type.clear_flag(.result) == MemFlatType('string') {
				c.saw_range_return = false
				c.saw_other_return = false
				c.visit_stmts(decl.stmts, 0, false)
				if c.saw_range_return && !c.saw_other_return {
					c.owned_returns[decl.name_pos.pos] = true
				}
			}
		}
	}
	if sev[0] != .off || sev[3] != .off {
		c.scan = .writes
		c.visit_stmts(table.root.stmts, 0, false)
	}
	c.scan = .findings
	c.visit_stmts(table.root.stmts, 0, false)
	unsafe { c.findings.flags.clear(.noslices) }
	return c.findings
}

fn (mut c ScopedAllocChecker) report(rule int, pos MemFlatPos, message string) {
	ids := ['mem-linear-slice-perf', 'mem-range-result-leak', 'mem-range-probe-alloc',
		'mem-loop-invariant-alloc', 'mem-sort-join-alloc']!
	c.report_finding(ids[rule], c.severity[rule], pos, message)
}

fn (mut c ScopedAllocChecker) report_finding(id string, severity config.Severity, pos MemFlatPos, message string) {
	line := pos.line_nr + 1
	line_text := mem_flat_line_at(c.src, line)
	c.findings << config.Finding{
		file:        c.file
		line:        line
		col:         pos.col + 1
		rule_id:     id
		severity:    severity
		message:     message
		fingerprint: config.make_fingerprint(c.file, id, line_text)
	}
}

fn (c &ScopedAllocChecker) local_fn(call &MemFlatNode, fuel int) ?&MemFlatNode {
	if call.language != .v || fuel <= 0 {
		return none
	}
	mut receiver_idx := ''
	if call.is_method {
		receiver_idx = c.expr_type(call.left, fuel - 1).idx()
		if receiver_idx == '' {
			return none
		}
	} else if !call.is_static_method && call.has_local_callee {
		return none
	}
	mut found := -1
	for i, decl in c.fns {
		// Static names include the receiver (Type__static__method) in the parse-only AST.
		if decl.is_method == call.is_method && decl.is_static_type_method == call.is_static_method
			&& (!call.is_method || decl.receiver.typ.idx() == receiver_idx)
			&& (decl.short_name == call.name || decl.name == call.name) {
			if found != -1 {
				return none
			}
			found = i
		}
	}
	if found == -1 {
		return none
	}
	return c.fns[found]
}

fn (c &ScopedAllocChecker) expr_type(raw &MemFlatNode, fuel int) MemFlatType {
	if fuel <= 0 {
		return MemFlatType('')
	}
	expr := unwrap_par_expr(raw)
	match expr.kind {
		.ident {
			if v := expr.bound_var() {
				if v.pos.pos < expr.pos.pos {
					loop_type := c.loop_types[v.pos.pos]
					if loop_type.idx() != '' {
						return loop_type
					}
					if v.typ.idx() != '' {
						return v.typ
					}
					return c.expr_type(v.expr, fuel - 1)
				}
			}
		}
		.selector_expr {
			receiver := c.expr_type(expr.expr, fuel - 1)
			if receiver.idx() != '' {
				info := c.table.sym(receiver)
				if info.kind == .struct_ {
					for field in info.fields {
						if field.name == expr.field_name {
							return field.typ
						}
					}
				}
			}
		}
		.index_expr {
			base := c.expr_type(expr.left, fuel - 1)
			if expr.index.kind == .range_expr {
				return base
			}
			if base.idx() != '' {
				info := c.table.sym(base)
				match info.kind {
					.array, .array_fixed { return info.elem_type }
					.map { return info.value_type }
					else {}
				}
			}
			if c.is_string_array_literal(expr.left, fuel - 1) {
				return MemFlatType('string')
			}
		}
		.infix_expr {
			if expr.op == .plus && scoped_is_string(c.expr_type(expr.left, fuel - 1))
				&& scoped_is_string(c.expr_type(expr.right, fuel - 1)) {
				return MemFlatType('string')
			}
		}
		.if_expr {
			if expr.has_else {
				mut typ := MemFlatType('')
				for i, branch in expr.branches {
					next := c.branch_type(branch.stmts, fuel - 1)
					if next.idx() == '' || (i > 0 && next != typ) {
						return MemFlatType('')
					}
					typ = next
				}
				return typ
			}
		}
		.match_expr {
			mut typ := MemFlatType('')
			for i, branch in expr.branches {
				next := c.branch_type(branch.stmts, fuel - 1)
				if next.idx() == '' || (i > 0 && next != typ) {
					return MemFlatType('')
				}
				typ = next
			}
			return typ
		}
		.call_expr {
			if decl := c.local_fn(expr, fuel - 1) {
				if expr.or_block.kind != .absent {
					return decl.return_type.clear_flag(.option).clear_flag(.result)
				}
				return decl.return_type
			}
			if expr.is_method && scoped_string_result_method(expr.name)
				&& scoped_is_string(c.expr_type(expr.left, fuel - 1)) {
				return MemFlatType('string')
			}
		}
		.if_guard_expr {
			// The parser records the guard as the initializer of its local
			// binding, in the success scope only.
			if expr.vars.len == 1 {
				return c.expr_type(expr.expr, fuel - 1).clear_flag(.option).clear_flag(.result)
			}
		}
		.unsafe_expr, .dump_expr {
			return c.expr_type(expr.expr, fuel - 1)
		}
		.prefix_expr {
			if expr.op == .amp {
				typ := c.expr_type(expr.right, fuel - 1)
				if typ.idx() != '' && typ != MemFlatType('void') {
					return MemFlatType('voidptr')
				}
			}
		}
		.string_literal, .string_inter_literal {
			return MemFlatType('string')
		}
		.struct_init, .cast_expr, .array_init, .map_init {
			return expr.typ
		}
		else {}
	}

	return MemFlatType('')
}

fn (c &ScopedAllocChecker) branch_type(stmts []&MemFlatNode, fuel int) MemFlatType {
	if stmts.len > 0 {
		last := stmts.last()
		if last.kind == .expr_stmt {
			return c.expr_type(last.expr, fuel)
		}
	}
	return MemFlatType('')
}

// An untyped array literal may have no type symbol at all before the checker.
// Prove []string from its elements without modifying the parser's table.
fn (c &ScopedAllocChecker) is_string_array(raw &MemFlatNode, fuel int) bool {
	if fuel <= 0 {
		return false
	}
	typ := c.expr_type(raw, fuel)
	if typ.has_option_or_result() {
		return false
	}
	if typ.idx() != '' && typ != MemFlatType('void') && typ != MemFlatType('[]') {
		info := c.table.sym(typ)
		if info.kind == .array {
			return info.elem_type == MemFlatType('string')
		}
		return false
	}
	return c.is_string_array_literal(raw, fuel)
}

// Follow only lexical aliases here. Re-running expr_type on each unresolved
// prefix would repeatedly type-check nested indexes that cannot be resolved.
fn (c &ScopedAllocChecker) is_string_array_literal(raw &MemFlatNode, fuel int) bool {
	if fuel <= 0 {
		return false
	}
	expr := unwrap_par_expr(raw)
	match expr.kind {
		.ident {
			if v := expr.bound_var() {
				if v.pos.pos < expr.pos.pos {
					return c.is_string_array_literal(v.expr, fuel - 1)
				}
			}
		}
		.array_init {
			if expr.is_fixed || expr.has_update_expr || expr.exprs.len == 0 {
				return false
			}
			for item in expr.exprs {
				if c.expr_type(item, fuel - 1) != MemFlatType('string') {
					return false
				}
			}
			return true
		}
		else {}
	}

	return false
}

fn scoped_string_result_method(name string) bool {
	return match name {
		'clone', 'substr', 'substr_unsafe', 'replace', 'replace_each', 'trim_space', 'trim_left',
		'trim_right', 'to_lower', 'to_upper' {
			true
		}
		else {
			false
		}
	}
}

fn scoped_is_string(typ MemFlatType) bool {
	return typ.idx() == 'string' && !typ.has_option_or_result()
}

fn (c &ScopedAllocChecker) is_range(raw &MemFlatNode) bool {
	expr := unwrap_par_expr(raw)
	if expr.kind == .index_expr && expr.index.kind == .range_expr {
		base := unwrap_par_expr(expr.left)
		return (base.kind == .ident || base.kind == .selector_expr)
			&& scoped_is_string(c.expr_type(base, 24))
	}
	return false
}

fn (mut c ScopedAllocChecker) classify_return(raw &MemFlatNode) {
	expr := unwrap_par_expr(raw)
	if c.is_range(expr) {
		c.saw_range_return = true
		if expr.kind == .index_expr && expr.or_expr.kind == .block {
			c.classify_tail(expr.or_expr.stmts)
		}
		return
	}
	match expr.kind {
		.if_expr {
			if !expr.has_else {
				c.saw_other_return = true
			}
			for br in expr.branches {
				c.classify_tail(br.stmts)
			}
		}
		.match_expr {
			for br in expr.branches {
				c.classify_tail(br.stmts)
			}
		}
		.unsafe_expr {
			c.classify_return(expr.expr)
		}
		.call_expr {
			if expr.or_block.kind == .block || !c.is_error_call(expr) {
				c.saw_other_return = true
			}
		}
		.ident, .struct_init {
			if !c.is_error_value(c.expr_type(expr, 24), 24) {
				c.saw_other_return = true
			}
		}
		else {
			c.saw_other_return = true
		}
	}
}

fn (c &ScopedAllocChecker) is_error_call(call &MemFlatNode) bool {
	if decl := c.local_fn(call, 24) {
		typ := if call.or_block.kind == .absent {
			decl.return_type
		} else {
			decl.return_type.clear_flag(.option).clear_flag(.result)
		}
		return c.is_error_value(typ, 24)
	}
	if call.language != .v || call.is_method || call.is_static_method
		|| call.has_local_callee {
		return false
	}
	return match call.name {
		'error', 'error_with_code', 'error_from_errno' { true }
		else { false }
	}
}

fn (c &ScopedAllocChecker) is_error_value(typ MemFlatType, fuel int) bool {
	if typ == MemFlatType('IError') {
		return true
	}
	if fuel <= 0 || typ.idx() == '' || typ.has_option_or_result() {
		return false
	}
	sym := c.table.sym(typ)
	info := sym
	if info.kind == .struct_ {
		for embedded in info.embeds {
			base := c.table.sym(embedded.typ)
			// In the parse-only table, an unqualified embed of builtin Error
			// is a module-local placeholder. A local struct named Error is
			// registered as a struct instead and is not sufficient evidence.
			if base.kind == .placeholder && base.mod == sym.mod
				&& scoped_short_name(base.name) == 'Error' {
				return true
			}
			if c.is_error_value(embedded.typ, fuel - 1) {
				return true
			}
		}
	}
	return false
}

fn (mut c ScopedAllocChecker) classify_tail(stmts []&MemFlatNode) {
	if stmts.len == 0 {
		c.saw_other_return = true
		return
	}
	tail := stmts.last()
	match tail.kind {
		.expr_stmt { c.classify_return(tail.expr) }
		.return_stmt {} // The walker checks the explicit return separately.
		.block { c.classify_tail(tail.stmts) }
		else { c.saw_other_return = true }
	}
}

fn scoped_short_name(name string) string {
	// Borrowed view: callers consume it immediately or use a map that copies keys.
	return unsafe { name.substr_unsafe(name.last_index_u8(`.`) + 1, name.len) }
}

fn scoped_string_transform(name string) bool {
	return match name {
		'split', 'split_into_lines', 'split_any', 'replace', 'replace_each' { true }
		else { false }
	}
}

fn (c &ScopedAllocChecker) is_repeatable_transform(call &MemFlatNode, fuel int) bool {
	if call.language != .v || call.is_static_method {
		return false
	}
	if call.is_method {
		if !scoped_string_transform(call.name) || !scoped_is_string(c.expr_type(call.left, fuel)) {
			return false
		}
		// A user declaration is not the builtin, even if its name and receiver match.
		if _ := c.local_fn(call, fuel) {
			return false
		}
		return true
	}
	// The parser expands import aliases in call.name. A short-name match
	// alone cannot prove that a local or foreign homonym is repeatable.
	return match call.name {
		'drift.model.norm_rel_path', 'drift.ownership.split_segments' { true }
		else { false }
	}
}

fn scoped_string_probe(name string) bool {
	return match name {
		'index', 'index_u8', 'contains' { true }
		else { false }
	}
}

fn (c &ScopedAllocChecker) known_readonly_method(call &MemFlatNode) bool {
	if call.name == 'wait' && call.args.len == 0 {
		receiver := unwrap_par_expr(call.left)
		if receiver.kind == .ident {
			if v := receiver.bound_var() {
				// Waiting does not write through the handle; the spawned call's
				// effects are already accounted for at its launch site.
				if !v.is_mut && v.pos.pos < receiver.pos.pos
					&& unwrap_par_expr(v.expr).kind == .spawn_expr {
					return true
				}
			}
		}
	}
	if scoped_is_string(c.expr_type(call.left, 24)) {
		return scoped_string_transform(call.name) || scoped_string_result_method(call.name) || scoped_string_probe(call.name) || match call.name {
			'index_after', 'starts_with', 'ends_with' { true }
			else { false }
		}
	}
	if call.name == 'join' {
		return c.is_string_array(call.left, 24)
	}
	if call.name == 'first' || call.name == 'last' {
		typ := c.expr_type(call.left, 24)
		return typ.idx() != '' && c.table.sym(typ).kind == .array
	}
	return false
}

fn scoped_place(raw &MemFlatNode) ?&MemFlatNode {
	expr := unwrap_par_expr(raw)
	match expr.kind {
		.ident { return expr }
		.selector_expr { return scoped_place(expr.expr) }
		.index_expr { return scoped_place(expr.left) }
		.prefix_expr { return scoped_place(expr.right) }
		else { return none }
	}
}

fn (mut c ScopedAllocChecker) note_write(raw &MemFlatNode, indirect bool) {
	expr := unwrap_par_expr(raw)
	projected := expr.kind == .index_expr || expr.kind == .selector_expr
	if c.severity[3] != .off && (projected || indirect) {
		typ := c.projected_write_type(raw)
		if projected || !c.has_scalar_value_storage(typ) {
			// A call through an aggregate can write its reachable buffers,
			// even when the receiver or mutable argument is a local binding.
			c.argument_writes << StorageWrite{
				at:          expr.pos.pos
				typ:         typ
				fresh_array: if indirect { -1 } else { c.fresh_array_write(raw) }
			}
		}
	}
	if ident := scoped_place(raw) {
		if v := ident.bound_var() {
			declaration := v.pos.pos
			if declaration !in c.writes {
				mut positions := []int{cap: 2}
				unsafe { positions.flags.set(.noslices) }
				c.writes[declaration] = positions
			}
			c.writes[declaration] << ident.pos.pos
			if !projected && !indirect {
				c.note_possible_argument_write(v, ident.pos.pos, 24)
			}
		}
	}
}

// A direct element write may target a fresh flat array instead of an input.
// Defer the no-escape/rebind check until all writes in the loop are known.
fn (c &ScopedAllocChecker) fresh_array_write(raw &MemFlatNode) int {
	expr := unwrap_par_expr(raw)
	if expr.kind == .index_expr {
		base := unwrap_par_expr(expr.left)
		if base.kind == .ident {
			if v := base.bound_var() {
				if v.is_arg || v.is_auto_deref || v.pos.pos >= base.pos.pos {
					return -1
				}
				init := unwrap_par_expr(v.expr)
				if init.kind == .array_init && !init.has_update_expr
					&& (scoped_flat_array(c.table, init.typ)
						|| c.is_string_array_literal(v.expr, 24)) {
					return v.pos.pos
				}
			}
		}
	}
	return -1
}

// Keep the backing array type for an element write. Field writes and map
// slots use their resolved value type; an unresolved projection stays unknown.
fn (c &ScopedAllocChecker) projected_write_type(raw &MemFlatNode) MemFlatType {
	expr := unwrap_par_expr(raw)
	if expr.kind == .index_expr {
		base := c.expr_type(expr.left, 24)
		if base.idx() != '' {
			typ := c.table.fully_unaliased_type(base)
			info := c.table.sym(typ)
			if info.kind == .array || info.kind == .array_fixed {
				return base
			}
		}
	}
	return c.expr_type(raw, 24)
}

// Only follow lexical storage aliases, not arbitrary calls or assignments.
fn (mut c ScopedAllocChecker) note_possible_argument_write(v &MemFlatNode, at int, fuel int) {
	if c.severity[3] == .off || fuel <= 0 || c.has_scalar_value_storage(v.typ) {
		return
	}
	if v.is_arg {
		c.argument_writes << StorageWrite{
			at:  at
			typ: v.typ
		}
		return
	}
	if c.has_scalar_value_storage(c.expr_type(v.expr, fuel - 1)) {
		return
	}
	if source := scoped_place(v.expr) {
		if origin := source.bound_var() {
			if origin.pos.pos < v.pos.pos {
				c.note_possible_argument_write(origin, at, fuel - 1)
			}
		}
	}
}

// Compare only known flat scalar storage. Aggregates, unresolved types and
// pointer-valued elements do not establish disjoint backing storage.
fn (c &ScopedAllocChecker) flat_storage_element(typ MemFlatType) MemFlatType {
	if typ.idx() == '' || typ.has_option_or_result() {
		return MemFlatType('')
	}
	value := c.table.fully_unaliased_type(typ)
	info := c.table.sym(value)
	elem := match info.kind {
		.array, .array_fixed { info.elem_type }
		else { value }
	}

	if c.has_scalar_value_storage(elem) {
		return c.table.fully_unaliased_type(elem)
	}
	return MemFlatType('')
}

fn (c &ScopedAllocChecker) argument_storage_may_change(typ MemFlatType, start int, end int) bool {
	read_element := c.flat_storage_element(typ)
	for write in c.argument_writes {
		if write.at < start || write.at > end {
			continue
		}
		if write.fresh_array >= 0 && !c.storage_exposed_by(write.fresh_array, end) {
			continue
		}
		written_element := c.flat_storage_element(write.typ)
		if read_element.idx() == '' || written_element.idx() == '' || read_element == written_element {
			return true
		}
	}
	return false
}

// Retain the earliest escape; an escape after the whole loop cannot affect
// it, but one anywhere within the loop may affect a later iteration.
fn (mut c ScopedAllocChecker) mark_exposed_storage(declaration int, at int) {
	if declaration !in c.exposed_storage || at < c.exposed_storage[declaration] {
		c.exposed_storage[declaration] = at
	}
}

fn (c &ScopedAllocChecker) storage_exposed_by(declaration int, end int) bool {
	return declaration in c.exposed_storage && c.exposed_storage[declaration] <= end
}

// A syntactic reassignment invalidates the initializer's storage provenance.
fn (mut c ScopedAllocChecker) note_storage_rebind(raw &MemFlatNode) {
	if c.severity[3] == .off {
		return
	}
	expr := unwrap_par_expr(raw)
	if expr.kind == .ident {
		if v := expr.bound_var() {
			if !c.has_scalar_value_storage(c.expr_type(raw, 24)) {
				c.mark_exposed_storage(v.pos.pos, expr.pos.pos)
			}
		}
	}
}

// A local whose address escapes may change through a different declaration.
fn (mut c ScopedAllocChecker) note_address_taken(raw &MemFlatNode) {
	if ident := scoped_place(raw) {
		if v := ident.bound_var() {
			c.mark_exposed_storage(v.pos.pos, ident.pos.pos)
			c.note_possible_argument_write(v, ident.pos.pos, 24)
			c.note_storage_source(v.expr, ident.pos.pos, 24)
		}
	}
}

// Aggregates and calls can retain backing storage even when a binding is
// immutable. Record the original source at the escape site, not its initializer.
fn (mut c ScopedAllocChecker) note_storage_source(raw &MemFlatNode, at int, fuel int) {
	if c.severity[3] == .off || fuel <= 0 {
		return
	}
	if ident := scoped_place(raw) {
		if v := ident.bound_var() {
			if v.pos.pos < ident.pos.pos && !c.has_scalar_value_storage(c.expr_type(raw, fuel)) {
				c.mark_exposed_storage(v.pos.pos, at)
				if v.is_arg {
					// An unproven escape includes a possible indirect write.
					c.argument_writes << StorageWrite{
						at:  at
						typ: c.expr_type(raw, fuel)
					}
				}
				c.note_storage_source(v.expr, at, fuel - 1)
			}
		}
		return
	}
	expr := unwrap_par_expr(raw)
	match expr.kind {
		.if_expr {
			for branch in expr.branches {
				c.note_storage_tail(branch.stmts, at, fuel - 1)
			}
		}
		.match_expr {
			for branch in expr.branches {
				c.note_storage_tail(branch.stmts, at, fuel - 1)
			}
		}
		.if_guard_expr, .unsafe_expr, .dump_expr {
			c.note_storage_source(expr.expr, at, fuel - 1)
		}
		else {}
	}
}

fn (mut c ScopedAllocChecker) note_storage_tail(stmts []&MemFlatNode, at int, fuel int) {
	if stmts.len > 0 {
		tail := stmts.last()
		if tail.kind == .expr_stmt {
			c.note_storage_source(tail.expr, at, fuel)
		}
	}
}

fn (c &ScopedAllocChecker) is_reference_type(typ MemFlatType) bool {
	return typ.idx() != '' && c.table.fully_unaliased_type(typ).is_any_kind_of_pointer()
}

fn (c &ScopedAllocChecker) has_scalar_value_storage(typ MemFlatType) bool {
	return scoped_scalar_storage(c.table, typ)
}

// An expression is repeatable if it depends only on stable lexical inputs.
// Follow aliases back to their sources when declared inside the loop nest,
// or when an earlier binding may still share storage with its source.
fn (c &ScopedAllocChecker) stable(raw &MemFlatNode, root int, allow_inner bool, fuel int) bool {
	if fuel <= 0 {
		return false
	}
	expr := unwrap_par_expr(raw)
	match expr.kind {
		.ident {
			v := expr.bound_var() or { return expr.name in c.consts }
			pos := v.pos.pos
			outer := c.loops[root]
			typ := c.expr_type(raw, fuel)
			if pos >= expr.pos.pos || c.storage_exposed_by(pos, outer.end) || v.is_auto_deref
				|| c.is_reference_type(typ) {
				return false
			}
			for i := root; i < c.loops.len; i++ {
				frame := c.loops[i]
				if pos == frame.key_pos || pos == frame.value_pos {
					// An invariant iteration domain does not prove that the
					// contents of a row or other aggregate are invariant.
					return allow_inner && i == c.loops.len - 1 && frame.independent
						&& c.has_scalar_value_storage(typ)
				}
			}
			if pos < outer.start {
				for write in c.writes[pos] {
					if write >= outer.start && write <= outer.end {
						return false
					}
				}
				if c.has_scalar_value_storage(typ) {
					return true
				}
				if v.is_arg {
					// Distinct parameter names do not prove disjoint backing
					// storage. Ignore only writes to provably different flat types.
					return !c.argument_storage_may_change(typ, outer.start, outer.end)
				}
				origin := unwrap_par_expr(v.expr)
				match origin.kind {
					.ident, .selector_expr, .index_expr {
						return c.stable(v.expr, root, allow_inner, fuel - 1)
					}
					.array_init {
						return !origin.has_update_expr && (scoped_flat_array(c.table, origin.typ)
							|| c.is_string_array_literal(v.expr, fuel - 1))
					}
					.map_init {
						return !origin.has_update_expr
					}
					.struct_init {
						return !origin.has_update_expr
					}
					.call_expr {
						return c.call_produces_independent_storage(origin, fuel - 1)
					}
					else {
						return false
					}
				}
			}
			return !v.is_mut && c.stable(v.expr, root, allow_inner, fuel - 1)
		}
		.string_literal, .integer_literal, .float_literal, .char_literal, .bool_literal,
		.enum_val {
			return true
		}
		.selector_expr {
			receiver := c.expr_type(expr.expr, fuel - 1)
			known_value_receiver := receiver.idx() != '' && receiver != MemFlatType('void')
				&& !c.is_reference_type(receiver)
			if known_value_receiver
				&& c.table.sym(c.table.fully_unaliased_type(receiver)).kind == .struct_
				&& !c.has_scalar_value_storage(c.expr_type(raw, fuel)) {
				// Value copies of an aggregate can share buffers in their fields.
				// A write to a sibling copy need not appear against this binding.
				return false
			}
			known_literal_length := !known_value_receiver && expr.field_name == 'len'
				&& c.is_string_array_literal(expr.expr, fuel - 1)
			return expr.or_block.kind == .absent && (known_value_receiver || known_literal_length)
				&& c.stable(expr.expr, root, allow_inner, fuel - 1)
		}
		.index_expr {
			// A stable containing array or map says nothing about the backing
			// storage of a nested slice. Only a scalar projection is proven.
			return c.has_scalar_value_storage(c.expr_type(raw, fuel))
				&& expr.or_expr.kind == .absent && c.stable(expr.left, root, allow_inner, fuel - 1)
				&& c.stable(expr.index, root, allow_inner, fuel - 1)
		}
		.range_expr {
			return (!expr.has_low || c.stable(expr.low, root, allow_inner, fuel - 1))
				&& (!expr.has_high || c.stable(expr.high, root, allow_inner, fuel - 1))
		}
		.infix_expr {
			return expr.op != .left_shift && c.stable(expr.left, root, allow_inner, fuel - 1)
				&& c.stable(expr.right, root, allow_inner, fuel - 1)
		}
		.prefix_expr {
			return expr.op != .amp && expr.op != .mul
				&& c.stable(expr.right, root, allow_inner, fuel - 1)
		}
		.cast_expr {
			return !expr.has_arg && c.stable(expr.expr, root, allow_inner, fuel - 1)
		}
		.call_expr {
			return c.stable_call(expr, root, allow_inner, fuel)
		}
		.array_init {
			if expr.has_init || expr.has_update_expr || expr.has_cap || expr.has_len {
				return false
			}
			for item in expr.exprs {
				if !c.stable(item, root, allow_inner, fuel - 1) {
					return false
				}
			}
			return true
		}
		else {
			return false
		}
	}
}

// Take the concrete node so the scanner doesn't heap-box a CallExpr.
fn (c &ScopedAllocChecker) call_produces_independent_storage(call &MemFlatNode, fuel int) bool {
	if call.or_block.kind == .block {
		return false
	}
	if c.is_repeatable_transform(call, fuel) {
		return true
	}
	if call.is_method && call.name == 'clone' && call.args.len == 0
		&& scoped_flat_array(c.table, c.expr_type(call.left, fuel)) {
		if _ := c.local_fn(call, fuel) {
			return false
		}
		return true
	}
	return false
}

fn (c &ScopedAllocChecker) stable_call(call &MemFlatNode, root int, allow_inner bool, fuel int) bool {
	if fuel <= 0 || call.or_block.kind == .block
		|| !c.is_repeatable_transform(call, fuel - 1)
		|| (call.is_method && !c.stable(call.left, root, allow_inner, fuel - 1)) {
		return false
	}
	for arg in call.args {
		if arg.is_mut || !c.stable(arg.expr, root, allow_inner, fuel - 1) {
			return false
		}
	}
	return true
}

fn (mut c ScopedAllocChecker) visit_stmts(stmts []&MemFlatNode, root int, compare bool) {
	cold := c.hot.cold
	if c.scan == .hot_path && c.loops.len == root + 1 && block_ends_with_cold_exit(stmts) {
		c.hot.cold = true
	}
	for stmt in stmts {
		c.visit_stmt(stmt, root, compare)
	}
	c.hot.cold = cold
}

fn (mut c ScopedAllocChecker) visit_stmt(stmt &MemFlatNode, root int, compare bool) {
	match stmt.kind {
		.fn_decl {
			if c.scan != .returns {
				c.visit_stmts(stmt.stmts, c.loops.len, false)
			}
		}
		.assign_stmt {
			if c.scan == .findings && c.severity[1] != .off && stmt.lefts.len == 1
				&& stmt.rights.len == 1 && stmt.lefts[0].is_blank_ident() {
				rhs := unwrap_par_expr(stmt.rights[0])
				if rhs.kind == .call_expr {
					if decl := c.local_fn(rhs, 24) {
						if decl.name_pos.pos in c.owned_returns {
							c.report(1, rhs.pos,
								'discarded call result owns a string range; separate a zero-allocation skip_*() from read_*(), preserving cursor advancement and errors')
						}
					}
				}
			}
			for i, lhs in stmt.lefts {
				if c.scan == .hot_path && stmt.op != .decl_assign {
					c.hot_write(lhs, true)
				}
				if c.scan == .writes && stmt.op != .decl_assign {
					c.note_write(lhs, false)
					c.note_storage_rebind(lhs)
					if stmt.op == .assign && stmt.lefts.len == stmt.rights.len {
						place := unwrap_par_expr(lhs)
						if place.kind == .selector_expr || place.kind == .index_expr {
							c.note_storage_source(stmt.rights[i], stmt.pos.pos, 24)
						}
					}
				}
				c.visit_expr(lhs, root, compare)
			}
			for i, rhs in stmt.rights {
				if c.scan == .hot_path && stmt.lefts.len == stmt.rights.len {
					c.hot_assignment(stmt, stmt.lefts[i], rhs, root)
				}
				c.visit_expr(rhs, root, compare)
			}
		}
		.for_in_stmt {
			c.visit_expr(stmt.cond, root, compare)
			if stmt.is_range {
				c.visit_expr(stmt.high, root, compare)
			}
			c.visit_for_in(stmt, root, compare)
		}
		.for_c_stmt {
			if stmt.has_init {
				c.visit_stmt(stmt.init, root, compare)
			}
			if c.scan != .hot_path {
				c.visit_expr(stmt.cond, root, compare)
			}
			if stmt.has_inc && c.scan != .hot_path {
				c.visit_stmt(stmt.inc, root, compare)
			}
			idx := c.independent_c_index(stmt, root)
			if idx >= 0 {
				c.loop_types[idx] = MemFlatType('int')
			}
			frame := AllocLoop{
				start:       stmt.pos.pos
				end:         stmt.end_pos
				value_pos:   idx
				independent: idx >= 0
			}
			if c.scan == .hot_path {
				c.hot_loop_header(frame, stmt, root)
			}
			c.visit_loop(frame, stmt.stmts, root, compare)
		}
		.for_stmt {
			frame := AllocLoop{ start: stmt.pos.pos, end: stmt.end_pos }
			if c.scan == .hot_path {
				c.hot_loop_header(frame, stmt, root)
			} else {
				c.visit_expr(stmt.cond, root, compare)
			}
			c.visit_loop(frame, stmt.stmts, root, compare)
		}
		.return_stmt {
			for expr in stmt.exprs {
				if c.scan == .returns {
					c.classify_return(expr)
				} else if c.scan == .hot_path {
					c.hot_rune_escape(expr)
				}
				c.visit_expr(expr, root, compare)
			}
		}
		.block, .defer_stmt, .comptime_for {
			c.visit_stmts(stmt.stmts, root, compare)
		}
		.expr_stmt {
			c.visit_expr(stmt.expr, root, compare)
		}
		.assert_stmt {
			c.visit_expr(stmt.expr, root, compare)
			c.visit_expr(stmt.extra, root, compare)
		}
		.branch_stmt, .debugger_stmt, .empty_stmt, .goto_label, .goto_stmt,
		.semicolon_stmt {
		}
		else {
			c.note_unhandled_return_node()
		}
	}
}

fn (mut c ScopedAllocChecker) note_unhandled_return_node() {
	if c.scan == .returns {
		c.saw_other_return = true
	}
}

fn scoped_ident_binds_to(raw &MemFlatNode, declaration int) bool {
	expr := unwrap_par_expr(raw)
	if expr.kind == .ident {
		if v := expr.bound_var() {
			return v.pos.pos == declaration
		}
	}
	return false
}

// Only accept a fresh counter with a constant zero start, a strict upper
// bound, and the sole write to the counter being its header increment.
fn (c &ScopedAllocChecker) independent_c_index(loop &MemFlatNode, root int) int {
	if c.scan != .findings || c.severity[3] == .off || c.loops.len <= root || !loop.has_init
		|| !loop.has_cond || !loop.has_inc {
		return -1
	}
	init := loop.init
	cond := unwrap_par_expr(loop.cond)
	step := loop.inc
	if init.kind == .assign_stmt && cond.kind == .infix_expr && step.kind == .expr_stmt {
		if init.op != .decl_assign || init.lefts.len != 1 || init.rights.len != 1 || cond.op != .lt {
			return -1
		}
		counter := init.lefts[0]
		start := unwrap_par_expr(init.rights[0])
		inc := unwrap_par_expr(step.expr)
		if counter.kind == .ident && start.kind == .integer_literal && inc.kind == .postfix_expr {
			pos := counter.pos.pos
			if start.val != '0' || inc.op != .inc || c.storage_exposed_by(pos, loop.end_pos)
				|| !scoped_ident_binds_to(cond.left, pos) || !scoped_ident_binds_to(inc.expr, pos)
				|| !c.stable(cond.right, root, false, 24) {
				return -1
			}
			step_pos := inc.expr.pos.pos
			for write in c.writes[pos] {
				if write >= loop.pos.pos && write <= loop.end_pos && write != step_pos {
					return -1
				}
			}
			return pos
		}
	}
	return -1
}

fn (mut c ScopedAllocChecker) visit_for_in(stmt &MemFlatNode, root int, compare bool) {
	if c.scan == .writes && stmt.val_is_mut {
		// A mutable loop value can write through to the iterable. Invalidate
		// that iterable even if we can't resolve every use of the binding.
		c.note_write(stmt.cond, false)
	}
	base := c.expr_type(stmt.cond, 24)
	mut key_type := MemFlatType('')
	mut val_type := MemFlatType('')
	if stmt.is_range {
		val_type = MemFlatType('int')
	} else if base.idx() != '' {
		info := c.table.sym(base)
		match info.kind {
			.array, .array_fixed {
				key_type = MemFlatType('int')
				val_type = info.elem_type
			}
			.map {
				key_type = info.key_type
				val_type = info.value_type
			}
			else {}
		}
	}
	if val_type.idx() == '' && c.is_string_array(stmt.cond, 24) {
		key_type = MemFlatType('int')
		val_type = MemFlatType('string')
	}
	if stmt.key_var != '' && stmt.key_var != '_' {
		c.loop_types[stmt.kv_pos.pos] = key_type
	}
	if stmt.val_var != '_' {
		c.loop_types[stmt.vv_pos.pos] = val_type
	}
	independent := c.scan == .findings && c.severity[3] != .off && c.loops.len > root
		&& !stmt.val_is_mut && c.stable(stmt.cond, root, false, 24)
		&& (!stmt.is_range || c.stable(stmt.high, root, false, 24))
	c.visit_loop(AllocLoop{
		start:       stmt.pos.pos
		end:         stmt.end_pos
		key_pos:     if stmt.key_var != '' { stmt.kv_pos.pos } else { -1 }
		value_pos:   stmt.vv_pos.pos
		independent: independent
	}, stmt.stmts, root, compare)
}

fn (mut c ScopedAllocChecker) visit_loop(frame AllocLoop, stmts []&MemFlatNode, root int, compare bool) {
	first := c.buckets.len
	c.loops << frame
	cold := c.hot.cold
	c.hot.cold = false
	c.visit_stmts(stmts, root, compare)
	c.hot.cold = cold
	c.finish_buckets(first)
	c.loops.trim(c.loops.len - 1)
}

fn (c &ScopedAllocChecker) builtin_call_does_not_retain(call &MemFlatNode) bool {
	if c.is_repeatable_transform(call, 24) {
		return true
	}
	if !call.is_method {
		return false
	}
	if _ := c.local_fn(call, 24) {
		return false
	}
	if call.name == 'first' || call.name == 'last' {
		typ := c.expr_type(call.left, 24)
		if typ.idx() != '' {
			info := c.table.sym(typ)
			if info.kind == .array {
				return c.has_scalar_value_storage(info.elem_type)
			}
		}
		return false
	}
	if c.known_readonly_method(call) {
		return true
	}
	if call.name == 'sort' && call.args.len == 0 {
		typ := c.expr_type(call.left, 24)
		return typ.idx() != '' && c.table.sym(typ).kind == .array
	}
	return false
}

fn (mut c ScopedAllocChecker) visit_call(expr &MemFlatNode, root int, compare bool, launched bool) {
	if c.scan == .hot_path {
		c.hot_call(expr, root)
	} else if c.scan == .writes && expr.is_method {
		if decl := c.local_fn(expr, 24) {
			if decl.rec_mut {
				c.note_write(expr.left, true)
			}
		} else if !c.known_readonly_method(expr) {
			// Without a declaration or known builtin receiver, assume it may write.
			c.note_write(expr.left, true)
		}
	} else if c.scan == .findings {
		if c.severity[2] != .off && expr.is_method && scoped_string_probe(expr.name)
			&& c.is_range(expr.left) {
			c.report(2, expr.pos,
				'temporary string range allocates for a probe; use index_after or a bounded byte scan (s, start, end), and never let substr_unsafe escape')
		}
		if !launched && c.severity[3] != .off && c.loops.len - root >= 2
			&& c.loops.last().independent && c.stable_call(expr, root, true, 24) {
			c.report(3, expr.pos,
				'allocating transform repeats across an outer loop; hoist it by precomputing once per inner element')
		}
		if compare && c.severity[4] != .off && expr.is_method && expr.name == 'join'
			&& c.is_string_array(expr.left, 24) {
			c.report(4, expr.pos,
				'joining inside a sort comparator allocates per comparison; precompute the exact byte sort key once per element, preserve tie-breaks, and free owned keys after sorting')
		}
	}
	can_retain := c.scan == .writes && c.severity[3] != .off
		&& (launched || !c.builtin_call_does_not_retain(expr))
	if can_retain && expr.is_method {
		c.note_storage_source(expr.left, expr.pos.pos, 24)
	}
	// The parser leaves left at the default NodeError tag for name-only calls.
	if expr.is_method || expr.left.kind != .node_error {
		c.visit_expr(expr.left, root, compare)
	}
	for i, arg in expr.args {
		inner := unwrap_par_expr(arg.expr)
		if c.scan == .writes && arg.is_mut {
			c.note_write(arg.expr, true)
		}
		if can_retain && !c.has_scalar_value_storage(c.expr_type(arg.expr, 24))
			&& !(inner.kind == .call_expr && c.call_produces_independent_storage(inner, 24))
			&& (launched || !c.storage.proves_storage_effect(expr, i, c.file, .read_only, 0, 16)) {
			// By-value aggregates can still share backing storage. A failed
			// read-only proof is a possible write, not just a possible escape.
			if !arg.is_mut {
				c.note_write(arg.expr, true)
			}
			if launched || !c.storage.proves_storage_effect(expr, i, c.file, .non_retaining, 0, 16) {
				c.note_storage_source(arg.expr, expr.pos.pos, 24)
			}
		}
		if inner.kind == .anon_fn && c.scan != .returns {
			is_comparator := expr.is_method && expr.name == 'sort_with_compare'
				&& inner.decl.return_type == MemFlatType('int')
			c.visit_callable_stmts(inner.decl.stmts, is_comparator)
		} else {
			c.visit_expr(arg.expr, root, compare)
		}
	}
	c.visit_stmts(expr.or_block.stmts, root, compare)
}

fn (mut c ScopedAllocChecker) visit_callable_stmts(stmts []&MemFlatNode, compare bool) {
	base := c.hot.lookup_base
	c.hot.lookup_base = c.hot.lookups.len
	c.visit_stmts(stmts, c.loops.len, compare)
	c.hot.lookup_base = base
}

fn (mut c ScopedAllocChecker) visit_expr(expr &MemFlatNode, root int, compare bool) {
	match expr.kind {
		.call_expr {
			c.visit_call(expr, root, compare, false)
		}
		.spawn_expr, .go_expr {
			// The caller evaluates the receiver and arguments, including or-blocks.
			// visit_call does not descend into a resolved callee declaration.
			c.visit_call(expr.call_expr, root, compare, true)
		}
		.anon_fn {
			if c.scan != .returns {
				c.visit_callable_stmts(expr.decl.stmts, false)
			}
		}
		.infix_expr {
			if c.scan == .hot_path && expr.op in [.key_in, .not_in] {
				c.hot_map_in_key(expr)
			}
			if c.scan == .hot_path && expr.op == .left_shift {
				c.hot_write(expr.left, true)
				if unwrap_par_expr(expr.left).kind == .index_expr {
					c.hot_rune_escape(expr.right)
				}
			}
			if c.scan == .writes && expr.op == .left_shift {
				c.note_write(expr.left, false)
				if c.severity[0] != .off {
					c.note_bucket_append(expr.left)
				}
				c.note_storage_source(expr.right, expr.pos.pos, 24)
			} else if c.scan == .findings && c.severity[0] != .off && c.loops.len > root {
				c.note_bucket_use(expr)
			}
			c.visit_expr(expr.left, root, compare)
			c.visit_expr(expr.right, root, compare)
		}
		.if_expr {
			for br in expr.branches {
				first := c.hot.lookups.len
				if c.scan == .hot_path && c.hot.severity[0] != .off {
					c.hot_map_guards(br.cond)
				}
				c.visit_expr(br.cond, root, compare)
				for i := first; i < c.hot.lookups.len; i++ {
					c.hot.lookups[i].in_body = true
				}
				c.visit_stmts(br.stmts, root, compare)
				if c.hot.lookups.len > first {
					c.hot_finish_lookups(first)
				}
			}
		}
		.match_expr {
			c.visit_expr(expr.cond, root, compare)
			for br in expr.branches {
				for arm in br.exprs {
					c.visit_expr(arm, root, compare)
				}
				c.visit_stmts(br.stmts, root, compare)
			}
		}
		.select_expr {
			for br in expr.branches {
				c.visit_stmt(br.stmt, root, compare)
				c.visit_stmts(br.stmts, root, compare)
			}
		}
		.lock_expr {
			for locked in expr.lockeds {
				c.visit_expr(locked, root, compare)
			}
			c.visit_stmts(expr.stmts, root, compare)
		}
		.or_expr {
			c.visit_expr(expr.expr, root, compare)
			c.visit_stmts(expr.stmts, root, compare)
		}
		.index_expr {
			if c.scan == .hot_path {
				c.hot_map_read(expr)
			}
			c.visit_expr(expr.left, root, compare)
			if expr.indices.len == 0 {
				c.visit_expr(expr.index, root, compare)
			} else {
				for index in expr.indices {
					c.visit_expr(index, root, compare)
				}
			}
			c.visit_stmts(expr.or_expr.stmts, root, compare)
		}
		.range_expr {
			c.visit_expr(expr.low, root, compare)
			c.visit_expr(expr.high, root, compare)
		}
		.par_expr, .if_guard_expr, .as_cast, .unsafe_expr, .dump_expr, .likely,
		.array_decompose {
			c.visit_expr(expr.expr, root, compare)
		}
		.cast_expr {
			c.visit_expr(expr.expr, root, compare)
			if expr.has_arg {
				c.visit_expr(expr.arg, root, compare)
			}
		}
		.chan_init {
			if expr.has_cap {
				c.visit_expr(expr.cap_expr, root, compare)
			}
		}
		.concat_expr {
			for item in expr.vals {
				c.visit_expr(item, root, compare)
			}
		}
		.assoc {
			for item in expr.exprs {
				c.visit_storage_input(item, expr.pos.pos, root, compare)
			}
		}
		.selector_expr {
			c.visit_expr(expr.expr, root, compare)
			c.visit_stmts(expr.or_block.stmts, root, compare)
		}
		.ident {
			c.visit_stmts(expr.or_expr.stmts, root, compare)
		}
		.prefix_expr {
			if c.scan == .writes && expr.op == .amp {
				c.note_address_taken(expr.right)
			} else if c.scan == .hot_path && expr.op == .amp {
				c.hot_write(expr.right, true)
			}
			c.visit_expr(expr.right, root, compare)
			c.visit_stmts(expr.or_block.stmts, root, compare)
		}
		.postfix_expr {
			if c.scan == .writes && (expr.op == .inc || expr.op == .dec) {
				c.note_write(expr.expr, false)
			} else if c.scan == .hot_path && (expr.op == .inc || expr.op == .dec) {
				c.hot_write(expr.expr, true)
			}
			c.visit_expr(expr.expr, root, compare)
		}
		.string_inter_literal {
			for item in expr.exprs {
				c.visit_expr(item, root, compare)
			}
			for width in expr.fwidth_exprs {
				c.visit_expr(width, root, compare)
			}
			for precision in expr.precision_exprs {
				c.visit_expr(precision, root, compare)
			}
		}
		.array_init {
			for item in expr.exprs {
				c.visit_storage_input(item, expr.pos.pos, root, compare)
			}
			if expr.has_cap {
				c.visit_expr(expr.cap_expr, root, compare)
			}
			if expr.has_len {
				c.visit_expr(expr.len_expr, root, compare)
			}
			if expr.has_init {
				c.visit_storage_input(expr.init_expr, expr.pos.pos, root, compare)
			}
			if expr.has_update_expr {
				c.visit_storage_input(expr.update_expr, expr.pos.pos, root, compare)
			}
		}
		.map_init {
			for key in expr.keys {
				c.visit_expr(key, root, compare)
			}
			for value in expr.vals {
				c.visit_storage_input(value, expr.pos.pos, root, compare)
			}
			if expr.has_update_expr {
				c.visit_storage_input(expr.update_expr, expr.pos.pos, root, compare)
			}
		}
		.struct_init {
			for field in expr.init_fields {
				c.visit_storage_input(field.expr, expr.pos.pos, root, compare)
			}
			if expr.has_update_expr {
				c.visit_storage_input(expr.update_expr, expr.pos.pos, root, compare)
			}
		}
		.at_expr, .bool_literal, .char_literal, .comment, .comptime_type, .c_temp_var,
		.empty_expr, .enum_val, .float_literal, .integer_literal, .nil, .none,
		.offset_of, .string_literal, .type_node {
		}
		.node_error {
			// The zero tag is also used for absent optional children.
			if expr.idx != 0 || expr.pos.pos != 0 || expr.pos.len != 0 {
				c.note_unhandled_return_node()
			}
		}
		else {
			c.note_unhandled_return_node()
		}
	}
}

fn (mut c ScopedAllocChecker) visit_storage_input(expr &MemFlatNode, at int, root int, compare bool) {
	if c.scan == .writes {
		c.note_storage_source(expr, at, 24)
	} else if c.scan == .hot_path {
		c.hot_rune_escape(expr)
	}
	c.visit_expr(expr, root, compare)
}

fn expr_frees_or_panics_err(expr &MemFlatNode) bool {
	match expr.kind {
		.unsafe_expr {
			return expr_frees_or_panics_err(expr.expr)
		}
		.call_expr {
			if expr.is_method && expr.name == 'free' && expr_uses_ident(expr.left, 'err') {
				return true
			}
			if !expr.is_method && (expr.name == 'panic' || expr.name == 'exit') {
				return true
			}
			if expr.name == 'destroy_error' || expr.name.ends_with('.destroy_error') {
				for a in expr.args {
					aexpr := if !isnil(a.expr) { a.expr } else { a }
					if expr_uses_ident(aexpr, 'err') {
						return true
					}
				}
			}
		}
		else {}
	}

	return false
}

// A borrowed semantic view over flat syntax. The view separates executable
// children from declaration headers and records lexical binding identity once,
// so the three storage scans use the same scopes and never guess from spelling.
enum MemFlatKind {
	empty_expr
	empty_stmt
	node_error
	ident
	expr_stmt
	fn_decl
	anon_fn
	lambda_expr
	assign_stmt
	for_in_stmt
	for_c_stmt
	for_stmt
	return_stmt
	block
	defer_stmt
	assert_stmt
	branch_stmt
	goto_stmt
	goto_label
	const_decl
	array_init
	array_decompose
	struct_init
	map_init
	call_expr
	selector_expr
	index_expr
	range_expr
	string_inter_literal
	string_literal
	integer_literal
	float_literal
	char_literal
	bool_literal
	if_expr
	if_guard_expr
	match_expr
	par_expr
	infix_expr
	prefix_expr
	postfix_expr
	unsafe_expr
	cast_expr
	as_cast
	or_expr
	lock_expr
	select_expr
	dump_expr
	spawn_expr
	go_expr
	enum_val
	at_expr
	assoc
	chan_init
	concat_expr
	likely
	nil
	none
	type_node
	comment
	semicolon_stmt
	comptime_for
	offset_of
	c_temp_var
	comptime_type
	debugger_stmt
}

enum MemFlatOrMode {
	absent
	propagate
	block
}

enum MemFlatLanguage {
	v
	foreign
}

enum MemFlatDeferMode {
	scoped
	function
}

struct MemFlatPos {
	pos     i32
	len     i32
	line_nr i32
	col     i32
}

struct MemFlatOr {
	kind     MemFlatOrMode
	stmts    []&MemFlatNode
	pos      MemFlatPos
	err_used bool
}

@[heap]
struct MemFlatNode {
mut:
	kind                  MemFlatKind
	pos                   MemFlatPos
	end_pos               int
	name_pos              MemFlatPos
	kv_pos                MemFlatPos
	vv_pos                MemFlatPos
	op                    token.Token
	mode                  MemFlatDeferMode
	language              MemFlatLanguage
	or_mode               MemFlatOrMode
	or_block              MemFlatOr
	or_expr               MemFlatOr
	binding               &MemFlatNode = unsafe { nil }
	parent_loop_defer     &MemFlatNode = unsafe { nil }
	expr                  &MemFlatNode = unsafe { nil }
	left                  &MemFlatNode = unsafe { nil }
	right                 &MemFlatNode = unsafe { nil }
	arg                   &MemFlatNode = unsafe { nil }
	cond                  &MemFlatNode = unsafe { nil }
	index                 &MemFlatNode = unsafe { nil }
	low                   &MemFlatNode = unsafe { nil }
	high                  &MemFlatNode = unsafe { nil }
	extra                 &MemFlatNode = unsafe { nil }
	init                  &MemFlatNode = unsafe { nil }
	inc                   &MemFlatNode = unsafe { nil }
	cap_expr              &MemFlatNode = unsafe { nil }
	len_expr              &MemFlatNode = unsafe { nil }
	init_expr             &MemFlatNode = unsafe { nil }
	update_expr           &MemFlatNode = unsafe { nil }
	decl                  &MemFlatNode = unsafe { nil }
	stmt                  &MemFlatNode = unsafe { nil }
	call_expr             &MemFlatNode = unsafe { nil }
	receiver              &MemFlatNode = unsafe { nil }
	references            int
	local_slice_uses      int
	local_flag_uses       int
	stmts                 []&MemFlatNode
	exprs                 []&MemFlatNode
	args                  []&MemFlatNode
	params                []&MemFlatNode
	vars                  []&MemFlatNode
	lefts                 []&MemFlatNode
	rights                []&MemFlatNode
	branches              []&MemFlatNode
	fields                []&MemFlatNode
	init_fields           []&MemFlatNode
	inherited_vars        []&MemFlatNode
	lockeds               []&MemFlatNode
	indices               []&MemFlatNode
	keys                  []&MemFlatNode
	vals                  []&MemFlatNode
	fwidth_exprs          []&MemFlatNode
	precision_exprs       []&MemFlatNode
	name                  string
	short_name            string
	mod                   string
	field_name            string
	val                   string
	label                 string
	key_var               string
	val_var               string
	typ                   MemFlatType
	elem_type             MemFlatType
	return_type           MemFlatType
	idx                   int
	is_arg                bool
	is_mut                bool
	is_auto_deref         bool
	is_method             bool
	is_static_type_method bool
	is_static_method      bool
	is_variadic           bool
	is_fixed              bool
	is_range              bool
	is_inf                bool
	is_raw                bool
	is_unsafe             bool
	rec_mut               bool
	val_is_mut            bool
	no_body               bool
	has_local_callee      bool
	has_cap               bool
	has_len               bool
	has_init              bool
	declared_in_loop      bool
	captures_loop_local   bool
	has_update_expr       bool
	has_else              bool
	has_cond              bool
	has_inc               bool
	has_arg               bool
	has_low               bool
	has_high              bool
	direct_array_access   bool
}

fn (n &MemFlatNode) bound_var() ?&MemFlatNode {
	if isnil(n.binding) { return none }
	return n.binding
}

fn (n &MemFlatNode) is_blank_ident() bool {
	return n.kind == .ident && n.name == '_'
}

type MemFlatType = string

fn (typ MemFlatType) idx() string {
	s := string(typ)
	mut start := 0
	for start < s.len && s[start] in [`&`, `?`, `!`] { start++ }
	return unsafe { s.substr_unsafe(start, s.len) }
}

fn (typ MemFlatType) has_option_or_result() bool {
	return string(typ).starts_with('?') || string(typ).starts_with('!')
}

enum MemFlatTypeFlag {
	option
	result
}

fn (typ MemFlatType) clear_flag(flag MemFlatTypeFlag) MemFlatType {
	s := string(typ)
	if s.len > 0 && ((flag == .option && s[0] == `?`) || (flag == .result && s[0] == `!`)) {
		return MemFlatType(unsafe { s.substr_unsafe(1, s.len) })
	}
	return typ
}

fn (typ MemFlatType) is_any_kind_of_pointer() bool {
	s := string(typ)
	return s.starts_with('&') || s in ['voidptr', 'byteptr', 'charptr']
}

fn (typ MemFlatType) is_int() bool {
	return string(typ) in ['int', 'i8', 'i16', 'i32', 'i64', 'isize', 'u8', 'u16', 'u32', 'u64',
		'usize', 'rune']
}

fn (typ MemFlatType) is_number() bool {
	return typ.is_int() || string(typ) in ['f32', 'f64', 'int_literal', 'float_literal']
}

enum MemFlatTypeKind {
	placeholder
	array
	array_fixed
	map
	struct_
	enum_
}

struct MemFlatTypeInfo {
	kind       MemFlatTypeKind
	elem_type  MemFlatType
	key_type   MemFlatType
	value_type MemFlatType
	fields     []&MemFlatNode
	embeds     []&MemFlatNode
	name       string
	mod        string
}

struct MemFlatTypeDecl {
	kind flat.NodeKind
	node &MemFlatNode
}

struct MemFlatUndo {
	name string
	old  &MemFlatNode = unsafe { nil }
}

struct MemFlatList {
	items []&MemFlatNode
}

@[heap]
struct MemFlatTree {
	ast    &flat.FlatAst
	empty  &MemFlatNode
	scoped bool
mut:
	root              &MemFlatNode = unsafe { nil }
	active_loop_defer &MemFlatNode = unsafe { nil }
	loop_depth        int
	module_name       string
	bindings          map[string]&MemFlatNode
	types             map[string]MemFlatTypeDecl
	imports           map[string]string
	direct_functions  map[int]bool
	undos             []MemFlatUndo
	allocations       []voidptr
	lists             []MemFlatList
}

fn new_mem_flat_tree(ast &flat.FlatAst) &MemFlatTree {
	empty_nodes := mem_flat_empty_nodes()
	empty := &MemFlatNode{
		stmts:           empty_nodes
		exprs:           empty_nodes
		args:            empty_nodes
		params:          empty_nodes
		vars:            empty_nodes
		lefts:           empty_nodes
		rights:          empty_nodes
		branches:        empty_nodes
		fields:          empty_nodes
		init_fields:     empty_nodes
		inherited_vars:  empty_nodes
		lockeds:         empty_nodes
		indices:         empty_nodes
		keys:            empty_nodes
		vals:            empty_nodes
		fwidth_exprs:    empty_nodes
		precision_exprs: empty_nodes
		or_block:        MemFlatOr{ stmts: empty_nodes }
		or_expr:         MemFlatOr{ stmts: empty_nodes }
	}
	scoped := arena.active()
	mut tree := &MemFlatTree{
		ast:         ast
		empty:       empty
		scoped:      scoped
		root:        empty
		undos:       []MemFlatUndo{cap: 16}
		allocations: []voidptr{cap: if scoped { 0 } else { ast.nodes.len }}
		lists:       []MemFlatList{cap: 16}
	}
	unsafe {
		tree.allocations.flags.set(.noslices)
		tree.lists.flags.set(.noslices)
		tree.undos.flags.set(.noslices)
	}
	if ast.file_node_ids.len == 0 { return tree }
	root := ast.node(flat.NodeId(ast.file_node_ids.last()))
	ids := ast.children_of(root)
	for id in ids {
		n := ast.node(id)
		if n.kind == .module_decl { tree.module_name = n.value_text() }
		if n.kind == .import_decl {
			name := n.value_text()
			alias := n.typ_text()
			tree.imports[if alias == '' { scoped_short_name(name) } else { alias }] = name
		}
	}
	if ast.source_buffers.len > 0 && ast.source_buffers.last().contains('direct_array_access') {
		for attr in ast.nodes {
			if attr.kind == .directive && attr.value.starts_with('@attributes:')
				&& 'direct_array_access' in attr.generic_params() {
				tree.direct_functions[unsafe { attr.value.substr_unsafe(12, attr.value.len) }.int()] = true
			}
		}
	}
	for id in ids {
		n := ast.node(id)
		if n.kind in [.struct_decl, .type_decl, .enum_decl] {
			tree.types[n.value_text()] = MemFlatTypeDecl{n.kind, tree.node(id)}
		}
	}
	return tree
}

fn mem_flat_tree(ast &flat.FlatAst) &MemFlatTree {
	mut tree := new_mem_flat_tree(ast)
	if ast.file_node_ids.len == 0 { return tree }
	root := ast.node(flat.NodeId(ast.file_node_ids.last()))
	ids := ast.children_of(root)
	mut result := tree.new_node(root)
	result.stmts = tree.list(ids.len)
	for id in ids {
		node := ast.node(id)
		if decl := tree.types[node.value_text()] {
			if node.kind == decl.kind {
				result.stmts << decl.node
				continue
			}
		}
		result.stmts << tree.node(id)
	}
	tree.root = result
	return tree
}

fn (mut t MemFlatTree) release() {
	if t.scoped { return }
	unsafe {
		for ptr in t.allocations { free(ptr) }
		t.allocations.free()
		for mut list in t.lists { list.items.free() }
		t.lists.free()
		t.undos.free()
		t.bindings.free()
		t.types.free()
		t.direct_functions.free()
		t.imports.free()
		free(t.empty)
		free(t)
	}
}

fn (mut t MemFlatTree) list(capacity int) []&MemFlatNode {
	if capacity == 0 { return mem_flat_empty_nodes() }
	list := []&MemFlatNode{cap: capacity}
	if !t.scoped { t.lists << MemFlatList{ items: list } }
	return list
}

fn mem_flat_empty_nodes() []&MemFlatNode {
	return unsafe { array{ element_size: int(sizeof(voidptr)) } }
}

fn (t &MemFlatTree) source_pos(p token.Pos) MemFlatPos {
	resolved := t.ast.source_position(p) or { return MemFlatPos{ pos: -1 } }
	return MemFlatPos{p.offset, p.end - p.offset, resolved.line - 1, resolved.column - 1}
}

fn (t &MemFlatTree) anchor_after(left token.Pos, fallback token.Pos) MemFlatPos {
	if left.id != fallback.id || t.ast.source_buffers.len == 0 {
		return t.source_pos(fallback)
	}
	src := t.ast.source_buffers.last()
	mut at := left.end
	for at >= 0 && at < src.len {
		match src[at] {
			` `, `\t`, `\n`, `\r` { at++ }
			`/` {
				if at + 1 >= src.len { break }
				if src[at + 1] == `/` {
					at += 2
					for at < src.len && src[at] != `\n` { at++ }
				} else if src[at + 1] == `*` {
					at += 2
					mut depth := 1
					for at + 1 < src.len && depth > 0 {
						if src[at] == `/` && src[at + 1] == `*` {
							depth++
							at += 2
						} else if src[at] == `*` && src[at + 1] == `/` {
							depth--
							at += 2
						} else {
							at++
						}
					}
				} else {
					break
				}
			}
			else { break }
		}
	}
	if at < 0 || at >= src.len { return t.source_pos(fallback) }
	return t.source_pos(token.new_span(left.id, at, at + 1))
}

fn (mut t MemFlatTree) new_node(n &flat.Node) &MemFlatNode {
	empty := t.empty
	out := &MemFlatNode{
		...*empty
		pos:         t.source_pos(n.pos)
		end_pos:     n.pos.end
		expr:        empty
		left:        empty
		right:       empty
		arg:         empty
		cond:        empty
		index:       empty
		low:         empty
		high:        empty
		extra:       empty
		init:        empty
		inc:         empty
		cap_expr:    empty
		len_expr:    empty
		init_expr:   empty
		update_expr: empty
		stmt:        empty
		receiver:    empty
		typ:         MemFlatType(n.typ_text())
		val:         n.value_text()
		name:        n.value_text()
		mod:         t.module_name
		is_mut:      n.is_mut
	}
	if !t.scoped { t.allocations << voidptr(out) }
	return out
}

fn (mut t MemFlatTree) bind(mut n MemFlatNode) {
	if n.name == '' || n.name == '_' { return }
	n.declared_in_loop = t.loop_depth > 0
	old := t.bindings[n.name] or { unsafe { nil } }
	t.undos << MemFlatUndo{n.name, old}
	t.bindings[n.name] = n
}

fn (mut t MemFlatTree) leave(mark int) {
	for t.undos.len > mark {
		undo := t.undos.pop()
		if isnil(undo.old) {
			t.bindings.delete(undo.name)
		} else {
			t.bindings[undo.name] = undo.old
		}
	}
}

fn (mut t MemFlatTree) nodes(ids []flat.NodeId) []&MemFlatNode {
	mut list := t.list(ids.len)
	for id in ids { list << t.node(id) }
	return list
}

fn (mut t MemFlatTree) statements(ids []flat.NodeId) []&MemFlatNode {
	mut list := t.list(ids.len)
	for id in ids {
		node := t.node(id)
		if node.kind in [.if_expr, .match_expr, .lock_expr, .select_expr] {
			mut stmt := t.new_node(t.ast.node(id))
			stmt.kind = .expr_stmt
			stmt.expr = node
			list << stmt
		} else {
			list << node
		}
	}
	return list
}

fn (mut t MemFlatTree) scoped_nodes(ids []flat.NodeId) []&MemFlatNode {
	mark := t.undos.len
	defer { t.leave(mark) }
	return t.statements(ids)
}

fn mem_flat_child(ids []flat.NodeId, i int) flat.NodeId {
	return if i >= 0 && i < ids.len { ids[i] } else { flat.empty_node }
}

fn mem_flat_op(op flat.Op) token.Token {
	return match op {
		.assign { .assign }
		.left_shift { .left_shift }
		.plus_assign { .plus_assign }
		.plus { .plus }
		.minus { .minus }
		.mul { .mul }
		.div { .div }
		.mod { .mod }
		.amp { .amp }
		.not { .not }
		.eq { .eq }
		.ne { .ne }
		.lt { .lt }
		.le { .le }
		.gt { .gt }
		.ge { .ge }
		.inc { .inc }
		.dec { .dec }
		.logical_and { .and }
		.logical_or { .logical_or }
		.pipe { .pipe }
		.xor { .xor }
		.bit_not { .bit_not }
		.right_shift { .right_shift }
		.right_shift_unsigned { .right_shift_unsigned }
		.power { .power }
		else { .unknown }
	}
}

fn (t &MemFlatTree) fully_unaliased_type(typ MemFlatType) MemFlatType {
	mut current := typ
	for _ in 0 .. 24 {
		if current.has_option_or_result() || current.is_any_kind_of_pointer() { break }
		decl := t.types[string(current)] or { break }
		if decl.kind != .type_decl || decl.node.typ == current { break }
		current = decl.node.typ
	}
	return current
}

fn (t &MemFlatTree) sym(typ MemFlatType) MemFlatTypeInfo {
	text := typ.idx()
	if text.starts_with('[]') {
		return MemFlatTypeInfo{ kind: .array, elem_type: MemFlatType(unsafe { text.substr_unsafe(2, text.len) }) }
	}

	start := if text.starts_with('map[') {
		4
	} else if text.starts_with('[') {
		1
	} else {
		0
	}
	if start > 0 {
		mut depth := 0
		for i in start .. text.len {
			if text[i] == `[` { depth++ }
			if text[i] == `]` {
				if depth > 0 {
					depth--
					continue
				}
				elem := MemFlatType(unsafe { text.substr_unsafe(i + 1, text.len) })
				if start == 1 { return MemFlatTypeInfo{ kind: .array_fixed, elem_type: elem } }
				return MemFlatTypeInfo{ kind: .map, key_type: MemFlatType(unsafe { text.substr_unsafe(start, i) }), value_type: elem }
			}
		}
	}
	decl := t.types[text] or { return MemFlatTypeInfo{ name: text, mod: t.module_name } }
	return MemFlatTypeInfo{
		kind:   if decl.kind == .struct_decl {
			.struct_
		} else if decl.kind == .enum_decl {
			.enum_
		} else {
			.placeholder
		}
		name:   text
		mod:    t.module_name
		fields: decl.node.fields
		embeds: decl.node.exprs
	}
}

fn array_backing_free_target(call &MemFlatNode, empty &MemFlatNode) &MemFlatNode {
	if !call.is_method || call.name != 'free' || call.args.len != 0 { return empty }
	cast := unwrap_par_expr(call.left)
	if cast.kind != .cast_expr || cast.typ != MemFlatType('&array') { return empty }
	address := unwrap_par_expr(cast.expr)
	if address.kind != .prefix_expr || address.op != .amp { return empty }
	return unwrap_par_expr(address.right)
}

fn count_local_slice_use(raw &MemFlatNode) {
	n := unwrap_par_expr(raw)
	if n.kind == .ident {
		if bound := n.bound_var() {
			unsafe { (&MemFlatNode(bound)).local_slice_uses++ }
		}
	}
}

fn mem_flat_embedded(n &flat.Node) bool {
	flags := n.generic_params()
	return flags.len > 0 && flags[0].index_u8(`e`) >= 0
}

fn (mut t MemFlatTree) text(value string) string {
	if !t.scoped && value != '' {
		t.allocations << voidptr(value.str)
	}
	return value
}

fn (t &MemFlatTree) has_err(id flat.NodeId) bool {
	n := t.ast.node(id)
	if n.kind == .ident && n.value_text() == 'err' { return true }
	for i, child in t.ast.children_of(n) {
		if n.kind == .or_expr && i != 0 { continue }
		if t.has_err(child) { return true }
	}
	return false
}

fn (mut t MemFlatTree) node(id flat.NodeId) &MemFlatNode {
	return t.node_with_ident_use(id, true)
}

fn (t &MemFlatTree) note_loop_defer_capture(name string) {
	if isnil(t.active_loop_defer) {
		return
	}
	binding := t.bindings[name] or { return }
	if !binding.declared_in_loop {
		return
	}
	// A binding introduced in the defer body is local to each execution, not a capture.
	mut capture := unsafe { &MemFlatNode(t.active_loop_defer) }
	for !isnil(capture) && binding.pos.pos < capture.pos.pos {
		capture.captures_loop_local = true
		capture = unsafe { &MemFlatNode(capture.parent_loop_defer) }
	}
}

fn (mut t MemFlatTree) node_with_ident_use(id flat.NodeId, ident_use bool) &MemFlatNode {
	n := t.ast.node(id)
	if n.kind == .empty { return t.empty }
	ids := t.ast.children_of(n)
	mut out := t.new_node(n)
	out.op = mem_flat_op(n.op)
	match n.kind {
		.ident {
			out.kind = .ident
			out.binding = t.bindings[out.name] or { unsafe { nil } }
			if !isnil(out.binding) {
				unsafe { (&MemFlatNode(out.binding)).references++ }
				if ident_use { t.note_loop_defer_capture(out.name) }
			}
		}
		.int_literal { out.kind = .integer_literal }
		.string_literal {
			out.kind = .string_literal
			if t.ast.source_buffers.len > 0 {
				src := t.ast.source_buffers.last()
				out.is_raw = n.pos.offset >= 0 && n.pos.offset < src.len && src[n.pos.offset] == `r`
			}
		}
		.bool_literal { out.kind = .bool_literal }
		.float_literal { out.kind = .float_literal }
		.char_literal { out.kind = .char_literal }
		.nil_literal { out.kind = .nil }
		.none_expr { out.kind = .none }
		.enum_val { out.kind = .enum_val }
		.expr_stmt {
			out.kind = .expr_stmt
			out.expr = t.node(mem_flat_child(ids, 0))
		}
		.param, .field_decl, .field_init, .const_field {
			out.expr = t.node(mem_flat_child(ids, 0))
			out.is_arg = n.kind == .param
			out.is_auto_deref = out.is_arg && n.is_mut && out.typ.is_any_kind_of_pointer()
			if out.is_auto_deref {
				out.typ = MemFlatType(unsafe { string(out.typ).substr_unsafe(1, string(out.typ).len) })
			}
			if n.kind == .field_decl && mem_flat_embedded(n) && out.typ == MemFlatType('') {
				out.typ = MemFlatType(out.name)
			}
		}
		.fn_decl, .fn_literal, .c_fn_decl {
			out.kind = if n.kind == .fn_literal { .anon_fn } else { .fn_decl }
			out.direct_array_access = int(id) in t.direct_functions
			out.language = if n.kind == .c_fn_decl || out.name.starts_with('JS.') {
				.foreign
			} else {
				.v
			}
			out.name_pos = out.pos
			out.return_type = out.typ
			out.short_name = scoped_short_name(out.name)
			out.is_static_type_method = n.is_static_type_method()
			out.no_body = out.name == 'missing_body' || n.kind == .c_fn_decl
				|| (n.kind == .fn_decl && n.is_mut) || out.name in t.ast.disabled_fns
			out.decl = out
			mark := t.undos.len
			defer { t.leave(mark) }
			mut start := 0
			if n.kind == .fn_literal {
				for start < ids.len && t.ast.node(ids[start]).kind == .ident { start++ }
				out.inherited_vars = t.nodes(ids[..start])
			}
			depth := t.loop_depth
			t.loop_depth = 0
			defer { t.loop_depth = depth }
			mut param_end := start
			for param_end < ids.len && t.ast.node(ids[param_end]).kind == .param { param_end++ }
			out.params = t.list(param_end - start)
			for start < ids.len && t.ast.node(ids[start]).kind == .param {
				raw_param := t.ast.node(ids[start])
				mut param := t.node(ids[start])
				if raw_param.op == .dot {
					out.receiver = param
					out.is_method = true
					out.rec_mut = param.is_mut
				} else {
					out.params << param
					if string(param.typ).starts_with('...') { out.is_variadic = true }
				}
				t.bind(mut param)
				start++
			}
			out.stmts = t.statements(ids[start..])
		}
		.lambda_expr {
			out.kind = .lambda_expr
			if ids.len == 2 && t.ast.node(ids[0]).kind == .ident {
				mark := t.undos.len
				defer { t.leave(mark) }
				mut param := t.node_with_ident_use(ids[0], false)
				t.bind(mut param)
				out.name = param.name
				out.expr = t.node(ids[1])
			}
		}
		.decl_assign, .assign, .selector_assign, .index_assign {
			out.kind = .assign_stmt
			if n.kind == .decl_assign { out.op = .decl_assign }
			t.assignment(mut out, ids)
		}
		.for_stmt {
			mark := t.undos.len
			defer { t.leave(mark) }
			t.loop_depth++
			defer { t.loop_depth-- }
			out.kind = if out.val == 'c_style' { .for_c_stmt } else { .for_stmt }
			out.init = t.node(mem_flat_child(ids, 0))
			out.cond = t.node(mem_flat_child(ids, 1))
			out.inc = t.node(mem_flat_child(ids, 2))
			out.has_init = voidptr(out.init) != voidptr(t.empty)
			out.has_cond = voidptr(out.cond) != voidptr(t.empty)
			out.has_inc = voidptr(out.inc) != voidptr(t.empty)
			out.is_inf = !out.has_cond
			if ids.len > 3 { out.stmts = t.statements(ids[3..]) }
		}
		.for_in_stmt {
			mark := t.undos.len
			defer { t.leave(mark) }
			out.kind = .for_in_stmt
			mut first := t.node_with_ident_use(mem_flat_child(ids, 0), false)
			mut second := t.node_with_ident_use(mem_flat_child(ids, 1), false)
			container := t.node(mem_flat_child(ids, 2))
			val := if voidptr(second) == voidptr(t.empty) { first } else { second }
			out.left = val
			out.val_var = val.name
			out.vv_pos = val.pos
			if voidptr(second) != voidptr(t.empty) {
				out.key_var = first.name
				out.kv_pos = first.pos
			}
			out.val_is_mut = n.op == .amp
			out.cond = container
			mut start := 3
			if out.name == '4' {
				out.high = t.node(mem_flat_child(ids, 3))
				out.is_range = true
				start = 4
			} else if container.kind == .range_expr {
				out.cond = container.low
				out.high = container.high
				out.is_range = true
			}
			t.loop_depth++
			defer { t.loop_depth-- }
			if voidptr(first) != voidptr(t.empty) {
				first.decl = out
				t.bind(mut first)
			}
			if voidptr(second) != voidptr(t.empty) {
				second.decl = out
				t.bind(mut second)
			}
			if ids.len > start { out.stmts = t.statements(ids[start..]) }
		}
		.return_stmt {
			out.kind = .return_stmt
			out.exprs = t.nodes(ids)
		}
		.block {
			out.kind = .block
			out.is_unsafe = out.name == 'unsafe'
			out.stmts = t.scoped_nodes(ids)
			if out.is_unsafe && out.stmts.len == 1 && out.stmts[0].kind == .expr_stmt {
				out.expr = out.stmts[0].expr
			}
		}
		.defer_stmt {
			out.kind = .defer_stmt
			out.mode = if out.name == 'function' { .function } else { .scoped }
			active := t.active_loop_defer
			if out.mode == .function && t.loop_depth > 0 {
				out.parent_loop_defer = active
				t.active_loop_defer = out
			}
			out.stmts = t.node(mem_flat_child(ids, 0)).stmts
			t.active_loop_defer = active
		}
		.assert_stmt {
			out.kind = .assert_stmt
			out.expr = t.node(mem_flat_child(ids, 0))
			out.extra = t.node(mem_flat_child(ids, 1))
		}
		.break_stmt, .continue_stmt {
			out.kind = .branch_stmt
			out.op = if n.kind == .break_stmt { .key_break } else { .key_continue }
			out.label = out.name
		}
		.goto_stmt { out.kind = .goto_stmt }
		.label_stmt { out.kind = .goto_label }
		.const_decl {
			out.kind = .const_decl
			out.fields = t.nodes(ids)
		}
		.struct_decl {
			out.fields = t.nodes(ids)
			out.exprs = t.list(ids.len)
			for i, field in out.fields {
				if mem_flat_embedded(t.ast.node(ids[i])) { out.exprs << field }
			}
		}
		.array_init, .array_literal {
			out.kind = .array_init
			if n.kind == .array_init && out.typ == MemFlatType('') {
				out.typ = MemFlatType(out.name)
			}
			out.is_fixed = n.kind == .array_init && string(out.typ).starts_with('[') && !string(out.typ).starts_with('[]')
			out.elem_type = t.sym(out.typ).elem_type
			out.exprs = t.list(ids.len)
			for child in ids {
				c := t.ast.node(child)
				if c.kind == .field_init {
					e := t.node(t.ast.child(c, 0))
					match c.value_text() {
						'cap' {
							out.cap_expr = e
							out.has_cap = true
						}
						'len' {
							out.len_expr = e
							out.has_len = true
						}
						'init' {
							out.init_expr = e
							out.has_init = true
						}
						else { out.exprs << e }
					}
				} else {
					if c.kind == .prefix && c.value_text() == '...' {
						out.has_update_expr = true
						out.update_expr = t.node(t.ast.child(c, 0))
					} else {
						out.exprs << t.node(child)
					}
				}
			}
		}
		.map_init {
			out.kind = .map_init
			if out.typ == MemFlatType('') { out.typ = MemFlatType(out.name) }
			out.keys = t.list(ids.len)
			out.vals = t.list(ids.len)
			for i, child in ids {
				raw := t.ast.node(child)
				if i % 2 == 0 && raw.kind == .prefix && raw.value_text() == '...' {
					out.has_update_expr = true
					out.update_expr = t.node(t.ast.child(raw, 0))
				} else if i % 2 == 0 {
					out.keys << t.node(child)
				} else if raw.kind != .empty {
					out.vals << t.node(child)
				}
			}
		}
		.struct_init {
			out.kind = .struct_init
			if out.typ == MemFlatType('') { out.typ = MemFlatType(out.name) }
			out.init_fields = t.nodes(ids)
		}
		.call {
			out.kind = .call_expr
			callee := t.ast.node(mem_flat_child(ids, 0))
			out.name = callee.value_text()
			out.has_local_callee = callee.kind == .ident && out.name in t.bindings
			if out.has_local_callee { t.note_loop_defer_capture(out.name) }
			out.is_static_method = callee.is_static_type_method() || out.name.contains(flat.static_type_method_name_marker)
			if callee.kind == .selector {
				receiver_id := t.ast.child(callee, 0)
				receiver := t.ast.node(receiver_id)
				qualifier := receiver.value_text()
				imported := if receiver.kind == .ident && qualifier !in t.bindings {
					t.imports[qualifier] or { '' }
				} else {
					''
				}
				if receiver.kind == .ident && qualifier in ['C', 'JS'] {
					out.language = .foreign
					out.name = t.text('${qualifier}.${out.name}')
				} else if imported != '' {
					out.name = t.text('${imported}.${out.name}')
				} else if receiver.kind == .ident && qualifier !in t.bindings && qualifier in t.types {
					out.name = t.text(flat.encode_static_type_method_name(qualifier, out.name))
					out.is_static_method = true
				} else {
					out.left = t.node(receiver_id)
					out.is_method = true
				}
				// Legacy rule locations point at the named member, not the receiver.
				if callee.pos.is_valid() && out.is_method {
					out.pos = t.source_pos(token.new_span(callee.pos.id, callee.pos.end - out.name.len, callee.pos.end))
				}
			} else if callee.kind != .ident {
				out.left = t.node(mem_flat_child(ids, 0))
			}
			out.args = t.list(ids.len)
			for i in 1 .. ids.len {
				arg := t.ast.node(ids[i])
				mut item := t.new_node(arg)
				item.expr = t.node(ids[i])
				out.args << item
			}
			if out.is_method && out.args.len == 0 && out.name in ['clear', 'free'] {
				count_local_slice_use(out.left)
				count_local_slice_use(array_backing_free_target(out, t.empty))
			}
		}
		.selector {
			out.kind = .selector_expr
			out.field_name = out.name
			out.expr = t.node(mem_flat_child(ids, 0))
			if out.field_name in ['len', 'cap'] { count_local_slice_use(out.expr) }
		}
		.index {
			out.kind = .index_expr
			out.left = t.node(mem_flat_child(ids, 0))
			if out.name == 'range' {
				mut r := t.new_node(n)
				r.kind = .range_expr
				r.low = t.node(mem_flat_child(ids, 1))
				r.high = t.node(mem_flat_child(ids, 2))
				r.has_low = voidptr(r.low) != voidptr(t.empty)
				r.has_high = voidptr(r.high) != voidptr(t.empty)
				out.index = r
			} else {
				out.index = t.node(mem_flat_child(ids, 1))
				if ids.len > 2 { out.indices = t.nodes(ids[1..]) }
			}
		}
		.range {
			out.kind = .range_expr
			out.low = t.node(mem_flat_child(ids, 0))
			out.high = t.node(mem_flat_child(ids, 1))
			out.has_low = voidptr(out.low) != voidptr(t.empty)
			out.has_high = voidptr(out.high) != voidptr(t.empty)
		}
		.string_interp {
			out.kind = .string_inter_literal
			if out.pos.col > 0 {
				out.pos = t.source_pos(token.new_span(n.pos.id, n.pos.offset - 1, n.pos.end))
			}
			out.exprs = t.list(ids.len)
			out.fwidth_exprs = t.list(ids.len)
			out.precision_exprs = t.list(ids.len)
			for child in ids {
				segment := t.ast.node(child)
				if segment.kind == .directive && segment.value_text() == 'string_interp_format' {
					out.exprs << t.node(t.ast.child(segment, 0))
					if segment.children_count > 1 {
						out.fwidth_exprs << t.node(t.ast.child(segment, 1))
					}
					if segment.children_count > 2 {
						out.precision_exprs << t.node(t.ast.child(segment, 2))
					}
				} else if segment.kind != .string_literal || !segment.has_literal_interpolation_text() {
					out.exprs << t.node(child)
				}
			}
		}
		.infix, .in_expr, .is_expr {
			out.kind = .infix_expr
			if n.kind == .in_expr { out.op = if out.val == '!in' { .not_in } else { .key_in } }
			out.pos = t.anchor_after(t.ast.node(mem_flat_child(ids, 0)).pos, n.pos)
			out.left = t.node(mem_flat_child(ids, 0))
			out.right = t.node(mem_flat_child(ids, 1))
			if out.op == .left_shift { count_local_slice_use(out.left) }
		}
		.prefix {
			mut operand := t.node(mem_flat_child(ids, 0))
			if n.op == .not && operand.kind == .infix_expr && operand.op == .key_in {
				operand.op = .not_in
				return operand
			}
			out.kind = .prefix_expr
			out.right = operand
			if out.op == .not { count_local_flag_use(operand) }
		}
		.postfix {
			mut inner := t.node(mem_flat_child(ids, 0))
			if inner.kind == .array_init && n.op == .not {
				inner.is_fixed = true
				return inner
			}
			out.kind = .postfix_expr
			out.expr = inner
		}
		.paren, .dump_expr, .cast_expr, .as_expr, .spawn_expr {
			out.kind = match n.kind {
				.paren { .par_expr }
				.cast_expr { .cast_expr }
				.as_expr { .as_cast }
				.spawn_expr { .spawn_expr }
				else { .dump_expr }
			}
			if n.kind == .cast_expr && out.typ == MemFlatType('') {
				out.typ = MemFlatType(out.name)
			}
			out.expr = t.node(mem_flat_child(ids, 0))
			if n.kind == .cast_expr && ids.len > 1 {
				out.has_arg = true
				out.arg = t.node(ids[1])
			}
			if n.kind == .spawn_expr { out.call_expr = out.expr }
		}
		.if_expr {
			return t.if_node(id, mut out)
		}
		.match_stmt {
			out.kind = .match_expr
			out.cond = t.node(mem_flat_child(ids, 0))
			out.branches = t.list(ids.len)
			for i in 1 .. ids.len { out.branches << t.node(ids[i]) }
		}
		.match_branch, .select_branch {
			count := if n.kind == .select_branch {
				if out.val == 'else' { 0 } else { 1 }
			} else {
				out.val.int()
			}
			split := if count >= 0 && count <= ids.len { count } else { 0 }
			out.exprs = t.nodes(ids[..split])
			if n.kind == .select_branch && split == 1 { out.stmt = out.exprs[0] }
			out.stmts = t.scoped_nodes(ids[split..])
		}
		.select_stmt {
			out.kind = .select_expr
			out.branches = t.nodes(ids)
		}
		.or_expr {
			mut inner := t.node(mem_flat_child(ids, 0))
			fallback := t.ast.node(mem_flat_child(ids, 1))
			mode := if fallback.kind == .block {
				MemFlatOrMode.block
			} else {
				MemFlatOrMode.propagate
			}
			position := t.anchor_after(t.ast.node(mem_flat_child(ids, 0)).pos, fallback.pos)
			statements := t.scoped_nodes(t.ast.children_of(fallback))
			or_block := MemFlatOr{ kind: mode, pos: position, stmts: statements, err_used: t.has_err(mem_flat_child(ids, 1)) }
			if voidptr(inner) == voidptr(t.empty) { return out }
			inner.or_expr = or_block
			inner.or_block = or_block
			if inner.kind !in [.call_expr, .ident, .index_expr, .selector_expr, .prefix_expr] {
				// Propagation syntactically wraps arbitrary expressions; preserve the
				// operand and traverse any fallback rather than pretending it is a call.
				out.kind = .or_expr
				out.or_mode = mode
				out.expr = inner
				out.stmts = statements
				return out
			}
			return inner
		}
		.assoc {
			out.kind = .struct_init
			out.typ = MemFlatType(out.name)
			out.has_update_expr = true
			out.update_expr = t.node(mem_flat_child(ids, 0))
			if ids.len > 1 { out.init_fields = t.nodes(ids[1..]) }
		}
		.lock_expr {
			out.kind = .lock_expr
			if ids.len > 0 {
				out.lockeds = t.nodes(ids[..ids.len - 1])
				out.stmts = t.node(ids.last()).stmts
			}
		}
		.comptime_for { out.kind = .comptime_for }
		.debugger_stmt { out.kind = .debugger_stmt }
		.comptime_if {
			out.kind = .block
			out.stmts = t.statements(ids)
			out.branches = out.stmts
			out.has_else = ids.len > 1 && t.ast.node(ids[1]).kind != .empty
		}
		else {
			if ids.len > 0 { out.kind = .node_error }
		}
	}
	return out
}

fn (mut t MemFlatTree) expression(id flat.NodeId) &MemFlatNode {
	mut n := t.node(id)
	if n.kind == .block && n.is_unsafe { n.kind = .unsafe_expr }
	return n
}

fn (mut t MemFlatTree) assignment(mut out MemFlatNode, ids []flat.NodeId) {
	if ids.len < 2 { return }
	count := if out.val == '' { 1 } else { out.val.int() }
	nleft := if count > 0 && count < ids.len { count } else { 1 }
	nright := ids.len - nleft
	out.lefts = t.list(nleft)
	out.rights = t.list(nright)
	for i := 0; i < nleft || i < nright; i++ {
		if i < nleft {
			out.lefts << t.node_with_ident_use(ids[if i < nright { 2 * i } else { nright + i }],
				out.op != .decl_assign)
		}
		if i < nright {
			out.rights << t.expression(ids[if i < nleft { 2 * i + 1 } else { nleft + i }])
		}
	}
	if out.op == .decl_assign {
		for i, mut binding in out.lefts {
			if binding.kind == .ident {
				if nleft == nright { binding.expr = out.rights[i] }
				t.bind(mut binding)
			}
		}
	} else if out.op == .assign {
		for lhs in out.lefts { count_local_flag_use(lhs) }
	}
}

fn count_local_flag_use(raw &MemFlatNode) {
	n := unwrap_par_expr(raw)
	if n.kind == .ident {
		if bound := n.bound_var() {
			unsafe { (&MemFlatNode(bound)).local_flag_uses++ }
		}
	}
}

fn (mut t MemFlatTree) if_node(id flat.NodeId, mut out MemFlatNode) &MemFlatNode {
	out.kind = .if_expr
	mut count := 0
	mut next := id
	for int(next) >= 0 {
		segment := t.ast.node(next)
		if segment.kind == .empty { break }
		count++
		next = if segment.kind == .if_expr {
			mem_flat_child(t.ast.children_of(segment), 2)
		} else {
			flat.empty_node
		}
	}
	out.branches = t.list(count)
	mut current := id
	for {
		n := t.ast.node(current)
		ids := t.ast.children_of(n)
		if n.kind != .if_expr {
			mut branch := t.new_node(n)
			branch.stmts = t.scoped_nodes(ids)
			out.branches << branch
			out.has_else = true
			break
		}
		mark := t.undos.len
		mut branch := t.new_node(n)
		branch.cond = t.node(mem_flat_child(ids, 0))
		if branch.cond.kind == .assign_stmt && branch.cond.op == .decl_assign {
			mut guard := t.new_node(t.ast.node(mem_flat_child(ids, 0)))
			guard.kind = .if_guard_expr
			guard.vars = branch.cond.lefts
			if branch.cond.rights.len > 0 { guard.expr = branch.cond.rights[0] }
			for mut binder in guard.vars { binder.expr = guard }
			branch.cond = guard
		}
		branch.stmts = t.statements(t.ast.children_of(t.ast.node(mem_flat_child(ids, 1))))
		out.branches << branch
		t.leave(mark)
		if ids.len < 3 || int(ids[2]) < 0 || t.ast.node(ids[2]).kind == .empty { break }
		current = ids[2]
	}
	return out
}
