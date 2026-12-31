module rules

import strconv
import v.flat
import vlint.config

struct ConstCapSlice {
	decl_depth int
	cap_val    i64
}

struct MemoryChecker {
	arena_allocations map[int]bool
	shadowed_vlib     map[string]bool
	tree              &MemFlatTree
	file_path         string
	src               string
	pol               config.Policy
	aligned_alloc_sev config.Severity // Set only by the FFI pass.
	libc_v_free_sev   config.Severity // Set only by the FFI pass.
	local_free        bool
	local_vcalloc     bool
	trace             bool // Keep reasons and related locations on findings.
mut:
	loop_depth        int
	loop_iters_base   int
	loop_max_iters    []i64
	guard_depth       int
	in_cold_exit      bool
	stat_excluded     bool
	no_cap_decl_depth map[string]int
	const_cap_slices  map[string]ConstCapSlice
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

fn check_memory_tree_with_layouts(file_path string, src string, tree &MemFlatTree, pol config.Policy, layouts &StructLayouts) []config.Finding {
	return check_memory_tree_traced(file_path, src, tree, pol, layouts, false, map[string]bool{})
}

fn check_memory_tree_traced(file_path string, src string, tree &MemFlatTree, pol config.Policy, layouts &StructLayouts, trace bool, shadowed_vlib map[string]bool) []config.Finding {
	const_cap_active := pol.gc_none && pol.effective_severity('mem-const-cap-grow-leak', file_path) != .off
	mut mc := MemoryChecker{
		arena_allocations: if const_cap_active && tree.hw_imports_arena() && src.contains('push') {
			hardware_arena_allocations(tree)
		} else {
			map[int]bool{}
		}
		trace:             trace
		shadowed_vlib:     shadowed_vlib
		tree:              tree
		file_path:         file_path
		src:               src
		pol:               pol
		local_free:        pol.gc_none && pol.effective_severity('mem-to-wide-buf-leak', file_path) != .off
			&& pointer_builtin_shadowed(tree.root.stmts, 'free')
		stat_excluded:     file_path.ends_with('_windows.v') || file_path.ends_with('_windows.c.v')
		loop_max_iters:    []i64{cap: 4}
		no_cap_decl_depth: map[string]int{}
		const_cap_slices:  map[string]ConstCapSlice{}
		findings:          []config.Finding{cap: 8}
	}
	unsafe {
		mc.loop_max_iters.flags.set(.noslices)
		mc.findings.flags.set(.noslices)
	}
	mc.walk_stmts(tree.root.stmts)
	check_lifetime_rules(tree, mut mc)
	check_hardware_rules(tree, mut mc)
	check_kernels_memory_rules(tree, mut mc)
	check_collections_memory_rules(tree, mut mc, layouts)
	check_tasks_memory_rules(tree, mut mc)
	unsafe {
		mc.findings.flags.clear(.noslices)
		mc.arena_allocations.free()
		mc.loop_max_iters.free()
		mc.no_cap_decl_depth.free()
		mc.const_cap_slices.free()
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
	mc.emit_traced(rule_id, sev, line0, col0, msg, '', []config.RelatedLocation{}, false)
}

// emit_traced also records why the rule fired. It takes ownership of related: the
// finding keeps it in a traced run, and otherwise it is released here.
fn (mut mc MemoryChecker) emit_traced(rule_id string, sev config.Severity, line0 int, col0 int, msg string, reason string, related []config.RelatedLocation, ordered bool) {
	if sev == .off || !mc.trace {
		config.free_related(related)
	}
	if sev == .off {
		return
	}
	line := line0 + 1
	col := col0 + 1
	line_txt := mem_flat_line_at(mc.src, line)
	mc.findings << config.Finding{
		file:            mc.file_path
		line:            line
		col:             col
		rule_id:         rule_id
		severity:        sev
		message:         msg
		fingerprint:     config.make_fingerprint(mc.file_path, rule_id, line_txt)
		reason:          if mc.trace { reason } else { '' }
		related:         if mc.trace { related } else { []config.RelatedLocation{} }
		related_ordered: mc.trace && ordered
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
			mut saved_const := mc.const_cap_slices.move()
			prev_cold := mc.in_cold_exit
			mc.in_cold_exit = false
			mc.walk_stmts(stmt.stmts)
			mc.in_cold_exit = prev_cold
			unsafe {
				mc.no_cap_decl_depth.free()
				mc.const_cap_slices.free()
			}
			mc.no_cap_decl_depth = saved.move()
			mc.const_cap_slices = saved_const.move()
			unsafe {
				saved.free()
				saved_const.free()
			}
		}
		.assign_stmt {
			mc.walk_assign_stmt(stmt, []&MemFlatNode{})
		}
		.for_in_stmt {
			mc.walk_expr(stmt.cond)
			mc.loop_depth++
			mc.loop_max_iters << for_in_const_iters(stmt)
			prev_guard := mc.guard_depth
			prev_cold := mc.in_cold_exit
			mc.guard_depth = 0
			mc.in_cold_exit = false
			mc.walk_stmts(stmt.stmts)
			mc.in_cold_exit = prev_cold
			mc.guard_depth = prev_guard
			mc.loop_max_iters.trim(mc.loop_max_iters.len - 1)
			mc.loop_depth--
		}
		.for_stmt {
			mc.walk_expr(stmt.cond)
			mc.loop_depth++
			mc.loop_max_iters << i64(-1)
			prev_guard := mc.guard_depth
			prev_cold := mc.in_cold_exit
			mc.guard_depth = 0
			mc.in_cold_exit = false
			mc.walk_stmts(stmt.stmts)
			mc.in_cold_exit = prev_cold
			mc.guard_depth = prev_guard
			mc.loop_max_iters.trim(mc.loop_max_iters.len - 1)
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
			mc.loop_max_iters << i64(-1)
			prev_guard := mc.guard_depth
			prev_cold := mc.in_cold_exit
			mc.guard_depth = 0
			mc.in_cold_exit = false
			mc.walk_stmts(stmt.stmts)
			mc.in_cold_exit = prev_cold
			mc.guard_depth = prev_guard
			mc.loop_max_iters.trim(mc.loop_max_iters.len - 1)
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
					rhs := unwrap_par_expr(stmt.rights[i])
					if rhs.kind == .array_init && !rhs.has_cap && !rhs.has_len && !rhs.is_fixed
						&& rhs.exprs.len == 0 {
						mc.no_cap_decl_depth[lhs.name] = mc.loop_depth
						mc.const_cap_slices.delete(lhs.name)
					} else if rhs.kind == .array_init && rhs.has_cap && !rhs.has_len
						&& !rhs.is_fixed && rhs.exprs.len == 0
						&& !mc.arena_allocations[rhs.pos.pos] {
						mc.no_cap_decl_depth.delete(lhs.name)
						if cap_val := parse_nonneg_int_literal(rhs.cap_expr) {
							mc.const_cap_slices[lhs.name] = ConstCapSlice{
								decl_depth: mc.loop_depth
								cap_val:    cap_val
							}
						} else {
							mc.const_cap_slices.delete(lhs.name)
						}
					} else {
						mc.no_cap_decl_depth.delete(lhs.name)
						mc.const_cap_slices.delete(lhs.name)
					}
				}
			}
		} else {
			for lhs in stmt.lefts {
				if lhs.kind == .ident {
					mc.no_cap_decl_depth.delete(lhs.name)
					mc.const_cap_slices.delete(lhs.name)
				}
			}
		}
	} else if stmt.lefts.len == stmt.rights.len {
		for i, lhs in stmt.lefts {
			if lhs.kind == .ident {
				rhs := unwrap_par_expr(stmt.rights[i])
				if rhs.kind == .array_init && (rhs.has_cap || rhs.has_len) {
					mc.no_cap_decl_depth.delete(lhs.name)
				}
				mc.const_cap_slices.delete(lhs.name)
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
			if expr.is_method && expr.name == 'set' && expr.args.len == 1 {
				recv := unwrap_par_expr(expr.left)
				if recv.kind == .selector_expr && recv.field_name == 'flags' {
					base := unwrap_par_expr(recv.expr)
					arg0 := unwrap_par_expr(expr.args[0].expr)
					is_noslices := (arg0.kind == .enum_val
						&& (arg0.val == 'noslices' || arg0.name == 'noslices'))
						|| (arg0.kind == .selector_expr && arg0.field_name == 'noslices')
					if base.kind == .ident && is_noslices {
						mc.const_cap_slices.delete(base.name)
					}
				}
			}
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
					} else if info := mc.const_cap_slices[expr.left.name] {
						if info.decl_depth < mc.loop_depth && !mc.const_cap_append_bounded(info) {
							mc.emit('mem-const-cap-grow-leak',
								mc.gc_none_severity('mem-const-cap-grow-leak'), expr.pos.line_nr,
								expr.pos.col,
								'slice declared with constant cap and appended with << in loop without .noslices leaks superseded backing arrays under -gc none; set flags.set(.noslices) or pre-size cap to input length')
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
				|| mc.gc_none_severity('mem-posix-stat-leak') != .off
				|| mc.gc_none_severity('mem-const-cap-grow-leak') != .off {
				mc.walk_stmts_value(expr.stmts, true)
			} else {
				mc.walk_expr(expr.expr)
			}
		}
		.block {
			if expr.is_unsafe && (mc.has_pointer_pair_checks()
				|| mc.gc_none_severity('mem-to-wide-buf-leak') != .off
				|| mc.gc_none_severity('mem-posix-stat-leak') != .off
				|| mc.gc_none_severity('mem-const-cap-grow-leak') != .off) {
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
			mut saved_const := mc.const_cap_slices.move()
			prev_cold := mc.in_cold_exit
			prev_loop := mc.loop_depth
			prev_guard := mc.guard_depth
			prev_base := mc.loop_iters_base
			mc.in_cold_exit = false
			mc.loop_depth = 0
			mc.guard_depth = 0
			mc.loop_iters_base = mc.loop_max_iters.len
			mc.walk_stmts(expr.decl.stmts)
			mc.loop_max_iters.trim(mc.loop_iters_base)
			mc.loop_iters_base = prev_base
			mc.guard_depth = prev_guard
			mc.loop_depth = prev_loop
			mc.in_cold_exit = prev_cold
			unsafe {
				mc.no_cap_decl_depth.free()
				mc.const_cap_slices.free()
			}
			mc.no_cap_decl_depth = saved_no_cap.move()
			mc.const_cap_slices = saved_const.move()
			unsafe {
				saved_no_cap.free()
				saved_const.free()
			}
		}
		else {}
	}
}

fn parse_nonneg_int_literal(raw &MemFlatNode) ?i64 {
	if isnil(raw) {
		return none
	}
	u := unwrap_par_expr(raw)
	if u.kind != .integer_literal || u.val == '' {
		return none
	}
	val := strconv.parse_int(u.val, 0, 64) or {
		msg := err.msg()
		unsafe {
			err.free()
			msg.free()
		}
		return none
	}
	if val < 0 {
		return none
	}
	return val
}

fn for_in_const_iters(stmt &MemFlatNode) i64 {
	if !stmt.is_range {
		return -1
	}
	lo := parse_nonneg_int_literal(stmt.cond) or { return -1 }
	hi := parse_nonneg_int_literal(stmt.high) or { return -1 }
	if hi < lo {
		return 0
	}
	return hi - lo
}

fn (mc &MemoryChecker) const_cap_append_bounded(info ConstCapSlice) bool {
	start := mc.loop_iters_base + info.decl_depth
	if info.decl_depth < 0 || mc.loop_max_iters.len <= start {
		return false
	}
	mut total := i64(1)
	for d := start; d < mc.loop_max_iters.len; d++ {
		bound := mc.loop_max_iters[d]
		if bound < 0 {
			return false
		}
		if bound == 0 {
			return true
		}
		if total > info.cap_val / bound {
			return false
		}
		total *= bound
	}
	return total <= info.cap_val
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
			.unsafe_expr {
				if (!isnil(stmt.expr) && expr_frees_or_panics_err(stmt.expr))
					|| stmts_free_or_propagate_err_in(stmt.stmts, or_stmts) {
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
