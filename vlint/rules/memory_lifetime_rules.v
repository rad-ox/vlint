module rules

import vlint.config

const lifetime_stored = u16(1)
const lifetime_borrowed = u16(2)
const lifetime_empty = u16(4)
const lifetime_owned = u16(8)
const lifetime_slice_unknown = u16(16)
const lifetime_slice = lifetime_borrowed | lifetime_empty | lifetime_owned | lifetime_slice_unknown
const lifetime_element_freed = u16(32)
const lifetime_owned_string = u16(64)
const lifetime_iteration_value = u16(128)
const lifetime_true = u16(256)
const lifetime_false = u16(512)
const lifetime_local_store = u16(1024)
const lifetime_not_cleared = u16(2048)

struct LifetimeLoop {
	stmt       &MemFlatNode
	defer_mark int
mut:
	exits map[uint]u16
}

struct LifetimeChecker {
	tree               &MemFlatTree
	push_free_sev      config.Severity
	borrowed_slice_sev config.Severity
	elem_deep_free_sev config.Severity
mut:
	defers        []&MemFlatNode
	loops         []LifetimeLoop
	running_defer bool
	trace         &LifetimeTrace = unsafe { nil } // Sites behind lifetime findings, with --trace.
	literals      map[uint]bool // Immutable declarations of bool.str(); independent of the path.
}

fn check_lifetime_rules(tree &MemFlatTree, mut mc MemoryChecker) {
	alias_sev := mc.severity('mem-unsafe-mut-alias-hazard')
	if alias_sev != .off && mc.src.contains('unsafe') {
		mut aliases := UnsafeAliasChecker{ severity: alias_sev }
		defer { unsafe { aliases.mutable_locals.free() } }
		aliases.visit(tree.root, false, mut mc)
	}
	if !mc.pol.gc_none || !mc.src.contains('free') {
		return
	}
	mut c := LifetimeChecker{
		tree:               tree
		push_free_sev:      mc.severity('mem-push-free-uaf')
		borrowed_slice_sev: mc.severity('mem-borrowed-slice-uaf')
		elem_deep_free_sev: mc.severity('mem-elem-deep-free-uaf')
	}
	if c.push_free_sev == .off && c.borrowed_slice_sev == .off && c.elem_deep_free_sev == .off {
		return
	}
	unsafe {
		c.defers.flags.set(.noslices)
		c.loops.flags.set(.noslices)
	}
	if mc.trace {
		c.trace = new_lifetime_trace()
	}
	defer {
		free_lifetime_trace(c.trace)
		unsafe {
			c.defers.free()
			c.loops.free()
			c.literals.free()
		}
	}
	c.functions(tree.root.stmts, mut mc)
	c.trace_attach(mut mc)
}

struct UnsafeAliasChecker {
	severity config.Severity
mut:
	mutable_locals map[uint]bool
}

fn (mut c UnsafeAliasChecker) visit(n &MemFlatNode, in_unsafe bool, mut mc MemoryChecker) {
	if isnil(n) || n == mc.tree.empty {
		return
	}
	inside := in_unsafe || n.kind == .unsafe_expr || (n.kind == .block && n.is_unsafe)
	if n.kind == .assign_stmt && n.op == .decl_assign {
		for i, lhs in n.lefts {
			// The parser records leading `mut` on the statement and later ones on the identifiers.
			if lhs.kind != .ident || lhs.is_blank_ident() || !(lhs.is_mut || (i == 0 && n.is_mut)) {
				continue
			}
			c.mutable_locals[uint(lhs)] = true
			if inside && n.lefts.len == n.rights.len && c.alias_of_immutable_ref(n.rights[i]) {
				mc.emit('mem-unsafe-mut-alias-hazard', c.severity, lhs.pos.line_nr, lhs.pos.col,
					'mutable alias of an immutable reference inside unsafe; keep the alias immutable or copy the value')
			}
		}
	}
	// Follow only syntax edges: a lowered identifier can also link to its initializer.
	if n.kind != .ident && !n.is_unsafe {
		c.visit(n.expr, inside, mut mc)
	}
	for child in [n.left, n.right, n.init, n.cond, n.inc, n.extra, n.arg, n.low, n.high, n.cap_expr,
		n.len_expr, n.init_expr, n.update_expr]! {
		c.visit(child, inside, mut mc)
	}
	if n.indices.len == 0 {
		c.visit(n.index, inside, mut mc)
	}
	body := if n.branches.len > 0 {
		n.branches
	} else if n.kind != .or_expr {
		n.stmts
	} else {
		mc.tree.empty.stmts
	}
	for children in [body, n.exprs, n.args, n.lefts, n.rights, n.fields, n.init_fields, n.lockeds,
		n.indices, n.keys, n.vals, n.fwidth_exprs, n.precision_exprs]! {
		for child in children {
			c.visit(child, inside, mut mc)
		}
	}
	// On an explicit or-expression the inner operand already owns the fallback.
	for child in n.or_block.stmts {
		c.visit(child, inside, mut mc)
	}
}

fn (c &UnsafeAliasChecker) alias_of_immutable_ref(raw &MemFlatNode) bool {
	rhs := unwrap_par_expr(raw)
	source := if rhs.kind == .cast_expr && rhs.typ.is_any_kind_of_pointer() && !rhs.has_arg
		&& rhs.or_block.kind == .absent {
		unwrap_par_expr(rhs.expr)
	} else {
		rhs
	}
	if source.kind != .ident || source.or_block.kind != .absent {
		return false
	}
	binding := source.bound_var() or { return false }
	return !binding.is_mut && !c.mutable_locals[uint(binding)]
		&& lifetime_reference_binding(binding, 32)
}

fn lifetime_reference_binding(binding &MemFlatNode, fuel int) bool {
	if fuel == 0 {
		return false
	}
	if string(binding.typ).starts_with('&') {
		return true
	}
	init := unwrap_par_expr(binding.expr)
	if init.or_block.kind != .absent {
		return false
	}
	match init.kind {
		.prefix_expr {
			return init.op == .amp
		}
		.cast_expr {
			return string(init.typ).starts_with('&') && unwrap_par_expr(init.expr).kind != .nil
		}
		.ident {
			source := init.bound_var() or { return false }
			return lifetime_reference_binding(source, fuel - 1)
		}
		else {}
	}
	return false
}

fn (mut c LifetimeChecker) functions(stmts []&MemFlatNode, mut mc MemoryChecker) {
	for stmt in stmts {
		match stmt.kind {
			.fn_decl { c.function_body(stmt, mut mc) }
			.block { c.functions(stmt.stmts, mut mc) }
			else {}
		}
	}
}

fn (mut c LifetimeChecker) function_body(decl &MemFlatNode, mut mc MemoryChecker) {
	mut facts := map[uint]u16{}
	defer { unsafe { facts.free() } }
	for param in decl.params {
		if param.typ.idx() == '[]string' {
			facts[uint(param)] = lifetime_borrowed
		}
	}
	c.trace_begin_function(decl.params)
	c.scope(decl.stmts, mut facts, mut mc)
}

fn lifetime_binding(raw &MemFlatNode) uint {
	n := unwrap_par_expr(raw)
	if n.kind == .ident {
		if binding := n.bound_var() {
			return uint(binding)
		}
	}
	return 0
}

fn set_lifetime_fact(mut facts map[uint]u16, key uint, value u16) {
	if key == 0 {
		return
	}
	if value == 0 {
		facts.delete(key)
	} else {
		facts[key] = value
	}
}

fn merge_lifetime_facts(mut facts map[uint]u16, other map[uint]u16) {
	// Each bit records a possible state; branches start from independent copies.
	for key, value in other {
		facts[key] = facts[key] | value
	}
}

fn (mut c LifetimeChecker) scope(stmts []&MemFlatNode, mut facts map[uint]u16, mut mc MemoryChecker) bool {
	mark := c.defers.len
	defer { c.defers.trim(mark) }
	for stmt in stmts {
		match stmt.kind {
			.defer_stmt {
				c.defers << stmt
			}
			.return_stmt {
				for expr in stmt.exprs {
					c.expression(expr, mut facts, mut mc)
				}
				if !c.running_defer {
					c.run_defers(0, mut facts, mut mc)
				}
				return false
			}
			else {
				if !c.statement(stmt, mut facts, mut mc) {
					return false
				}
			}
		}
	}
	c.run_defers(mark, mut facts, mut mc)
	return true
}

fn (mut c LifetimeChecker) run_defers(mark int, mut facts map[uint]u16, mut mc MemoryChecker) {
	if c.defers.len == mark {
		return
	}
	was_running := c.running_defer
	c.running_defer = true
	defer { c.running_defer = was_running }
	for i := c.defers.len - 1; i >= mark; i-- {
		c.scope(c.defers[i].stmts, mut facts, mut mc)
	}
}

fn (mut c LifetimeChecker) statement(stmt &MemFlatNode, mut facts map[uint]u16, mut mc MemoryChecker) bool {
	match stmt.kind {
		.block {
			if stmt.branches.len != 0 {
				return c.branches(stmt, mut facts, mut mc)
			}
			return c.scope(stmt.stmts, mut facts, mut mc)
		}
		.assign_stmt {
			for rhs in stmt.rights {
				c.expression(rhs, mut facts, mut mc)
			}
			c.assignment(stmt, mut facts, mc.pol)
		}
		.expr_stmt, .assert_stmt {
			return c.expression(stmt.expr, mut facts, mut mc)
		}
		.for_stmt, .for_c_stmt, .for_in_stmt {
			if stmt.has_init {
				c.statement(stmt.init, mut facts, mut mc)
			}
			c.expression(stmt.cond, mut facts, mut mc)
			mut body := facts.clone()
			defer { unsafe { body.free() } }
			before := c.trace_fork()
			if stmt.kind == .for_in_stmt && !stmt.is_range
				&& facts[lifetime_binding(stmt.cond)] & lifetime_slice != 0 {
				set_lifetime_fact(mut body, uint(stmt.left), lifetime_iteration_value)
				if !isnil(c.trace) {
					c.trace_forget(uint(stmt.left))
				}
			}
			c.loops << LifetimeLoop{ stmt: stmt, defer_mark: c.defers.len }
			c.trace_enter_loop()
			continues := c.scope(stmt.stmts, mut body, mut mc)
			last := c.loops.len - 1
			walked := c.trace_rewind(before)
			if continues {
				merge_lifetime_facts(mut facts, body)
				c.trace_join(walked)
			} else {
				free_lifetime_path(walked)
			}
			merge_lifetime_facts(mut facts, c.loops[last].exits)
			c.trace_leave_loop()
			unsafe { c.loops[last].exits.free() }
			c.loops.trim(last)
		}
		.branch_stmt {
			if stmt.label == '' && c.loops.len > 0 && !c.running_defer {
				last := c.loops.len - 1
				c.run_defers(c.loops[last].defer_mark, mut facts, mut mc)
				merge_lifetime_facts(mut c.loops[last].exits, facts)
				c.trace_break()
				return false
			}
		}
		else {}
	}
	return true
}

fn (mut c LifetimeChecker) expression(raw &MemFlatNode, mut facts map[uint]u16, mut mc MemoryChecker) bool {
	expr := unwrap_par_expr(raw)
	match expr.kind {
		.infix_expr {
			if expr.op == .left_shift {
				if c.push_free_sev != .off && lifetime_binding(expr.right) != 0
					&& !c.literals[lifetime_binding(expr.right)] && !c.is_slice_concat(expr, facts) {
					if lifetime_is_local_slice(expr.left) {
						// Keep the destination so its earlier deferred cleanup can discharge this store.
						facts[uint(expr)] = lifetime_local_store
					} else {
						mark_lifetime_store(expr.right, mut facts)
						c.trace_store(expr.right, expr)
					}
				}
				key := lifetime_binding(expr.left)
				state := facts[key]
				if key != 0 {
					value := if state & lifetime_slice != 0 {
						c.append_element_state(expr.right, facts)
					} else {
						u16(0)
					}
					set_lifetime_fact(mut facts, key, (state & ~lifetime_empty) | value | lifetime_not_cleared)
					if value == lifetime_borrowed {
						c.trace_borrow(key, expr, lifetime_borrowed_append_message)
					} else if !isnil(c.trace) && state & lifetime_slice != 0
						&& c.is_shallow_clone(unwrap_lifetime_value(expr.right), facts) {
						c.trace_borrow(key, expr, lifetime_clone_message)
					}
				}
			}
		}
		.call_expr {
			if expr.is_method && expr.args.len == 0 {
				if expr.name == 'free' {
					c.check_free(expr, mut facts, mut mc)
				} else if expr.name == 'clear' {
					key := lifetime_binding(expr.left)
					state := facts[key]
					if state & lifetime_slice != 0 {
						facts[key] = (state & ~(lifetime_slice | lifetime_element_freed)) | lifetime_empty
						c.trace_clear(key)
					}
					if lifetime_is_local_slice(expr.left) {
						facts[key] = facts[key] & ~lifetime_not_cleared
					}
				}
			}
		}
		.unsafe_expr, .lock_expr, .block {
			return c.scope(expr.stmts, mut facts, mut mc)
		}
		.if_expr, .match_expr, .select_expr {
			return c.branches(expr, mut facts, mut mc)
		}
		else {}
	}
	if expr.or_block.kind == .block {
		mut failure := facts.clone()
		defer { unsafe { failure.free() } }
		before := c.trace_fork()
		continues := c.scope(expr.or_block.stmts, mut failure, mut mc)
		failed := c.trace_rewind(before)
		if continues {
			merge_lifetime_facts(mut facts, failure)
			c.trace_join(failed)
		} else {
			free_lifetime_path(failed)
		}
	} else if expr.or_block.kind == .propagate && !c.running_defer && c.defers.len != 0 {
		mut failure := facts.clone()
		defer { unsafe { failure.free() } }
		before := c.trace_fork()
		c.run_defers(0, mut failure, mut mc)
		free_lifetime_path(c.trace_rewind(before))
	}
	return true
}

fn (mut c LifetimeChecker) branches(expr &MemFlatNode, mut facts map[uint]u16, mut mc MemoryChecker) bool {
	if c.running_defer && expr.kind == .if_expr && expr.branches.len == 1 && !expr.has_else {
		branch := expr.branches[0]
		cond := unwrap_par_expr(branch.cond)
		if cond.kind == .prefix_expr && cond.op == .not {
			flag := lifetime_rollback_flag(cond.right, facts)
			if flag == lifetime_true {
				return true
			}
			if flag == lifetime_false {
				return c.scope(branch.stmts, mut facts, mut mc)
			}
		}
	}
	mut joined := map[uint]u16{}
	mut path := map[uint]u16{}
	defer {
		unsafe {
			path.free()
			joined.free()
		}
	}
	mut continues := expr.kind in [.if_expr, .block] && !expr.has_else
	base := c.trace_fork()
	defer { free_lifetime_path(base) }
	sites := c.trace_unreached()
	if continues {
		merge_lifetime_facts(mut joined, facts)
		c.trace_collect(sites)
	}
	for branch in expr.branches {
		path.clear()
		merge_lifetime_facts(mut path, facts)
		c.trace_restart(base)
		if expr.kind == .if_expr && branch.cond.kind == .if_guard_expr && branch.cond.vars.len == 1 {
			state := c.slice_init_state(branch.cond.expr, path, mc.pol)
			set_lifetime_fact(mut path, uint(branch.cond.vars[0]), state)
			if !isnil(c.trace) {
				c.trace_forget(uint(branch.cond.vars[0]))
				if state & lifetime_borrowed != 0 {
					c.trace_borrow(uint(branch.cond.vars[0]), branch.cond.vars[0], lifetime_borrow_message)
				}
			}
		}
		falls_through := if branch.kind == .block && branch.branches.len != 0 {
			c.branches(branch, mut path, mut mc)
		} else {
			c.scope(branch.stmts, mut path, mut mc)
		}
		if falls_through {
			continues = true
			merge_lifetime_facts(mut joined, path)
			c.trace_collect(sites)
		}
	}
	c.trace_continue_with(sites)
	facts.clear()
	merge_lifetime_facts(mut facts, joined)
	return continues
}

fn lifetime_rollback_flag(raw &MemFlatNode, facts map[uint]u16) u16 {
	expr := unwrap_par_expr(raw)
	if binding := expr.bound_var() {
		if binding.expr.kind == .bool_literal && binding.expr.val == 'false'
			&& binding.references == binding.local_flag_uses {
			return facts[uint(binding)] & (lifetime_true | lifetime_false)
		}
	}
	return 0
}

// is_literal_bool_str reports whether the initializer calls the builtin bool.str(),
// which returns a literal: retaining and freeing it is harmless.
fn (c &LifetimeChecker) is_literal_bool_str(raw &MemFlatNode) bool {
	init := unwrap_par_expr(raw)
	return init.kind == .call_expr && init.is_method && init.name == 'str' && init.args.len == 0
		&& c.is_builtin_bool(init.left, 12)
}

// is_builtin_bool rejects aliases, which may define their own str().
fn (c &LifetimeChecker) is_builtin_bool(raw &MemFlatNode, fuel int) bool {
	if fuel == 0 {
		return false
	}
	expr := unwrap_par_expr(raw)
	match expr.kind {
		.bool_literal {
			return true
		}
		.prefix_expr {
			// Negation keeps an alias type.
			return expr.op == .not && c.is_builtin_bool(expr.right, fuel - 1)
		}
		.infix_expr {
			return expr.op in [.eq, .ne, .lt, .le, .gt, .ge, .key_in, .not_in]
				|| (expr.op in [.and, .logical_or] && c.is_builtin_bool(expr.left, fuel - 1)
					&& c.is_builtin_bool(expr.right, fuel - 1))
		}
		else {}
	}
	if binding := expr.bound_var() {
		if c.is_builtin_bool(binding.expr, fuel - 1) {
			return true
		}
	}
	return c.is_locally_typed(expr, 12) && c.tree.memory_expr_type(expr, 12) == MemFlatType('bool')
}

// is_locally_typed follows the edges of memory_expr_type and rejects those that reach a
// call, whose declaration is found by scanning the file: such receivers stay unproven.
fn (c &LifetimeChecker) is_locally_typed(raw &MemFlatNode, fuel int) bool {
	if fuel == 0 {
		return false
	}
	expr := unwrap_par_expr(raw)
	if expr.typ != MemFlatType('') {
		return true
	}
	match expr.kind {
		.ident {
			if !isnil(expr.decl) && expr.decl.kind == .for_in_stmt && !expr.decl.is_range {
				return c.is_locally_typed(expr.decl.cond, fuel - 1)
			}
			if voidptr(expr.expr) != voidptr(c.tree.empty) {
				return c.is_locally_typed(expr.expr, fuel - 1)
			}
			if binding := expr.bound_var() {
				return c.is_locally_typed(binding, fuel - 1)
			}
		}
		.selector_expr {
			return c.is_locally_typed(expr.expr, fuel - 1)
		}
		.index_expr {
			return c.is_locally_typed(expr.left, fuel - 1)
		}
		else {}
	}
	return false
}

fn mark_lifetime_store(rhs &MemFlatNode, mut facts map[uint]u16) {
	key := lifetime_binding(rhs)
	if key != 0 {
		facts[key] = facts[key] | lifetime_stored
	}
}

fn (c &LifetimeChecker) is_slice_concat(append &MemFlatNode, facts map[uint]u16) bool {
	// A slice on the right may be one nested element or a concatenated slice.
	// Concatenation copies the elements, not the right-hand slice descriptor.
	// A free() call alone does not disambiguate: V can auto-reference a scalar u8.
	left := c.append_type(append.left, facts)
	right := c.append_type(append.right, facts)
	return left.starts_with('[]') && left == right
}

fn (c &LifetimeChecker) append_type(expr &MemFlatNode, facts map[uint]u16) string {
	if facts[lifetime_binding(expr)] & lifetime_slice != 0 {
		return '[]string'
	}
	return c.tree.fully_unaliased_type(c.tree.memory_expr_type(expr, 12)).idx()
}

fn (mut c LifetimeChecker) assignment(stmt &MemFlatNode, mut facts map[uint]u16, pol config.Policy) {
	tracing := !isnil(c.trace)
	// The snapshot is taken before the first destination changes.
	sources := if tracing { c.trace_sources(stmt) } else { []u32{} }
	defer {
		if tracing {
			unsafe { sources.free() }
		}
	}
	for i, lhs in stmt.lefts {
		rhs := if stmt.lefts.len == stmt.rights.len { stmt.rights[i] } else { c.tree.empty }
		if lhs.kind == .index_expr {
			if c.push_free_sev != .off && !c.literals[lifetime_binding(rhs)]
				&& c.is_lifetime_map(lhs.left, 12) {
				mark_lifetime_store(rhs, mut facts)
				c.trace_store(rhs, lhs)
			}
			continue
		}
		if lhs.kind != .ident || lhs.is_blank_ident() {
			continue
		}
		key := if stmt.op == .decl_assign { uint(lhs) } else { lifetime_binding(lhs) }
		// A leading `mut`, and every C-style loop initializer, marks the statement.
		if stmt.op == .decl_assign && c.push_free_sev != .off && !stmt.is_mut && !lhs.is_mut
			&& c.is_literal_bool_str(rhs) {
			c.literals[key] = true
		}
		mut state := c.slice_init_state(rhs, facts, pol)
		if state == 0 && facts[key] & lifetime_slice != 0 {
			state = lifetime_slice_unknown
		} else if state == 0 && c.has_owned_string(rhs, facts) {
			state = lifetime_owned_string
		}
		if stmt.op == .decl_assign && rhs.kind == .array_init {
			state |= lifetime_not_cleared
		}
		value := unwrap_par_expr(rhs)
		if value.kind == .bool_literal || facts[key] & (lifetime_true | lifetime_false) != 0 {
			state |= if value.kind != .bool_literal {
				lifetime_true | lifetime_false
			} else if value.val == 'true' {
				lifetime_true
			} else {
				lifetime_false
			}
		}
		if stmt.op != .decl_assign {
			for site, flag in facts {
				if flag & lifetime_local_store != 0 {
					append := unsafe { &MemFlatNode(site) }
					if lifetime_binding(append.right) == key {
						facts[site] = 0
					}
				}
			}
		}
		if tracing {
			c.trace_assign(stmt, lhs, rhs, key, state, facts, sources[i] or {
				lifetime_unknown_origin
			})
		}
		set_lifetime_fact(mut facts, key, state)
	}
}

fn memory_decl_return(stmts []&MemFlatNode, call &MemFlatNode, receiver string) MemFlatType {
	for stmt in stmts {
		if stmt.kind == .fn_decl && stmt.language == .v && stmt.is_method == call.is_method
			&& (stmt.name == call.name || stmt.short_name == call.name)
			&& (!call.is_method || stmt.receiver.typ.idx() == receiver) {
			return stmt.return_type
		}
		if stmt.kind == .block {
			typ := memory_decl_return(stmt.stmts, call, receiver)
			if typ.idx() != '' {
				return typ
			}
		}
	}
	return MemFlatType('')
}

fn (t &MemFlatTree) memory_expr_type(raw &MemFlatNode, fuel int) MemFlatType {
	typ := t.memory_raw_expr_type(raw, fuel)
	expr := unwrap_par_expr(raw)
	return if expr.or_block.kind != .absent {
		typ.clear_flag(.result).clear_flag(.option)
	} else {
		typ
	}
}

fn (t &MemFlatTree) memory_raw_expr_type(raw &MemFlatNode, fuel int) MemFlatType {
	if fuel == 0 {
		return MemFlatType('')
	}
	expr := unwrap_par_expr(raw)
	if expr.typ != MemFlatType('') {
		return expr.typ
	}
	match expr.kind {
		.ident {
			if !isnil(expr.decl) && expr.decl.kind == .for_in_stmt && !expr.decl.is_range {
				iterable := t.fully_unaliased_type(t.memory_expr_type(expr.decl.cond, fuel - 1))
				info := t.sym(iterable)
				if info.kind == .map {
					return if voidptr(expr.decl.left) == voidptr(expr) {
						info.value_type
					} else {
						info.key_type
					}
				}
				return if voidptr(expr.decl.left) == voidptr(expr) {
					info.elem_type
				} else {
					MemFlatType('int')
				}
			}
			if voidptr(expr.expr) != voidptr(t.empty) {
				return t.memory_expr_type(expr.expr, fuel - 1)
			}
			if b := expr.bound_var() {
				return t.memory_expr_type(b, fuel - 1)
			}
		}
		.call_expr {
			if expr.language != .v || expr.has_local_callee {
				return MemFlatType('')
			}
			if !expr.is_method {
				return memory_decl_return(t.root.stmts, expr, '')
			}
			raw_receiver := t.memory_expr_type(expr.left, fuel - 1)
			if raw_receiver.idx() == '' {
				return MemFlatType('')
			}
			declared := memory_decl_return(t.root.stmts, expr, raw_receiver.idx())
			if declared.idx() != '' {
				return declared
			}
			receiver := t.fully_unaliased_type(raw_receiver)
			if receiver.idx() == 'string' {
				match expr.name {
					'bytes' { return MemFlatType('[]u8') }
					'runes' { return MemFlatType('[]rune') }
					'split', 'split_any', 'split_into_lines', 'fields' {
						return MemFlatType('[]string')
					}
					else {
						if scoped_string_result_method(expr.name) || is_borrowing_string_method(expr.name) {
							return MemFlatType('string')
						}
					}
				}
			}
			if expr.name == 'clone' && t.sym(receiver).kind in [.array, .map] {
				return receiver
			}
		}
		.selector_expr {
			receiver := t.memory_expr_type(expr.expr, fuel - 1)
			info := t.sym(t.fully_unaliased_type(MemFlatType(receiver.idx())))
			for field in info.fields {
				if field.name == expr.field_name {
					return field.typ
				}
			}
		}
		.index_expr {
			receiver := t.memory_expr_type(expr.left, fuel - 1)
			if expr.index.kind == .range_expr {
				return receiver
			}
			info := t.sym(t.fully_unaliased_type(receiver))
			return if info.kind == .map { info.value_type } else { info.elem_type }
		}
		.string_literal, .string_inter_literal {
			return MemFlatType('string')
		}
		.array_init {
			if !expr.is_fixed && expr.exprs.len > 0 {
				elem := unwrap_par_expr(expr.exprs[0])
				if elem.kind == .integer_literal {
					return MemFlatType('[]int')
				}
				if elem.kind in [.string_literal, .string_inter_literal] {
					return MemFlatType('[]string')
				}
			}
		}
		.infix_expr {
			if expr.op == .plus && (t.memory_expr_type(expr.left, fuel - 1).idx() == 'string'
				|| t.memory_expr_type(expr.right, fuel - 1).idx() == 'string') {
				return MemFlatType('string')
			}
		}
		.prefix_expr {
			if expr.op == .amp {
				typ := t.memory_expr_type(expr.right, fuel - 1)
				if t.sym(typ).kind == .struct_ {
					return typ
				}
			}
		}
		.if_guard_expr, .or_expr, .postfix_expr {
			typ := t.memory_expr_type(expr.expr, fuel - 1)
			return if expr.kind != .postfix_expr || expr.op == .not {
				typ.clear_flag(.result).clear_flag(.option)
			} else {
				typ
			}
		}
		.unsafe_expr, .dump_expr {
			return t.memory_expr_type(expr.expr, fuel - 1)
		}
		else {}
	}
	return MemFlatType('')
}

fn (c &LifetimeChecker) is_lifetime_map(raw &MemFlatNode, fuel int) bool {
	if fuel == 0 {
		return false
	}
	expr := unwrap_par_expr(raw)
	if expr.kind == .map_init || c.tree.sym(c.tree.fully_unaliased_type(c.tree.memory_expr_type(expr, fuel))).kind == .map {
		return true
	}
	if expr.kind == .ident {
		if binding := expr.bound_var() {
			return c.is_lifetime_map(binding.expr, fuel - 1)
		}
	}
	return false
}

fn (c &LifetimeChecker) has_string_map_keys(raw &MemFlatNode, fuel int) bool {
	if fuel == 0 {
		return false
	}
	expr := unwrap_par_expr(raw)
	info := c.tree.sym(c.tree.memory_expr_type(expr, fuel))
	if info.key_type == MemFlatType('string') {
		return true
	}
	if expr.kind == .map_init && expr.keys.len > 0 {
		return c.tree.memory_expr_type(expr.keys[0], fuel - 1) == MemFlatType('string')
	}
	if expr.kind == .ident {
		if binding := expr.bound_var() {
			return c.has_string_map_keys(binding.expr, fuel - 1)
		}
	}
	return false
}

fn (c &LifetimeChecker) slice_init_state(raw &MemFlatNode, facts map[uint]u16, pol config.Policy) u16 {
	expr := unwrap_par_expr(raw)
	match expr.kind {
		.ident {
			if facts[lifetime_binding(expr)] & lifetime_slice != 0 {
				return lifetime_borrowed
			}
		}
		.array_init {
			if expr.is_fixed {
				return 0
			}
			if expr.typ.idx() == '[]string' || (expr.typ.idx() == '' && expr.exprs.len > 0
				&& expr.exprs[0].kind in [.string_literal, .string_inter_literal]) {
				if expr.has_len && expr.len_expr.kind == .integer_literal && expr.len_expr.val == '0' {
					return lifetime_empty
				}
				if expr.has_len || expr.has_update_expr {
					return lifetime_borrowed
				}
				mut state := lifetime_empty
				for elem in expr.exprs {
					if !c.has_owned_string(elem, facts) {
						return lifetime_borrowed
					}
					state = lifetime_owned
				}
				return state
			}
		}
		.call_expr {
			if expr.is_method {
				receiver := c.tree.memory_expr_type(expr.left, 12).idx()
				if expr.name in ['split', 'split_into_lines', 'fields']
					&& receiver in ['', 'string'] {
					return lifetime_owned
				}
				if expr.name == 'keys' && c.has_string_map_keys(expr.left, 12) {
					return lifetime_owned
				}
			} else if expr.name in pol.owned_string_slice_ctors {
				return lifetime_owned
			}
		}
		.index_expr {
			if expr.index.kind == .range_expr && facts[lifetime_binding(expr.left)] & lifetime_slice != 0 {
				return lifetime_borrowed
			}
			if c.tree.memory_expr_type(expr, 12).idx() == '[]string' {
				return lifetime_borrowed
			}
		}
		.selector_expr {
			if c.tree.memory_expr_type(expr, 12).idx() == '[]string' {
				return lifetime_borrowed
			}
		}
		.unsafe_expr, .if_guard_expr {
			return c.slice_init_state(expr.expr, facts, pol)
		}
		else {}
	}
	return if c.tree.memory_expr_type(expr, 12).idx() == '[]string' {
		lifetime_slice_unknown
	} else {
		u16(0)
	}
}

fn (c &LifetimeChecker) has_owned_string(raw &MemFlatNode, facts map[uint]u16) bool {
	expr := unwrap_par_expr(raw)
	return expr.kind == .string_inter_literal
		|| (expr.kind == .infix_expr && expr.op == .plus && c.tree.memory_expr_type(expr, 12).idx() == 'string')
		|| (expr.kind == .ident && facts[lifetime_binding(expr)] & lifetime_owned_string != 0)
		|| (expr.kind == .call_expr && expr.is_method
			&& expr.name in ['clone', 'str', 'to_lower', 'to_upper', 'replace', 'bytestr']
			&& facts[lifetime_binding(expr.left)] & lifetime_slice == 0)
}

fn is_borrowing_string_method(name string) bool {
	return name in ['trim_space', 'trim_left', 'trim_right', 'trim', 'substr', 'substr_unsafe',
		'after', 'before', 'all_before', 'all_before_last', 'all_after', 'all_after_last']
}

fn (c &LifetimeChecker) append_element_state(raw &MemFlatNode, facts map[uint]u16) u16 {
	expr := unwrap_par_expr(raw)
	if c.has_owned_string(expr, facts) {
		return lifetime_owned
	}
	if expr.kind == .call_expr && !(expr.is_method && is_borrowing_string_method(expr.name)
		&& c.tree.memory_expr_type(expr.left, 12).idx() == 'string') {
		return lifetime_slice_unknown
	}
	return lifetime_borrowed
}

fn lifetime_is_local_slice(raw &MemFlatNode) bool {
	expr := unwrap_par_expr(raw)
	if binding := expr.bound_var() {
		init := unwrap_par_expr(binding.expr)
		// Any reference other than append, len/cap or explicit cleanup can expose the slice.
		return init.kind == .array_init && !init.is_fixed
			&& binding.references == binding.local_slice_uses
	}
	return false
}

fn (mut c LifetimeChecker) check_free(call &MemFlatNode, mut facts map[uint]u16, mut mc MemoryChecker) {
	target := unwrap_par_expr(call.left)
	key := lifetime_binding(target)
	state := facts[key]
	backing := lifetime_binding(array_backing_free_target(call, c.tree.empty))
	cleared := key != 0 && state & lifetime_not_cleared == 0 && lifetime_is_local_slice(target)
	mut retained := state & lifetime_stored != 0
	for site, flag in facts {
		if flag & lifetime_local_store == 0 {
			continue
		}
		append := unsafe { &MemFlatNode(site) }
		dst := lifetime_binding(append.left)
		if c.running_defer && (dst == backing || (dst == key && cleared)) {
			facts[site] = 0
		} else if lifetime_binding(append.right) == key {
			retained = true
		}
	}
	if retained {
		emit_lifetime('mem-push-free-uaf', c.push_free_sev, call,
			'value retained in a slice or map is freed under -gc none', mut mc)
		c.trace_free(call, key, facts)
	}
	if state & lifetime_borrowed != 0 {
		emit_lifetime('mem-borrowed-slice-uaf', c.borrowed_slice_sev, call,
			'[]string.free() frees every element under -gc none; use (&array(&xs)).free() for borrowed elements',
			mut mc)
		c.trace_borrowed_free(call, key)
	}
	if state & lifetime_element_freed != 0 {
		emit_lifetime('mem-elem-deep-free-uaf', c.elem_deep_free_sev, call,
			'[]string.free() double-frees elements already freed in loop under -gc none; use (&array(&xs)).free()',
			mut mc)
		c.trace_deep_free(call, key)
	}
	if c.elem_deep_free_sev == .off || c.loops.len == 0 {
		return
	}
	if target.kind == .index_expr {
		base := lifetime_binding(target.left)
		if facts[base] & lifetime_slice != 0 {
			facts[base] = facts[base] | lifetime_element_freed
			c.trace_element_free(base, call)
		}
	} else if state & lifetime_iteration_value != 0 {
		for loop in c.loops {
			if loop.stmt.kind == .for_in_stmt && uint(loop.stmt.left) == key {
				base := lifetime_binding(loop.stmt.cond)
				facts[base] = facts[base] | lifetime_element_freed
				c.trace_element_free(base, call)
				break
			}
		}
	}
}

fn emit_lifetime(id string, sev config.Severity, expr &MemFlatNode, msg string, mut mc MemoryChecker) {
	if sev == .off {
		return
	}
	for finding in mc.findings {
		if finding.rule_id == id && finding.line == expr.pos.line_nr + 1
			&& finding.col == expr.pos.col + 1 {
			return
		}
	}
	mc.emit(id, sev, expr.pos.line_nr, expr.pos.col, msg)
}
