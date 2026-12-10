module rules

import arena
import strconv
import v.token

enum HwIssue {
	double_push
	wrong_pop
	active_destroy
	open_push
	dead_payload
	dead_growth
	erased_guard
	offset_bounds
	dead_view
}

struct HwFinding {
	issue HwIssue
	pos   MemFlatPos
}

struct HwOptions {
	protocol bool
	payload  bool
	direct   bool
	view     bool
	alloc    bool
}

struct HwField {
	root uint
	name string
	key  uint
}

struct HwChecker {
	tree &MemFlatTree
	opts HwOptions
mut:
	fields           []HwField
	findings         []HwFinding
	reported         map[u64]bool
	allocation_paths map[int]u8
	arena_owned      map[int]bool
	splits           int
	incomplete       bool
}

enum HwStorageKind {
	other
	array
	map_
}

// A binding points to storage, so reassigning an owner does not retarget existing views.
struct HwValue {
	handle  uint
	storage uint
	view    bool
}

struct HwObject {
	kind      HwStorageKind
	arena_key uint
	owned     bool
	mut_param uint
mut:
	dead bool
}

struct HwGrowth {
	storage   uint
	arena_key uint
	mut_param uint
mut:
	dead bool
}

struct HwPush {
	handle uint
	pos    MemFlatPos
}

struct HwDefer {
	node  &MemFlatNode
	depth int
}

struct HwPredicate {
	expr      &MemFlatNode
	truth     bool
	assertion bool
}

struct HwReturn {
	value HwValue
	pos   MemFlatPos
}

enum HwFlow {
	next
	returned
	break_
	continue_
	abort
}

struct HwState {
mut:
	values     map[uint]HwValue
	objects    map[uint]HwObject
	managed    map[uint]bool
	stack      []HwPush
	defers     []HwDefer
	predicates []HwPredicate
	growth     []HwGrowth
	returned   []HwReturn
	flow       HwFlow
}

struct HwLoop {
	node   &MemFlatNode
	index  uint
	start  &MemFlatNode
	end    &MemFlatNode
	direct bool
}

fn (s &HwState) fork() HwState {
	return HwState{
		values:     s.values.clone()
		objects:    s.objects.clone()
		managed:    s.managed.clone()
		stack:      s.stack.clone()
		defers:     s.defers.clone()
		predicates: s.predicates.clone()
		growth:     s.growth.clone()
		returned:   s.returned.clone()
	}
}

fn (s &HwState) active() uint {
	return if s.stack.len == 0 { 0 } else { s.stack.last().handle }
}

fn (s &HwState) pushed(handle uint) bool {
	for frame in s.stack {
		if frame.handle == handle {
			return true
		}
	}
	return false
}

fn (s &HwState) truth(raw &MemFlatNode) ?bool {
	n := unwrap_par_expr(raw)
	if n.kind == .bool_literal {
		return n.val == 'true'
	}
	if n.kind == .prefix_expr && n.op == .not {
		return !(s.truth(n.right)?)
	}
	key := lifetime_binding(n)
	if key > 0 {
		for p in s.predicates {
			if !p.assertion && lifetime_binding(p.expr) == key {
				return p.truth
			}
		}
	}
	return none
}

fn (mut s HwState) assume(raw &MemFlatNode, truth bool) {
	n := unwrap_par_expr(raw)
	if n.kind == .prefix_expr && n.op == .not {
		s.assume(n.right, !truth)
		return
	}
	s.predicates << HwPredicate{n, truth, false}
}

fn (mut s HwState) forget(ident &MemFlatNode) {
	if ident.kind != .ident || ident.name == '_' {
		return
	}
	mut count := 0
	for p in s.predicates {
		if !expr_uses_ident(p.expr, ident.name) {
			s.predicates[count] = p
			count++
		}
	}
	s.predicates.trim(count)
}

fn (t &MemFlatTree) hw_arena_type(typ MemFlatType) bool {
	name := typ.idx()
	if name == 'arena.Arena' {
		return true
	}
	return name.ends_with('.Arena') && t.imports[unsafe { name.substr_unsafe(0, name.len - 6) }] == 'arena'
}

fn (t &MemFlatTree) hw_imports_arena() bool {
	for _, path in t.imports {
		if path == 'arena' {
			return true
		}
	}
	return false
}

fn (t &MemFlatTree) hw_storage_kind(typ MemFlatType) HwStorageKind {
	return match t.sym(t.fully_unaliased_type(typ)).kind {
		.array { .array }
		.map { .map_ }
		else { .other }
	}
}

fn (mut c HwChecker) report(issue HwIssue, pos MemFlatPos) {
	key := (u64(u32(pos.pos)) << 8) | u64(issue)
	if key !in c.reported {
		c.reported[key] = true
		c.findings << HwFinding{issue, pos}
	}
}

fn (mut c HwChecker) handle(raw &MemFlatNode, s &HwState) uint {
	n := unwrap_par_expr(raw)
	if n.kind == .prefix_expr && n.op == .amp {
		return c.handle(n.right, s)
	}
	if n.kind == .ident {
		key := lifetime_binding(n)
		return s.values[key].handle
	}
	if n.kind == .selector_expr && c.tree.hw_arena_type(c.tree.memory_expr_type(n, 12)) {
		root := lifetime_binding(n.expr)
		if root != 0 {
			for field in c.fields {
				if field.root == root && field.name == n.field_name {
					return field.key
				}
			}
			c.fields << HwField{root, n.field_name, uint(n)}
			return uint(n)
		}
	}
	return 0
}

fn hw_unsafe_result(n &MemFlatNode) &MemFlatNode {
	if n.stmts.len > 0 && n.stmts.last().kind == .expr_stmt {
		return n.stmts.last().expr
	}
	return n.expr
}

fn (mut c HwChecker) value(raw &MemFlatNode, s &HwState) HwValue {
	n := unwrap_par_expr(raw)
	if n.kind == .ident {
		return s.values[lifetime_binding(n)]
	}
	if n.kind == .index_expr && n.index.kind == .range_expr {
		owner := c.value(n.left, s)
		return HwValue{
			storage: owner.storage
			view:    true
		}
	}
	if n.kind == .unsafe_expr || (n.kind == .block && n.is_unsafe) {
		return c.value(hw_unsafe_result(n), s)
	}
	if n.kind in [.or_expr, .dump_expr] {
		return c.value(n.expr, s)
	}
	return HwValue{
		handle: c.handle(n, s)
	}
}

fn (c &HwChecker) is_allocation(n &MemFlatNode) bool {
	return match n.kind {
		.array_init { !n.is_fixed }
		.map_init, .string_inter_literal { true }
		.call_expr {
			n.name == 'strings.new_builder' || (n.is_method
				&& n.name in ['clone', 'split', 'split_any', 'split_into_lines', 'bytes'])
		}
		.prefix_expr { n.op == .amp && unwrap_par_expr(n.right).kind == .struct_init }
		.infix_expr { n.op == .plus && c.tree.memory_expr_type(n, 12).idx() == 'string' }
		else { false }
	}
}

fn (mut c HwChecker) bind_value(key uint, raw &MemFlatNode, mut s HwState) {
	if key == 0 {
		return
	}
	n := unwrap_par_expr(raw)
	if n.kind == .unsafe_expr && hw_unsafe_result(n) != c.tree.empty {
		c.bind_value(key, hw_unsafe_result(n), mut s)
		return
	}
	if n.kind in [.or_expr, .dump_expr] && n.expr != c.tree.empty {
		c.bind_value(key, n.expr, mut s)
		return
	}
	if n.kind == .if_expr {
		for branch in n.branches {
			if branch.cond != c.tree.empty && !(s.truth(branch.cond) or { false }) {
				continue
			}
			if branch.stmts.len != 0 && branch.stmts.last().kind == .expr_stmt {
				c.bind_value(key, branch.stmts.last().expr, mut s)
				return
			}
			break
		}
	}
	if (n.kind == .call_expr && ((!n.is_method && n.name == 'arena.new')
		|| (n.is_method && n.name == 'new' && n.left.kind == .ident && n.left.name == 'arena'
			&& lifetime_binding(n.left) == 0)))
		|| (n.kind == .struct_init && c.tree.hw_arena_type(n.typ)) {
		s.values[key] = HwValue{
			handle: uint(n)
		}
		return
	}
	mut value := c.value(n, s)
	if c.is_allocation(n) {
		kind := match n.kind {
			.array_init { HwStorageKind.array }
			.map_init { HwStorageKind.map_ }
			else { c.tree.hw_storage_kind(c.tree.memory_expr_type(n, 12)) }
		}
		value = HwValue{
			storage: uint(n)
		}
		s.objects[value.storage] = HwObject{
			kind:      kind
			arena_key: s.active()
			owned:     true
		}
	}
	s.values[key] = value
}

fn (mut c HwChecker) use(value HwValue, pos MemFlatPos, s &HwState) {
	if value.storage == 0 {
		return
	}
	object := s.objects[value.storage]
	if object.dead {
		if c.opts.payload && object.arena_key != 0 {
			c.report(.dead_payload, pos)
		} else if c.opts.view && value.view && object.arena_key == 0 {
			c.report(.dead_view, pos)
		}
	}
	if c.opts.payload {
		for growth in s.growth {
			if growth.storage == value.storage && growth.dead {
				c.report(.dead_growth, pos)
				return
			}
		}
	}
}

fn (c &HwChecker) grow(receiver &MemFlatNode, kind HwStorageKind, mut s HwState) {
	if !c.opts.payload || s.active() == 0 {
		return
	}
	value := s.values[lifetime_binding(receiver)]
	object := s.objects[value.storage]
	if value.storage == 0 || object.kind != kind || object.arena_key == s.active() {
		return
	}
	for growth in s.growth {
		if growth.storage == value.storage && growth.arena_key == s.active() && !growth.dead {
			return
		}
	}
	s.growth << HwGrowth{
		storage:   value.storage
		arena_key: s.active()
		mut_param: object.mut_param
	}
}

fn (mut c HwChecker) transition(n &MemFlatNode, mut s HwState) {
	if !n.is_method || n.args.len != 0 || n.name !in ['push', 'pop', 'reset', 'free'] {
		return
	}
	handle := c.handle(n.left, s)
	if handle == 0 {
		if c.opts.view && n.name == 'free' {
			backing := array_backing_free_target(n, c.tree.empty)
			owner := c.value(if backing == c.tree.empty { n.left } else { backing }, s)
			if owner.storage != 0 && !owner.view {
				mut object := s.objects[owner.storage]
				if object.owned && object.kind == .array && object.arena_key == 0 {
					object.dead = true
					s.objects[owner.storage] = object
				}
			}
		}
		return
	}
	match n.name {
		'push' {
			if s.pushed(handle) {
				if c.opts.protocol {
					c.report(.double_push, n.pos)
				}
			} else {
				s.managed[handle] = true
				s.stack << HwPush{handle, n.pos}
			}
		}
		'pop' {
			if s.active() == handle {
				s.stack.delete_last()
			} else if c.opts.protocol && (s.active() != 0 || handle in s.managed) {
				c.report(.wrong_pop, n.pos)
			}
		}
		else {
			if c.opts.protocol && s.pushed(handle) {
				c.report(.active_destroy, n.pos)
			}
			if c.opts.payload {
				for key, object in s.objects {
					if object.arena_key == handle {
						s.objects[key] = HwObject{
							...object
							dead: true
						}
					}
				}
				for mut growth in s.growth {
					if growth.arena_key == handle && !growth.dead {
						growth.dead = true
						if growth.mut_param != 0 && s.values[growth.mut_param].storage == growth.storage {
							c.report(.dead_growth, n.pos)
						}
					}
				}
			}
		}
	}
}

fn (mut c HwChecker) run_defers(depth int, loop HwLoop, mut s HwState, mut out []HwState) {
	if s.flow == .abort {
		out << s
		return
	}
	for i := s.defers.len - 1; i >= 0; i-- {
		d := s.defers[i]
		if depth >= 0 && d.depth != depth {
			continue
		}
		s.defers.delete(i)
		flow := s.flow
		s.flow = .next
		mut paths := c.scope(d.node.stmts, s, 1_000_000, loop)
		for mut path in paths {
			if path.flow != .abort {
				path.flow = flow
			}
			c.run_defers(depth, loop, mut path, mut out)
		}
		return
	}
	out << s
}

fn (mut c HwChecker) finish(loop HwLoop, mut s HwState) {
	mut paths := []HwState{cap: 1}
	c.run_defers(-1, loop, mut s, mut paths)
	for path in paths {
		if path.flow == .abort {
			continue
		}
		for ret in path.returned {
			c.use(ret.value, ret.pos, path)
		}
		if c.opts.protocol {
			// Returning the handle itself can transfer the obligation to pop it.
			mut transferable := true
			for i := path.stack.len - 1; i >= 0; i-- {
				frame := path.stack[i]
				if transferable {
					mut returned_handle := false
					for ret in path.returned {
						if ret.value.handle == frame.handle {
							returned_handle = true
							break
						}
					}
					transferable = returned_handle
				}
				if !transferable {
					c.report(.open_push, frame.pos)
				}
			}
		}
	}
}

fn (mut c HwChecker) scope(stmts []&MemFlatNode, initial HwState, depth int, loop HwLoop) []HwState {
	mut paths := [initial]
	for stmt in stmts {
		mut next := []HwState{cap: paths.len + 2}
		for mut s in paths {
			if s.flow == .next {
				c.statement(stmt, depth, loop, mut s, mut next)
			} else {
				next << s
			}
		}
		unsafe { paths = next }
	}
	if depth == 0 {
		return paths
	}
	mut exited := []HwState{cap: paths.len}
	for mut s in paths {
		c.run_defers(depth, loop, mut s, mut exited)
	}
	return exited
}

fn (mut c HwChecker) branch(n &MemFlatNode, depth int, loop HwLoop, mut s HwState, mut out []HwState) {
	for branch in n.branches {
		if branch.cond == c.tree.empty {
			out << c.scope(branch.stmts, s, depth + 1, loop)
			return
		}
		c.expression(branch.cond, depth, loop, mut s)
		if truth := s.truth(branch.cond) {
			if truth {
				out << c.scope(branch.stmts, s, depth + 1, loop)
				return
			}
			continue
		}
		if c.splits >= 128 {
			// Bound disjunctive analysis; an incomplete trace cannot prove a leak exemption.
			c.incomplete = true
			break
		}
		c.splits++
		mut taken := s.fork()
		taken.assume(branch.cond, true)
		out << c.scope(branch.stmts, taken, depth + 1, loop)
		s.assume(branch.cond, false)
	}
	out << s
}

fn (mut c HwChecker) assignment(n &MemFlatNode, depth int, loop HwLoop, mut s HwState) {
	for rhs in n.rights {
		if rhs.kind != .if_expr {
			c.expression(rhs, depth, loop, mut s)
		}
	}
	for i, lhs in n.lefts {
		if lhs.kind == .index_expr && n.op == .assign {
			c.grow(lhs.left, .map_, mut s)
		}
		if lhs.kind != .ident || n.op !in [.assign, .decl_assign] {
			c.expression(lhs, depth, loop, mut s)
		}
		if lhs.kind == .ident && !lhs.is_blank_ident() {
			s.forget(lhs)
			key := if n.op == .decl_assign { uint(lhs) } else { lifetime_binding(lhs) }
			if i < n.rights.len && n.rights.len == n.lefts.len && n.op in [.assign, .decl_assign] {
				rhs := unwrap_par_expr(n.rights[i])
				if c.opts.alloc && n.op == .decl_assign
					&& (rhs.kind == .array_init || is_new_builder_call(rhs)) {
					c.note_allocation(rhs.pos.pos, s)
				}
				c.bind_value(key, rhs, mut s)
			}
		}
	}
}

fn (mut c HwChecker) note_allocation(pos int, s &HwState) {
	bit := if s.active() == 0 { u8(1) } else { u8(2) }
	c.allocation_paths[pos] = c.allocation_paths[pos] | bit
}

fn (mut c HwChecker) collect_return(raw &MemFlatNode, mut s HwState) {
	n := unwrap_par_expr(raw)
	if n.kind == .struct_init {
		for field in n.init_fields {
			c.collect_return(field.expr, mut s)
		}
		return
	}
	if n.kind == .prefix_expr && n.op == .amp && n.right.kind == .struct_init {
		c.collect_return(n.right, mut s)
		return
	}
	value := c.value(n, s)
	if value.storage != 0 || value.handle != 0 {
		s.returned << HwReturn{value, n.pos}
	}
}

fn (mut c HwChecker) statement(n &MemFlatNode, depth int, loop HwLoop, mut s HwState, mut out []HwState) {
	match n.kind {
		.assign_stmt {
			if n.rights.len == 1 && n.rights[0].kind == .if_expr {
				mut paths := []HwState{cap: 2}
				c.branch(n.rights[0], depth, loop, mut s, mut paths)
				for mut path in paths {
					if path.flow == .next {
						c.assignment(n, depth, loop, mut path)
					}
					out << path
				}
				return
			}
			c.assignment(n, depth, loop, mut s)
		}
		.return_stmt {
			for expr in n.exprs {
				c.expression(expr, depth, loop, mut s)
				c.collect_return(expr, mut s)
			}
			s.flow = .returned
		}
		.defer_stmt {
			s.defers << HwDefer{n, if n.mode == .function { -1 } else { depth }}
		}
		.branch_stmt {
			s.flow = if n.op == .key_break { .break_ } else { .continue_ }
		}
		.assert_stmt {
			c.expression(n.expr, depth, loop, mut s)
			if loop.direct {
				s.predicates << HwPredicate{n.expr, true, true}
			}
		}
		.for_stmt, .for_c_stmt, .for_in_stmt {
			c.loop_body(n, depth, loop, mut s, mut out)
			return
		}
		.block {
			out << c.scope(n.stmts, s, depth + 1, loop)
			return
		}
		.expr_stmt {
			if n.expr.kind == .if_expr {
				c.branch(n.expr, depth, loop, mut s, mut out)
				return
			}
			c.expression(n.expr, depth, loop, mut s)
			if n.expr.kind == .call_expr && !n.expr.has_local_callee && n.expr.name == 'panic' {
				s.flow = .abort
			}
		}
		else {}
	}
	out << s
}

fn (mut c HwChecker) loop_body(n &MemFlatNode, depth int, parent HwLoop, mut s HwState, mut out []HwState) {
	if n.kind == .for_c_stmt && n.init.kind == .assign_stmt {
		c.assignment(n.init, depth, parent, mut s)
	}
	c.expression(n.cond, depth, parent, mut s)
	c.expression(n.high, depth, parent, mut s)
	if c.splits >= 128 {
		c.incomplete = true
		out << s
		return
	}
	c.splits++
	frame := hw_loop(n, parent.direct)
	mut paths := c.scope(n.stmts, s.fork(), depth + 1, frame)
	for mut path in paths {
		if path.flow in [.break_, .continue_, .next] {
			if c.opts.protocol {
				for push in path.stack {
					if !s.pushed(push.handle) {
						c.report(.open_push, push.pos)
					}
				}
			}
			path.flow = .next
		}
		out << path
	}
	if !n.is_inf {
		out << s
	}
}

fn (mut c HwChecker) expression(raw &MemFlatNode, depth int, loop HwLoop, mut s HwState) {
	n := unwrap_par_expr(raw)
	match n.kind {
		.ident { c.use(s.values[lifetime_binding(n)], n.pos, s) }
		.call_expr {
			c.expression(n.left, depth, loop, mut s)
			for arg in n.args {
				c.expression(arg.expr, depth, loop, mut s)
			}
			if c.opts.alloc && n.is_method && n.name == 'str' && n.args.len == 0 {
				c.note_allocation(n.pos.pos, s)
			}
			c.transition(n, mut s)
		}
		.index_expr {
			c.expression(n.left, depth, loop, mut s)
			c.expression(n.index, depth, loop, mut s)
			if loop.direct && loop.index != 0 {
				c.check_index(n, loop, s)
			}
		}
		.infix_expr {
			c.expression(n.left, depth, loop, mut s)
			if n.op in [.and, .logical_or] {
				mark := s.predicates.len
				s.predicates << HwPredicate{
					expr:  n.left
					truth: n.op == .and
				}
				c.expression(n.right, depth, loop, mut s)
				s.predicates.trim(mark)
			} else {
				c.expression(n.right, depth, loop, mut s)
			}
			if n.op == .left_shift {
				c.grow(n.left, .array, mut s)
				s.forget(n.left)
			}
		}
		.range_expr {
			c.expression(n.low, depth, loop, mut s)
			c.expression(n.high, depth, loop, mut s)
		}
		.prefix_expr { c.expression(n.right, depth, loop, mut s) }
		.selector_expr, .postfix_expr, .cast_expr, .as_cast, .dump_expr, .if_guard_expr, .or_expr {
			c.expression(n.expr, depth, loop, mut s)
		}
		.unsafe_expr, .block {
			if n.expr != c.tree.empty {
				c.expression(n.expr, depth, loop, mut s)
			} else {
				paths := c.scope(n.stmts, s, depth + 1, loop)
				if paths.len > 0 {
					s = paths[0]
				}
			}
		}
		.array_init, .string_inter_literal, .map_init, .struct_init {
			for children in [n.exprs, n.keys, n.vals, n.init_fields] {
				for child in children {
					if child.kind == .empty_expr && child.expr != c.tree.empty {
						c.expression(child.expr, depth, loop, mut s)
					} else {
						c.expression(child, depth, loop, mut s)
					}
				}
			}
			c.expression(n.init_expr, depth, loop, mut s)
			c.expression(n.len_expr, depth, loop, mut s)
			c.expression(n.cap_expr, depth, loop, mut s)
			c.expression(n.update_expr, depth, loop, mut s)
		}
		else {}
	}
	if n.or_block.kind == .propagate || (n.kind == .or_expr && n.or_mode == .propagate) {
		if c.opts.protocol && s.stack.len != 0 {
			mut fallback := s.fork()
			c.finish(loop, mut fallback)
		}
	} else if n.or_block.kind == .block {
		mut paths := c.scope(n.or_block.stmts, s.fork(), depth + 1, loop)
		for mut fallback in paths {
			if fallback.flow == .returned {
				c.finish(loop, mut fallback)
			} else if fallback.flow in [.break_, .continue_] && c.opts.protocol {
				for push in fallback.stack {
					if push.pos.pos > loop.node.pos.pos {
						c.report(.open_push, push.pos)
					}
				}
			}
		}
	}
}

fn (mut c HwChecker) functions(stmts []&MemFlatNode) {
	for decl in stmts {
		if decl.kind == .block {
			c.functions(decl.stmts)
			continue
		}
		direct := c.opts.direct && decl.direct_array_access
		if decl.kind != .fn_decl || (!direct && !c.opts.protocol && !c.opts.payload && !c.opts.view
			&& !c.opts.alloc) {
			continue
		}
		mut initial := HwState{}
		for param in decl.params {
			c.parameter(param, mut initial)
		}
		c.parameter(decl.receiver, mut initial)
		c.splits = 0
		c.incomplete = false
		if c.opts.alloc {
			c.allocation_paths.clear()
		}
		root := HwLoop{
			node:   decl
			start:  c.tree.empty
			end:    c.tree.empty
			direct: direct
		}
		for mut path in c.scope(decl.stmts, initial, 0, root) {
			c.finish(root, mut path)
		}
		if c.opts.alloc && !c.incomplete {
			for pos, flags in c.allocation_paths {
				if flags == 2 {
					c.arena_owned[pos] = true
				}
			}
		}
	}
}

fn (mut c HwChecker) parameter(param &MemFlatNode, mut s HwState) {
	if param == c.tree.empty {
		return
	}
	if c.tree.hw_arena_type(param.typ) {
		s.values[uint(param)] = HwValue{
			handle: uint(param)
		}
	} else {
		kind := c.tree.hw_storage_kind(param.typ)
		if kind != .other {
			s.values[uint(param)] = HwValue{
				storage: uint(param)
			}
			s.objects[uint(param)] = HwObject{
				kind:      kind
				mut_param: if param.is_mut { uint(param) } else { 0 }
			}
		}
	}
}

fn hw_loop(n &MemFlatNode, direct bool) HwLoop {
	if direct && n.kind == .for_in_stmt && n.is_range && n.val_var != '' {
		return HwLoop{n, uint(n.left), n.cond, n.high, direct}
	}
	if direct && n.kind == .for_c_stmt && n.init.op == .decl_assign && n.init.lefts.len == 1
		&& n.init.rights.len == 1 && n.cond.kind == .infix_expr && n.cond.op == .lt {
		inc := unwrap_par_expr(if n.inc.kind == .expr_stmt { n.inc.expr } else { n.inc })
		key := uint(n.init.lefts[0])
		if inc.kind == .postfix_expr && inc.op == .inc && lifetime_binding(n.cond.left) == key
			&& lifetime_binding(inc.expr) == key {
			return HwLoop{n, key, n.init.rights[0], n.cond.right, direct}
		}
	}
	return HwLoop{n, 0, n.init, n.high, direct}
}

fn hw_len(raw &MemFlatNode) uint {
	n := unwrap_par_expr(raw)
	return if n.kind == .selector_expr && n.field_name == 'len' {
		lifetime_binding(n.expr)
	} else {
		0
	}
}

fn hw_int(raw &MemFlatNode) ?i64 {
	n := unwrap_par_expr(raw)
	if n.kind != .integer_literal {
		return none
	}
	return strconv.parse_int(n.val, 0, 64) or { return none }
}

fn hw_comparison(op token.Token, truth bool) token.Token {
	if truth {
		return op
	}
	return match op {
		.lt { .ge }
		.le { .gt }
		.gt { .le }
		.ge { .lt }
		.eq { .ne }
		.ne { .eq }
		else { .unknown }
	}
}

fn hw_le(op token.Token) bool {
	return op in [.lt, .le, .eq]
}

fn hw_ge(op token.Token) bool {
	return op in [.gt, .ge, .eq]
}

fn hw_lengths(raw &MemFlatNode, truth bool, bound uint, accessed uint) bool {
	n := unwrap_par_expr(raw)
	if n.kind != .infix_expr {
		return false
	}
	if n.op == .and && truth {
		return hw_lengths(n.left, truth, bound, accessed) || hw_lengths(n.right, truth, bound, accessed)
	}
	if n.op == .logical_or && !truth {
		return hw_lengths(n.left, truth, bound, accessed) || hw_lengths(n.right, truth, bound, accessed)
	}
	op := hw_comparison(n.op, truth)
	left := hw_len(n.left)
	right := hw_len(n.right)
	return (left == bound && right == accessed && hw_le(op))
		|| (left == accessed && right == bound && hw_ge(op))
}

fn hw_offset(raw &MemFlatNode, key uint) ?i64 {
	n := unwrap_par_expr(raw)
	if n.kind != .infix_expr || n.op !in [.plus, .minus] || lifetime_binding(n.left) != key {
		return none
	}
	value := hw_int(n.right)?
	if value <= 0 {
		return none
	}
	return if n.op == .minus { -value } else { value }
}

fn hw_len_minus(raw &MemFlatNode, owner uint) ?i64 {
	n := unwrap_par_expr(raw)
	if n.kind != .infix_expr || n.op != .minus || hw_len(n.left) != owner {
		return none
	}
	value := hw_int(n.right)?
	if value <= 0 {
		return none
	}
	return value
}

fn hw_offset_guard(raw &MemFlatNode, truth bool, loop HwLoop, owner uint, offset i64) bool {
	n := unwrap_par_expr(raw)
	if n.kind == .prefix_expr && n.op == .not {
		return hw_offset_guard(n.right, !truth, loop, owner, offset)
	}
	if n.kind != .infix_expr {
		return false
	}
	if (n.op == .and && truth) || (n.op == .logical_or && !truth) {
		return hw_offset_guard(n.left, truth, loop, owner, offset)
			|| hw_offset_guard(n.right, truth, loop, owner, offset)
	}
	op := hw_comparison(n.op, truth)
	if offset > 0 {
		if ((hw_offset(n.left, loop.index) or { 0 }) >= offset && hw_len(n.right) == owner
			&& op == .lt)
			|| ((hw_offset(n.right, loop.index) or { 0 }) >= offset && hw_len(n.left) == owner
				&& op == .gt) {
			return true
		}
		if lifetime_binding(n.left) == loop.index {
			if m := hw_len_minus(n.right, owner) {
				if (op == .lt && m >= offset) || (op == .le && m > offset)
					|| (op == .ne && offset == 1 && m == 1) {
					return true
				}
			}
		}
		if lifetime_binding(n.right) == loop.index {
			if m := hw_len_minus(n.left, owner) {
				if (op == .gt && m >= offset) || (op == .ge && m > offset)
					|| (op == .ne && offset == 1 && m == 1) {
					return true
				}
			}
		}
		return false
	}
	return (lifetime_binding(n.left) == loop.index
		&& (((hw_int(n.right) or { -1 }) >= -offset && hw_ge(op))
			|| (offset == -1 && (hw_int(n.right) or { -1 }) == 0 && op == .ne)))
		|| (lifetime_binding(n.right) == loop.index
			&& (((hw_int(n.left) or { -1 }) >= -offset && hw_le(op))
				|| (offset == -1 && (hw_int(n.left) or { -1 }) == 0 && op == .ne)))
}

fn (mut c HwChecker) check_index(n &MemFlatNode, loop HwLoop, s &HwState) {
	owner := lifetime_binding(n.left)
	bound := hw_len(loop.end)
	if owner == 0 {
		return
	}
	if bound != 0 && bound != owner && lifetime_binding(n.index) == loop.index {
		mut erased := false
		for p in s.predicates {
			if hw_lengths(p.expr, p.truth, bound, owner) {
				if !p.assertion {
					return
				}
				erased = true
			}
		}
		if erased {
			c.report(.erased_guard, n.pos)
		}
		return
	}
	offset := hw_offset(n.index, loop.index) or { return }
	upper := unwrap_par_expr(loop.end)
	// A minus offset underflows at the first iteration even with a reduced upper bound.
	bound_owner := if upper.kind == .infix_expr && upper.op == .minus {
		hw_len(upper.left)
	} else {
		bound
	}
	if offset > 0 && bound != owner {
		return
	}
	if offset < 0 && (bound_owner != owner || (hw_int(loop.start) or { return }) >= -offset) {
		return
	}
	for p in s.predicates {
		if !p.assertion && hw_offset_guard(p.expr, p.truth, loop, owner, offset) {
			return
		}
	}
	c.report(.offset_bounds, n.pos)
}

fn check_hardware_rules(tree &MemFlatTree, mut mc MemoryChecker) {
	protocol := mc.severity('mem-arena-protocol-hazard')
	payload := mc.severity('mem-arena-reset-uaf')
	direct := mc.severity('mem-direct-array-oob')
	view := mc.gc_none_severity('mem-view-owner-free-uaf')
	has_arena := mc.src.contains('Arena') || mc.src.contains('arena.new') || tree.hw_imports_arena()
	opts := HwOptions{
		protocol: protocol != .off && has_arena && mc.src.contains('push')
		payload:  payload != .off && has_arena && mc.src.contains('push')
			&& (mc.src.contains('reset') || mc.src.contains('free'))
		direct:   direct != .off && !mc.file_path.ends_with('_test.v')
			&& mc.src.contains('direct_array_access')
		view:     view != .off && mc.src.contains('..') && mc.src.contains('free')
	}
	if !opts.protocol && !opts.payload && !opts.direct && !opts.view {
		return
	}
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	mut checker := HwChecker{
		tree: tree
		opts: opts
	}
	checker.functions(tree.root.stmts)
	scratch.pop()
	for finding in checker.findings {
		id, severity, msg := match finding.issue {
			.double_push {
				'mem-arena-protocol-hazard', protocol, 'arena is already active; pop it before pushing it again'
			}
			.wrong_pop {
				'mem-arena-protocol-hazard', protocol, 'arena pop does not match the active stack (pop in reverse push order)'
			}
			.active_destroy {
				'mem-arena-protocol-hazard', protocol, 'cannot reset or free an active arena; pop it first'
			}
			.open_push {
				'mem-arena-protocol-hazard', protocol, 'locally pushed arena remains active on an exit path; pop it or use defer'
			}
			.dead_payload {
				'mem-arena-reset-uaf', payload, 'arena-allocated payload is used after its arena is reset or freed'
			}
			.dead_growth {
				'mem-arena-reset-uaf', payload, 'outer container can retain storage from a reset or freed arena'
			}
			.erased_guard {
				'mem-direct-array-oob', direct, '-prod strips assert, leaving an unchecked index into another array'
			}
			.offset_bounds {
				'mem-direct-array-oob', direct, 'unchecked index offset can exceed the array bounds'
			}
			.dead_view {
				'mem-view-owner-free-uaf', view, 'slice view outlives the explicitly freed owner backing storage'
			}
		}
		mc.emit(id, severity, finding.pos.line_nr, finding.pos.col, msg)
	}
}

fn hardware_arena_allocations(tree &MemFlatTree) map[int]bool {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	mut checker := HwChecker{
		tree: tree
		opts: HwOptions{ alloc: true }
	}
	checker.functions(tree.root.stmts)
	scratch.pop()
	return checker.arena_owned.clone()
}
