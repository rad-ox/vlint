module rules

import arena
import v.pref
import v.scanner
import v.token
import vlint.config

fn check_hot_path_rules(file string, src string, tree &MemFlatTree, pol config.Policy) []config.Finding {
	sev := [
		pol.effective_severity('mem-double-map-perf', file),
		pol.effective_severity('mem-slice-delete-zero-perf', file),
		pol.effective_severity('mem-copy-zero-len-bug', file),
		pol.effective_severity('mem-range-affix-alloc', file),
		if pol.gc_none {
			pol.effective_severity('mem-loop-runes-alloc', file)
		} else {
			config.Severity.off
		},
		pol.effective_severity('mem-range-clone-leak', file),
		pol.effective_severity('mem-map-key-clone-leak', file),
	]!
	if sev[0] == .off && sev[1] == .off && sev[2] == .off && sev[3] == .off && sev[4] == .off
		&& sev[5] == .off && sev[6] == .off {
		return []config.Finding{}
	}
	mut fns := []&MemFlatNode{cap: tree.root.stmts.len}
	for stmt in tree.root.stmts {
		if stmt.kind == .fn_decl && stmt.language == .v {
			fns << stmt
		}
	}
	mut c := ScopedAllocChecker{
		file:     file
		src:      src
		table:    tree
		fns:      fns
		storage:  unsafe { nil }
		scan:     .hot_path
		findings: []config.Finding{cap: 8}
		hot:      HotPathRules{
			severity: sev
			lookups:  []GuardedMapLookup{cap: 4}
			copies:   []CapOnlyCopy{cap: 4}
			runes:    []MemFlatPos{cap: 4}
		}
	}
	unsafe {
		c.loops.flags.set(.noslices)
		c.hot.lookups.flags.set(.noslices)
		c.hot.copies.flags.set(.noslices)
		c.hot.runes.flags.set(.noslices)
		c.findings.flags.set(.noslices)
	}
	defer {
		unsafe {
			fns.free()
			c.loops.free()
			c.loop_types.free()
			c.hot.lookups.free()
			c.hot.copies.free()
			c.hot.runes.free()
			c.hot.rune_bindings.free()
			c.hot.rune_disposed.free()
			for _, positions in c.writes {
				positions.free()
			}
			c.writes.free()
		}
	}
	c.visit_stmts(tree.root.stmts, 0, false)
	// One scan of an initializer serves all copies into its slice.
	mut keys := map[int]int{}
	defer { unsafe { keys.free() } }
	for copy in c.hot.copies {
		mut changed := false
		for at in c.writes[copy.declaration] {
			if at > copy.declaration && at < copy.until {
				changed = true
				break
			}
		}
		if !changed {
			c.report_finding('mem-copy-zero-len-bug', sev[2], copy.pos,
				'arrays.copy() into []T{cap: ...} with len == 0 copies zero elements; allocate with len: or populate with <<')
			start := int(copy.pos.pos)
			if start !in keys {
				keys[start] = hot_cap_key(c.src, start, int(copy.pos.len))
			}
			c.findings[c.findings.len - 1] = config.Finding{
				...c.findings.last()
				fix_offset: keys[start]
			}
		}
	}
	for pos in c.hot.runes {
		binding := c.hot.rune_bindings[pos.pos] or { pos.pos }
		if binding !in c.hot.rune_disposed {
			c.report_finding('mem-loop-runes-alloc', sev[4], pos,
				'string .runes() allocates a temporary []rune inside loop under -gc none; scan UTF-8 bytes directly or hoist and free')
		}
	}
	unsafe { c.findings.flags.clear(.noslices) }
	return c.findings
}

fn (mut c ScopedAllocChecker) hot_loop_header(frame AllocLoop, stmt &MemFlatNode, root int) {
	cold := c.hot.cold
	c.hot.cold = false
	c.loops << frame
	c.visit_expr(stmt.cond, root, false)
	if stmt.has_inc {
		c.visit_stmt(stmt.inc, root, false)
	}
	c.loops.trim(c.loops.len - 1)
	c.hot.cold = cold
}

fn hot_pure_operand(raw &MemFlatNode) bool {
	expr := unwrap_par_expr(raw)
	return match expr.kind {
		.ident, .integer_literal, .float_literal, .bool_literal, .char_literal, .string_literal {
			expr.or_expr.kind == .absent
		}
		.selector_expr {
			expr.or_block.kind == .absent && hot_pure_operand(expr.expr)
		}
		else { false }
	}
}

fn hot_same_operand(a_raw &MemFlatNode, b_raw &MemFlatNode) bool {
	a := unwrap_par_expr(a_raw)
	b := unwrap_par_expr(b_raw)
	if a.kind != b.kind {
		return false
	}
	return match a.kind {
		.ident { a.name == b.name && a.binding == b.binding }
		.selector_expr { a.field_name == b.field_name && hot_same_operand(a.expr, b.expr) }
		.integer_literal, .float_literal, .bool_literal, .char_literal, .string_literal {
			a.val == b.val && a.is_raw == b.is_raw
		}
		else { false }
	}
}

fn hot_same_index(raw &MemFlatNode, guard GuardedMapLookup) bool {
	expr := unwrap_par_expr(raw)
	return expr.kind == .index_expr && hot_same_operand(expr.left, guard.map_expr)
		&& hot_same_operand(expr.index, guard.key)
}

// An assignment through a projection may change the guarded value, while
// assigning any ancestor (for example `state` in `state.map`) invalidates it.
fn hot_projections(raw &MemFlatNode, operand &MemFlatNode, guard GuardedMapLookup, indexed bool) bool {
	expr := unwrap_par_expr(raw)
	if (indexed && hot_same_index(expr, guard)) || (!indexed && hot_same_operand(expr, operand)) {
		return true
	}
	return match expr.kind {
		.selector_expr { hot_projections(expr.expr, operand, guard, indexed) }
		.index_expr { hot_projections(expr.left, operand, guard, indexed) }
		.prefix_expr { hot_projections(expr.right, operand, guard, indexed) }
		else { false }
	}
}

fn (c &ScopedAllocChecker) hot_type(expr &MemFlatNode) MemFlatType {
	typ := c.expr_type(expr, 24)
	return c.table.fully_unaliased_type(if typ.idx() == '' {
		c.table.memory_expr_type(expr, 12)
	} else {
		typ
	})
}

fn (c &ScopedAllocChecker) hot_collection(raw &MemFlatNode, fuel int) MemFlatTypeKind {
	if fuel == 0 {
		return .placeholder
	}
	typ := c.hot_type(raw)
	if typ.idx() != '' {
		return c.table.sym(typ).kind
	}
	expr := unwrap_par_expr(raw)
	match expr.kind {
		.map_init { return .map }
		.array_init { return if expr.is_fixed { .array_fixed } else { .array } }
		.ident {
			if binding := expr.bound_var() {
				return c.hot_collection(binding.expr, fuel - 1)
			}
		}
		else {}
	}
	return .placeholder
}

fn (mut c ScopedAllocChecker) hot_map_guards(raw &MemFlatNode) {
	expr := unwrap_par_expr(raw)
	if expr.kind != .infix_expr {
		return
	}
	if expr.op == .and {
		c.hot_map_guards(expr.left)
		c.hot_map_guards(expr.right)
	} else if expr.op == .key_in && hot_pure_operand(expr.left) && hot_pure_operand(expr.right)
		&& c.hot_collection(expr.right, 12) == .map {
		c.hot.lookups << GuardedMapLookup{
			map_expr: expr.right
			key:      expr.left
		}
	}
}

fn (mut c ScopedAllocChecker) hot_map_in_key(expr &MemFlatNode) {
	if c.hot.severity[6] == .off {
		return
	}
	key_expr := unwrap_par_expr(expr.left)
	if key_expr.kind == .call_expr && key_expr.is_method && key_expr.name == 'clone'
		&& key_expr.args.len == 0 && c.hot_collection(expr.right, 12) == .map {
		c.report_finding('mem-map-key-clone-leak', c.hot.severity[6], key_expr.pos,
			'map membership check key .clone() allocates and leaks a temporary copy; pass the key directly')
		c.hot_clone_fix(key_expr)
	}
}

fn (mut c ScopedAllocChecker) hot_map_read(expr &MemFlatNode) {
	if c.hot.severity[6] != .off && expr.indices.len == 0 {
		key_expr := unwrap_par_expr(expr.index)
		if key_expr.kind == .call_expr && key_expr.is_method && key_expr.name == 'clone'
			&& key_expr.args.len == 0 {
			coll := c.hot_collection(expr.left, 12)
			if coll == .map
				|| (coll == .placeholder && scoped_is_string(c.hot_type(key_expr.left))) {
				c.report_finding('mem-map-key-clone-leak', c.hot.severity[6], key_expr.pos,
					'map key .clone() allocates and leaks a temporary copy; map writes clone keys internally and reads never take ownership')
				c.hot_clone_fix(key_expr)
			}
		}
	}
	// The nearest matching guard owns the finding.
	for i := c.hot.lookups.len - 1; i >= c.hot.lookup_base; i-- {
		guard := c.hot.lookups[i]
		if guard.in_body && hot_same_index(expr, guard) {
			if !guard.modified && !guard.changed && isnil(guard.read) {
				c.hot.lookups[i].read = expr
			}
			return
		}
	}
}

fn (mut c ScopedAllocChecker) hot_finish_lookups(first int) {
	for i := first; i < c.hot.lookups.len; i++ {
		guard := c.hot.lookups[i]
		if !guard.modified && !isnil(guard.read) {
			c.report_finding('mem-double-map-perf', c.hot.severity[0], guard.read.pos,
				'map lookup after membership check hashes the key twice; use if v := m[k] { ... }')
		}
	}
	c.hot.lookups.trim(first)
}

fn (mut c ScopedAllocChecker) hot_write(raw &MemFlatNode, copy_shape bool) {
	expr := unwrap_par_expr(raw)
	if copy_shape && c.hot.severity[2] != .off && expr.kind == .ident {
		if binding := expr.bound_var() {
			if hot_cap_only(binding.expr) {
				c.note_write(expr, false)
			}
		}
	}
	for i := c.hot.lookup_base; i < c.hot.lookups.len; i++ {
		guard := c.hot.lookups[i]
		if hot_projections(expr, guard.map_expr, guard, true) {
			c.hot.lookups[i].modified = true
		} else if hot_projections(expr, guard.map_expr, guard, false)
			|| hot_projections(expr, guard.key, guard, false)
			|| hot_projections(guard.map_expr, expr, guard, false)
			|| hot_projections(guard.key, expr, guard, false) {
			c.hot.lookups[i].changed = true
		}
	}
}

fn hot_cap_only(raw &MemFlatNode) bool {
	expr := unwrap_par_expr(raw)
	return expr.kind == .array_init && !expr.is_fixed && expr.has_cap && !expr.has_len
		&& !expr.has_update_expr && expr.exprs.len == 0
}

// hot_clone_fix records on the last finding where the `.clone()` of call starts.
fn (mut c ScopedAllocChecker) hot_clone_fix(call &MemFlatNode) {
	c.findings[c.findings.len - 1] = config.Finding{
		...c.findings.last()
		fix_offset: hot_clone_suffix(c.src, int(call.pos.pos), call.end_pos)
	}
}

// hot_clone_suffix returns the 1-based offset of the `.clone()` of a call whose name
// starts at name and that ends at end. It returns 0 unless these are exactly those bytes,
// with no blank or comment before them.
fn hot_clone_suffix(src string, name int, end int) int {
	suffix := '.clone()'
	dot := name - 1
	if dot <= 0 || end > src.len || end - dot != suffix.len
		|| unsafe { src.substr_unsafe(dot, end) } != suffix
		|| src[dot - 1] in [` `, `\t`, `\r`, `\n`, `/`] {
		return 0
	}
	return dot + 1
}

// hot_cap_key returns the 1-based offset of the `cap` key in the initializer that
// spans src[start..end], or 0 when it is not known exactly or a `len` key is there.
fn hot_cap_key(src string, start int, end int) int {
	if start < 0 || end > src.len || end - start < 2 || src[start] != `[` || src[end - 1] != `}` {
		return 0
	}
	code := unsafe { src.substr_unsafe(start, end) }
	// The preferences and the scanner do not free what they allocate.
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	mut prefs := pref.new_preferences()
	mut s := scanner.new_scanner(prefs, .skip_interpolation)
	mut file := token.File.unindexed('', code.len)
	// The first pass finds the brace that the last one closes.
	mut open := []int{cap: 4}
	s.init(file, code)
	mut body := -1
	for {
		match s.scan() {
			.eof { break }
			.lcbr { open << s.pos }
			.rcbr {
				if open.len == 0 {
					return 0
				}
				last := open.pop()
				if s.pos == code.len - 1 {
					body = last
				}
			}
			else {}
		}
	}
	if body < 0 {
		return 0
	}
	s.init(file, code)
	mut depth := 0
	mut found := 0
	mut key := ''
	mut key_at := 0
	for {
		tok := s.scan()
		if tok == .eof {
			break
		}
		if s.pos <= body {
			continue
		}
		if tok == .colon && depth == 0 {
			if key == 'len' || (key == 'cap' && found != 0) {
				return 0
			}
			if key == 'cap' {
				found = start + key_at + 1
			}
		}
		if tok in [.lcbr, .lpar, .lsbr] {
			depth++
		} else if tok in [.rcbr, .rpar, .rsbr] {
			depth--
		}
		key = if tok == .name { s.lit } else { '' }
		key_at = s.pos
	}
	return found
}

fn hot_arrays_copy(call &MemFlatNode) bool {
	if call.args.len != 2 || !call.args[0].is_mut {
		return false
	}
	if !call.is_method {
		return call.name == 'arrays.copy'
	}
	recv := unwrap_par_expr(call.left)
	return call.name == 'copy' && recv.kind == .ident && recv.name == 'arrays'
		&& isnil(recv.binding)
}

fn (mut c ScopedAllocChecker) hot_copy(call &MemFlatNode, root int) {
	target := unwrap_par_expr(call.args[0].expr)
	if target.kind != .ident {
		return
	}
	if binding := target.bound_var() {
		if !binding.is_arg && hot_cap_only(binding.expr) {
			mut until := call.pos.pos
			// A later write can precede this call on the next iteration.
			for i := root; i < c.loops.len; i++ {
				if binding.pos.pos < c.loops[i].start {
					until = c.loops[i].end
					break
				}
			}
			// Only the line and column of this position are reported, so its offset
			// and length carry the span of the initializer, from start to end.
			init := unwrap_par_expr(binding.expr)
			c.hot.copies << CapOnlyCopy{MemFlatPos{
				...call.pos
				pos: init.pos.pos
				len: i32(init.end_pos)
			}, binding.pos.pos, until}
		}
	}
}

fn hot_rune_call(expr &MemFlatNode) bool {
	return expr.kind == .call_expr && expr.is_method && expr.name == 'runes' && expr.args.len == 0
}

fn (mut c ScopedAllocChecker) hot_rune_escape(raw &MemFlatNode) {
	if c.hot.severity[4] == .off {
		return
	}
	expr := unwrap_par_expr(raw)
	if hot_rune_call(expr) {
		c.hot.rune_disposed[expr.pos.pos] = true
	} else if expr.kind == .ident {
		if binding := expr.bound_var() {
			if hot_rune_call(unwrap_par_expr(binding.expr)) {
				c.hot.rune_disposed[binding.pos.pos] = true
			}
		}
	}
}

fn (mut c ScopedAllocChecker) hot_assignment(stmt &MemFlatNode, lhs &MemFlatNode, rhs &MemFlatNode, root int) {
	if c.hot.severity[4] == .off {
		return
	}
	target := unwrap_par_expr(lhs)
	value := unwrap_par_expr(rhs)
	if stmt.op == .decl_assign && target.kind == .ident && !target.is_blank_ident()
		&& hot_rune_call(value) {
		c.hot.rune_bindings[value.pos.pos] = target.pos.pos
	} else if stmt.op == .assign {
		if target.kind in [.selector_expr, .index_expr] {
			c.hot_rune_escape(rhs)
		} else if target.kind == .ident && c.loops.len > root {
			if binding := target.bound_var() {
				if binding.is_arg || binding.pos.pos < c.loops.last().start {
					c.hot_rune_escape(rhs)
				}
			}
		}
	}
}

fn (mut c ScopedAllocChecker) hot_call(call &MemFlatNode, root int) {
	is_copy := hot_arrays_copy(call)
	if is_copy && c.hot.severity[2] != .off {
		c.hot_copy(call, root)
	}
	if call.is_method {
		recv := unwrap_par_expr(call.left)
		in_loop := c.loops.len > root && !c.hot.cold
		if c.hot.severity[1] != .off && in_loop && call.name in ['delete', 'delete_many']
			&& call.args.len >= 1 {
			arg := unwrap_par_expr(call.args[0].expr)
			if arg.kind == .integer_literal && arg.val == '0'
				&& c.hot_collection(recv, 12) == .array {
				c.report_finding('mem-slice-delete-zero-perf', c.hot.severity[1], call.pos,
					'array .delete(0) inside loop shifts remaining elements O(N) per iteration; use a head index or ring buffer')
			}
		}
		if c.hot.severity[3] != .off && call.name in ['starts_with', 'ends_with']
			&& call.args.len == 1 && recv.kind == .index_expr && recv.index.kind == .range_expr
			&& scoped_is_string(c.hot_type(recv.left)) {
			c.report_finding('mem-range-affix-alloc', c.hot.severity[3], call.pos,
				'range slice before .starts_with()/.ends_with() allocates a temporary string; compare bytes at offset directly')
		}
		if c.hot.severity[5] != .off && call.name == 'clone' && call.args.len == 0
			&& recv.kind == .index_expr && recv.index.kind == .range_expr
			&& scoped_is_string(c.hot_type(recv.left)) {
			c.report_finding('mem-range-clone-leak', c.hot.severity[5], call.pos,
				'string range slice already allocates an owned string; remove redundant .clone() to avoid leaking the intermediate slice under -gc none')
			c.hot_clone_fix(call)
		}
		if c.hot.severity[4] != .off {
			if in_loop && hot_rune_call(call) && scoped_is_string(c.hot_type(recv)) {
				c.hot.runes << call.pos
			} else if call.name == 'free' && call.args.len == 0 {
				c.hot_rune_escape(recv)
			}
		}
		if c.hot.lookups.len > c.hot.lookup_base || c.hot.severity[2] != .off {
			may_write := if decl := c.local_fn(call, 24) {
				decl.rec_mut
			} else {
				!c.known_readonly_method(call) && call.name != 'str'
			}
			if may_write {
				for i := c.hot.lookup_base; i < c.hot.lookups.len; i++ {
					guard := c.hot.lookups[i]
					if hot_same_operand(recv, guard.map_expr) && call.name == 'delete'
						&& call.args.len == 1 && hot_same_operand(call.args[0].expr, guard.key) {
						c.hot.lookups[i].modified = true
					}
				}
				c.hot_write(recv, true)
			}
		}
	}
	for i, arg in call.args {
		if arg.is_mut {
			c.hot_write(arg.expr, !(is_copy && i == 0))
		}
		if !is_copy && call.name !in ['print', 'println', 'eprint', 'eprintln', 'dump'] {
			c.hot_rune_escape(arg.expr)
		}
	}
}
