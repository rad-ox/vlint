module rules

import v.flat
import vlint.config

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

fn is_err_teardown_helper_name(name string) bool {
	dot := name.last_index_u8(`.`)
	short := if dot >= 0 { unsafe { name.substr_unsafe(dot + 1, name.len) } } else { name }
	return short.starts_with('destroy_') || short.starts_with('free_')
		|| short.starts_with('release_') || short.starts_with('cleanup_')
}

fn expr_frees_or_panics_err(expr &MemFlatNode) bool {
	match expr.kind {
		.unsafe_expr {
			if !isnil(expr.expr) && expr_frees_or_panics_err(expr.expr) {
				return true
			}
			for s in expr.stmts {
				if s.kind == .expr_stmt && expr_frees_or_panics_err(s.expr) {
					return true
				}
			}
			return false
		}
		.call_expr {
			if expr.is_method && expr.name == 'free' && expr_uses_ident(expr.left, 'err') {
				return true
			}
			if !expr.is_method && (expr.name == 'panic' || expr.name == 'exit') {
				return true
			}
			if is_err_teardown_helper_name(expr.name) {
				for a in expr.args {
					aexpr := if !isnil(a.expr) { a.expr } else { a }
					if expr_is_err_value_transfer(aexpr) {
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
