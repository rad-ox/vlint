module rules

import vlint.config

// --trace bookkeeping for mem-push-free-uaf, mem-borrowed-slice-uaf and
// mem-elem-deep-free-uaf. The lifetime checker keeps states as bit masks without
// positions, so the sites are recorded here, on paths that are forked, joined and
// dropped exactly where the facts are. Every checker hook does nothing when
// c.trace is nil.

// Set 0 is empty; set 1 stands for a value whose own copy was not seen.
const lifetime_unknown_origin = u32(1)

const lifetime_origin_message = 'the value receives its own copy here'
const lifetime_append_message = 'the value is appended here'
const lifetime_map_message = 'the value is assigned to a map entry here'
const lifetime_borrow_message = 'borrowed elements enter the slice here'
const lifetime_parameter_message = 'the caller passes borrowed elements here'
const lifetime_clone_message = 'the shallow copy shares its elements here'
const lifetime_borrowed_append_message = 'a borrowed string is appended here'
const lifetime_element_free_message = 'an element is freed in a loop here'

enum LifetimeSiteKind {
	empty
	unknown
	origin
	retained
	borrowed
	element_free
	both
}

// LifetimeSite is a node of a shared, immutable set: a leaf or the union of two sets.
struct LifetimeSite {
	kind    LifetimeSiteKind
	node    &MemFlatNode = unsafe { nil }
	message string // Borrow sites only; always a literal.
	left    u32
	right   u32
}

@[heap]
struct LifetimePath {
mut:
	origins map[uint]u32 // Binding to set; an absent binding has an unknown origin.
	stores  map[uint]u32 // Binding to the stores that retain it.
	borrows map[uint]u32 // Slice binding to the sites that brought borrowed elements.
	freed   map[uint]u32 // Slice binding to the loop frees of its elements.
	reached bool
}

@[heap]
struct LifetimeTrace {
mut:
	sites []LifetimeSite
	path  &LifetimePath = unsafe { nil } // The path being walked.
	exits []&LifetimePath // One per enclosing loop, like LifetimeChecker.loops.
	// Free position to the sites of every visit, one map per rule.
	frees          map[u64]u32
	borrowed_frees map[u64]u32
	deep_frees     map[u64]u32
}

fn new_lifetime_trace() &LifetimeTrace {
	mut t := &LifetimeTrace{
		path: &LifetimePath{
			reached: true
		}
	}
	unsafe {
		t.sites.flags.set(.noslices)
		t.exits.flags.set(.noslices)
	}
	t.sites << LifetimeSite{
		kind: .empty
	}
	t.sites << LifetimeSite{
		kind: .unknown
	}
	return t
}

fn free_lifetime_path(path &LifetimePath) {
	if isnil(path) {
		return
	}
	unsafe {
		path.origins.free()
		path.stores.free()
		path.borrows.free()
		path.freed.free()
		free(path)
	}
}

fn free_lifetime_trace(t &LifetimeTrace) {
	if isnil(t) {
		return
	}
	free_lifetime_path(t.path)
	for path in t.exits {
		free_lifetime_path(path)
	}
	unsafe {
		t.exits.free()
		t.sites.free()
		t.frees.free()
		t.borrowed_frees.free()
		t.deep_frees.free()
		free(t)
	}
}

fn (mut t LifetimeTrace) leaf(kind LifetimeSiteKind, node &MemFlatNode) u32 {
	t.sites << LifetimeSite{
		kind: kind
		node: unsafe { node }
	}
	return u32(t.sites.len - 1)
}

fn (mut t LifetimeTrace) union_of(a u32, b u32) u32 {
	if a == b || b == 0 {
		return a
	}
	if a == 0 {
		return b
	}
	t.sites << LifetimeSite{
		kind:  .both
		left:  a
		right: b
	}
	return u32(t.sites.len - 1)
}

fn (mut t LifetimeTrace) merge(into &LifetimePath, from &LifetimePath) {
	mut dst := unsafe { into }
	if !from.reached {
		return
	}
	if !dst.reached {
		unsafe {
			dst.origins.free()
			dst.stores.free()
			dst.borrows.free()
			dst.freed.free()
		}
		dst.origins = from.origins.clone()
		dst.stores = from.stores.clone()
		dst.borrows = from.borrows.clone()
		dst.freed = from.freed.clone()
		dst.reached = true
		return
	}
	for key, set in dst.origins {
		if key !in from.origins {
			dst.origins[key] = t.union_of(set, lifetime_unknown_origin)
		}
	}
	for key, set in from.origins {
		dst.origins[key] = t.union_of(dst.origins[key] or { lifetime_unknown_origin }, set)
	}
	for key, set in from.stores {
		dst.stores[key] = t.union_of(dst.stores[key], set)
	}
	for key, set in from.borrows {
		dst.borrows[key] = t.union_of(dst.borrows[key], set)
	}
	for key, set in from.freed {
		dst.freed[key] = t.union_of(dst.freed[key], set)
	}
}

fn clone_lifetime_path(path &LifetimePath) &LifetimePath {
	return &LifetimePath{
		origins: path.origins.clone()
		stores:  path.stores.clone()
		borrows: path.borrows.clone()
		freed:   path.freed.clone()
		reached: path.reached
	}
}

// trace_begin_function starts on a reached path without the facts of the previous
// function; the sites and frees stay file-wide. []string parameters arrive borrowed.
fn (mut c LifetimeChecker) trace_begin_function(params []&MemFlatNode) {
	if isnil(c.trace) {
		return
	}
	c.trace_continue_with(&LifetimePath{
		reached: true
	})
	for param in params {
		if param.typ.idx() == '[]string' {
			c.trace_borrow(uint(param), param, lifetime_parameter_message)
		}
	}
}

// trace_borrow records a place where borrowed elements enter a []string.
fn (mut c LifetimeChecker) trace_borrow(key uint, node &MemFlatNode, message string) {
	if isnil(c.trace) || c.borrowed_slice_sev == .off || key == 0 {
		return
	}
	c.trace.sites << LifetimeSite{
		kind:    .borrowed
		node:    unsafe { node }
		message: message
	}
	leaf := u32(c.trace.sites.len - 1)
	c.trace.path.borrows[key] = c.trace.union_of(c.trace.path.borrows[key], leaf)
}

// trace_element_free records a loop free of an element of the slice bound to key.
fn (mut c LifetimeChecker) trace_element_free(key uint, call &MemFlatNode) {
	if isnil(c.trace) || key == 0 {
		return
	}
	leaf := c.trace.leaf(.element_free, call)
	c.trace.path.freed[key] = c.trace.union_of(c.trace.path.freed[key], leaf)
}

// trace_clear drops the element facts of a cleared slice.
fn (mut c LifetimeChecker) trace_clear(key uint) {
	if isnil(c.trace) {
		return
	}
	c.trace.path.borrows.delete(key)
	c.trace.path.freed.delete(key)
}

// trace_fork saves a copy of the current path before the checker walks an arm.
fn (c &LifetimeChecker) trace_fork() &LifetimePath {
	return if isnil(c.trace) { unsafe { nil } } else { clone_lifetime_path(c.trace.path) }
}

// trace_rewind returns to a saved path and hands the walked arm to the caller.
fn (mut c LifetimeChecker) trace_rewind(saved &LifetimePath) &LifetimePath {
	if isnil(c.trace) {
		return unsafe { nil }
	}
	arm := c.trace.path
	c.trace.path = unsafe { saved }
	return arm
}

// trace_join merges an arm into the current path and releases it.
fn (mut c LifetimeChecker) trace_join(arm &LifetimePath) {
	if isnil(c.trace) {
		return
	}
	c.trace.merge(c.trace.path, arm)
	free_lifetime_path(arm)
}

// trace_unreached is the empty join of a branching construct.
fn (c &LifetimeChecker) trace_unreached() &LifetimePath {
	return if isnil(c.trace) { unsafe { nil } } else { &LifetimePath{} }
}

fn (mut c LifetimeChecker) trace_restart(base &LifetimePath) {
	if isnil(c.trace) {
		return
	}
	free_lifetime_path(c.trace.path)
	c.trace.path = clone_lifetime_path(base)
}

fn (mut c LifetimeChecker) trace_collect(into &LifetimePath) {
	if isnil(c.trace) {
		return
	}
	c.trace.merge(into, c.trace.path)
}

// trace_continue_with takes ownership of the joined path.
fn (mut c LifetimeChecker) trace_continue_with(joined &LifetimePath) {
	if isnil(c.trace) {
		return
	}
	free_lifetime_path(c.trace.path)
	c.trace.path = unsafe { joined }
}

fn (mut c LifetimeChecker) trace_enter_loop() {
	if isnil(c.trace) {
		return
	}
	c.trace.exits << &LifetimePath{}
}

fn (mut c LifetimeChecker) trace_break() {
	if isnil(c.trace) {
		return
	}
	c.trace.merge(c.trace.exits.last(), c.trace.path)
}

fn (mut c LifetimeChecker) trace_leave_loop() {
	if isnil(c.trace) {
		return
	}
	c.trace_join(c.trace.exits.pop())
}

// trace_forget drops what is known about a binding that receives a new value.
fn (mut c LifetimeChecker) trace_forget(key uint) {
	if isnil(c.trace) {
		return
	}
	c.trace.path.origins.delete(key)
	c.trace.path.stores.delete(key)
	c.trace_clear(key)
}

fn (mut c LifetimeChecker) trace_store(rhs &MemFlatNode, site &MemFlatNode) {
	if isnil(c.trace) {
		return
	}
	key := lifetime_binding(rhs)
	if key != 0 {
		leaf := c.trace.leaf(.retained, site)
		c.trace.path.stores[key] = c.trace.union_of(c.trace.path.stores[key], leaf)
	}
}

// unwrap_lifetime_value looks through parentheses and single-expression unsafe blocks.
fn unwrap_lifetime_value(raw &MemFlatNode) &MemFlatNode {
	mut value := unwrap_par_expr(raw)
	for value.is_unsafe && value.stmts.len == 1 && value.stmts[0].kind == .expr_stmt {
		value = unwrap_par_expr(value.stmts[0].expr)
	}
	return value
}

// trace_sources reads the origins behind assigned identifiers before any destination
// of the statement changes, so paired assignments see the old values.
fn (c &LifetimeChecker) trace_sources(stmt &MemFlatNode) []u32 {
	if isnil(c.trace) || c.push_free_sev == .off || stmt.op !in [.decl_assign, .assign] {
		return []u32{}
	}
	mut sources := []u32{len: stmt.rights.len, init: lifetime_unknown_origin}
	for i, rhs in stmt.rights {
		value := unwrap_lifetime_value(rhs)
		if value.kind == .ident {
			sources[i] = c.trace.path.origins[lifetime_binding(value)] or { lifetime_unknown_origin }
		}
	}
	return sources
}

// trace_assign runs before the facts take the new state of an assigned binding.
fn (mut c LifetimeChecker) trace_assign(stmt &MemFlatNode, lhs &MemFlatNode, rhs &MemFlatNode, key uint, state u16, facts map[uint]u16, source u32) {
	if isnil(c.trace) || key == 0 {
		return
	}
	value := unwrap_lifetime_value(rhs)
	mut origin := lifetime_unknown_origin
	// Read the source facts before the destination, which may be the same, is forgotten.
	shares := c.is_shallow_clone(value, facts)
	// Only mem-push-free-uaf asks whether a value has its own copy.
	copies := c.push_free_sev != .off
	if copies && (stmt.op == .decl_assign || stmt.op == .assign) {
		if value.kind == .ident {
			// Moving a value keeps the place where it was copied.
			origin = source
		} else if c.is_own_copy(value, state, facts) {
			origin = c.trace.leaf(.origin, lhs)
		}
	} else if copies && stmt.op == .plus_assign
		&& c.tree.memory_expr_type(lhs, 12).idx() == 'string' {
		// Appending to a string builds a new one.
		origin = c.trace.leaf(.origin, lhs)
	}
	c.trace_forget(key)
	if origin != lifetime_unknown_origin {
		c.trace.path.origins[key] = origin
	}
	if state & lifetime_borrowed != 0 {
		c.trace_borrow(key, lhs, lifetime_borrow_message)
	} else if shares {
		c.trace_borrow(key, lhs, lifetime_clone_message)
	}
}

// is_shallow_clone reports a []string clone, which shares its elements with the
// receiver. A view counts as the slice it was taken from, and a slice known to be
// empty has nothing to share.
fn (c &LifetimeChecker) is_shallow_clone(value &MemFlatNode, facts map[uint]u16) bool {
	if value.kind != .call_expr || !value.is_method || value.name != 'clone' || value.args.len != 0 {
		return false
	}
	mut source := unwrap_lifetime_value(value.left)
	for source.kind == .index_expr && source.index.kind == .range_expr {
		source = unwrap_lifetime_value(source.left)
	}
	state := facts[lifetime_binding(source)]
	if state & lifetime_slice != 0 {
		return state & (lifetime_slice & ~lifetime_empty) != 0
	}
	return c.tree.memory_expr_type(value.left, 12).idx() == '[]string'
}

// is_own_copy accepts only expressions known to give the value its own backing. It
// is stricter than has_owned_string, which also trusts unresolved method names, and
// it ignores whether the elements of a copied array stay shared.
fn (c &LifetimeChecker) is_own_copy(value &MemFlatNode, state u16, facts map[uint]u16) bool {
	match value.kind {
		.string_inter_literal {
			return true
		}
		.infix_expr {
			return value.op == .plus && c.tree.memory_expr_type(value, 12).idx() == 'string'
		}
		.index_expr {
			return value.index.kind == .range_expr
				&& c.tree.memory_expr_type(value.left, 12).idx() == 'string'
		}
		.call_expr {}
		else {
			return false
		}
	}

	if !value.is_method {
		// Constructors that the policy declares to own their result.
		return state & lifetime_slice == lifetime_owned
	}
	receiver := c.tree.memory_expr_type(value.left, 12)
	if receiver.idx() != ''
		&& memory_decl_return(c.tree.root.stmts, value, receiver.idx()).idx() != '' {
		return false
	}
	is_string := receiver.idx() == 'string'
	return match value.name {
		'clone' {
			is_string || facts[lifetime_binding(value.left)] & lifetime_slice != 0
				|| c.tree.sym(receiver).kind in [.array, .map]
		}
		// Other receivers, such as bool.str(), may return a literal.
		'str', 'to_lower', 'to_upper', 'replace', 'bytes', 'runes', 'split', 'split_into_lines',
		'fields' {
			is_string
		}
		'bytestr' {
			receiver.idx() == '[]u8'
		}
		'keys' {
			state & lifetime_slice == lifetime_owned
		}
		else {
			false
		}
	}
}

// trace_free records the sites behind one visit of a free. Deferred frees are
// visited once per exit, so the sets of all visits are united.
fn (mut c LifetimeChecker) trace_free(call &MemFlatNode, key uint, facts map[uint]u16) {
	if isnil(c.trace) {
		return
	}
	mut set := c.trace.path.origins[key] or { lifetime_unknown_origin }
	set = c.trace.union_of(set, c.trace.path.stores[key])
	for site, flag in facts {
		if flag & lifetime_local_store == 0 {
			continue
		}
		append := unsafe { &MemFlatNode(site) }
		if lifetime_binding(append.right) == key {
			set = c.trace.union_of(set, c.trace.leaf(.retained, append))
		}
	}
	at := (u64(u32(call.pos.line_nr)) << 32) | u64(u32(call.pos.col))
	c.trace.frees[at] = c.trace.union_of(c.trace.frees[at], set)
}

fn lifetime_position(line int, col int) u64 {
	return (u64(u32(line)) << 32) | u64(u32(col))
}

// trace_borrowed_free records the borrow sites behind one visit of a deep free.
fn (mut c LifetimeChecker) trace_borrowed_free(call &MemFlatNode, key uint) {
	if isnil(c.trace) || c.borrowed_slice_sev == .off {
		return
	}
	at := lifetime_position(call.pos.line_nr, call.pos.col)
	c.trace.borrowed_frees[at] = c.trace.union_of(c.trace.borrowed_frees[at], c.trace.path.borrows[key])
}

// trace_deep_free records the element frees behind one visit of a deep free.
fn (mut c LifetimeChecker) trace_deep_free(call &MemFlatNode, key uint) {
	if isnil(c.trace) || c.elem_deep_free_sev == .off {
		return
	}
	at := lifetime_position(call.pos.line_nr, call.pos.col)
	c.trace.deep_frees[at] = c.trace.union_of(c.trace.deep_frees[at], c.trace.path.freed[key])
}

// trace_attach adds the steps to the findings without adding, moving or rewording any.
fn (mut c LifetimeChecker) trace_attach(mut mc MemoryChecker) {
	if isnil(c.trace) {
		return
	}
	for i, finding in mc.findings {
		at := lifetime_position(finding.line - 1, finding.col - 1)
		set := match finding.rule_id {
			'mem-push-free-uaf' { c.trace.frees[at] or { continue } }
			'mem-borrowed-slice-uaf' { c.trace.borrowed_frees[at] or { continue } }
			'mem-elem-deep-free-uaf' { c.trace.deep_frees[at] or { continue } }
			else { continue }
		}

		mut reason, related := c.trace.steps(set, mc.file_path)
		if finding.rule_id == 'mem-borrowed-slice-uaf' {
			reason = 'borrowed-slice'
		} else if finding.rule_id == 'mem-elem-deep-free-uaf' {
			reason = 'elem-deep-free'
		}
		config.free_related(finding.related)
		mc.findings[i] = config.Finding{
			...finding
			reason:          reason
			related:         related
			related_ordered: true
		}
	}
}

fn compare_lifetime_sites(a &LifetimeSite, b &LifetimeSite) int {
	if a.node.pos.line_nr != b.node.pos.line_nr {
		return int(a.node.pos.line_nr) - int(b.node.pos.line_nr)
	}
	if a.node.pos.col != b.node.pos.col {
		return int(a.node.pos.col) - int(b.node.pos.col)
	}
	return int(a.kind) - int(b.kind)
}

// lifetime_step owns its file name, so the finding does not borrow the checker.
fn lifetime_step(site LifetimeSite, file string) config.RelatedLocation {
	pos := site.node.pos
	line := int(pos.line_nr) + 1
	col := int(pos.col) + 1
	return config.RelatedLocation{
		role:     match site.kind {
			.origin, .borrowed { 'origin' }
			.element_free { 'element-free' }
			else { 'retained' }
		}
		file:     file.clone()
		line:     line
		col:      col
		end_line: line
		end_col:  col + int(pos.len)
		message:  match site.kind {
			.origin {
				lifetime_origin_message
			}
			.borrowed {
				site.message
			}
			.element_free {
				lifetime_element_free_message
			}
			else {
				if site.node.kind == .infix_expr {
					lifetime_append_message
				} else {
					lifetime_map_message
				}
			}
		}
	}
}

// steps lists the leaves of a set in source order without duplicates. Origins are
// left out when the copy is unknown on any path to the free. The reason it returns
// applies to mem-push-free-uaf only.
fn (t &LifetimeTrace) steps(set u32, file string) (string, []config.RelatedLocation) {
	mut pending := []u32{cap: 16}
	mut leaves := []LifetimeSite{cap: 8}
	mut seen := map[u32]bool{}
	unsafe {
		pending.flags.set(.noslices)
		leaves.flags.set(.noslices)
	}
	defer {
		unsafe {
			pending.free()
			leaves.free()
			seen.free()
		}
	}
	mut unknown := false
	mut copied := false
	pending << set
	for pending.len > 0 {
		id := pending.pop()
		if seen[id] {
			continue
		}
		seen[id] = true
		site := t.sites[int(id)]
		match site.kind {
			.both {
				pending << site.left
				pending << site.right
			}
			.unknown {
				unknown = true
			}
			.origin {
				copied = true
				leaves << site
			}
			.retained, .borrowed, .element_free {
				leaves << site
			}
			.empty {}
		}
	}
	known := copied && !unknown
	leaves.sort_with_compare(compare_lifetime_sites)
	mut related := []config.RelatedLocation{cap: leaves.len}
	for i, site in leaves {
		if (site.kind == .origin && !known)
			|| (i > 0 && compare_lifetime_sites(leaves[i - 1], site) == 0) {
			continue
		}
		related << lifetime_step(site, file)
	}
	return if known { 'owned-copy' } else { 'unknown-origin' }, related
}
