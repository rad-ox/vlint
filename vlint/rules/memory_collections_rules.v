module rules

import strings
import v.flat
import vlint.config

struct StructLayoutEntry {
mut:
	has_direct_fixed_array bool
	value_deps             []string
}

// StructLayouts indexes intra-module struct value-field edges and mut-receiver types across files.
// Keys and dependency names are owned strings so the index never borrows parser storage.
pub struct StructLayouts {
mut:
	structs     map[string]StructLayoutEntry
	mut_methods map[string]bool
}

// free releases owned dependency slices and index maps.
pub fn (mut sl StructLayouts) free() {
	unsafe {
		for _, entry in sl.structs {
			for dep in entry.value_deps {
				dep.free()
			}
			entry.value_deps.free()
		}
		sl.structs.free()
		sl.mut_methods.free()
	}
}

fn copy_collections_builder(mut sb strings.Builder) string {
	return sb.str()
}

fn struct_layout_dir(path string) string {
	mut last_sep := -1
	for i := 0; i < path.len; i++ {
		if path[i] == `/` || path[i] == `\\` {
			last_sep = i
		}
	}
	if last_sep < 0 {
		return ''
	}
	return unsafe { path.substr_unsafe(0, last_sep) }
}

fn struct_layout_module(a &flat.FlatAst) string {
	for file_id in a.file_node_ids {
		for id in a.children_of(a.node(flat.NodeId(file_id))) {
			n := a.node(id)
			if n.kind == .module_decl {
				name := n.value_text()
				if name != '' {
					return name
				}
			}
		}
	}
	return 'main'
}

fn struct_layout_key(dir string, mod string, name string) string {
	mut sb := strings.new_builder(dir.len + mod.len + name.len + 2)
	defer { unsafe { sb.free() } }
	for b in dir {
		sb.write_u8(if b == `\\` { `/` } else { b })
	}
	sb.write_u8(0)
	sb.write_string(mod)
	sb.write_u8(0)
	sb.write_string(name)
	return copy_collections_builder(mut sb)
}

fn (mut sl StructLayouts) ensure_struct_entry(key string, has_fixed bool) {
	if key in sl.structs {
		if has_fixed {
			mut entry := sl.structs[key]
			entry.has_direct_fixed_array = true
			sl.structs[key] = entry
		}
		return
	}
	mut deps := []string{cap: 4}
	unsafe { deps.flags.set(.noslices) }
	sl.structs[key] = StructLayoutEntry{
		has_direct_fixed_array: has_fixed
		value_deps:             deps
	}
}

fn (mut sl StructLayouts) add_struct_dep(key string, dep string) {
	if key !in sl.structs {
		sl.ensure_struct_entry(key, false)
	}
	mut entry := sl.structs[key]
	for existing in entry.value_deps {
		if existing == dep {
			return
		}
	}
	entry.value_deps << dep.clone()
	sl.structs[key] = entry
}

// collect indexes intra-module struct definitions and mut receiver methods from one parsed AST.
pub fn (mut sl StructLayouts) collect(path string, a &flat.FlatAst) {
	if isnil(a) || a.file_node_ids.len == 0 {
		return
	}
	dir := struct_layout_dir(path)
	mod := struct_layout_module(a)
	for raw_id in a.file_node_ids {
		sl.collect_node(a, flat.NodeId(raw_id), dir, mod)
	}
}

fn (mut sl StructLayouts) collect_node(a &flat.FlatAst, id flat.NodeId, dir string, mod string) {
	if id < 0 {
		return
	}
	n := a.node(id)
	match n.kind {
		.file, .block {
			for child in a.children_of(n) {
				sl.collect_node(a, child, dir, mod)
			}
		}
		.comptime_if {
			for branch := 0; branch < n.children_count && branch < 2; branch++ {
				sl.collect_node(a, a.child(n, branch), dir, mod)
			}
		}
		.fn_decl {
			if n.children_count > 0 {
				recv := a.child_node(n, 0)
				if recv.kind == .param && recv.op == .dot && recv.is_mut {
					base := strip_generic_type_base(recv.typ_text())
					if base != '' {
						key := struct_layout_key(dir, mod, base)
						sl.mut_methods[key] = true
						unsafe { key.free() }
					}
				}
			}
		}
		.struct_decl {
			raw_name := n.value_text()
			if raw_name.contains('.') || raw_name.contains(':') {
				return
			}
			struct_name := strip_generic_type_base(raw_name)
			if struct_name == '' {
				return
			}
			key := struct_layout_key(dir, mod, struct_name)
			defer { unsafe { key.free() } }
			sl.ensure_struct_entry(key, false)
			for cid in a.children_of(n) {
				f := a.node(cid)
				if f.kind != .field_decl {
					continue
				}
				ftyp := struct_field_type_text(f)
				if is_fixed_array_value_type(ftyp) {
					sl.ensure_struct_entry(key, true)
				} else {
					dep := value_struct_field_target(ftyp)
					if dep != '' {
						sl.add_struct_dep(key, dep)
					}
				}
			}
		}
		else {}
	}
}

// merge copies another shard's struct layout index into sl with owned strings.
pub fn (mut sl StructLayouts) merge(other StructLayouts) {
	for key, _ in other.mut_methods {
		sl.mut_methods[key] = true
	}
	for key, entry in other.structs {
		sl.ensure_struct_entry(key, entry.has_direct_fixed_array)
		for dep in entry.value_deps {
			sl.add_struct_dep(key, dep)
		}
	}
}

fn (sl &StructLayouts) has_mut_method(dir string, mod string, struct_name string) bool {
	key := struct_layout_key(dir, mod, struct_name)
	found := sl.mut_methods[key]
	unsafe { key.free() }
	return found
}

fn (sl &StructLayouts) find_transitive_fixed_array_chain(dir string, mod string, owner_name string, start_target string) string {
	mut visited := map[string]bool{}
	mut chain := []string{cap: 8}
	unsafe { chain.flags.set(.noslices) }
	defer {
		unsafe {
			visited.free()
			(&array(&chain)).free()
		}
	}
	visited[owner_name] = true
	if !sl.dfs_fixed_array(dir, mod, start_target, mut visited, mut chain) {
		return ''
	}
	mut sb := strings.new_builder(chain.len * 16)
	defer { unsafe { sb.free() } }
	for i, part in chain {
		if i > 0 {
			sb.write_string(' -> ')
		}
		sb.write_string(part)
	}
	return copy_collections_builder(mut sb)
}

fn (sl &StructLayouts) dfs_fixed_array(dir string, mod string, name string, mut visited map[string]bool, mut chain []string) bool {
	if name == '' || name in visited {
		return false
	}
	visited[name] = true
	key := struct_layout_key(dir, mod, name)
	found := key in sl.structs
	if !found {
		unsafe { key.free() }
		return false
	}
	entry := sl.structs[key]
	unsafe { key.free() }
	chain << name
	if entry.has_direct_fixed_array {
		return true
	}
	for dep in entry.value_deps {
		if sl.dfs_fixed_array(dir, mod, dep, mut visited, mut chain) {
			return true
		}
	}
	chain.delete_last()
	return false
}

fn check_collections_memory_rules(tree &MemFlatTree, mut mc MemoryChecker, layouts &StructLayouts) {
	generic_fixed_array_sev := mc.gc_none_severity('mem-generic-fixed-array-leak')
	iterator_receiver_sev := mc.gc_none_severity('mem-iterator-receiver-leak')
	narrow_result_sev := mc.gc_none_severity('mem-narrow-result-leak')
	or_discard_sev := mc.severity('mem-or-discard-codegen-bug')
	vcalloc_sev := mc.gc_none_severity('mem-vcalloc-unchecked')
	unsigned_add_sev := mc.severity('mem-unsigned-add-overflow')
	unsigned_mul_sev := mc.severity('mem-unsigned-mul-overflow')
	if generic_fixed_array_sev == .off && iterator_receiver_sev == .off && narrow_result_sev == .off
		&& or_discard_sev == .off && vcalloc_sev == .off && unsigned_add_sev == .off
		&& unsigned_mul_sev == .off {
		return
	}
	if generic_fixed_array_sev != .off {
		check_vl057_generic_fixed_arrays(tree, generic_fixed_array_sev, mut mc, layouts)
	}
	mut narrow_fns := map[string]bool{}
	defer { unsafe { narrow_fns.free() } }
	if narrow_result_sev != .off {
		collect_narrow_result_fns(tree.root.stmts, mut narrow_fns)
	}
	for stmt in tree.root.stmts {
		if stmt.kind == .fn_decl && !stmt.no_body {
			if iterator_receiver_sev != .off {
				check_vl058_fn(stmt, iterator_receiver_sev, mut mc)
			}
			if narrow_result_sev != .off && narrow_fns.len > 0 {
				check_vl059_fn(stmt, narrow_fns, narrow_result_sev, mut mc)
			}
			if or_discard_sev != .off {
				check_vl060_stmts(stmt.stmts, or_discard_sev, mut mc)
			}
			if vcalloc_sev != .off {
				check_vl061_stmts(stmt.stmts, vcalloc_sev, mut mc)
			}
			if unsigned_add_sev != .off {
				check_vl062_stmts(stmt.stmts, unsigned_add_sev, mut mc)
			}
			if unsigned_mul_sev != .off {
				check_unsigned_mul_stmts(stmt.stmts, unsigned_mul_sev, mut mc)
			}
		}
	}
}

fn strip_generic_type_base(raw string) string {
	mut s := raw
	mut start := 0
	for start < s.len && s[start] in [`&`, `?`, `!`] {
		start++
	}
	mut end := start
	for end < s.len && s[end] != `[` {
		end++
	}
	return unsafe { s.substr_unsafe(start, end) }
}

fn struct_field_type_text(f &flat.Node) string {
	raw := f.typ_text()
	if raw != '' {
		return raw
	}
	if mem_flat_embedded(f) {
		return f.value_text()
	}
	return ''
}

fn is_fixed_array_type_text(raw string) bool {
	if raw.len < 3 || raw[0] != `[` {
		return false
	}
	if raw[1] == `]` {
		return false
	}
	for i := 1; i < raw.len; i++ {
		if raw[i] == `]` {
			return i > 1 && i + 1 < raw.len
		}
	}
	return false
}

fn is_fixed_array_value_type(raw string) bool {
	mut s := trim_ascii_spaces(raw)
	if s.len > 0 && s[0] == `?` {
		s = trim_ascii_spaces(unsafe { s.substr_unsafe(1, s.len) })
	}
	return is_fixed_array_type_text(s)
}

// value_struct_field_target returns the intra-module struct base name for a by-value field,
// or '' for pointers (&T), slices ([]T), maps, channels, shared, fn types, and qualified types.
fn value_struct_field_target(raw string) string {
	mut s := trim_ascii_spaces(raw)
	if s.len == 0 {
		return ''
	}
	if s[0] == `?` {
		s = trim_ascii_spaces(unsafe { s.substr_unsafe(1, s.len) })
		if s.len == 0 {
			return ''
		}
	}
	if s[0] in [`&`, `[`, `!`, `*`] {
		return ''
	}
	if s.starts_with('map[') || s.starts_with('chan ') || s.starts_with('shared ')
		|| s.starts_with('fn ') || s.starts_with('fn(') {
		return ''
	}
	mut end := 0
	for end < s.len && s[end] != `[` {
		if s[end] == `.` || s[end] == ` ` || s[end] == `\t` {
			return ''
		}
		end++
	}
	if end == 0 {
		return ''
	}
	return unsafe { s.substr_unsafe(0, end) }
}

fn format_transitive_fixed_array_message(chain string) string {
	prefix := 'generic struct transitively embeds a fixed-size array by value via '
	suffix := ' and has mut methods, which heap-promotes stack locals via memdup under V 0.5.3 -gc none; use explicit scalar fields, a pointer/slice, or heap backing'
	mut sb := strings.new_builder(prefix.len + chain.len + suffix.len)
	defer { unsafe { sb.free() } }
	sb.write_string(prefix)
	sb.write_string(chain)
	sb.write_string(suffix)
	return copy_collections_builder(mut sb)
}

// mem-generic-fixed-array-leak: generic struct with a direct or transitive intra-module by-value fixed-size array field and a mut receiver method.
fn check_vl057_generic_fixed_arrays(tree &MemFlatTree, sev config.Severity, mut mc MemoryChecker, layouts &StructLayouts) {
	if isnil(tree.ast) || tree.ast.file_node_ids.len == 0 {
		return
	}
	mut local := StructLayouts{}
	defer { local.free() }
	effective := if isnil(layouts) {
		local.collect(mc.file_path, tree.ast)
		&local
	} else {
		layouts
	}
	dir := struct_layout_dir(mc.file_path)
	mod := struct_layout_module(tree.ast)
	for raw_id in tree.ast.file_node_ids {
		check_vl057_node(tree, flat.NodeId(raw_id), dir, mod, sev, effective, mut mc)
	}
}

fn check_vl057_node(tree &MemFlatTree, id flat.NodeId, dir string, mod string, sev config.Severity, layouts &StructLayouts, mut mc MemoryChecker) {
	if id < 0 {
		return
	}
	n := tree.ast.node(id)
	match n.kind {
		.file, .block {
			for child in tree.ast.children_of(n) {
				check_vl057_node(tree, child, dir, mod, sev, layouts, mut mc)
			}
		}
		.comptime_if {
			for branch := 0; branch < n.children_count && branch < 2; branch++ {
				check_vl057_node(tree, tree.ast.child(n, branch), dir, mod, sev, layouts, mut mc)
			}
		}
		.struct_decl {
			if n.generic_params().len == 0 {
				return
			}
			struct_name := strip_generic_type_base(n.value_text())
			if struct_name == '' || !layouts.has_mut_method(dir, mod, struct_name) {
				return
			}
			for cid in tree.ast.children_of(n) {
				f := tree.ast.node(cid)
				if f.kind != .field_decl {
					continue
				}
				ftyp := struct_field_type_text(f)
				if is_fixed_array_value_type(ftyp) {
					pos := tree.source_pos(f.pos)
					mc.emit('mem-generic-fixed-array-leak', sev, pos.line_nr, pos.col,
						'generic struct with fixed-size array field and mut methods heap-promotes stack locals via memdup under V 0.5.3 -gc none; use explicit scalar fields or heap backing')
					continue
				}
				target := value_struct_field_target(ftyp)
				if target == '' {
					continue
				}
				chain := layouts.find_transitive_fixed_array_chain(dir, mod, struct_name, target)
				if chain != '' {
					pos := tree.source_pos(f.pos)
					msg := format_transitive_fixed_array_message(chain)
					unsafe { chain.free() }
					mc.emit('mem-generic-fixed-array-leak', sev, pos.line_nr, pos.col, msg)
				}
			}
		}
		else {}
	}
}

fn is_primitive_return_type(raw string) bool {
	s := strip_generic_type_base(raw)
	if s == '' {
		return true
	}
	return s in ['bool', 'u8', 'u16', 'u32', 'u64', 'usize', 'i8', 'i16', 'i32', 'i64', 'isize',
		'int', 'f32', 'f64', 'rune', 'string', 'voidptr', 'byteptr', 'charptr', 'IError']!
}

// mem-iterator-receiver-leak: a method returns a struct literal that captures its reference receiver.
fn check_vl058_fn(fn_node &MemFlatNode, sev config.Severity, mut mc MemoryChecker) {
	if !fn_node.is_method || isnil(fn_node.receiver) || fn_node.receiver.name == ''
		|| fn_node.receiver.name == '_' {
		return
	}
	recv_typ := string(fn_node.receiver.typ)
	is_ref_recv := recv_typ.starts_with('&') || fn_node.receiver.is_auto_deref
	if !is_ref_recv {
		return
	}
	if is_primitive_return_type(string(fn_node.return_type)) {
		return
	}
	check_vl058_stmts(fn_node.stmts, fn_node.receiver.name, sev, mut mc)
}

fn is_direct_receiver_ref(raw &MemFlatNode, recv_name string) bool {
	if isnil(raw) {
		return false
	}
	n := unwrap_par_expr(raw)
	if n.kind == .ident && n.name == recv_name {
		return true
	}
	if n.kind == .prefix_expr && n.op == .amp {
		inner := unwrap_par_expr(n.right)
		return inner.kind == .ident && inner.name == recv_name
	}
	return false
}

fn check_vl058_return_expr(raw &MemFlatNode, recv_name string, sev config.Severity, mut mc MemoryChecker) {
	if isnil(raw) {
		return
	}
	n := unwrap_par_expr(raw)
	match n.kind {
		.struct_init {
			for f in n.init_fields {
				if is_direct_receiver_ref(f.expr, recv_name) {
					mc.emit('mem-iterator-receiver-leak', sev, f.pos.line_nr, f.pos.col,
						'returning a struct capturing &Container receiver risks heap escape or dangling references under -gc none; capture internal pointers or metadata instead')
				}
			}
		}
		.if_expr {
			for b in n.branches {
				if b.stmts.len > 0 {
					last := b.stmts[b.stmts.len - 1]
					if last.kind == .expr_stmt {
						check_vl058_return_expr(last.expr, recv_name, sev, mut mc)
					}
				}
			}
		}
		.match_expr {
			for b in n.branches {
				if b.stmts.len > 0 {
					last := b.stmts[b.stmts.len - 1]
					if last.kind == .expr_stmt {
						check_vl058_return_expr(last.expr, recv_name, sev, mut mc)
					}
				}
			}
		}
		else {}
	}
}

fn check_vl058_stmts(stmts []&MemFlatNode, recv_name string, sev config.Severity, mut mc MemoryChecker) {
	for stmt in stmts {
		check_vl058_node(stmt, recv_name, sev, mut mc)
	}
}

fn check_vl058_node(raw &MemFlatNode, recv_name string, sev config.Severity, mut mc MemoryChecker) {
	if isnil(raw) {
		return
	}
	match raw.kind {
		.expr_stmt {
			check_vl058_node(raw.expr, recv_name, sev, mut mc)
		}
		.return_stmt {
			for e in raw.exprs {
				check_vl058_return_expr(e, recv_name, sev, mut mc)
			}
		}
		.if_expr {
			for b in raw.branches {
				check_vl058_stmts(b.stmts, recv_name, sev, mut mc)
			}
		}
		.match_expr {
			for b in raw.branches {
				check_vl058_stmts(b.stmts, recv_name, sev, mut mc)
			}
		}
		.block, .unsafe_expr, .for_stmt, .for_c_stmt, .for_in_stmt, .lock_expr {
			check_vl058_node(raw.expr, recv_name, sev, mut mc)
			check_vl058_stmts(raw.stmts, recv_name, sev, mut mc)
		}
		else {}
	}
}

// mem-narrow-result-leak: direct propagation (!) of a narrow-scalar Result (!bool/!u8/!i8/!u16/!i16/!i32/!u32)
// inside a function owning stack resource structs with defer { x.destroy()/close() }.
fn is_narrow_scalar_result_type(raw string) bool {
	return raw in ['!bool', '!u8', '!i8', '!u16', '!i16', '!i32', '!u32']!
}

fn collect_narrow_result_fns(stmts []&MemFlatNode, mut narrow map[string]bool) {
	for stmt in stmts {
		if stmt.kind == .fn_decl && is_narrow_scalar_result_type(string(stmt.return_type)) {
			if stmt.short_name != '' {
				narrow[stmt.short_name] = true
			}
			if stmt.name != '' {
				narrow[stmt.name] = true
			}
		}
	}
}

fn collect_local_decl_names(stmts []&MemFlatNode, mut locals map[string]bool) {
	for stmt in stmts {
		if isnil(stmt) {
			continue
		}
		match stmt.kind {
			.assign_stmt {
				if stmt.op == .decl_assign {
					for l in stmt.lefts {
						u := unwrap_par_expr(l)
						if u.kind == .ident && u.name != '' && u.name != '_' {
							locals[u.name] = true
						}
					}
				}
			}
			.if_expr {
				for b in stmt.branches {
					collect_local_decl_names(b.stmts, mut locals)
				}
			}
			.match_expr {
				for b in stmt.branches {
					collect_local_decl_names(b.stmts, mut locals)
				}
			}
			.for_stmt, .for_c_stmt, .for_in_stmt, .block, .unsafe_expr, .lock_expr {
				collect_local_decl_names(stmt.stmts, mut locals)
			}
			else {}
		}
	}
}

fn node_calls_local_destroy_or_close(raw &MemFlatNode, locals map[string]bool) bool {
	if isnil(raw) {
		return false
	}
	if raw.kind == .call_expr && raw.is_method && raw.name in ['destroy', 'close']! {
		recv := unwrap_par_expr(raw.left)
		if recv.kind == .ident && locals[recv.name] {
			return true
		}
	}
	if node_calls_local_destroy_or_close(raw.expr, locals)
		|| node_calls_local_destroy_or_close(raw.left, locals)
		|| node_calls_local_destroy_or_close(raw.right, locals) {
		return true
	}
	for s in raw.stmts {
		if node_calls_local_destroy_or_close(s, locals) {
			return true
		}
	}
	for b in raw.branches {
		for s in b.stmts {
			if node_calls_local_destroy_or_close(s, locals) {
				return true
			}
		}
	}
	return false
}

fn fn_has_owned_destroy_or_close(stmts []&MemFlatNode) bool {
	for stmt in stmts {
		if stmt.kind == .defer_stmt && defer_calls_destroy_or_close(stmt) {
			return true
		}
	}
	mut locals := map[string]bool{}
	defer { unsafe { locals.free() } }
	collect_local_decl_names(stmts, mut locals)
	if locals.len == 0 {
		return false
	}
	for stmt in stmts {
		if node_calls_local_destroy_or_close(stmt, locals) {
			return true
		}
	}
	return false
}

fn defer_calls_destroy_or_close(raw &MemFlatNode) bool {
	if isnil(raw) {
		return false
	}
	if raw.kind == .call_expr && raw.is_method && raw.name in ['destroy', 'close']! {
		return true
	}
	if defer_calls_destroy_or_close(raw.expr) || defer_calls_destroy_or_close(raw.left)
		|| defer_calls_destroy_or_close(raw.right) {
		return true
	}
	for s in raw.stmts {
		if defer_calls_destroy_or_close(s) {
			return true
		}
	}
	for b in raw.branches {
		for s in b.stmts {
			if defer_calls_destroy_or_close(s) {
				return true
			}
		}
	}
	return false
}

fn check_vl059_fn(fn_node &MemFlatNode, narrow map[string]bool, sev config.Severity, mut mc MemoryChecker) {
	if !fn_node.return_type.has_option_or_result() {
		return
	}
	if !fn_has_owned_destroy_or_close(fn_node.stmts) {
		return
	}
	check_vl059_stmts(fn_node.stmts, narrow, sev, mut mc)
}

fn check_vl059_stmts(stmts []&MemFlatNode, narrow map[string]bool, sev config.Severity, mut mc MemoryChecker) {
	for stmt in stmts {
		check_vl059_node(stmt, narrow, sev, mut mc)
	}
}

fn check_vl059_node(raw &MemFlatNode, narrow map[string]bool, sev config.Severity, mut mc MemoryChecker) {
	if isnil(raw) {
		return
	}
	match raw.kind {
		.call_expr {
			if raw.or_block.kind == .propagate && narrow[raw.name] {
				mc.emit('mem-narrow-result-leak', sev, raw.pos.line_nr, raw.pos.col,
					'unwrapping narrow-scalar Result (!) alongside stack-owned deferred resources can trigger V 0.5.3 memdup heap-promotion leak (vlang/v#33658); isolate in a helper taking mut &T')
			}
			check_vl059_node(raw.left, narrow, sev, mut mc)
			for arg in raw.args {
				aexpr := if !isnil(arg.expr) { arg.expr } else { arg }
				check_vl059_node(aexpr, narrow, sev, mut mc)
			}
			check_vl059_stmts(raw.or_block.stmts, narrow, sev, mut mc)
		}
		.expr_stmt, .return_stmt, .assert_stmt, .par_expr, .prefix_expr, .postfix_expr,
		.cast_expr, .as_cast, .dump_expr, .likely, .selector_expr {
			check_vl059_node(raw.expr, narrow, sev, mut mc)
			check_vl059_stmts(raw.exprs, narrow, sev, mut mc)
		}
		.assign_stmt {
			check_vl059_stmts(raw.rights, narrow, sev, mut mc)
		}
		.infix_expr {
			check_vl059_node(raw.left, narrow, sev, mut mc)
			check_vl059_node(raw.right, narrow, sev, mut mc)
		}
		.if_expr {
			for b in raw.branches {
				check_vl059_node(b.cond, narrow, sev, mut mc)
				check_vl059_stmts(b.stmts, narrow, sev, mut mc)
			}
		}
		.if_guard_expr {
			check_vl059_node(raw.expr, narrow, sev, mut mc)
		}
		.match_expr {
			check_vl059_node(raw.cond, narrow, sev, mut mc)
			for b in raw.branches {
				check_vl059_stmts(b.stmts, narrow, sev, mut mc)
			}
		}
		.for_stmt, .for_c_stmt, .for_in_stmt, .block, .unsafe_expr, .lock_expr {
			check_vl059_node(raw.cond, narrow, sev, mut mc)
			check_vl059_stmts(raw.stmts, narrow, sev, mut mc)
		}
		else {}
	}
}

// mem-or-discard-codegen-bug: blank-discard assignment `_ = call() or { ... }` or `_, _ = call() or { ... }`
// with a non-empty, non-diverging or-block (triggers V 0.5.3 GCC combined-test void-assign bug).
fn all_lhs_blank(lefts []&MemFlatNode) bool {
	if lefts.len == 0 {
		return false
	}
	for l in lefts {
		if !l.is_blank_ident() {
			return false
		}
	}
	return true
}

fn or_block_diverges(stmts []&MemFlatNode) bool {
	if stmts.len == 0 {
		return false
	}
	last := stmts[stmts.len - 1]
	if last.kind in [.return_stmt, .branch_stmt] {
		return true
	}
	if last.kind == .expr_stmt && last.expr.kind == .call_expr && !last.expr.is_method
		&& last.expr.name in ['panic', 'exit']! {
		return true
	}
	return false
}

fn check_vl060_stmts(stmts []&MemFlatNode, sev config.Severity, mut mc MemoryChecker) {
	for stmt in stmts {
		check_vl060_node(stmt, sev, mut mc)
	}
}

fn check_vl060_node(raw &MemFlatNode, sev config.Severity, mut mc MemoryChecker) {
	if isnil(raw) {
		return
	}
	match raw.kind {
		.expr_stmt {
			check_vl060_node(raw.expr, sev, mut mc)
		}
		.assign_stmt {
			if raw.rights.len == 1 && all_lhs_blank(raw.lefts) {
				rhs := unwrap_par_expr(raw.rights[0])
				if rhs.kind == .call_expr && rhs.or_block.kind == .block
					&& rhs.or_block.stmts.len > 0 && !or_block_diverges(rhs.or_block.stmts) {
					mc.emit('mem-or-discard-codegen-bug', sev, raw.pos.line_nr, raw.pos.col,
						'blank-discard `_ = call() or { ... }` with a non-diverging or-block triggers V 0.5.3 GCC combined-test codegen errors; use `if _ := call() {} else { ... }`')
				}
				if rhs.kind == .call_expr {
					check_vl060_stmts(rhs.or_block.stmts, sev, mut mc)
				}
			}
		}
		.if_expr {
			for b in raw.branches {
				check_vl060_stmts(b.stmts, sev, mut mc)
			}
		}
		.match_expr {
			for b in raw.branches {
				check_vl060_stmts(b.stmts, sev, mut mc)
			}
		}
		.for_stmt, .for_c_stmt, .for_in_stmt, .block, .unsafe_expr, .defer_stmt, .lock_expr {
			check_vl060_node(raw.expr, sev, mut mc)
			check_vl060_stmts(raw.stmts, sev, mut mc)
		}
		else {}
	}
}

// mem-vcalloc-unchecked: unchecked vcalloc/vcalloc_noscan size multiplication or missing nil check under -gc none.
fn is_vcalloc_call(raw &MemFlatNode) bool {
	if isnil(raw) {
		return false
	}
	n := unwrap_par_expr(raw)
	return n.kind == .call_expr && !n.is_method && n.name in ['vcalloc', 'vcalloc_noscan']!
}

fn find_vcalloc_in_expr(raw &MemFlatNode) ?&MemFlatNode {
	if isnil(raw) {
		return none
	}
	n := unwrap_par_expr(raw)
	if is_vcalloc_call(n) {
		return n
	}
	if n.kind == .unsafe_expr && n.stmts.len == 1 && n.stmts[0].kind == .expr_stmt {
		return find_vcalloc_in_expr(n.stmts[0].expr)
	}
	if n.kind in [.cast_expr, .as_cast, .prefix_expr] {
		if inner := find_vcalloc_in_expr(n.expr) {
			return inner
		}
		return find_vcalloc_in_expr(n.right)
	}
	if n.kind == .call_expr && !n.is_method && n.args.len == 1 {
		a0 := if !isnil(n.args[0].expr) { n.args[0].expr } else { n.args[0] }
		return find_vcalloc_in_expr(a0)
	}
	return none
}

fn expr_contains_mul(raw &MemFlatNode) bool {
	if isnil(raw) {
		return false
	}
	n := unwrap_par_expr(raw)
	if n.kind == .infix_expr && n.op == .mul {
		return true
	}
	if n.kind in [.cast_expr, .as_cast, .prefix_expr] {
		return expr_contains_mul(n.expr) || expr_contains_mul(n.right)
	}
	if n.kind == .infix_expr {
		return expr_contains_mul(n.left) || expr_contains_mul(n.right)
	}
	if n.kind == .call_expr && !n.is_method && n.args.len == 1 {
		a0 := if !isnil(n.args[0].expr) { n.args[0].expr } else { n.args[0] }
		return expr_contains_mul(a0)
	}
	return false
}

fn expr_is_nil_literal(raw &MemFlatNode) bool {
	if isnil(raw) {
		return false
	}
	n := unwrap_par_expr(raw)
	if n.kind == .nil || (n.kind == .ident && n.name == 'nil') {
		return true
	}
	if n.kind == .expr_stmt {
		return expr_is_nil_literal(n.expr)
	}
	if n.kind == .unsafe_expr || (n.kind == .block && n.is_unsafe) {
		if n.stmts.len == 1 && expr_is_nil_literal(n.stmts[0]) {
			return true
		}
		return expr_is_nil_literal(n.expr)
	}
	return false
}

fn collect_nil_checked_idents(raw &MemFlatNode, mut checked map[string]bool) {
	if isnil(raw) {
		return
	}
	match raw.kind {
		.infix_expr {
			if raw.op in [.eq, .ne] {
				l := unwrap_par_expr(raw.left)
				r := unwrap_par_expr(raw.right)
				if l.kind == .ident && expr_is_nil_literal(r) {
					checked[l.name] = true
				} else if r.kind == .ident && expr_is_nil_literal(l) {
					checked[r.name] = true
				}
			}
			collect_nil_checked_idents(raw.left, mut checked)
			collect_nil_checked_idents(raw.right, mut checked)
		}
		.call_expr {
			if !raw.is_method && raw.name == 'isnil' && raw.args.len == 1 {
				a0 := if !isnil(raw.args[0].expr) { raw.args[0].expr } else { raw.args[0] }
				u := unwrap_par_expr(a0)
				if u.kind == .ident {
					checked[u.name] = true
				}
			}
			collect_nil_checked_idents(raw.left, mut checked)
			for a in raw.args {
				aexpr := if !isnil(a.expr) { a.expr } else { a }
				collect_nil_checked_idents(aexpr, mut checked)
			}
			for s in raw.or_block.stmts {
				collect_nil_checked_idents(s, mut checked)
			}
		}
		.expr_stmt, .return_stmt, .assert_stmt, .par_expr, .prefix_expr, .cast_expr, .as_cast,
		.likely {
			collect_nil_checked_idents(raw.expr, mut checked)
			collect_nil_checked_idents(raw.right, mut checked)
			for e in raw.exprs {
				collect_nil_checked_idents(e, mut checked)
			}
		}
		.assign_stmt {
			for r in raw.rights {
				collect_nil_checked_idents(r, mut checked)
			}
		}
		.if_expr {
			for b in raw.branches {
				collect_nil_checked_idents(b.cond, mut checked)
				for s in b.stmts {
					collect_nil_checked_idents(s, mut checked)
				}
			}
		}
		.match_expr {
			collect_nil_checked_idents(raw.cond, mut checked)
			for b in raw.branches {
				for s in b.stmts {
					collect_nil_checked_idents(s, mut checked)
				}
			}
		}
		.for_stmt, .for_c_stmt, .for_in_stmt, .block, .unsafe_expr, .defer_stmt, .lock_expr {
			collect_nil_checked_idents(raw.cond, mut checked)
			for s in raw.stmts {
				collect_nil_checked_idents(s, mut checked)
			}
		}
		else {}
	}
}

fn check_vl061_stmts(stmts []&MemFlatNode, sev config.Severity, mut mc MemoryChecker) {
	mut nil_checked := map[string]bool{}
	defer { unsafe { nil_checked.free() } }
	for stmt in stmts {
		collect_nil_checked_idents(stmt, mut nil_checked)
	}
	check_vl061_walk(stmts, nil_checked, sev, mut mc)
}

fn check_vl061_walk(stmts []&MemFlatNode, nil_checked map[string]bool, sev config.Severity, mut mc MemoryChecker) {
	for stmt in stmts {
		check_vl061_node(stmt, nil_checked, sev, mut mc)
	}
}

fn check_vl061_node(raw &MemFlatNode, nil_checked map[string]bool, sev config.Severity, mut mc MemoryChecker) {
	if isnil(raw) {
		return
	}
	match raw.kind {
		.expr_stmt {
			check_vl061_node(raw.expr, nil_checked, sev, mut mc)
		}
		.assign_stmt {
			if raw.lefts.len == 1 && raw.rights.len == 1 {
				lhs := unwrap_par_expr(raw.lefts[0])
				if vc := find_vcalloc_in_expr(raw.rights[0]) {
					mut emitted := false
					if vc.args.len >= 1 {
						a0 := if !isnil(vc.args[0].expr) { vc.args[0].expr } else { vc.args[0] }
						if expr_contains_mul(a0) {
							mc.emit('mem-vcalloc-unchecked', sev, vc.pos.line_nr, vc.pos.col,
								'vcalloc size argument performs an unchecked multiplication; validate byte product in u64 against max_int before calling vcalloc')
							emitted = true
						}
					}
					if !emitted && lhs.kind == .ident && lhs.name != '' && lhs.name != '_'
						&& !nil_checked[lhs.name] {
						mc.emit('mem-vcalloc-unchecked', sev, vc.pos.line_nr, vc.pos.col,
							'vcalloc result is used without a nil check under -gc none (Linux C.calloc can return nil on OOM)')
					}
					return
				}
			}
		}
		.call_expr {
			if is_vcalloc_call(raw) && raw.args.len >= 1 {
				a0 := if !isnil(raw.args[0].expr) { raw.args[0].expr } else { raw.args[0] }
				if expr_contains_mul(a0) {
					mc.emit('mem-vcalloc-unchecked', sev, raw.pos.line_nr, raw.pos.col,
						'vcalloc size argument performs an unchecked multiplication; validate byte product in u64 against max_int before calling vcalloc')
				}
			}
		}
		.if_expr {
			for b in raw.branches {
				check_vl061_walk(b.stmts, nil_checked, sev, mut mc)
			}
		}
		.match_expr {
			for b in raw.branches {
				check_vl061_walk(b.stmts, nil_checked, sev, mut mc)
			}
		}
		.for_stmt, .for_c_stmt, .for_in_stmt, .block, .unsafe_expr, .lock_expr {
			check_vl061_node(raw.expr, nil_checked, sev, mut mc)
			check_vl061_walk(raw.stmts, nil_checked, sev, mut mc)
		}
		else {}
	}
}

// mem-unsigned-add-overflow: unsigned addition of two non-constant operands in a ceiling comparison
// (`cur + delta > max` can silently wrap mod 2^64 / 2^32; rewrite as `cur > max - delta`).
fn is_unsigned_non_const_expr(tree &MemFlatTree, raw &MemFlatNode) bool {
	if isnil(raw) {
		return false
	}
	n := unwrap_par_expr(raw)
	if n.kind in [.integer_literal, .char_literal, .float_literal] {
		return false
	}
	if n.kind == .cast_expr && unwrap_par_expr(n.expr).kind in [.integer_literal, .char_literal] {
		return false
	}
	if n.kind == .call_expr && !n.is_method && n.name in ['u8', 'u16', 'u32', 'u64', 'usize']!
		&& n.args.len == 1 {
		a0 := if !isnil(n.args[0].expr) { n.args[0].expr } else { n.args[0] }
		if unwrap_par_expr(a0).kind == .integer_literal {
			return false
		}
	}
	typ := tree.memory_expr_type(n, 8).idx()
	return typ in ['u8', 'u16', 'u32', 'u64', 'usize']!
}

fn is_unsigned_dynamic_add(tree &MemFlatTree, raw &MemFlatNode) bool {
	if isnil(raw) {
		return false
	}
	n := unwrap_par_expr(raw)
	if n.kind != .infix_expr || n.op != .plus {
		return false
	}
	return is_unsigned_non_const_expr(tree, n.left) && is_unsigned_non_const_expr(tree, n.right)
}

fn check_vl062_cond(raw &MemFlatNode, sev config.Severity, mut mc MemoryChecker) {
	if isnil(raw) {
		return
	}
	n := unwrap_par_expr(raw)
	if n.kind == .infix_expr {
		if n.op in [.and, .logical_or] {
			check_vl062_cond(n.left, sev, mut mc)
			check_vl062_cond(n.right, sev, mut mc)
			return
		}
		if n.op in [.gt, .ge, .lt, .le] {
			if (is_unsigned_dynamic_add(mc.tree, n.left)
				&& is_unsigned_non_const_expr(mc.tree, n.right))
				|| (is_unsigned_non_const_expr(mc.tree, n.left)
					&& is_unsigned_dynamic_add(mc.tree, n.right)) {
				mc.emit('mem-unsigned-add-overflow', sev, n.pos.line_nr, n.pos.col,
					'unsigned addition in ceiling comparison (a + b > max) can wrap around; compare against remaining headroom (a > max - b) after checking b <= max')
			}
		}
	}
}

fn check_vl062_stmts(stmts []&MemFlatNode, sev config.Severity, mut mc MemoryChecker) {
	for stmt in stmts {
		check_vl062_node(stmt, sev, mut mc)
	}
}

fn check_vl062_node(raw &MemFlatNode, sev config.Severity, mut mc MemoryChecker) {
	if isnil(raw) {
		return
	}
	match raw.kind {
		.expr_stmt, .return_stmt, .par_expr, .assert_stmt {
			check_vl062_node(raw.expr, sev, mut mc)
			check_vl062_stmts(raw.exprs, sev, mut mc)
		}
		.assign_stmt {
			check_vl062_stmts(raw.rights, sev, mut mc)
		}
		.if_expr {
			for b in raw.branches {
				check_vl062_cond(b.cond, sev, mut mc)
				check_vl062_stmts(b.stmts, sev, mut mc)
			}
		}
		.for_stmt, .for_c_stmt {
			check_vl062_cond(raw.cond, sev, mut mc)
			check_vl062_stmts(raw.stmts, sev, mut mc)
		}
		.for_in_stmt, .block, .unsafe_expr, .defer_stmt, .lock_expr, .lambda_expr {
			check_vl062_node(raw.expr, sev, mut mc)
			check_vl062_stmts(raw.stmts, sev, mut mc)
		}
		.match_expr {
			for b in raw.branches {
				check_vl062_stmts(b.stmts, sev, mut mc)
			}
		}
		else {}
	}
}

// mem-unsigned-mul-overflow: multiplying two non-constant unsigned integers inside a ceiling comparison
// (`a * b > max`, `a * b >= max`, `max < a * b`, `max <= a * b` can wrap around before comparison).
fn is_unsigned_expr(tree &MemFlatTree, raw &MemFlatNode) bool {
	if isnil(raw) {
		return false
	}
	n := unwrap_par_expr(raw)
	if n.kind == .call_expr && !n.is_method && n.name in ['u8', 'u16', 'u32', 'u64', 'usize']!
		&& n.args.len == 1 {
		return true
	}
	if n.kind == .cast_expr && string(n.typ) in ['u8', 'u16', 'u32', 'u64', 'usize']! {
		return true
	}
	typ := tree.memory_expr_type(n, 8).idx()
	return typ in ['u8', 'u16', 'u32', 'u64', 'usize']!
}

fn is_unsigned_dynamic_mul(tree &MemFlatTree, raw &MemFlatNode) bool {
	if isnil(raw) {
		return false
	}
	n := unwrap_par_expr(raw)
	if n.kind != .infix_expr || n.op != .mul {
		return false
	}
	return is_unsigned_non_const_expr(tree, n.left) && is_unsigned_non_const_expr(tree, n.right)
}

fn check_unsigned_mul_cond(raw &MemFlatNode, sev config.Severity, mut mc MemoryChecker) {
	if isnil(raw) {
		return
	}
	n := unwrap_par_expr(raw)
	if n.kind == .infix_expr {
		if n.op in [.and, .logical_or] {
			check_unsigned_mul_cond(n.left, sev, mut mc)
			check_unsigned_mul_cond(n.right, sev, mut mc)
			return
		}
		if (n.op in [.gt, .ge] && is_unsigned_dynamic_mul(mc.tree, n.left)
			&& is_unsigned_expr(mc.tree, n.right))
			|| (n.op in [.lt, .le] && is_unsigned_expr(mc.tree, n.left)
				&& is_unsigned_dynamic_mul(mc.tree, n.right)) {
			mc.emit('mem-unsigned-mul-overflow', sev, n.pos.line_nr, n.pos.col,
				'unsigned multiplication in ceiling comparison (a * b > max) can wrap around; validate b != 0 and compare against ceiling division (a > max / b) or use checked_mul_u64')
		}
	}
}

fn check_unsigned_mul_stmts(stmts []&MemFlatNode, sev config.Severity, mut mc MemoryChecker) {
	for stmt in stmts {
		check_unsigned_mul_node(stmt, sev, mut mc)
	}
}

fn check_unsigned_mul_node(raw &MemFlatNode, sev config.Severity, mut mc MemoryChecker) {
	if isnil(raw) {
		return
	}
	match raw.kind {
		.expr_stmt, .return_stmt, .par_expr, .assert_stmt {
			check_unsigned_mul_node(raw.expr, sev, mut mc)
			check_unsigned_mul_stmts(raw.exprs, sev, mut mc)
		}
		.assign_stmt {
			check_unsigned_mul_stmts(raw.rights, sev, mut mc)
		}
		.if_expr {
			for b in raw.branches {
				check_unsigned_mul_cond(b.cond, sev, mut mc)
				check_unsigned_mul_stmts(b.stmts, sev, mut mc)
			}
		}
		.for_stmt, .for_c_stmt {
			check_unsigned_mul_cond(raw.cond, sev, mut mc)
			check_unsigned_mul_stmts(raw.stmts, sev, mut mc)
		}
		.for_in_stmt, .block, .unsafe_expr, .defer_stmt, .lock_expr, .lambda_expr {
			check_unsigned_mul_node(raw.expr, sev, mut mc)
			check_unsigned_mul_stmts(raw.stmts, sev, mut mc)
		}
		.match_expr {
			for b in raw.branches {
				check_unsigned_mul_stmts(b.stmts, sev, mut mc)
			}
		}
		else {}
	}
}
