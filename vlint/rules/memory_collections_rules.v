module rules

import strings
import v.flat
import vlint.config

enum StructFieldDefault {
	zero
	always_true
	unknown
}

struct StructMapField {
	name        string
	direct_map  bool
	target_mod  string
	target_type string
}

struct StructFieldDefaultEntry {
	name string
	val  StructFieldDefault
}

struct StructTypeRef {
	target_mod  string
	target_type string
}

struct StructLayoutEntry {
mut:
	has_direct_fixed_array bool
	value_deps             []string
	has_direct_map         bool
	map_fields             []StructMapField
	field_defaults         []StructFieldDefaultEntry
	has_direct_heap_field  bool
	heap_deps              []StructTypeRef
}

// StructLayouts indexes struct value-field edges and mut-receiver types across files.
// Keys and dependency names are owned strings so the index never borrows parser storage.
pub struct StructLayouts {
mut:
	structs          map[string]StructLayoutEntry
	mut_methods      map[string]bool
	teardown_methods map[string]bool
	by_mod_name      map[string][]string
}

// free releases owned dependency slices and index maps.
pub fn (mut sl StructLayouts) free() {
	unsafe {
		for _, entry in sl.structs {
			for dep in entry.value_deps {
				dep.free()
			}
			entry.value_deps.free()
			for mf in entry.map_fields {
				mf.name.free()
				mf.target_mod.free()
				mf.target_type.free()
			}
			entry.map_fields.free()
			for fd in entry.field_defaults {
				fd.name.free()
			}
			entry.field_defaults.free()
			for hd in entry.heap_deps {
				hd.target_mod.free()
				hd.target_type.free()
			}
			entry.heap_deps.free()
		}
		sl.structs.free()
		sl.mut_methods.free()
		sl.teardown_methods.free()
		for _, keys in sl.by_mod_name {
			for k in keys {
				k.free()
			}
			keys.free()
		}
		sl.by_mod_name.free()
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

fn clone_nonempty_str(s string) string {
	if s == '' {
		return ''
	}
	return s.clone()
}

fn struct_mod_name_key(mod string, name string) string {
	mut sb := strings.new_builder(mod.len + name.len + 1)
	defer { unsafe { sb.free() } }
	sb.write_string(mod)
	sb.write_u8(0)
	sb.write_string(name)
	return copy_collections_builder(mut sb)
}

fn import_path_to_slashes(path string) string {
	mut sb := strings.new_builder(path.len)
	defer { unsafe { sb.free() } }
	for b in path {
		sb.write_u8(if b == `.` || b == `\\` { `/` } else { b })
	}
	return copy_collections_builder(mut sb)
}

fn (mut sl StructLayouts) register_mod_name(mod string, struct_name string, full_key string) {
	mk := struct_mod_name_key(mod, struct_name)
	defer { unsafe { mk.free() } }
	if mk in sl.by_mod_name {
		mut list := sl.by_mod_name[mk]
		for existing in list {
			if existing == full_key {
				return
			}
		}
		list << clone_nonempty_str(full_key)
		sl.by_mod_name[mk] = list
		return
	}
	mut list := []string{cap: 2}
	unsafe { list.flags.set(.noslices) }
	list << clone_nonempty_str(full_key)
	sl.by_mod_name[mk] = list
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
	mut mfs := []StructMapField{cap: 4}
	mut fds := []StructFieldDefaultEntry{cap: 2}
	mut hds := []StructTypeRef{cap: 4}
	unsafe {
		deps.flags.set(.noslices)
		mfs.flags.set(.noslices)
		fds.flags.set(.noslices)
		hds.flags.set(.noslices)
	}
	sl.structs[key] = StructLayoutEntry{
		has_direct_fixed_array: has_fixed
		value_deps:             deps
		map_fields:             mfs
		field_defaults:         fds
		heap_deps:              hds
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

fn (mut sl StructLayouts) add_struct_map_field(key string, mf StructMapField) {
	if key !in sl.structs {
		sl.ensure_struct_entry(key, false)
	}
	mut entry := sl.structs[key]
	if mf.direct_map {
		entry.has_direct_map = true
	}
	for existing in entry.map_fields {
		if existing.name == mf.name && existing.direct_map == mf.direct_map
			&& existing.target_mod == mf.target_mod && existing.target_type == mf.target_type {
			sl.structs[key] = entry
			return
		}
	}
	entry.map_fields << StructMapField{
		name:        clone_nonempty_str(mf.name)
		direct_map:  mf.direct_map
		target_mod:  clone_nonempty_str(mf.target_mod)
		target_type: clone_nonempty_str(mf.target_type)
	}
	sl.structs[key] = entry
}

fn (mut sl StructLayouts) add_field_default(key string, name string, val StructFieldDefault) {
	if name == '' || val == .zero {
		return
	}
	if key !in sl.structs {
		sl.ensure_struct_entry(key, false)
	}
	mut entry := sl.structs[key]
	for i, existing in entry.field_defaults {
		if existing.name == name {
			entry.field_defaults[i] = StructFieldDefaultEntry{
				name: existing.name
				val:  val
			}
			sl.structs[key] = entry
			return
		}
	}
	entry.field_defaults << StructFieldDefaultEntry{
		name: clone_nonempty_str(name)
		val:  val
	}
	sl.structs[key] = entry
}

fn (mut sl StructLayouts) mark_direct_heap_field(key string) {
	if key !in sl.structs {
		sl.ensure_struct_entry(key, false)
	}
	mut entry := sl.structs[key]
	entry.has_direct_heap_field = true
	sl.structs[key] = entry
}

fn (mut sl StructLayouts) add_heap_dep(key string, dep StructTypeRef) {
	if dep.target_type == '' {
		return
	}
	if key !in sl.structs {
		sl.ensure_struct_entry(key, false)
	}
	mut entry := sl.structs[key]
	for existing in entry.heap_deps {
		if existing.target_mod == dep.target_mod && existing.target_type == dep.target_type {
			return
		}
	}
	entry.heap_deps << StructTypeRef{
		target_mod:  clone_nonempty_str(dep.target_mod)
		target_type: clone_nonempty_str(dep.target_type)
	}
	sl.structs[key] = entry
}

fn classify_flat_field_default(a &flat.FlatAst, f &flat.Node) StructFieldDefault {
	if f.children_count == 0 {
		return .zero
	}
	def := a.child_node(f, 0)
	match def.kind {
		.empty, .nil_literal, .none_expr {
			return .zero
		}
		.bool_literal {
			return if def.value_text() == 'true' { StructFieldDefault.always_true } else { .zero }
		}
		.int_literal {
			return if def.value_text() == '0' { StructFieldDefault.zero } else { .unknown }
		}
		.block {
			if def.value_text() == 'unsafe' && def.children_count == 1 {
				inner := a.child_node(def, 0)
				if inner.kind == .nil_literal {
					return .zero
				}
				if inner.kind == .expr_stmt && inner.children_count == 1
					&& a.child_node(inner, 0).kind == .nil_literal {
					return .zero
				}
			}
			return .unknown
		}
		else {
			return .unknown
		}
	}
}

fn strip_fixed_array_prefixes(raw string) string {
	mut s := trim_ascii_spaces(raw)
	for s.len >= 3 && s[0] == `[` && s[1] != `]` {
		mut close := -1
		for i := 1; i < s.len; i++ {
			if s[i] == `]` {
				close = i
				break
			}
		}
		if close <= 1 || close + 1 >= s.len {
			break
		}
		s = trim_ascii_spaces(unsafe { s.substr_unsafe(close + 1, s.len) })
	}
	return s
}

fn is_primitive_value_type_name(name string) bool {
	return name in ['bool', 'u8', 'u16', 'u32', 'u64', 'usize', 'i8', 'i16', 'i32', 'i64', 'isize',
		'int', 'f32', 'f64', 'rune', 'string', 'voidptr', 'byteptr', 'charptr', 'any', 'IError',
		'char', 'byte']!
}

fn parse_by_value_map_field(raw_type string, field_name string, imports map[string]string) ?StructMapField {
	mut s := trim_ascii_spaces(raw_type)
	if s == '' {
		return none
	}
	// Optionals (?T), pointers (&T, *T), results (!T), slices ([]T), channels, shared, fn types
	// do not call new_map() on struct default-initialization.
	if s[0] in [`?`, `&`, `!`, `*`] {
		return none
	}
	if s.starts_with('[]') || s.starts_with('chan ') || s.starts_with('shared ')
		|| s.starts_with('fn ') || s.starts_with('fn(') {
		return none
	}
	s = strip_fixed_array_prefixes(s)
	if s == '' || s[0] in [`?`, `&`, `!`, `*`, `[`] {
		return none
	}
	if s.starts_with('map[') {
		return StructMapField{
			name:       field_name
			direct_map: true
		}
	}
	if s.starts_with('chan ') || s.starts_with('shared ') || s.starts_with('fn ')
		|| s.starts_with('fn(') {
		return none
	}
	// Strip generic arguments `[...]`.
	mut end := 0
	for end < s.len && s[end] != `[` {
		if s[end] == ` ` || s[end] == `\t` {
			return none
		}
		end++
	}
	if end == 0 {
		return none
	}
	base := unsafe { s.substr_unsafe(0, end) }
	dot := base.last_index_u8(`.`)
	if dot > 0 && dot + 1 < base.len {
		alias := unsafe { base.substr_unsafe(0, dot) }
		tname := unsafe { base.substr_unsafe(dot + 1, base.len) }
		if alias == 'C' || alias == 'JS' || tname == '' {
			return none
		}
		imp_path := imports[alias] or { alias }
		return StructMapField{
			name:        field_name
			direct_map:  false
			target_mod:  imp_path
			target_type: tname
		}
	}
	if dot >= 0 || is_primitive_value_type_name(base) {
		return none
	}
	return StructMapField{
		name:        field_name
		direct_map:  false
		target_mod:  ''
		target_type: base
	}
}

fn collect_file_imports(a &flat.FlatAst, mut imports map[string]string) {
	for raw_id in a.file_node_ids {
		for cid in a.children_of(a.node(flat.NodeId(raw_id))) {
			n := a.node(cid)
			if n.kind != .import_decl {
				continue
			}
			raw_name := n.value_text()
			if raw_name == '' {
				continue
			}
			alias_raw := n.typ_text()
			alias := if alias_raw == '' { scoped_short_name(raw_name) } else { alias_raw }
			if alias == '' {
				continue
			}
			slashed := import_path_to_slashes(raw_name)
			if old := imports[alias] {
				unsafe { old.free() }
			}
			imports[alias] = slashed
		}
	}
}

// collect indexes intra-module and imported struct definitions and mut receiver methods from one parsed AST.
pub fn (mut sl StructLayouts) collect(path string, a &flat.FlatAst) {
	if isnil(a) || a.file_node_ids.len == 0 {
		return
	}
	dir := struct_layout_dir(path)
	mod := struct_layout_module(a)
	mut imports := map[string]string{}
	defer {
		unsafe {
			for _, v in imports {
				v.free()
			}
			imports.free()
		}
	}
	collect_file_imports(a, mut imports)
	for raw_id in a.file_node_ids {
		sl.collect_node(a, flat.NodeId(raw_id), dir, mod, imports)
	}
}

fn (mut sl StructLayouts) collect_node(a &flat.FlatAst, id flat.NodeId, dir string, mod string, imports map[string]string) {
	if id < 0 {
		return
	}
	n := a.node(id)
	match n.kind {
		.file, .block {
			for child in a.children_of(n) {
				sl.collect_node(a, child, dir, mod, imports)
			}
		}
		.comptime_if {
			for branch := 0; branch < n.children_count && branch < 2; branch++ {
				sl.collect_node(a, a.child(n, branch), dir, mod, imports)
			}
		}
		.fn_decl {
			if n.children_count > 0 {
				recv := a.child_node(n, 0)
				if recv.kind == .param && recv.op == .dot {
					base := strip_generic_type_base(recv.typ_text())
					if base != '' {
						key := struct_layout_key(dir, mod, base)
						if recv.is_mut {
							sl.mut_methods[key] = true
						}
						if is_teardown_method_name(scoped_short_name(n.value_text())) {
							sl.teardown_methods[key] = true
						}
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
			sl.register_mod_name(mod, struct_name, key)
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
				is_emb := mem_flat_embedded(f)
				fname := if is_emb { '' } else { f.value_text() }
				if mf := parse_by_value_map_field(ftyp, fname, imports) {
					sl.add_struct_map_field(key, mf)
				}
				direct_heap, heap_dep := classify_heap_field_type(ftyp, imports)
				if direct_heap {
					sl.mark_direct_heap_field(key)
				} else if heap_dep.target_type != '' {
					sl.add_heap_dep(key, heap_dep)
				}
				if fname != '' {
					def := classify_flat_field_default(a, f)
					if def != .zero {
						sl.add_field_default(key, fname, def)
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
	for key, _ in other.teardown_methods {
		sl.teardown_methods[key] = true
	}
	for key, entry in other.structs {
		sl.ensure_struct_entry(key, entry.has_direct_fixed_array)
		if entry.has_direct_heap_field {
			sl.mark_direct_heap_field(key)
		}
		for dep in entry.value_deps {
			sl.add_struct_dep(key, dep)
		}
		for mf in entry.map_fields {
			sl.add_struct_map_field(key, mf)
		}
		for fd in entry.field_defaults {
			sl.add_field_default(key, fd.name, fd.val)
		}
		for hd in entry.heap_deps {
			sl.add_heap_dep(key, hd)
		}
	}
	for mk, keys in other.by_mod_name {
		for k in keys {
			if mk in sl.by_mod_name {
				mut list := sl.by_mod_name[mk]
				mut found := false
				for existing in list {
					if existing == k {
						found = true
						break
					}
				}
				if !found {
					list << clone_nonempty_str(k)
					sl.by_mod_name[mk] = list
				}
			} else {
				mut list := []string{cap: 2}
				unsafe { list.flags.set(.noslices) }
				list << clone_nonempty_str(k)
				sl.by_mod_name[mk] = list
			}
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
	struct_reset_map_sev := mc.gc_none_severity('mem-struct-reset-map-leak')
	conditional_map_destroy_sev := mc.gc_none_severity('mem-conditional-map-destroy-leak')
	nonowning_container_sev := mc.gc_none_severity('mem-nonowning-container-leak')
	if generic_fixed_array_sev == .off && iterator_receiver_sev == .off && narrow_result_sev == .off
		&& or_discard_sev == .off && vcalloc_sev == .off && unsigned_add_sev == .off
		&& unsigned_mul_sev == .off && struct_reset_map_sev == .off
		&& conditional_map_destroy_sev == .off && nonowning_container_sev == .off {
		return
	}
	mut local_layouts := StructLayouts{}
	defer { local_layouts.free() }
	need_layouts := generic_fixed_array_sev != .off || struct_reset_map_sev != .off
		|| conditional_map_destroy_sev != .off || nonowning_container_sev != .off
	effective_layouts := if !need_layouts {
		layouts
	} else if isnil(layouts) {
		if !isnil(tree.ast) && tree.ast.file_node_ids.len > 0 {
			local_layouts.collect(mc.file_path, tree.ast)
		}
		&local_layouts
	} else {
		layouts
	}
	if generic_fixed_array_sev != .off {
		check_vl057_generic_fixed_arrays(tree, generic_fixed_array_sev, mut mc, effective_layouts)
	}
	if nonowning_container_sev != .off && mc.pol.nonowning_containers.len > 0 {
		check_nonowning_containers(tree, nonowning_container_sev, mut mc, effective_layouts)
	}
	mut narrow_fns := map[string]bool{}
	defer { unsafe { narrow_fns.free() } }
	if narrow_result_sev != .off {
		collect_narrow_result_fns(tree.root.stmts, mut narrow_fns)
	}
	dir := if struct_reset_map_sev != .off || conditional_map_destroy_sev != .off {
		struct_layout_dir(mc.file_path)
	} else {
		''
	}
	mod := if (struct_reset_map_sev != .off || conditional_map_destroy_sev != .off)
		&& !isnil(tree.ast) {
		struct_layout_module(tree.ast)
	} else {
		''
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
			if struct_reset_map_sev != .off {
				check_struct_reset_map_leak_fn(stmt, dir, mod, effective_layouts,
					struct_reset_map_sev, mut mc)
			}
			if conditional_map_destroy_sev != .off {
				check_conditional_map_destroy_leak_fn(stmt, dir, mod, effective_layouts,
					conditional_map_destroy_sev, mut mc)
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
		.expr_stmt, .return_stmt, .assert_stmt, .par_expr, .postfix_expr, .cast_expr, .as_cast,
		.dump_expr, .likely, .selector_expr {
			check_vl059_node(raw.expr, narrow, sev, mut mc)
			check_vl059_stmts(raw.exprs, narrow, sev, mut mc)
		}
		.prefix_expr {
			if raw.or_block.kind == .propagate && raw.op == .not && !isnil(raw.right)
				&& raw.right.kind == .call_expr && narrow[raw.right.name] {
				mc.emit('mem-narrow-result-leak', sev, raw.right.pos.line_nr, raw.right.pos.col,
					'unwrapping narrow-scalar Result (!) alongside stack-owned deferred resources can trigger V 0.5.3 memdup heap-promotion leak (vlang/v#33658); isolate in a helper taking mut &T')
			}
			check_vl059_node(raw.right, narrow, sev, mut mc)
			check_vl059_stmts(raw.or_block.stmts, narrow, sev, mut mc)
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

fn key_split_dir_mod(key string) (string, string) {
	first := key.index_u8(0)
	if first < 0 {
		return '', ''
	}
	rest := unsafe { key.substr_unsafe(first + 1, key.len) }
	second := rest.index_u8(0)
	if second < 0 {
		return unsafe { key.substr_unsafe(0, first) }, ''
	}
	return unsafe { key.substr_unsafe(0, first) }, unsafe { rest.substr_unsafe(0, second) }
}

fn import_last_segment(target_mod string) string {
	slash := target_mod.last_index_u8(`/`)
	if slash >= 0 && slash + 1 < target_mod.len {
		return unsafe { target_mod.substr_unsafe(slash + 1, target_mod.len) }
	}
	return target_mod
}

fn dir_matches_import_suffix(cand_dir string, target_mod string) bool {
	if cand_dir == target_mod {
		return true
	}
	if cand_dir.len > target_mod.len && cand_dir.ends_with(target_mod)
		&& cand_dir[cand_dir.len - target_mod.len - 1] == `/` {
		return true
	}
	return false
}

fn (sl &StructLayouts) resolve_target_struct_key(cur_dir string, cur_mod string, target_mod string, target_type string) string {
	if target_type == '' {
		return ''
	}
	if target_mod == '' {
		key := struct_layout_key(cur_dir, cur_mod, target_type)
		if key in sl.structs {
			return key
		}
		unsafe { key.free() }
		return ''
	}
	last_seg := import_last_segment(target_mod)
	mk := struct_mod_name_key(last_seg, target_type)
	defer { unsafe { mk.free() } }
	if mk !in sl.by_mod_name {
		return ''
	}
	candidates := sl.by_mod_name[mk]
	if target_mod.contains('/') {
		mut matched := ''
		mut count := 0
		for cand in candidates {
			cand_dir, _ := key_split_dir_mod(cand)
			if dir_matches_import_suffix(cand_dir, target_mod) {
				matched = cand
				count++
			}
		}
		if count == 1 {
			return clone_nonempty_str(matched)
		}
		return ''
	}
	if candidates.len == 1 {
		return clone_nonempty_str(candidates[0])
	}
	return ''
}

fn (sl &StructLayouts) dfs_map_by_value(key string, mut visited map[string]bool) bool {
	if key == '' || key in visited {
		return false
	}
	visited[key] = true
	if key !in sl.structs {
		return false
	}
	entry := sl.structs[key]
	if entry.has_direct_map {
		return true
	}
	cur_dir, cur_mod := key_split_dir_mod(key)
	for mf in entry.map_fields {
		if mf.direct_map {
			return true
		}
		next_key := sl.resolve_target_struct_key(cur_dir, cur_mod, mf.target_mod, mf.target_type)
		if next_key != '' {
			hit := sl.dfs_map_by_value(next_key, mut visited)
			unsafe { next_key.free() }
			if hit {
				return true
			}
		}
	}
	return false
}

fn (sl &StructLayouts) struct_has_map_by_value(dir string, mod string, struct_name string) bool {
	key := struct_layout_key(dir, mod, struct_name)
	defer { unsafe { key.free() } }
	if key !in sl.structs {
		return false
	}
	mut visited := map[string]bool{}
	defer { unsafe { visited.free() } }
	return sl.dfs_map_by_value(key, mut visited)
}

fn (sl &StructLayouts) field_has_map_by_value(dir string, mod string, owner_key string, mf StructMapField) bool {
	if mf.direct_map {
		return true
	}
	next_key := sl.resolve_target_struct_key(dir, mod, mf.target_mod, mf.target_type)
	if next_key == '' {
		return false
	}
	defer { unsafe { next_key.free() } }
	mut visited := map[string]bool{}
	defer { unsafe { visited.free() } }
	visited[owner_key] = true
	return sl.dfs_map_by_value(next_key, mut visited)
}

fn is_teardown_method_name(name string) bool {
	return name in ['destroy', 'free', 'close']!
}

fn struct_init_base_name(raw string) string {
	s := strip_generic_type_base(trim_ascii_spaces(raw))
	dot := s.last_index_u8(`.`)
	if dot >= 0 && dot + 1 < s.len {
		return unsafe { s.substr_unsafe(dot + 1, s.len) }
	}
	return s
}

fn is_receiver_reset_lhs(raw &MemFlatNode, recv_name string) bool {
	if isnil(raw) {
		return false
	}
	n := unwrap_par_expr(raw)
	if n.kind == .ident && n.name == recv_name {
		return true
	}
	if n.kind == .prefix_expr && n.op == .mul {
		inner := unwrap_par_expr(n.right)
		return !isnil(inner) && inner.kind == .ident && inner.name == recv_name
	}
	return false
}

fn struct_init_allocates_map(rhs &MemFlatNode, map_fields map[string]bool, has_embedded_map bool) bool {
	if rhs.has_update_expr {
		return false
	}
	if rhs.init_fields.len == 0 || has_embedded_map {
		return true
	}
	for fname, _ in map_fields {
		mut found := false
		for f in rhs.init_fields {
			if f.name != fname {
				continue
			}
			found = true
			val := unwrap_par_expr(f.expr)
			if !isnil(val) && val.kind in [.map_init, .struct_init] {
				return true
			}
		}
		if !found {
			return true
		}
	}
	return false
}

// mem-struct-reset-map-leak: resetting receiver via `recv = StructType{}` or `*recv = StructType{}`
// inside destroy/free/close re-allocates default-initialized map fields via new_map() under -gc none.
fn check_struct_reset_map_leak_fn(fn_node &MemFlatNode, dir string, mod string, layouts &StructLayouts, sev config.Severity, mut mc MemoryChecker) {
	if isnil(layouts) || !fn_node.is_method || isnil(fn_node.receiver)
		|| fn_node.receiver.name == '' || fn_node.receiver.name == '_' {
		return
	}
	if !is_teardown_method_name(fn_node.short_name) {
		return
	}
	recv_type := strip_generic_type_base(string(fn_node.receiver.typ))
	if recv_type == '' {
		return
	}
	owner_key := struct_layout_key(dir, mod, recv_type)
	defer { unsafe { owner_key.free() } }
	if owner_key !in layouts.structs {
		return
	}
	entry := layouts.structs[owner_key]
	mut map_fields := map[string]bool{}
	defer { unsafe { map_fields.free() } }
	mut has_embedded_map := false
	for mf in entry.map_fields {
		if layouts.field_has_map_by_value(dir, mod, owner_key, mf) {
			if mf.name == '' {
				has_embedded_map = true
			} else {
				map_fields[mf.name] = true
			}
		}
	}
	if map_fields.len == 0 && !has_embedded_map {
		return
	}
	check_struct_reset_stmts(fn_node.stmts, fn_node.receiver.name, recv_type, map_fields,
		has_embedded_map, sev, mut mc)
}

fn check_struct_reset_stmts(stmts []&MemFlatNode, recv_name string, recv_type string, map_fields map[string]bool, has_embedded_map bool, sev config.Severity, mut mc MemoryChecker) {
	for stmt in stmts {
		check_struct_reset_node(stmt, recv_name, recv_type, map_fields, has_embedded_map, sev,
			mut mc)
	}
}

fn check_struct_reset_node(raw &MemFlatNode, recv_name string, recv_type string, map_fields map[string]bool, has_embedded_map bool, sev config.Severity, mut mc MemoryChecker) {
	if isnil(raw) {
		return
	}
	match raw.kind {
		.expr_stmt {
			check_struct_reset_node(raw.expr, recv_name, recv_type, map_fields, has_embedded_map,
				sev, mut mc)
		}
		.assign_stmt {
			if raw.op == .assign && raw.lefts.len == raw.rights.len {
				for i, lhs in raw.lefts {
					if !is_receiver_reset_lhs(lhs, recv_name) {
						continue
					}
					rhs := unwrap_par_expr(raw.rights[i])
					if isnil(rhs) || rhs.kind != .struct_init {
						continue
					}
					rhs_type := struct_init_base_name(string(rhs.typ))
					if rhs_type != '' && rhs_type != recv_type {
						continue
					}
					if struct_init_allocates_map(rhs, map_fields, has_embedded_map) {
						mc.emit('mem-struct-reset-map-leak', sev, raw.pos.line_nr, raw.pos.col,
							'resetting receiver with a default-initialized struct literal inside destroy/free/close re-allocates map field(s) via new_map() under -gc none; reset scalar/pointer fields individually instead')
					}
				}
			}
		}
		.if_expr {
			for b in raw.branches {
				check_struct_reset_stmts(b.stmts, recv_name, recv_type, map_fields,
					has_embedded_map, sev, mut mc)
			}
		}
		.match_expr {
			for b in raw.branches {
				check_struct_reset_stmts(b.stmts, recv_name, recv_type, map_fields,
					has_embedded_map, sev, mut mc)
			}
		}
		.block, .unsafe_expr, .for_stmt, .for_c_stmt, .for_in_stmt, .defer_stmt, .lock_expr {
			check_struct_reset_stmts(raw.stmts, recv_name, recv_type, map_fields,
				has_embedded_map, sev, mut mc)
		}
		else {}
	}
}

enum DefaultTruth {
	unknown
	always_false
	always_true
}

fn negate_default_truth(v DefaultTruth) DefaultTruth {
	return match v {
		.always_true { DefaultTruth.always_false }
		.always_false { DefaultTruth.always_true }
		.unknown { DefaultTruth.unknown }
	}
}

fn entry_field_default(entry StructLayoutEntry, name string) StructFieldDefault {
	for fd in entry.field_defaults {
		if fd.name == name {
			return fd.val
		}
	}
	return .zero
}

fn entry_is_map_field(entry StructLayoutEntry, name string) bool {
	for mf in entry.map_fields {
		if mf.name == name {
			return true
		}
	}
	return false
}

fn eval_default_int(raw &MemFlatNode, recv_name string, entry StructLayoutEntry) ?i64 {
	if isnil(raw) {
		return none
	}
	n := unwrap_par_expr(raw)
	if n.kind == .integer_literal {
		return n.val.i64()
	}
	if n.kind == .selector_expr {
		owner := unwrap_par_expr(n.expr)
		if !isnil(owner) && owner.kind == .ident && owner.name == recv_name {
			if entry_field_default(entry, n.field_name) == .zero {
				return i64(0)
			}
			return none
		}
		if n.field_name in ['len', 'cap']! && !isnil(owner) && owner.kind == .selector_expr {
			root := unwrap_par_expr(owner.expr)
			if !isnil(root) && root.kind == .ident && root.name == recv_name
				&& entry_field_default(entry, owner.field_name) == .zero {
				return i64(0)
			}
		}
	}
	return none
}

fn is_default_nil_field(raw &MemFlatNode, recv_name string, entry StructLayoutEntry) bool {
	if isnil(raw) {
		return false
	}
	n := unwrap_par_expr(raw)
	if n.kind != .selector_expr {
		return false
	}
	owner := unwrap_par_expr(n.expr)
	if isnil(owner) || owner.kind != .ident || owner.name != recv_name {
		return false
	}
	if entry_is_map_field(entry, n.field_name) {
		return false
	}
	return entry_field_default(entry, n.field_name) == .zero
}

fn eval_default_cond(raw &MemFlatNode, recv_name string, entry StructLayoutEntry) DefaultTruth {
	if isnil(raw) {
		return .unknown
	}
	n := unwrap_par_expr(raw)
	match n.kind {
		.bool_literal {
			return if n.val == 'true' { DefaultTruth.always_true } else { .always_false }
		}
		.selector_expr {
			owner := unwrap_par_expr(n.expr)
			if !isnil(owner) && owner.kind == .ident && owner.name == recv_name {
				return match entry_field_default(entry, n.field_name) {
					.zero { DefaultTruth.always_false }
					.always_true { DefaultTruth.always_true }
					.unknown { DefaultTruth.unknown }
				}
			}
			return .unknown
		}
		.prefix_expr {
			if n.op == .not {
				return negate_default_truth(eval_default_cond(n.right, recv_name, entry))
			}
			return .unknown
		}
		.call_expr {
			if !n.is_method && n.name == 'isnil' && n.args.len == 1 {
				a0 := if !isnil(n.args[0].expr) { n.args[0].expr } else { n.args[0] }
				if is_default_nil_field(a0, recv_name, entry) {
					return .always_true
				}
			}
			return .unknown
		}
		.infix_expr {
			match n.op {
				.and {
					l := eval_default_cond(n.left, recv_name, entry)
					r := eval_default_cond(n.right, recv_name, entry)
					if l == .always_false || r == .always_false {
						return .always_false
					}
					if l == .always_true && r == .always_true {
						return .always_true
					}
					return .unknown
				}
				.logical_or {
					l := eval_default_cond(n.left, recv_name, entry)
					r := eval_default_cond(n.right, recv_name, entry)
					if l == .always_true || r == .always_true {
						return .always_true
					}
					if l == .always_false && r == .always_false {
						return .always_false
					}
					return .unknown
				}
				.eq, .ne {
					if (expr_is_nil_literal(n.left) && is_default_nil_field(n.right, recv_name, entry))
						|| (expr_is_nil_literal(n.right)
							&& is_default_nil_field(n.left, recv_name, entry)) {
						return if n.op == .eq { DefaultTruth.always_true } else { .always_false }
					}
					if lv := eval_default_int(n.left, recv_name, entry) {
						if rv := eval_default_int(n.right, recv_name, entry) {
							eq := lv == rv
							return if (n.op == .eq && eq) || (n.op == .ne && !eq) {
								DefaultTruth.always_true
							} else {
								.always_false
							}
						}
					}
					lb := eval_default_cond(n.left, recv_name, entry)
					rb := eval_default_cond(n.right, recv_name, entry)
					if lb != .unknown && rb != .unknown {
						eq := lb == rb
						return if (n.op == .eq && eq) || (n.op == .ne && !eq) {
							DefaultTruth.always_true
						} else {
							.always_false
						}
					}
					return .unknown
				}
				.gt, .ge, .lt, .le {
					if lv := eval_default_int(n.left, recv_name, entry) {
						if rv := eval_default_int(n.right, recv_name, entry) {
							res := match n.op {
								.gt { lv > rv }
								.ge { lv >= rv }
								.lt { lv < rv }
								else { lv <= rv }
							}
							return if res { DefaultTruth.always_true } else { .always_false }
						}
					}
					return .unknown
				}
				else {
					return .unknown
				}
			}
		}
		else {
			return .unknown
		}
	}
}

fn direct_recv_field_teardown_name(raw &MemFlatNode, recv_name string) string {
	if isnil(raw) {
		return ''
	}
	n := unwrap_par_expr(raw)
	if n.kind != .call_expr || !n.is_method || n.args.len != 0
		|| !is_teardown_method_name(n.name) {
		return ''
	}
	mut target := unwrap_par_expr(n.left)
	for !isnil(target) && target.kind == .index_expr {
		target = unwrap_par_expr(target.left)
	}
	if isnil(target) || target.kind != .selector_expr {
		return ''
	}
	owner := unwrap_par_expr(target.expr)
	if isnil(owner) || owner.kind != .ident || owner.name != recv_name {
		return ''
	}
	return target.field_name
}

fn stmts_always_exit(stmts []&MemFlatNode) bool {
	for stmt in stmts {
		if isnil(stmt) {
			continue
		}
		node := if stmt.kind == .expr_stmt { stmt.expr } else { stmt }
		if isnil(node) {
			continue
		}
		match node.kind {
			.return_stmt {
				return true
			}
			.call_expr {
				if !node.is_method && node.name in ['panic', 'exit']! {
					return true
				}
			}
			.block, .unsafe_expr, .lock_expr {
				if stmts_always_exit(node.stmts) {
					return true
				}
			}
			.if_expr {
				if node.has_else && node.branches.len > 0 {
					mut all_exit := true
					for b in node.branches {
						if !stmts_always_exit(b.stmts) {
							all_exit = false
							break
						}
					}
					if all_exit {
						return true
					}
				}
			}
			else {}
		}
	}
	return false
}

fn collect_default_path_freed(stmts []&MemFlatNode, recv_name string, entry StructLayoutEntry, map_fields map[string]bool, mut freed map[string]bool) bool {
	for stmt in stmts {
		if isnil(stmt) {
			continue
		}
		node := if stmt.kind == .expr_stmt { stmt.expr } else { stmt }
		if isnil(node) {
			continue
		}
		match node.kind {
			.return_stmt {
				return true
			}
			.call_expr {
				fname := direct_recv_field_teardown_name(node, recv_name)
				if fname != '' && map_fields[fname] {
					freed[fname] = true
				}
				if !node.is_method && node.name in ['panic', 'exit']! {
					return true
				}
			}
			.defer_stmt, .for_stmt, .for_c_stmt, .for_in_stmt {
				collect_default_path_freed(node.stmts, recv_name, entry, map_fields, mut freed)
			}
			.block, .unsafe_expr, .lock_expr {
				if collect_default_path_freed(node.stmts, recv_name, entry, map_fields, mut freed) {
					return true
				}
			}
			.if_expr {
				mut resolved := false
				for i, b in node.branches {
					is_else := i == node.branches.len - 1 && node.has_else
					if is_else {
						resolved = true
						if collect_default_path_freed(b.stmts, recv_name, entry, map_fields,
							mut freed) {
							return true
						}
						break
					}
					ev := eval_default_cond(b.cond, recv_name, entry)
					if ev == .always_true {
						resolved = true
						if collect_default_path_freed(b.stmts, recv_name, entry, map_fields,
							mut freed) {
							return true
						}
						break
					}
					if ev == .always_false {
						continue
					}
					// Unknown condition: only fields freed in ALL remaining branches (with else)
					// are guaranteed freed on the default-init path.
					resolved = true
					if node.has_else {
						mut all_exit := true
						mut common := map[string]bool{}
						defer { unsafe { common.free() } }
						for k, _ in map_fields {
							common[k] = true
						}
						for j := i; j < node.branches.len; j++ {
							mut bfreed := map[string]bool{}
							bexits := collect_default_path_freed(node.branches[j].stmts, recv_name,
								entry, map_fields, mut bfreed)
							if !bexits {
								all_exit = false
							}
							for k, _ in map_fields {
								if !bfreed[k] {
									common.delete(k)
								}
							}
							unsafe { bfreed.free() }
						}
						for k, _ in common {
							freed[k] = true
						}
						if all_exit {
							return true
						}
					}
					break
				}
				if !resolved {
					continue
				}
			}
			else {}
		}
	}
	return false
}

fn check_conditional_map_destroy_stmts(stmts []&MemFlatNode, recv_name string, entry StructLayoutEntry, map_fields map[string]bool, freed_on_default map[string]bool, mut emitted map[string]bool, skipped bool, init_exited bool, sev config.Severity, mut mc MemoryChecker) bool {
	mut exited := init_exited
	for stmt in stmts {
		if isnil(stmt) {
			continue
		}
		node := if stmt.kind == .expr_stmt { stmt.expr } else { stmt }
		if isnil(node) {
			continue
		}
		match node.kind {
			.call_expr {
				if skipped || exited {
					fname := direct_recv_field_teardown_name(node, recv_name)
					if fname != '' && map_fields[fname] && !freed_on_default[fname]
						&& !emitted[fname] {
						emitted[fname] = true
						mc.emit('mem-conditional-map-destroy-leak', sev, node.pos.line_nr,
							node.pos.col,
							'by-value map or map-bearing struct field teardown is skipped on default-initialized struct instances under -gc none; free/destroy it unconditionally or heap-box optional state behind a pointer')
					}
				}
			}
			.block, .unsafe_expr, .lock_expr {
				exited = check_conditional_map_destroy_stmts(node.stmts, recv_name, entry,
					map_fields, freed_on_default, mut emitted, skipped, exited, sev, mut mc)
			}
			.for_stmt, .for_c_stmt, .for_in_stmt, .defer_stmt {
				check_conditional_map_destroy_stmts(node.stmts, recv_name, entry, map_fields,
					freed_on_default, mut emitted, skipped, exited, sev, mut mc)
			}
			.if_expr {
				mut prior_taken := false
				mut all_prior_false := true
				base_exited := exited
				for i, b in node.branches {
					is_else := i == node.branches.len - 1 && node.has_else
					mut branch_skipped := skipped
					if is_else {
						if prior_taken {
							branch_skipped = true
						} else if all_prior_false && stmts_always_exit(b.stmts) {
							exited = true
						}
					} else {
						ev := eval_default_cond(b.cond, recv_name, entry)
						if prior_taken || ev == .always_false {
							branch_skipped = true
						}
						if !prior_taken && all_prior_false && ev == .always_true {
							prior_taken = true
							if stmts_always_exit(b.stmts) {
								exited = true
							}
						}
						if ev != .always_false {
							all_prior_false = false
						}
					}
					check_conditional_map_destroy_stmts(b.stmts, recv_name, entry, map_fields,
						freed_on_default, mut emitted, branch_skipped, base_exited, sev, mut mc)
				}
			}
			.match_expr {
				for b in node.branches {
					check_conditional_map_destroy_stmts(b.stmts, recv_name, entry, map_fields,
						freed_on_default, mut emitted, skipped, exited, sev, mut mc)
				}
			}
			else {}
		}
	}
	return exited
}

// mem-conditional-map-destroy-leak: guarding .free()/.destroy()/.close() of a by-value map
// or map-bearing struct field behind a condition that skips default-initialized instances leaks new_map() storage.
fn check_conditional_map_destroy_leak_fn(fn_node &MemFlatNode, dir string, mod string, layouts &StructLayouts, sev config.Severity, mut mc MemoryChecker) {
	if isnil(layouts) || !fn_node.is_method || isnil(fn_node.receiver)
		|| fn_node.receiver.name == '' || fn_node.receiver.name == '_' {
		return
	}
	if !is_teardown_method_name(fn_node.short_name) {
		return
	}
	recv_type := strip_generic_type_base(string(fn_node.receiver.typ))
	if recv_type == '' {
		return
	}
	owner_key := struct_layout_key(dir, mod, recv_type)
	defer { unsafe { owner_key.free() } }
	if owner_key !in layouts.structs {
		return
	}
	entry := layouts.structs[owner_key]
	mut map_fields := map[string]bool{}
	defer { unsafe { map_fields.free() } }
	for mf in entry.map_fields {
		if mf.name != '' && layouts.field_has_map_by_value(dir, mod, owner_key, mf) {
			map_fields[mf.name] = true
		}
	}
	if map_fields.len == 0 {
		return
	}
	mut freed_on_default := map[string]bool{}
	mut emitted := map[string]bool{}
	defer {
		unsafe {
			freed_on_default.free()
			emitted.free()
		}
	}
	collect_default_path_freed(fn_node.stmts, fn_node.receiver.name, entry, map_fields,
		mut freed_on_default)
	check_conditional_map_destroy_stmts(fn_node.stmts, fn_node.receiver.name, entry, map_fields,
		freed_on_default, mut emitted, false, false, sev, mut mc)
}

// classify_heap_field_type classifies whether a type string directly owns heap storage
// (string, []T, map[K]V, optionally wrapped in ? or [N]) or references a value struct
// that must be checked transitively in StructLayouts.
fn classify_heap_field_type(raw_type string, imports map[string]string) (bool, StructTypeRef) {
	mut s := trim_ascii_spaces(raw_type)
	for {
		if s == '' {
			return false, StructTypeRef{}
		}
		if s[0] == `?` {
			s = trim_ascii_spaces(unsafe { s.substr_unsafe(1, s.len) })
			continue
		}
		if s[0] == `&` || s[0] == `*` || s[0] == `!` {
			return false, StructTypeRef{}
		}
		if s.starts_with('[]') || s.starts_with('map[') || s == 'string' {
			return true, StructTypeRef{}
		}
		if s.starts_with('chan ') || s.starts_with('shared ') || s.starts_with('fn ')
			|| s.starts_with('fn(') {
			return false, StructTypeRef{}
		}
		stripped := strip_fixed_array_prefixes(s)
		if stripped.len != s.len {
			s = stripped
			continue
		}
		break
	}
	if s == '' || s[0] == `[` {
		return false, StructTypeRef{}
	}
	mut end := 0
	for end < s.len && s[end] != `[` {
		if s[end] == ` ` || s[end] == `\t` {
			return false, StructTypeRef{}
		}
		end++
	}
	if end == 0 {
		return false, StructTypeRef{}
	}
	base := unsafe { s.substr_unsafe(0, end) }
	dot := base.last_index_u8(`.`)
	if dot > 0 && dot + 1 < base.len {
		alias := unsafe { base.substr_unsafe(0, dot) }
		tname := unsafe { base.substr_unsafe(dot + 1, base.len) }
		if alias == 'C' || alias == 'JS' || tname == '' {
			return false, StructTypeRef{}
		}
		imp_path := imports[alias] or { alias }
		return false, StructTypeRef{
			target_mod:  imp_path
			target_type: tname
		}
	}
	if dot >= 0 || is_primitive_value_type_name(base) {
		return false, StructTypeRef{}
	}
	return false, StructTypeRef{
		target_mod:  ''
		target_type: base
	}
}

fn (sl &StructLayouts) dfs_heap_owning(key string, mut visited map[string]bool) bool {
	if key == '' || key in visited {
		return false
	}
	visited[key] = true
	if key in sl.teardown_methods {
		return true
	}
	if key !in sl.structs {
		return false
	}
	entry := sl.structs[key]
	if entry.has_direct_heap_field {
		return true
	}
	cur_dir, cur_mod := key_split_dir_mod(key)
	for dep in entry.heap_deps {
		next_key := sl.resolve_target_struct_key(cur_dir, cur_mod, dep.target_mod, dep.target_type)
		if next_key != '' {
			hit := sl.dfs_heap_owning(next_key, mut visited)
			unsafe { next_key.free() }
			if hit {
				return true
			}
		}
	}
	return false
}

fn (sl &StructLayouts) type_arg_is_heap_owning(dir string, mod string, imports map[string]string, raw_type string) bool {
	direct_heap, dep := classify_heap_field_type(raw_type, imports)
	if direct_heap {
		return true
	}
	if dep.target_type == '' {
		return false
	}
	target_key := sl.resolve_target_struct_key(dir, mod, dep.target_mod, dep.target_type)
	if target_key == '' {
		return false
	}
	defer { unsafe { target_key.free() } }
	mut visited := map[string]bool{}
	defer { unsafe { visited.free() } }
	return sl.dfs_heap_owning(target_key, mut visited)
}

fn matches_qualified_container_entry(imp_slashes string, sym string, entry string) bool {
	expected_len := imp_slashes.len + 1 + sym.len
	if entry.len != expected_len || entry[imp_slashes.len] != `.` {
		return false
	}
	for i := 0; i < imp_slashes.len; i++ {
		eb := entry[i]
		ib := imp_slashes[i]
		if eb != ib && !(ib == `/` && eb == `.`) {
			return false
		}
	}
	for j := 0; j < sym.len; j++ {
		if entry[imp_slashes.len + 1 + j] != sym[j] {
			return false
		}
	}
	return true
}

fn matches_nonowning_container(raw_name string, imports map[string]string, pol config.Policy) bool {
	if raw_name == '' || pol.nonowning_containers.len == 0 {
		return false
	}
	dot := raw_name.last_index_u8(`.`)
	if dot < 0 {
		for entry in pol.nonowning_containers {
			if entry == raw_name {
				return true
			}
		}
		return false
	}
	if dot == 0 || dot + 1 >= raw_name.len {
		return false
	}
	alias := unsafe { raw_name.substr_unsafe(0, dot) }
	sym := unsafe { raw_name.substr_unsafe(dot + 1, raw_name.len) }
	imp_slashes := imports[alias] or { '' }
	for entry in pol.nonowning_containers {
		if entry == raw_name {
			return true
		}
		if entry.index_u8(`.`) < 0 {
			if entry == sym {
				return true
			}
			continue
		}
		if imp_slashes != '' && matches_qualified_container_entry(imp_slashes, sym, entry) {
			return true
		}
	}
	return false
}

fn split_generic_struct_init(raw string) (string, string) {
	open := raw.index_u8(`[`)
	if open <= 0 || raw == '' || raw[raw.len - 1] != `]` || open >= raw.len - 1 {
		return '', ''
	}
	base := trim_ascii_spaces(unsafe { raw.substr_unsafe(0, open) })
	args := unsafe { raw.substr_unsafe(open + 1, raw.len - 1) }
	return base, args
}

fn format_nonowning_container_msg(container string, arg string) string {
	mut sb := strings.new_builder(160)
	defer { unsafe { sb.free() } }
	sb.write_string('non-owning generic container ')
	sb.write_string(container)
	sb.write_string(' instantiated with heap-owning type ')
	sb.write_string(arg)
	sb.write_string('; elements leak under -gc none because the container does not own or destroy them')
	return copy_collections_builder(mut sb)
}

fn emit_nonowning_container_for_args(raw_name string, args_str string, pos MemFlatPos, dir string, mod string, imports map[string]string, layouts &StructLayouts, sev config.Severity, mut mc MemoryChecker) {
	mut depth := 0
	mut start := 0
	for i := 0; i <= args_str.len; i++ {
		at_end := i == args_str.len
		if !at_end {
			ch := args_str[i]
			if ch == `[` || ch == `(` {
				depth++
				continue
			} else if (ch == `]` || ch == `)`) && depth > 0 {
				depth--
				continue
			} else if ch != `,` || depth != 0 {
				continue
			}
		}
		arg := trim_ascii_spaces(unsafe { args_str.substr_unsafe(start, i) })
		start = i + 1
		if arg != '' && layouts.type_arg_is_heap_owning(dir, mod, imports, arg) {
			msg := format_nonowning_container_msg(raw_name, arg)
			mc.emit('mem-nonowning-container-leak', sev, pos.line_nr, pos.col, msg)
			return
		}
	}
}

fn check_nonowning_container_node(tree &MemFlatTree, id flat.NodeId, dir string, mod string, imports map[string]string, layouts &StructLayouts, sev config.Severity, mut mc MemoryChecker) {
	if id < 0 {
		return
	}
	a := tree.ast
	n := a.node(id)
	if n.kind == .struct_init {
		raw := n.value_text()
		base, args_str := split_generic_struct_init(raw)
		if base != '' && matches_nonowning_container(base, imports, mc.pol) {
			pos := tree.source_pos(n.pos)
			emit_nonowning_container_for_args(base, args_str, pos, dir, mod, imports, layouts, sev,
				mut mc)
		}
	} else if n.kind == .call && n.children_count > 0 {
		callee := a.child_node(n, 0)
		if callee.kind == .index && callee.children_count >= 2 {
			target := a.child_node(callee, 0)
			mut raw_name := ''
			mut owned_name := false
			if target.kind == .ident {
				raw_name = target.value_text()
			} else if target.kind == .selector && target.children_count > 0 {
				rcv := a.child_node(target, 0)
				if rcv.kind == .ident {
					rcv_name := rcv.value_text()
					fn_name := target.value_text()
					mut sb := strings.new_builder(rcv_name.len + 1 + fn_name.len)
					sb.write_string(rcv_name)
					sb.write_u8(`.`)
					sb.write_string(fn_name)
					raw_name = sb.str()
					unsafe { sb.free() }
					owned_name = true
				}
			}
			if raw_name != '' && matches_nonowning_container(raw_name, imports, mc.pol) {
				children := a.children_of(callee)
				for i := 1; i < children.len; i++ {
					tn := a.node(children[i])
					arg_raw := if tn.typ_text() != '' { tn.typ_text() } else { tn.value_text() }
					arg := trim_ascii_spaces(arg_raw)
					if arg != '' && layouts.type_arg_is_heap_owning(dir, mod, imports, arg) {
						pos := tree.source_pos(n.pos)
						msg := format_nonowning_container_msg(raw_name, arg)
						mc.emit('mem-nonowning-container-leak', sev, pos.line_nr, pos.col, msg)
						break
					}
				}
			}
			if owned_name {
				unsafe { raw_name.free() }
			}
		}
	}
	for cid in a.children_of(n) {
		check_nonowning_container_node(tree, cid, dir, mod, imports, layouts, sev, mut mc)
	}
}

fn check_nonowning_containers(tree &MemFlatTree, sev config.Severity, mut mc MemoryChecker, layouts &StructLayouts) {
	if isnil(tree.ast) || tree.ast.file_node_ids.len == 0 {
		return
	}
	dir := struct_layout_dir(mc.file_path)
	mod := struct_layout_module(tree.ast)
	mut imports := map[string]string{}
	defer {
		unsafe {
			for _, v in imports {
				v.free()
			}
			imports.free()
		}
	}
	collect_file_imports(tree.ast, mut imports)
	for raw_id in tree.ast.file_node_ids {
		check_nonowning_container_node(tree, flat.NodeId(raw_id), dir, mod, imports, layouts, sev,
			mut mc)
	}
}
