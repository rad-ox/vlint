module rules

import strings
import v.flat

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
	structs              map[string]StructLayoutEntry
	mut_methods          map[string]bool
	teardown_methods     map[string]bool
	by_mod_name          map[string][]string
	same_mod_narrow      map[string]bool
	same_mod_non_narrow  map[string]bool
	cross_mod_narrow     map[string]bool
	cross_mod_non_narrow map[string]bool
	method_narrow        map[string]bool
	method_non_narrow    map[string]bool
	same_mod_unsafe      map[string]bool
	same_mod_safe        map[string]bool
	cross_mod_unsafe     map[string]bool
	cross_mod_safe       map[string]bool
	method_unsafe        map[string]bool
	method_safe          map[string]bool
}

// free releases owned dependency slices and index maps.
pub fn (mut sl StructLayouts) free() {
	unsafe {
		for _, entry in sl.structs {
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
		sl.same_mod_narrow.free()
		sl.same_mod_non_narrow.free()
		sl.cross_mod_narrow.free()
		sl.cross_mod_non_narrow.free()
		sl.method_narrow.free()
		sl.method_non_narrow.free()
		sl.same_mod_unsafe.free()
		sl.same_mod_safe.free()
		sl.cross_mod_unsafe.free()
		sl.cross_mod_safe.free()
		sl.method_unsafe.free()
		sl.method_safe.free()
		for _, keys in sl.by_mod_name {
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
	unsafe_attrs := unsafe_fn_attrs(a)
	defer { unsafe { unsafe_attrs.free() } }
	for raw_id in a.file_node_ids {
		sl.collect_node(a, flat.NodeId(raw_id), dir, mod, imports, unsafe_attrs)
	}
}

fn (mut sl StructLayouts) collect_node(a &flat.FlatAst, id flat.NodeId, dir string, mod string, imports map[string]string, unsafe_attrs map[int]bool) {
	if id < 0 {
		return
	}
	n := a.node(id)
	match n.kind {
		.file, .block {
			for child in a.children_of(n) {
				sl.collect_node(a, child, dir, mod, imports, unsafe_attrs)
			}
		}
		.comptime_if {
			for branch := 0; branch < n.children_count && branch < 2; branch++ {
				sl.collect_node(a, a.child(n, branch), dir, mod, imports, unsafe_attrs)
			}
		}
		.fn_decl {
			raw_fn := n.value_text()
			is_foreign := raw_fn.starts_with('C:') || raw_fn.starts_with('JS:')
				|| raw_fn.starts_with('JS.')
			mut is_method_decl := false
			if n.children_count > 0 {
				recv := a.child_node(n, 0)
				if recv.kind == .param && recv.op == .dot {
					is_method_decl = true
					base := strip_generic_type_base(recv.typ_text())
					if base != '' {
						key := struct_layout_key(dir, mod, base)
						if recv.is_mut {
							sl.mut_methods[key] = true
						}
						if is_teardown_method_name(scoped_short_name(raw_fn)) {
							sl.teardown_methods[key] = true
						}
						unsafe { key.free() }
					}
				}
			}
			if !is_foreign {
				fn_short := scoped_short_name(raw_fn)
				if fn_short != '' {
					is_narrow := is_narrow_scalar_result_type(n.typ_text())
					is_unsafe := unsafe_attrs[int(id)]
					is_any_method := is_method_decl || n.is_static_type_method()
					if is_any_method {
						if is_narrow {
							sl.method_narrow[fn_short] = true
						} else {
							sl.method_non_narrow[fn_short] = true
						}
						if is_unsafe {
							sl.method_unsafe[fn_short] = true
						} else {
							sl.method_safe[fn_short] = true
						}
					} else {
						sk := struct_layout_key(dir, mod, fn_short)
						if is_narrow {
							sl.same_mod_narrow[sk] = true
						} else {
							sl.same_mod_non_narrow[sk] = true
						}
						if is_unsafe {
							sl.same_mod_unsafe[sk] = true
						} else {
							sl.same_mod_safe[sk] = true
						}
						unsafe { sk.free() }
						ck := struct_mod_name_key(mod, fn_short)
						if is_narrow {
							sl.cross_mod_narrow[ck] = true
						} else {
							sl.cross_mod_non_narrow[ck] = true
						}
						if is_unsafe {
							sl.cross_mod_unsafe[ck] = true
						} else {
							sl.cross_mod_safe[ck] = true
						}
						unsafe { ck.free() }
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
	for key, _ in other.same_mod_narrow {
		sl.same_mod_narrow[key] = true
	}
	for key, _ in other.same_mod_non_narrow {
		sl.same_mod_non_narrow[key] = true
	}
	for key, _ in other.cross_mod_narrow {
		sl.cross_mod_narrow[key] = true
	}
	for key, _ in other.cross_mod_non_narrow {
		sl.cross_mod_non_narrow[key] = true
	}
	for key, _ in other.method_narrow {
		sl.method_narrow[key] = true
	}
	for key, _ in other.method_non_narrow {
		sl.method_non_narrow[key] = true
	}
	for key, _ in other.same_mod_unsafe {
		sl.same_mod_unsafe[key] = true
	}
	for key, _ in other.same_mod_safe {
		sl.same_mod_safe[key] = true
	}
	for key, _ in other.cross_mod_unsafe {
		sl.cross_mod_unsafe[key] = true
	}
	for key, _ in other.cross_mod_safe {
		sl.cross_mod_safe[key] = true
	}
	for key, _ in other.method_unsafe {
		sl.method_unsafe[key] = true
	}
	for key, _ in other.method_safe {
		sl.method_safe[key] = true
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

fn (sl &StructLayouts) has_any_narrow_result_fns() bool {
	return !isnil(sl) && (sl.same_mod_narrow.len > 0 || sl.cross_mod_narrow.len > 0
		|| sl.method_narrow.len > 0)
}

fn (sl &StructLayouts) has_any_unsafe_fns() bool {
	return !isnil(sl) && (sl.same_mod_unsafe.len > 0 || sl.cross_mod_unsafe.len > 0
		|| sl.method_unsafe.len > 0)
}

fn (sl &StructLayouts) is_unsafe_flat_call(a &flat.FlatAst, callee_id flat.NodeId, dir string, mod string, imports map[string]string) bool {
	if isnil(sl) || callee_id < 0 {
		return false
	}
	callee := a.node(callee_id)
	short := short_fn_name(callee.value)
	if short == '' {
		return false
	}
	if callee.kind == .ident {
		sk := struct_layout_key(dir, mod, short)
		res := sl.same_mod_unsafe[sk] && !sl.same_mod_safe[sk]
		unsafe { sk.free() }
		return res
	}
	if callee.kind == .selector && callee.children_count == 1 {
		recv := a.child_node(callee, 0)
		if recv.kind == .ident && !a.formatter_local_sels[int(callee_id)] {
			if recv.value == 'C' || recv.value == 'JS' {
				return false
			}
			if imported := imports[recv.value] {
				target_mod := last_slash_segment(imported)
				ck := struct_mod_name_key(target_mod, short)
				res := sl.cross_mod_unsafe[ck] && !sl.cross_mod_safe[ck]
				unsafe { ck.free() }
				return res
			}
		}
		return sl.method_unsafe[short] && !sl.method_safe[short]
	}
	return false
}

fn last_slash_segment(s string) string {
	slash := s.last_index_u8(`/`)
	return if slash >= 0 { unsafe { s.substr_unsafe(slash + 1, s.len) } } else { s }
}

fn (sl &StructLayouts) is_narrow_result_call(dir string, mod string, imports map[string]string, call &MemFlatNode) bool {
	if isnil(sl) || isnil(call) || call.kind != .call_expr || call.name == '' {
		return false
	}
	if call.is_method {
		recv := unwrap_par_expr(call.left)
		if !isnil(recv) && recv.kind == .ident {
			if imported := imports[recv.name] {
				target_mod := last_slash_segment(imported)
				ck := struct_mod_name_key(target_mod, call.name)
				res := sl.cross_mod_narrow[ck] && !sl.cross_mod_non_narrow[ck]
				unsafe { ck.free() }
				return res
			}
		}
		return sl.method_narrow[call.name] && !sl.method_non_narrow[call.name]
	}
	dot := call.name.last_index_u8(`.`)
	if dot > 0 {
		alias := unsafe { call.name.substr_unsafe(0, dot) }
		short := unsafe { call.name.substr_unsafe(dot + 1, call.name.len) }
		target_mod := if imported := imports[alias] {
			last_slash_segment(imported)
		} else {
			alias
		}
		ck := struct_mod_name_key(target_mod, short)
		res := sl.cross_mod_narrow[ck] && !sl.cross_mod_non_narrow[ck]
		unsafe { ck.free() }
		return res
	}
	sk := struct_layout_key(dir, mod, call.name)
	res := sl.same_mod_narrow[sk] && !sl.same_mod_non_narrow[sk]
	unsafe { sk.free() }
	return res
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
