module rules

import v.flat
import vlint.config
import strings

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
	map_delete_exit_sev := mc.gc_none_severity('mem-map-delete-exit-leak')
	probe_loop_sev := mc.severity('mem-probe-loop-hazard')
	if generic_fixed_array_sev == .off && iterator_receiver_sev == .off && narrow_result_sev == .off
		&& or_discard_sev == .off && vcalloc_sev == .off && unsigned_add_sev == .off
		&& unsigned_mul_sev == .off && struct_reset_map_sev == .off
		&& conditional_map_destroy_sev == .off && nonowning_container_sev == .off
		&& map_delete_exit_sev == .off && probe_loop_sev == .off {
		return
	}
	if probe_loop_sev != .off {
		check_probe_loops(tree, probe_loop_sev, mut mc)
	}
	if map_delete_exit_sev != .off {
		check_map_delete_exit_leaks(tree, map_delete_exit_sev, mut mc, layouts)
	}
	mut local_layouts := StructLayouts{}
	defer { local_layouts.free() }
	need_layouts := generic_fixed_array_sev != .off || struct_reset_map_sev != .off
		|| conditional_map_destroy_sev != .off || nonowning_container_sev != .off
		|| narrow_result_sev != .off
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
		check_generic_fixed_arrays(tree, generic_fixed_array_sev, mut mc, effective_layouts)
	}
	if nonowning_container_sev != .off && mc.pol.nonowning_containers.len > 0 {
		check_nonowning_containers(tree, nonowning_container_sev, mut mc, effective_layouts)
	}
	mut narrow_fns := map[string]bool{}
	defer { unsafe { narrow_fns.free() } }
	if narrow_result_sev != .off {
		collect_narrow_result_fns(tree.root.stmts, mut narrow_fns)
	}
	dir := if struct_reset_map_sev != .off || conditional_map_destroy_sev != .off
		|| narrow_result_sev != .off {
		struct_layout_dir(mc.file_path)
	} else {
		''
	}
	mod := if (struct_reset_map_sev != .off || conditional_map_destroy_sev != .off
		|| narrow_result_sev != .off) && !isnil(tree.ast) {
		struct_layout_module(tree.ast)
	} else {
		''
	}
	mut narrow_imports := map[string]string{}
	defer {
		unsafe {
			for _, v in narrow_imports {
				v.free()
			}
			narrow_imports.free()
		}
	}
	if narrow_result_sev != .off && !isnil(tree.ast) {
		collect_file_imports(tree.ast, mut narrow_imports)
	}
	has_narrow_candidates := narrow_fns.len > 0 || effective_layouts.has_any_narrow_result_fns()
	for stmt in tree.root.stmts {
		if stmt.kind == .fn_decl && !stmt.no_body {
			if iterator_receiver_sev != .off {
				check_iterator_receiver_fn(stmt, iterator_receiver_sev, mut mc)
			}
			if narrow_result_sev != .off && has_narrow_candidates {
				check_narrow_result_leak_fn(stmt, narrow_fns, dir, mod, narrow_imports,
					effective_layouts, narrow_result_sev, mut mc)
			}
			if or_discard_sev != .off {
				check_or_discard_codegen_stmts(stmt.stmts, or_discard_sev, mut mc)
			}
			if vcalloc_sev != .off {
				check_vcalloc_unchecked_stmts(stmt.stmts, vcalloc_sev, mut mc)
			}
			if unsigned_add_sev != .off {
				check_unsigned_overflow_stmts(stmt.stmts, unsigned_add_sev, mut mc)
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
fn check_generic_fixed_arrays(tree &MemFlatTree, sev config.Severity, mut mc MemoryChecker, layouts &StructLayouts) {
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
		check_generic_fixed_array_node(tree, flat.NodeId(raw_id), dir, mod, sev, effective, mut mc)
	}
}

fn check_generic_fixed_array_node(tree &MemFlatTree, id flat.NodeId, dir string, mod string, sev config.Severity, layouts &StructLayouts, mut mc MemoryChecker) {
	if id < 0 {
		return
	}
	n := tree.ast.node(id)
	match n.kind {
		.file, .block {
			for child in tree.ast.children_of(n) {
				check_generic_fixed_array_node(tree, child, dir, mod, sev, layouts, mut mc)
			}
		}
		.comptime_if {
			for branch := 0; branch < n.children_count && branch < 2; branch++ {
				check_generic_fixed_array_node(tree, tree.ast.child(n, branch), dir, mod, sev, layouts, mut mc)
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
fn check_iterator_receiver_fn(fn_node &MemFlatNode, sev config.Severity, mut mc MemoryChecker) {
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
	check_iterator_receiver_stmts(fn_node.stmts, fn_node.receiver.name, sev, mut mc)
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

fn check_iterator_receiver_return_expr(raw &MemFlatNode, recv_name string, sev config.Severity, mut mc MemoryChecker) {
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
						check_iterator_receiver_return_expr(last.expr, recv_name, sev, mut mc)
					}
				}
			}
		}
		.match_expr {
			for b in n.branches {
				if b.stmts.len > 0 {
					last := b.stmts[b.stmts.len - 1]
					if last.kind == .expr_stmt {
						check_iterator_receiver_return_expr(last.expr, recv_name, sev, mut mc)
					}
				}
			}
		}
		else {}
	}
}

fn check_iterator_receiver_stmts(stmts []&MemFlatNode, recv_name string, sev config.Severity, mut mc MemoryChecker) {
	for stmt in stmts {
		check_iterator_receiver_node(stmt, recv_name, sev, mut mc)
	}
}

fn check_iterator_receiver_node(raw &MemFlatNode, recv_name string, sev config.Severity, mut mc MemoryChecker) {
	if isnil(raw) {
		return
	}
	match raw.kind {
		.expr_stmt {
			check_iterator_receiver_node(raw.expr, recv_name, sev, mut mc)
		}
		.return_stmt {
			for e in raw.exprs {
				check_iterator_receiver_return_expr(e, recv_name, sev, mut mc)
			}
		}
		.if_expr {
			for b in raw.branches {
				check_iterator_receiver_stmts(b.stmts, recv_name, sev, mut mc)
			}
		}
		.match_expr {
			for b in raw.branches {
				check_iterator_receiver_stmts(b.stmts, recv_name, sev, mut mc)
			}
		}
		.block, .unsafe_expr, .for_stmt, .for_c_stmt, .for_in_stmt, .lock_expr {
			check_iterator_receiver_node(raw.expr, recv_name, sev, mut mc)
			check_iterator_receiver_stmts(raw.stmts, recv_name, sev, mut mc)
		}
		else {}
	}
}

// mem-narrow-result-leak: direct propagation (!) of a narrow-scalar Result (!bool/!u8/!i8/!u16/!i16/!i32/!u32/!f32)
// inside a function owning stack resource structs with defer { x.destroy()/close()/free() }.
fn is_narrow_scalar_result_type(raw string) bool {
	return raw in ['!bool', '!u8', '!i8', '!u16', '!i16', '!i32', '!u32', '!f32']!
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
	if raw.kind == .call_expr && raw.is_method && raw.name in ['destroy', 'close', 'free']! {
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
	if raw.kind == .call_expr && raw.is_method && raw.name in ['destroy', 'close', 'free']! {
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

struct NarrowResultCtx {
	local_narrow map[string]bool
	dir          string
	mod          string
	imports      map[string]string
}

fn (c &NarrowResultCtx) matches_call(call &MemFlatNode, layouts &StructLayouts) bool {
	if isnil(call) || call.kind != .call_expr {
		return false
	}
	if c.local_narrow[call.name] {
		return true
	}
	return layouts.is_narrow_result_call(c.dir, c.mod, c.imports, call)
}

fn check_narrow_result_leak_fn(fn_node &MemFlatNode, narrow map[string]bool, dir string, mod string, imports map[string]string, layouts &StructLayouts, sev config.Severity, mut mc MemoryChecker) {
	if !fn_node.return_type.has_option_or_result() {
		return
	}
	if !fn_has_owned_destroy_or_close(fn_node.stmts) {
		return
	}
	ctx := NarrowResultCtx{
		local_narrow: narrow
		dir:          dir
		mod:          mod
		imports:      imports
	}
	check_narrow_result_leak_stmts(fn_node.stmts, ctx, layouts, sev, mut mc)
}

fn check_narrow_result_leak_stmts(stmts []&MemFlatNode, ctx NarrowResultCtx, layouts &StructLayouts, sev config.Severity, mut mc MemoryChecker) {
	for stmt in stmts {
		check_narrow_result_leak_node(stmt, ctx, layouts, sev, mut mc)
	}
}

fn check_narrow_result_leak_node(raw &MemFlatNode, ctx NarrowResultCtx, layouts &StructLayouts, sev config.Severity, mut mc MemoryChecker) {
	if isnil(raw) {
		return
	}
	match raw.kind {
		.call_expr {
			if raw.or_block.kind == .propagate && ctx.matches_call(raw, layouts) {
				mc.emit('mem-narrow-result-leak', sev, raw.pos.line_nr, raw.pos.col,
					'unwrapping narrow-scalar Result (!) alongside stack-owned deferred resources can trigger V 0.5.3 memdup heap-promotion leak (vlang/v#33658); isolate in a helper taking mut &T')
			}
			check_narrow_result_leak_node(raw.left, ctx, layouts, sev, mut mc)
			for arg in raw.args {
				aexpr := if !isnil(arg.expr) { arg.expr } else { arg }
				check_narrow_result_leak_node(aexpr, ctx, layouts, sev, mut mc)
			}
			check_narrow_result_leak_stmts(raw.or_block.stmts, ctx, layouts, sev, mut mc)
		}
		.expr_stmt, .return_stmt, .assert_stmt, .par_expr, .postfix_expr, .cast_expr, .as_cast,
		.dump_expr, .likely, .selector_expr {
			check_narrow_result_leak_node(raw.expr, ctx, layouts, sev, mut mc)
			check_narrow_result_leak_stmts(raw.exprs, ctx, layouts, sev, mut mc)
		}
		.prefix_expr {
			if raw.or_block.kind == .propagate && raw.op == .not && !isnil(raw.right)
				&& raw.right.kind == .call_expr && ctx.matches_call(raw.right, layouts) {
				mc.emit('mem-narrow-result-leak', sev, raw.right.pos.line_nr, raw.right.pos.col,
					'unwrapping narrow-scalar Result (!) alongside stack-owned deferred resources can trigger V 0.5.3 memdup heap-promotion leak (vlang/v#33658); isolate in a helper taking mut &T')
			}
			check_narrow_result_leak_node(raw.right, ctx, layouts, sev, mut mc)
			check_narrow_result_leak_stmts(raw.or_block.stmts, ctx, layouts, sev, mut mc)
		}
		.assign_stmt {
			check_narrow_result_leak_stmts(raw.rights, ctx, layouts, sev, mut mc)
		}
		.infix_expr {
			check_narrow_result_leak_node(raw.left, ctx, layouts, sev, mut mc)
			check_narrow_result_leak_node(raw.right, ctx, layouts, sev, mut mc)
		}
		.if_expr {
			for b in raw.branches {
				check_narrow_result_leak_node(b.cond, ctx, layouts, sev, mut mc)
				check_narrow_result_leak_stmts(b.stmts, ctx, layouts, sev, mut mc)
			}
		}
		.if_guard_expr {
			check_narrow_result_leak_node(raw.expr, ctx, layouts, sev, mut mc)
		}
		.match_expr {
			check_narrow_result_leak_node(raw.cond, ctx, layouts, sev, mut mc)
			for b in raw.branches {
				check_narrow_result_leak_stmts(b.stmts, ctx, layouts, sev, mut mc)
			}
		}
		.for_stmt, .for_c_stmt, .for_in_stmt, .block, .unsafe_expr, .lock_expr {
			check_narrow_result_leak_node(raw.cond, ctx, layouts, sev, mut mc)
			check_narrow_result_leak_stmts(raw.stmts, ctx, layouts, sev, mut mc)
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

fn check_or_discard_codegen_stmts(stmts []&MemFlatNode, sev config.Severity, mut mc MemoryChecker) {
	for stmt in stmts {
		check_or_discard_codegen_node(stmt, sev, mut mc)
	}
}

fn check_or_discard_codegen_node(raw &MemFlatNode, sev config.Severity, mut mc MemoryChecker) {
	if isnil(raw) {
		return
	}
	match raw.kind {
		.expr_stmt {
			check_or_discard_codegen_node(raw.expr, sev, mut mc)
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
					check_or_discard_codegen_stmts(rhs.or_block.stmts, sev, mut mc)
				}
			}
		}
		.if_expr {
			for b in raw.branches {
				check_or_discard_codegen_stmts(b.stmts, sev, mut mc)
			}
		}
		.match_expr {
			for b in raw.branches {
				check_or_discard_codegen_stmts(b.stmts, sev, mut mc)
			}
		}
		.for_stmt, .for_c_stmt, .for_in_stmt, .block, .unsafe_expr, .defer_stmt, .lock_expr {
			check_or_discard_codegen_node(raw.expr, sev, mut mc)
			check_or_discard_codegen_stmts(raw.stmts, sev, mut mc)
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

fn check_vcalloc_unchecked_stmts(stmts []&MemFlatNode, sev config.Severity, mut mc MemoryChecker) {
	mut nil_checked := map[string]bool{}
	defer { unsafe { nil_checked.free() } }
	for stmt in stmts {
		collect_nil_checked_idents(stmt, mut nil_checked)
	}
	check_vcalloc_unchecked_walk(stmts, nil_checked, sev, mut mc)
}

fn check_vcalloc_unchecked_walk(stmts []&MemFlatNode, nil_checked map[string]bool, sev config.Severity, mut mc MemoryChecker) {
	for stmt in stmts {
		check_vcalloc_unchecked_node(stmt, nil_checked, sev, mut mc)
	}
}

fn check_vcalloc_unchecked_node(raw &MemFlatNode, nil_checked map[string]bool, sev config.Severity, mut mc MemoryChecker) {
	if isnil(raw) {
		return
	}
	match raw.kind {
		.expr_stmt {
			check_vcalloc_unchecked_node(raw.expr, nil_checked, sev, mut mc)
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
				check_vcalloc_unchecked_walk(b.stmts, nil_checked, sev, mut mc)
			}
		}
		.match_expr {
			for b in raw.branches {
				check_vcalloc_unchecked_walk(b.stmts, nil_checked, sev, mut mc)
			}
		}
		.for_stmt, .for_c_stmt, .for_in_stmt, .block, .unsafe_expr, .lock_expr {
			check_vcalloc_unchecked_node(raw.expr, nil_checked, sev, mut mc)
			check_vcalloc_unchecked_walk(raw.stmts, nil_checked, sev, mut mc)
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

fn check_unsigned_overflow_cond(raw &MemFlatNode, sev config.Severity, mut mc MemoryChecker) {
	if isnil(raw) {
		return
	}
	n := unwrap_par_expr(raw)
	if n.kind == .infix_expr {
		if n.op in [.and, .logical_or] {
			check_unsigned_overflow_cond(n.left, sev, mut mc)
			check_unsigned_overflow_cond(n.right, sev, mut mc)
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

fn check_unsigned_overflow_stmts(stmts []&MemFlatNode, sev config.Severity, mut mc MemoryChecker) {
	for stmt in stmts {
		check_unsigned_overflow_node(stmt, sev, mut mc)
	}
}

fn check_unsigned_overflow_node(raw &MemFlatNode, sev config.Severity, mut mc MemoryChecker) {
	if isnil(raw) {
		return
	}
	match raw.kind {
		.expr_stmt, .return_stmt, .par_expr, .assert_stmt {
			check_unsigned_overflow_node(raw.expr, sev, mut mc)
			check_unsigned_overflow_stmts(raw.exprs, sev, mut mc)
		}
		.assign_stmt {
			check_unsigned_overflow_stmts(raw.rights, sev, mut mc)
		}
		.if_expr {
			for b in raw.branches {
				check_unsigned_overflow_cond(b.cond, sev, mut mc)
				check_unsigned_overflow_stmts(b.stmts, sev, mut mc)
			}
		}
		.for_stmt, .for_c_stmt {
			check_unsigned_overflow_cond(raw.cond, sev, mut mc)
			check_unsigned_overflow_stmts(raw.stmts, sev, mut mc)
		}
		.for_in_stmt, .block, .unsafe_expr, .defer_stmt, .lock_expr, .lambda_expr {
			check_unsigned_overflow_node(raw.expr, sev, mut mc)
			check_unsigned_overflow_stmts(raw.stmts, sev, mut mc)
		}
		.match_expr {
			for b in raw.branches {
				check_unsigned_overflow_stmts(b.stmts, sev, mut mc)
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

// mem-probe-loop-hazard: a `for {}` / `for cond {}` loop that advances an index with
// `i = (i + step) & mask` (or `% n`), reads an array element with it and has no bound on the
// number of slots visited.
struct ProbeWalk {
mut:
	kids     []&MemFlatNode // child stack shared by both traversals
	advances []&MemFlatNode // wrapped index targets of the open loops
	label    string         // label of the loop about to be visited
}

// ProbeLoop holds what one candidate loop does, keyed by variable path (`i`, `q.head`).
struct ProbeLoop {
	label string
mut:
	advanced      map[string]bool // wrapped by the loop itself, not by a nested one
	wrapped       map[string]bool
	reads         map[string]bool // used to read an array element
	declared      map[string]bool
	counted       map[string]bool // ++, --, compound assignment or `x = x + e`
	refreshed     map[string]bool // count-named variable assigned a new value
	assigned      map[string]bool
	mutated       map[string]bool // appended to, passed as mut or changed by a method
	field_changed map[string]bool
	inner_labels  map[string]bool
	lengths       []&MemFlatNode // pairs: variable, container whose length it was given
	stops         map[string]u8  // flags of the loop condition: 1 ends it when true, 2 when false
	followed      map[voidptr]u8 // boolean definitions already evaluated
	following     bool
	depth         int
	reads_input   bool
}

fn (mut s ProbeLoop) free() {
	unsafe {
		s.advanced.free()
		s.wrapped.free()
		s.reads.free()
		s.declared.free()
		s.counted.free()
		s.refreshed.free()
		s.assigned.free()
		s.mutated.free()
		s.field_changed.free()
		s.inner_labels.free()
		s.lengths.free()
		s.stops.free()
		s.followed.free()
	}
}

fn check_probe_loops(tree &MemFlatTree, sev config.Severity, mut mc MemoryChecker) {
	mut w := ProbeWalk{
		kids:     []&MemFlatNode{cap: 64}
		advances: []&MemFlatNode{cap: 8}
	}
	unsafe {
		w.kids.flags.set(.noslices)
		w.advances.flags.set(.noslices)
	}
	defer {
		unsafe {
			w.kids.free()
			w.advances.free()
		}
	}
	for stmt in tree.root.stmts {
		find_probe_loops(tree, stmt, sev, mut w, mut mc)
	}
}

// probe_children pushes each child of n once; the flat tree aliases some of them
// (unsafe block expr, comptime branches, or-block statements, identifier initializers).
fn probe_children(tree &MemFlatTree, n &MemFlatNode, mut kids []&MemFlatNode) {
	// An identifier aliases its initializer as expr, but owns its or-block.
	if n.kind == .ident {
		for child in n.or_block.stmts {
			probe_push(tree, child, mut kids)
		}
		return
	}
	if n.kind !in [.block, .unsafe_expr] {
		probe_push(tree, n.expr, mut kids)
	}
	for child in [n.left, n.right, n.cond, n.index, n.low, n.high, n.extra, n.init, n.inc, n.arg,
		n.cap_expr, n.len_expr, n.init_expr, n.update_expr]! {
		probe_push(tree, child, mut kids)
	}
	for list in [n.lefts, n.rights, n.exprs, n.args, n.init_fields, n.keys, n.vals, n.fwidth_exprs,
		n.precision_exprs]! {
		for child in list {
			probe_push(tree, child, mut kids)
		}
	}
	if n.kind in [.if_expr, .match_expr, .select_expr] {
		for child in n.branches {
			probe_push(tree, child, mut kids)
		}
	}
	// An or_expr node repeats the statements of the or-block its operand carries.
	if n.kind != .or_expr {
		for child in n.stmts {
			probe_push(tree, child, mut kids)
		}
	}
	for child in n.or_block.stmts {
		probe_push(tree, child, mut kids)
	}
}

fn probe_push(tree &MemFlatTree, child &MemFlatNode, mut kids []&MemFlatNode) {
	if !isnil(child) && voidptr(child) != voidptr(tree.empty) {
		kids << unsafe { child }
	}
}

fn find_probe_loops(tree &MemFlatTree, n &MemFlatNode, sev config.Severity, mut w ProbeWalk, mut mc MemoryChecker) {
	label := w.label
	w.label = ''
	if n.kind == .assign_stmt && n.op == .assign && n.lefts.len == n.rights.len {
		for i, lhs in n.lefts {
			if is_probe_advance(lhs, n.rights[i]) {
				w.advances << unsafe { lhs }
			}
		}
	}
	advance_mark := w.advances.len
	mark := w.kids.len
	probe_children(tree, n, mut w.kids)
	end := w.kids.len
	for i in mark .. end {
		child := w.kids[i]
		if i > mark && w.kids[i - 1].kind == .goto_label {
			w.label = w.kids[i - 1].name
		}
		find_probe_loops(tree, child, sev, mut w, mut mc)
	}
	w.kids.trim(mark)
	if n.kind == .for_stmt && w.advances.len > advance_mark {
		check_probe_loop(tree, n, label, advance_mark, sev, mut w, mut mc)
	}
	// Advances belong to the innermost loop and never leave a function literal.
	if n.kind in [.for_stmt, .for_c_stmt, .for_in_stmt, .anon_fn] {
		w.advances.trim(advance_mark)
	}
}

fn check_probe_loop(tree &MemFlatTree, n &MemFlatNode, label string, advance_mark int, sev config.Severity, mut w ProbeWalk, mut mc MemoryChecker) {
	mut s := ProbeLoop{
		label:   label
		lengths: []&MemFlatNode{cap: 4}
	}
	unsafe { s.lengths.flags.set(.noslices) }
	defer { s.free() }
	for i in advance_mark .. w.advances.len {
		probe_mark(mut s.advanced, w.advances[i])
	}
	if n.has_cond {
		scan_probe_loop(tree, n.cond, mut s, mut w)
	}
	for stmt in n.stmts {
		scan_probe_loop(tree, stmt, mut s, mut w)
	}
	if s.reads_input {
		return
	}
	mut probes := false
	for i in advance_mark .. w.advances.len {
		key := probe_path_key(w.advances[i])
		probes = probes || s.reads[key]
		unsafe { key.free() }
	}
	if !probes {
		return
	}
	for i := 0; i < s.lengths.len; i += 2 {
		key := probe_path_key(s.lengths[i + 1])
		if s.mutated[key] {
			probe_mark(mut s.refreshed, s.lengths[i])
		}
		unsafe { key.free() }
	}
	if n.has_cond {
		if s.forces(n.cond, false) {
			return
		}
		s.mark_stops(n.cond, false)
	}
	if s.seq_flow(tree, n.stmts, mut w).leaves {
		return
	}
	mc.emit('mem-probe-loop-hazard', sev, n.pos.line_nr, n.pos.col,
		'wrapping probe loop has no bound on the slots visited and never ends when the table is full and the key is absent; bound the loop by the slot count')
}

// probe_nesting bounds how many nested loops a candidate looks into, so that each
// subtree is scanned a bounded number of times. Reads or exits only inside loops
// nested deeper than probe_nesting are intentionally not traversed.
const probe_nesting = 3

// scan_probe_loop records what the subtree reads and changes.
fn scan_probe_loop(tree &MemFlatTree, n &MemFlatNode, mut s ProbeLoop, mut w ProbeWalk) {
	match n.kind {
		.anon_fn, .lambda_expr {
			return
		}
		.goto_label {
			s.inner_labels[n.name] = true
		}
		.select_expr {
			s.reads_input = true
		}
		.prefix_expr {
			// `<-` has no token in the flat tree; a spread `...` keeps its text.
			if n.op == .unknown && n.val == '' {
				s.reads_input = true
			}
		}
		.call_expr {
			s.scan_call(n)
		}
		.index_expr {
			if n.index.kind != .range_expr {
				s.mark_vars(tree, n.index, mut s.reads, mut w)
			}
		}
		.expr_stmt {
			if n.expr.kind == .infix_expr && n.expr.op == .left_shift {
				probe_mark(mut s.mutated, n.expr.left)
			}
		}
		.postfix_expr {
			if n.op in [.inc, .dec] {
				s.mark_counted(n.expr)
			}
		}
		.assign_stmt {
			s.scan_assign(tree, n, mut w)
			return
		}
		.if_guard_expr {
			for v in n.vars {
				probe_mark(mut s.declared, v)
			}
		}
		.for_stmt, .for_c_stmt, .for_in_stmt {
			if n.val_var != '' {
				s.declared[n.val_var] = true
			}
			if n.key_var != '' {
				s.declared[n.key_var] = true
			}
			if s.depth < probe_nesting {
				s.depth++
				scan_probe_children(tree, n, mut s, mut w)
				s.depth--
			}
			return
		}
		else {}
	}

	scan_probe_children(tree, n, mut s, mut w)
}

fn scan_probe_children(tree &MemFlatTree, n &MemFlatNode, mut s ProbeLoop, mut w ProbeWalk) {
	mark := w.kids.len
	probe_children(tree, n, mut w.kids)
	end := w.kids.len
	for i in mark .. end {
		child := w.kids[i]
		scan_probe_loop(tree, child, mut s, mut w)
	}
	w.kids.trim(mark)
}

// scan_probe_target scans a plain store: `t[i].key = v` uses `i` without reading `t[i]`.
fn scan_probe_target(tree &MemFlatTree, raw &MemFlatNode, mut s ProbeLoop, mut w ProbeWalk) {
	n := probe_operand(raw)
	if n.kind == .selector_expr {
		scan_probe_target(tree, n.expr, mut s, mut w)
	} else if n.kind == .index_expr && n.index.kind != .range_expr {
		scan_probe_target(tree, n.left, mut s, mut w)
		scan_probe_loop(tree, n.index, mut s, mut w)
	} else {
		scan_probe_loop(tree, n, mut s, mut w)
	}
}

struct ProbeFlow {
	leaves       bool // leaves the current probe loop on every slot/key outcome
	can_continue bool // can continue the current probe loop before reaching later statements
}

// stmt_flow reports whether running n leaves the loop however the slots and keys
// compare, or whether a branch can continue the current probe loop before a later exit.
// An or-block only runs on failure, so it never forces an exit, though it can continue.
fn (mut s ProbeLoop) stmt_flow(tree &MemFlatTree, n &MemFlatNode, mut w ProbeWalk) ProbeFlow {
	match n.kind {
		.anon_fn, .lambda_expr {
			return ProbeFlow{}
		}
		.return_stmt {
			child := s.child_flow(tree, n, mut w)
			return ProbeFlow{
				leaves:       !child.can_continue
				can_continue: child.can_continue
			}
		}
		.goto_stmt {
			return ProbeFlow{
				leaves: true
			}
		}
		.branch_stmt {
			if n.op == .key_continue {
				if n.label == '' {
					return ProbeFlow{
						can_continue: s.depth == 0
					}
				}
				if s.inner_labels[n.label] {
					return ProbeFlow{}
				}
				if n.label == s.label {
					return ProbeFlow{
						can_continue: true
					}
				}
				return ProbeFlow{
					leaves: true
				}
			}
			if n.label == '' {
				return ProbeFlow{
					leaves: n.op == .key_break && s.depth == 0
				}
			}
			return ProbeFlow{
				leaves: !s.inner_labels[n.label] && n.op == .key_break
			}
		}
		.call_expr {
			child := s.child_flow(tree, n, mut w)
			if !n.is_method && n.name in ['panic', 'exit']! {
				return ProbeFlow{
					leaves:       !child.can_continue
					can_continue: child.can_continue
				}
			}
			return child
		}
		.if_expr {
			// From the last branch up: `flow` covers the path where earlier conditions fail.
			mut flow := ProbeFlow{}
			for i := n.branches.len - 1; i >= 0; i-- {
				b := n.branches[i]
				body := s.seq_flow(tree, b.stmts, mut w)
				if voidptr(b.cond) == voidptr(tree.empty) {
					flow = body
					continue
				}
				cond := s.stmt_flow(tree, b.cond, mut w)
				if cond.leaves {
					flow = cond
					continue
				}
				taken := s.forces(b.cond, true)
				skipped := s.forces(b.cond, false)
				leaves := !cond.can_continue && ((body.leaves && taken)
					|| (flow.leaves && (body.leaves || skipped)))
				can_continue := cond.can_continue || (!skipped && body.can_continue)
					|| (!taken && flow.can_continue)
				flow = ProbeFlow{
					leaves:       leaves
					can_continue: !leaves && can_continue
				}
			}
			return flow
		}
		.match_expr {
			return s.match_exits(tree, n, mut w)
		}
		.assign_stmt {
			child := s.child_flow(tree, n, mut w)
			if child.leaves {
				return child
			}
			if !child.can_continue && n.op == .assign && n.lefts.len == n.rights.len {
				for i, lhs in n.lefts {
					key := probe_path_key(lhs)
					stop := s.stops[key]
					unsafe { key.free() }
					if (stop & 1 != 0 && s.forces(n.rights[i], true))
						|| (stop & 2 != 0 && s.forces(n.rights[i], false)) {
						return ProbeFlow{
							leaves: true
						}
					}
				}
			}
			return child
		}
		.for_stmt, .for_c_stmt, .for_in_stmt {
			if s.depth >= probe_nesting {
				return ProbeFlow{}
			}
			s.depth++
			flow := s.child_flow(tree, n, mut w)
			s.depth--
			return flow
		}
		else {}
	}

	return s.child_flow(tree, n, mut w)
}

fn (mut s ProbeLoop) child_flow(tree &MemFlatTree, n &MemFlatNode, mut w ProbeWalk) ProbeFlow {
	mark := w.kids.len
	probe_children(tree, n, mut w.kids)
	total := w.kids.len
	// probe_children pushes the or-block last.
	end := total - n.or_block.stmts.len
	mut leaves := false
	mut can_continue := false
	for i in mark .. end {
		f := s.stmt_flow(tree, w.kids[i], mut w)
		if f.leaves {
			leaves = !can_continue
			break
		}
		if f.can_continue {
			can_continue = true
		}
	}
	if !leaves {
		for i in end .. total {
			f := s.stmt_flow(tree, w.kids[i], mut w)
			if f.can_continue {
				can_continue = true
				break
			}
		}
	}
	w.kids.trim(mark)
	return ProbeFlow{
		leaves:       leaves
		can_continue: can_continue
	}
}

fn (mut s ProbeLoop) seq_flow(tree &MemFlatTree, stmts []&MemFlatNode, mut w ProbeWalk) ProbeFlow {
	mut can_continue := false
	for stmt in stmts {
		f := s.stmt_flow(tree, stmt, mut w)
		if f.leaves {
			return ProbeFlow{
				leaves:       !can_continue
				can_continue: can_continue
			}
		}
		if f.can_continue {
			can_continue = true
		}
	}
	return ProbeFlow{
		leaves:       false
		can_continue: can_continue
	}
}

fn (mut s ProbeLoop) match_exits(tree &MemFlatTree, n &MemFlatNode, mut w ProbeWalk) ProbeFlow {
	cond := s.stmt_flow(tree, n.cond, mut w)
	if cond.leaves {
		return cond
	}
	// A counter or the index as subject reaches its branches by itself.
	mut steered := s.has_changing_count(n.cond)
	if !steered {
		subject_key := probe_path_key(n.cond)
		is_advanced := subject_key != '' && s.advanced[subject_key]
		unsafe { subject_key.free() }
		if is_advanced {
			for b in n.branches {
				for value in b.exprs {
					if !probe_same_path(n.cond, value) && s.start_kind(value) == .variable {
						steered = true
						break
					}
				}
				if steered {
					break
				}
			}
		}
	}
	subject := probe_operand(n.cond)
	mut subject_truth := u8(0) // 4 = cached, 1 = forces true, 2 = forces false
	mut flow := ProbeFlow{}
	for i := n.branches.len - 1; i >= 0; i-- {
		b := n.branches[i]
		body := s.seq_flow(tree, b.stmts, mut w)
		if steered {
			leaves := flow.leaves || body.leaves
			flow = ProbeFlow{
				leaves:       leaves
				can_continue: !leaves && (flow.can_continue || body.can_continue)
			}
		} else if i == n.branches.len - 1 {
			// V matches are exhaustive: the last branch takes what is left.
			flow = body
		} else {
			mut taken := false
			mut skipped := true
			for value in b.exprs {
				if subject.kind == .bool_literal {
					taken = taken || s.forces(value, subject.val == 'true')
					skipped = skipped && s.forces(value, subject.val != 'true')
					continue
				}
				y := probe_operand(value)
				if y.kind != .bool_literal {
					skipped = false
					continue
				}
				subject_truth = s.cached_truth(subject, subject_truth)
				is_true := y.val == 'true'
				taken = taken || (subject_truth & (if is_true { u8(1) } else { u8(2) }) != 0)
				skipped = skipped && (subject_truth & (if is_true { u8(2) } else { u8(1) }) != 0)
			}
			leaves := (body.leaves && taken) || (flow.leaves && (body.leaves || skipped))
			can_continue := (!skipped && body.can_continue) || (!taken && flow.can_continue)
			flow = ProbeFlow{
				leaves:       leaves
				can_continue: !leaves && can_continue
			}
		}
	}
	if cond.can_continue {
		return ProbeFlow{
			leaves:       false
			can_continue: true
		}
	}
	return flow
}

fn (mut s ProbeLoop) cached_truth(subject &MemFlatNode, cached u8) u8 {
	if cached != 0 {
		return cached
	}
	mut truth := u8(4)
	if s.forces(subject, true) {
		truth |= 1
	}
	if s.forces(subject, false) {
		truth |= 2
	}
	return truth
}

fn (mut s ProbeLoop) scan_call(n &MemFlatNode) {
	if probe_name_has_word(n.name, ['read', 'reads', 'readline', 'readv', 'pread', 'recv', 'recvfrom',
		'recvmsg', 'receive', 'wait', 'waitpid', 'fread']!) {
		s.reads_input = true
	}
	if n.is_method && probe_name_has_word(n.name, ['add', 'advance', 'append', 'clear', 'consume',
		'delete', 'dequeue', 'drain', 'drop', 'enqueue', 'insert', 'next', 'pop', 'prepend', 'push',
		'remove', 'shift', 'take', 'trim', 'unshift']!) {
		probe_mark(mut s.mutated, n.left)
	}
	for arg in n.args {
		if arg.expr.is_mut {
			probe_mark(mut s.mutated, arg.expr)
		}
	}
}

fn (mut s ProbeLoop) scan_assign(tree &MemFlatTree, n &MemFlatNode, mut w ProbeWalk) {
	for i, lhs in n.lefts {
		if n.op == .decl_assign {
			probe_mark(mut s.declared, lhs)
			continue
		}
		if n.op != .assign {
			s.mark_counted(lhs)
			scan_probe_loop(tree, lhs, mut s, mut w)
		} else {
			rhs := if n.lefts.len == n.rights.len { n.rights[i] } else { tree.empty }
			s.mark_assigned(lhs, rhs)
			scan_probe_target(tree, lhs, mut s, mut w)
		}
	}
	for rhs in n.rights {
		scan_probe_loop(tree, rhs, mut s, mut w)
	}
}

fn (mut s ProbeLoop) mark_assigned(lhs &MemFlatNode, rhs &MemFlatNode) {
	if is_probe_advance(lhs, rhs) {
		probe_mark(mut s.wrapped, lhs)
		// Moving `q.head` changes what `q.len()` answers, not the length of any array.
		target := probe_operand(lhs)
		if target.kind == .selector_expr {
			probe_mark(mut s.field_changed, target.expr)
		}
		return
	}
	mut value := probe_operand(rhs)
	if value.kind == .infix_expr && value.op in [.plus, .minus]
		&& (probe_same_path(lhs, value.left) || probe_same_path(lhs, value.right)) {
		s.mark_counted(lhs)
		return
	}
	probe_mark(mut s.assigned, lhs)
	if value.kind == .selector_expr && value.field_name == 'len' {
		s.lengths << unsafe { lhs }
		s.lengths << unsafe { value.expr }
	}
	// `q = q[1..].clone()` shortens q as `q = q[1..]` does.
	if value.kind == .call_expr && value.is_method && value.name == 'clone' && value.args.len == 0 {
		copied := probe_operand(value.left)
		if copied.kind == .index_expr && copied.index.kind == .range_expr {
			value = copied
		}
	}
	if value.kind == .index_expr && value.index.kind == .range_expr
		&& probe_same_path(lhs, value.left) {
		probe_mark(mut s.mutated, lhs)
	}
	// A new element or field value is not a count; only a call can refresh one.
	if value.kind == .call_expr && is_probe_count_name(probe_leaf_name(lhs)) {
		probe_mark(mut s.refreshed, lhs)
	}
}

fn (mut s ProbeLoop) mark_counted(target &MemFlatNode) {
	probe_mark(mut s.counted, target)
	n := probe_operand(target)
	if n.kind == .selector_expr {
		probe_mark(mut s.field_changed, n.expr)
	}
}

// mark_vars records the variables of an expression; nested element reads are
// visited on their own.
fn (mut s ProbeLoop) mark_vars(tree &MemFlatTree, raw &MemFlatNode, mut set map[string]bool, mut w ProbeWalk) {
	n := probe_operand(raw)
	if n.kind == .ident || n.kind == .selector_expr {
		probe_mark(mut set, n)
		return
	}
	if n.kind == .index_expr {
		return
	}
	mark := w.kids.len
	probe_children(tree, n, mut w.kids)
	end := w.kids.len
	for i in mark .. end {
		child := w.kids[i]
		s.mark_vars(tree, child, mut set, mut w)
	}
	w.kids.trim(mark)
}

// forces reports whether a bound of the loop drives the condition to `want` however the
// slots and keys compare: the index meets a saved start, or a changing count is tested.
fn (mut s ProbeLoop) forces(raw &MemFlatNode, want bool) bool {
	n := probe_operand(raw)
	if n.kind == .bool_literal {
		return (n.val == 'true') == want
	}
	if n.kind == .prefix_expr && n.op == .not {
		return s.forces(n.right, !want)
	}
	if n.kind == .infix_expr {
		if n.op in [.and, .logical_or] {
			// A true `&&` and a false `||` need both operands.
			if (n.op == .and) == want {
				return s.forces(n.left, want) && s.forces(n.right, want)
			}
			return s.forces(n.left, want) || s.forces(n.right, want)
		}
		if n.op !in [.eq, .ne, .lt, .le, .gt, .ge] {
			return false
		}
		if n.op in [.eq, .ne] {
			left := probe_operand(n.left)
			right := probe_operand(n.right)
			if right.kind == .bool_literal {
				return s.forces(left, ((right.val == 'true') == (n.op == .eq)) == want)
			}
			if left.kind == .bool_literal {
				return s.forces(right, ((left.val == 'true') == (n.op == .eq)) == want)
			}
			if s.compares_start(left, right) || s.compares_start(right, left) {
				return true
			}
		}
		return s.has_changing_count(n.left) || s.has_changing_count(n.right)
	}
	if n.kind == .ident {
		return s.forces_definition(n, want)
	}
	return n.kind == .call_expr && s.has_changing_count(n)
}

// forces_definition follows one `full := i == start` made in the loop and never reassigned.
fn (mut s ProbeLoop) forces_definition(n &MemFlatNode, want bool) bool {
	if s.following || !s.declared[n.name] || s.assigned[n.name] || s.counted[n.name] {
		return false
	}
	def := n.bound_var() or { return false }
	if isnil(def.expr) {
		return false
	}
	key := voidptr(def)
	mut known := s.followed[key]
	if known == 0 {
		s.following = true
		known = 4
		if s.forces(def.expr, true) {
			known |= 1
		}
		if s.forces(def.expr, false) {
			known |= 2
		}
		s.following = false
		s.followed[key] = known
	}
	return known & (if want { u8(1) } else { u8(2) }) != 0
}

// mark_stops records the flags that alone end the loop condition by making it `want`.
fn (mut s ProbeLoop) mark_stops(raw &MemFlatNode, want bool) {
	n := probe_operand(raw)
	if n.kind == .prefix_expr && n.op == .not {
		s.mark_stops(n.right, !want)
		return
	}
	if n.kind == .infix_expr {
		if n.op in [.and, .logical_or] {
			if (n.op == .and) != want {
				s.mark_stops(n.left, want)
				s.mark_stops(n.right, want)
			}
		} else if n.op in [.eq, .ne] {
			left := probe_operand(n.left)
			right := probe_operand(n.right)
			if right.kind == .bool_literal {
				s.mark_stops(left, ((right.val == 'true') == (n.op == .eq)) == want)
			} else if left.kind == .bool_literal {
				s.mark_stops(right, ((left.val == 'true') == (n.op == .eq)) == want)
			}
		}
		return
	}
	key := probe_path_key(n)
	if key != '' {
		s.stops[key] |= if want { u8(1) } else { u8(2) }
	}
	unsafe { key.free() }
}

fn (s &ProbeLoop) compares_start(index &MemFlatNode, other &MemFlatNode) bool {
	key := probe_path_key(index)
	defer { unsafe { key.free() } }
	return key != '' && s.advanced[key] && !probe_same_path(index, other)
		&& s.start_kind(other) == .variable
}

enum ProbeStart {
	varying
	literal
	variable
}

// start_kind classifies an expression that could hold the saved start index.
fn (s &ProbeLoop) start_kind(raw &MemFlatNode) ProbeStart {
	n := probe_operand(raw)
	if n.kind == .integer_literal {
		return .literal
	}
	if n.kind == .infix_expr && n.op in [.plus, .minus, .amp, .mod] {
		left := s.start_kind(n.left)
		right := s.start_kind(n.right)
		if left == .varying || right == .varying {
			return .varying
		}
		return if left == .variable || right == .variable { .variable } else { .literal }
	}
	key := probe_path_key(n)
	defer { unsafe { key.free() } }
	if key == '' || s.declared[probe_root_name(n)] || s.assigned[key] || s.counted[key]
		|| probe_leaf_name(n) == 'len' {
		return .varying
	}
	return .variable
}

fn (s &ProbeLoop) has_changing_count(raw &MemFlatNode) bool {
	n := probe_operand(raw)
	if n.kind == .infix_expr {
		return s.has_changing_count(n.left) || s.has_changing_count(n.right)
	}
	if n.kind == .call_expr {
		if !n.is_method || n.args.len > 0 || n.name !in ['available', 'count', 'empty', 'is_empty',
			'len', 'length', 'pending', 'remaining', 'size']! {
			return false
		}
		base := probe_path_key(n.left)
		defer { unsafe { base.free() } }
		return base != '' && !s.declared[probe_root_name(n.left)]
			&& (s.mutated[base] || s.field_changed[base])
	}
	key := probe_path_key(n)
	defer { unsafe { key.free() } }
	if key == '' || s.declared[probe_root_name(n)] || s.wrapped[key] {
		return false
	}
	if s.counted[key] || s.refreshed[key] {
		return true
	}
	if n.kind != .selector_expr {
		return false
	}
	base := probe_path_key(n.expr)
	defer { unsafe { base.free() } }
	return is_probe_count_name(n.field_name) && s.mutated[base]
}

fn is_probe_count_name(name string) bool {
	return name in ['available', 'avail', 'cnt', 'count', 'fill', 'left', 'len', 'length', 'n',
		'pending', 'queued', 'remaining', 'size', 'used']!
}

// probe_name_has_word matches the snake_case or CamelCase words of a function name.
fn probe_name_has_word[T](name string, words T) bool {
	mut start := name.len - 1
	for start >= 0 && name[start] != `.` {
		start--
	}
	start++
	for i := start + 1; i <= name.len; i++ {
		if i < name.len && name[i] != `_` && !(name[i].is_capital() && !name[i - 1].is_capital()) {
			continue
		}
		for word in words {
			if word.len == i - start && word[0] == (name[start] | 0x20) {
				mut same := true
				for k in 1 .. word.len {
					same = same && word[k] == name[start + k]
				}
				if same {
					return true
				}
			}
		}
		start = if i < name.len && name[i] == `_` { i + 1 } else { i }
	}
	return false
}

// probe_operand strips parentheses, conversions and single-expression unsafe blocks.
fn probe_operand(raw &MemFlatNode) &MemFlatNode {
	mut n := unsafe { raw }
	for {
		if n.kind in [.par_expr, .cast_expr] {
			n = n.expr
		} else if (n.kind == .unsafe_expr || (n.kind == .block && n.is_unsafe)) && n.stmts.len == 1
			&& n.stmts[0].kind == .expr_stmt {
			n = n.stmts[0].expr
		} else {
			break
		}
	}
	return n
}

// probe_path_key returns an owned `a.b.c` key for a variable or field chain, or ''.
fn probe_path_key(raw &MemFlatNode) string {
	n := probe_operand(raw)
	if n.kind == .ident {
		return n.name.clone()
	}
	if n.kind != .selector_expr {
		return ''
	}
	// One builder for the whole chain keeps the copying linear in its length.
	mut path := strings.new_builder(32)
	defer { unsafe { path.free() } }
	if !probe_write_path(n, mut path) {
		return ''
	}
	return path.str()
}

fn probe_write_path(raw &MemFlatNode, mut path strings.Builder) bool {
	n := probe_operand(raw)
	if n.kind == .ident {
		path.write_string(n.name)
		return n.name != ''
	}
	if n.kind != .selector_expr || !probe_write_path(n.expr, mut path) {
		return false
	}
	path.write_u8(`.`)
	path.write_string(n.field_name)
	return true
}

fn probe_mark(mut set map[string]bool, target &MemFlatNode) {
	key := probe_path_key(target)
	if key != '' {
		set[key] = true
	}
	unsafe { key.free() }
}

fn probe_same_path(a &MemFlatNode, b &MemFlatNode) bool {
	x := probe_operand(a)
	y := probe_operand(b)
	if x.kind == .ident {
		return y.kind == .ident && x.name == y.name
	}
	return x.kind == .selector_expr && y.kind == .selector_expr && x.field_name == y.field_name
		&& probe_same_path(x.expr, y.expr)
}

fn probe_root_name(raw &MemFlatNode) string {
	mut n := probe_operand(raw)
	for n.kind == .selector_expr {
		n = probe_operand(n.expr)
	}
	return if n.kind == .ident { n.name } else { '' }
}

fn probe_leaf_name(raw &MemFlatNode) string {
	n := probe_operand(raw)
	return if n.kind == .selector_expr { n.field_name } else { n.name }
}

// is_probe_advance matches `i = (i + step) & mask` and `i = (i + step) % n`.
fn is_probe_advance(lhs &MemFlatNode, rhs &MemFlatNode) bool {
	target := probe_operand(lhs)
	if target.kind != .ident && target.kind != .selector_expr {
		return false
	}
	n := probe_operand(rhs)
	if n.kind != .infix_expr {
		return false
	}
	if n.op == .mod {
		return is_probe_step(target, n.left)
	}
	return n.op == .amp && (is_probe_step(target, n.left) || is_probe_step(target, n.right))
}

fn is_probe_step(target &MemFlatNode, raw &MemFlatNode) bool {
	n := probe_operand(raw)
	if n.kind != .infix_expr {
		return false
	}
	if n.op == .minus {
		return is_probe_step(target, n.left)
	}
	return n.op == .plus && (probe_sum_has(target, n.left) || probe_sum_has(target, n.right))
}

fn probe_sum_has(target &MemFlatNode, raw &MemFlatNode) bool {
	n := probe_operand(raw)
	if n.kind == .infix_expr && n.op in [.plus, .minus] {
		return probe_sum_has(target, n.left) || (n.op == .plus && probe_sum_has(target, n.right))
	}
	return probe_same_path(target, n)
}
