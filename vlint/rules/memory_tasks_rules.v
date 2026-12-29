module rules

import v.flat
import vlint.config

enum PtrOperandKind {
	other
	void_or_nil
	struct_ptr
}

struct IfaceParamSlot {
	fn_name   string
	recv_type string
	is_method bool
	param_idx int
}

const known_vlib_io_ifaces = ['Reader', 'Writer', 'ReaderWriter', 'RandomReader', 'RandomWriter']!
const known_vlib_io_box_fns = ['io.cp', 'io.read_all', 'io.read_any', 'io.new_buffered_reader',
	'io.new_buffered_writer']!
const known_vlib_io_swallow_fns = ['io.cp', 'io.read_all']!

fn check_tasks_memory_rules(tree &MemFlatTree, mut mc MemoryChecker) {
	ptr_eq_sev := mc.severity('mem-struct-ptr-eq-hazard')
	iface_box_sev := mc.gc_none_severity('mem-interface-box-leak')
	io_break_sev := mc.severity('mem-io-break-hazard')
	result_ierror_sev := mc.severity('mem-result-ierror-hazard')
	spawn_addr_sev := mc.gc_none_severity('mem-spawn-stack-addr-leak')
	uninit_voidptr_sev := mc.severity('mem-uninit-voidptr-hazard')
	vlib_log_sev := mc.gc_none_severity('mem-vlib-log-leak')
	os_list_sev := mc.gc_none_severity('mem-vlib-os-list-leak')
	if ptr_eq_sev == .off && iface_box_sev == .off && io_break_sev == .off
		&& result_ierror_sev == .off && spawn_addr_sev == .off
		&& uninit_voidptr_sev == .off && vlib_log_sev == .off && os_list_sev == .off {
		return
	}
	if vlib_log_sev != .off {
		check_vlib_log_imports(tree.ast, vlib_log_sev, mut mc)
	}
	if os_list_sev != .off {
		check_vlib_os_list_calls(tree.ast, os_list_sev, mut mc)
	}
	if result_ierror_sev != .off {
		for stmt in tree.root.stmts {
			if stmt.kind == .fn_decl && !stmt.no_body
				&& stmt.return_type == MemFlatType('!IError') {
				check_result_ierror_fn(stmt, result_ierror_sev, mut mc)
			}
		}
	}
	if spawn_addr_sev != .off {
		for stmt in tree.root.stmts {
			if stmt.kind == .fn_decl && !stmt.no_body && tasks_stmts_have_spawn(stmt.stmts) {
				check_spawn_stack_addr_fn(stmt.stmts, spawn_addr_sev, mut mc)
			}
		}
	}
	if uninit_voidptr_sev != .off {
		mut uninit_structs := []string{}
		defer { unsafe { uninit_structs.free() } }
		tasks_collect_uninit_voidptr_structs(tree.ast, mut uninit_structs)
		if uninit_structs.len > 0 {
			for stmt in tree.root.stmts {
				if stmt.kind == .fn_decl && !stmt.no_body {
					check_uninit_voidptr_array_stmts(stmt.stmts, uninit_structs, uninit_voidptr_sev,
						mut mc)
				}
			}
		}
	}
	if ptr_eq_sev == .off && iface_box_sev == .off && io_break_sev == .off {
		return
	}
	io_alias := if iface_box_sev != .off || io_break_sev != .off {
		tasks_find_io_alias(tree.ast)
	} else {
		''
	}
	mut local_ifaces := []string{}
	mut iface_slots := []IfaceParamSlot{}
	defer {
		unsafe {
			local_ifaces.free()
			iface_slots.free()
		}
	}
	if iface_box_sev != .off {
		tasks_collect_local_interfaces(tree.ast, mut local_ifaces)
		tasks_collect_iface_param_slots(tree.root.stmts, local_ifaces, io_alias, mut iface_slots)
	}
	for stmt in tree.root.stmts {
		if stmt.kind == .fn_decl && !stmt.no_body {
			if ptr_eq_sev != .off {
				check_struct_ptr_eq_stmts(stmt.stmts, local_ifaces, io_alias, ptr_eq_sev, mut mc)
			}
			if iface_box_sev != .off {
				check_iface_box_stmts(stmt.stmts, local_ifaces, io_alias, iface_slots, iface_box_sev,
					mut mc)
			}
			if io_break_sev != .off {
				check_io_break_stmts(stmt.stmts, 0, io_alias, io_break_sev, mut mc)
			}
		}
	}
}

fn tasks_is_builtin_error_call(raw &MemFlatNode) bool {
	if isnil(raw) {
		return false
	}
	n := unwrap_par_expr(raw)
	return n.kind == .call_expr && !n.is_method && n.name in ['error', 'error_with_code']!
}

struct ResultIErrorCounts {
mut:
	total    int
	branched int
}

fn collect_non_builtin_ierror_returns(stmts []&MemFlatNode, in_branch bool, mut counts ResultIErrorCounts) {
	for s in stmts {
		collect_non_builtin_ierror_returns_node(s, in_branch, mut counts)
	}
}

fn collect_non_builtin_ierror_returns_node(raw &MemFlatNode, in_branch bool, mut counts ResultIErrorCounts) {
	if isnil(raw) {
		return
	}
	match raw.kind {
		.return_stmt {
			if raw.exprs.len == 1 && !tasks_is_builtin_error_call(raw.exprs[0]) {
				counts.total++
				if in_branch {
					counts.branched++
				}
			}
		}
		.expr_stmt {
			collect_non_builtin_ierror_returns_node(raw.expr, in_branch, mut counts)
		}
		.if_expr {
			for b in raw.branches {
				collect_non_builtin_ierror_returns(b.stmts, true, mut counts)
			}
		}
		.match_expr {
			for b in raw.branches {
				collect_non_builtin_ierror_returns(b.stmts, true, mut counts)
			}
		}
		.for_stmt, .for_c_stmt, .for_in_stmt, .block, .unsafe_expr, .lock_expr {
			collect_non_builtin_ierror_returns(raw.stmts, true, mut counts)
		}
		else {}
	}
}

fn check_result_ierror_fn(fn_node &MemFlatNode, sev config.Severity, mut mc MemoryChecker) {
	mut counts := ResultIErrorCounts{}
	collect_non_builtin_ierror_returns(fn_node.stmts, false, mut counts)
	if counts.total >= 2 || counts.branched > 0 {
		mc.emit('mem-result-ierror-hazard', sev, fn_node.pos.line_nr, fn_node.pos.col,
			'function returning !IError has conditional/multiple non-error() returns that all lower to Ok(IError) instead of Err; return !, ?IError, or IError instead')
	}
}

fn tasks_find_io_alias(ast &flat.FlatAst) string {
	if isnil(ast) || ast.file_node_ids.len == 0 {
		return ''
	}
	for raw_id in ast.file_node_ids {
		for id in ast.children_of(ast.node(flat.NodeId(raw_id))) {
			n := ast.node(id)
			if n.kind == .import_decl && n.value == 'io' {
				alias := n.typ_text()
				return if alias != '' { alias } else { 'io' }
			}
		}
	}
	return ''
}

fn check_vlib_log_imports(ast &flat.FlatAst, sev config.Severity, mut mc MemoryChecker) {
	if isnil(ast) || ast.file_node_ids.len == 0 {
		return
	}
	for raw_id in ast.file_node_ids {
		for id in ast.children_of(ast.node(flat.NodeId(raw_id))) {
			n := ast.node(id)
			if n.kind == .import_decl && n.value == 'log' {
				line0, col0 := flat_pos_line_col(ast, mc.src, n.pos)
				mc.emit('mem-vlib-log-leak', sev, line0, col0,
					'importing vlib log leaks a 24-byte boxed os.File (output_stream) in log.init() and every Log instance under -gc none (vlang/v#33871)')
			}
		}
	}
}

// check_vlib_os_list_calls flags module calls to the two vlib os listing helpers that leak
// internally. A local cannot shadow an imported module, so `alias.name` is always vlib os.
fn check_vlib_os_list_calls(ast &flat.FlatAst, sev config.Severity, mut mc MemoryChecker) {
	if isnil(ast) {
		return
	}
	for raw_id in ast.file_node_ids {
		ids := ast.children_of(ast.node(flat.NodeId(raw_id)))
		for id in ids {
			n := ast.node(id)
			if n.kind != .import_decl || n.value != 'os' {
				continue
			}
			alias := n.typ_text()
			for child in ids {
				check_vlib_os_list_node(ast, child, if alias != '' { alias } else { 'os' }, sev, mut
					mc)
			}
			break
		}
	}
}

fn check_vlib_os_list_node(ast &flat.FlatAst, id flat.NodeId, alias string, sev config.Severity, mut mc MemoryChecker) {
	n := ast.node(id)
	if n.kind == .call && n.children_count > 0 {
		callee := ast.child_node(n, 0)
		if callee.kind == .selector && callee.children_count > 0 {
			receiver := ast.child_node(callee, 0)
			if receiver.kind == .ident && receiver.value_text() == alias {
				msg := match callee.value_text() {
					'read_lines' {
						'os.read_lines leaks its 128 KiB read buffer and superseded line arrays on every call under V 0.5.3 -gc none'
					}
					'walk_ext' {
						'os.walk_ext leaks directory listings and intermediate paths on every call under V 0.5.3 -gc none'
					}
					else { '' }
				}
				if msg != '' {
					line0, col0 := flat_pos_line_col(ast, mc.src, n.pos)
					mc.emit('mem-vlib-os-list-leak', sev, line0, col0, msg)
				}
			}
		}
	}
	for child in ast.children_of(n) {
		check_vlib_os_list_node(ast, child, alias, sev, mut mc)
	}
}

fn tasks_collect_local_interfaces(ast &flat.FlatAst, mut out []string) {
	if isnil(ast) || ast.file_node_ids.len == 0 {
		return
	}
	for raw_id in ast.file_node_ids {
		for id in ast.children_of(ast.node(flat.NodeId(raw_id))) {
			n := ast.node(id)
			if n.kind == .interface_decl {
				name := short_fn_name(n.value)
				if name != '' && name != 'IError' {
					out << name
				}
			}
		}
	}
}

fn tasks_is_primitive_or_container_base(base string) bool {
	if base == '' || base == 'voidptr' || base == 'byteptr' || base == 'charptr' || base == 'string'
		|| base == 'bool' || base == 'rune' || base == 'char' || base == 'byte' || base == 'int'
		|| base == 'usize' || base == 'isize' || base == 'i8' || base == 'i16' || base == 'i32'
		|| base == 'i64' || base == 'u8' || base == 'u16' || base == 'u32' || base == 'u64'
		|| base == 'f32' || base == 'f64' || base == 'any' || base == 'IError' {
		return true
	}
	first := base[0]
	if first == `[` || first == `&` || base.starts_with('map[') || base.starts_with('fn ')
		|| base.starts_with('fn(') || base.starts_with('chan ') || base.starts_with('thread ')
		|| base.starts_with('C.') {
		return true
	}
	return false
}

fn tasks_is_known_iface_name(raw string, local_ifaces []string, io_alias string) bool {
	mut s := raw
	mut start := 0
	for start < s.len && s[start] in [`&`, `?`, `!`] {
		start++
	}
	if start >= s.len {
		return false
	}
	clean := unsafe { s.substr_unsafe(start, s.len) }
	if clean == 'IError' {
		return false
	}
	for name in local_ifaces {
		if clean == name {
			return true
		}
	}
	if io_alias != '' {
		dot := clean.index_u8(`.`)
		if dot > 0 && dot + 1 < clean.len {
			prefix := unsafe { clean.substr_unsafe(0, dot) }
			suffix := unsafe { clean.substr_unsafe(dot + 1, clean.len) }
			if prefix == io_alias {
				for iface in known_vlib_io_ifaces {
					if suffix == iface {
						return true
					}
				}
			}
		}
	}
	return false
}

fn tasks_strip_pointer_base(raw string) string {
	mut start := 0
	for start < raw.len && raw[start] in [`?`, `!`] {
		start++
	}
	if start >= raw.len || raw[start] != `&` {
		return ''
	}
	start++
	if start >= raw.len || raw[start] == `&` {
		return ''
	}
	mut end := start
	for end < raw.len && raw[end] != `[` {
		end++
	}
	return unsafe { raw.substr_unsafe(start, end) }
}

fn tasks_is_voidptr_expr(raw &MemFlatNode) bool {
	expr := unwrap_par_expr(raw)
	if expr.kind == .nil {
		return true
	}
	if (expr.kind == .unsafe_expr || (expr.kind == .block && expr.is_unsafe))
		&& expr.stmts.len == 1 && expr.stmts[0].kind == .expr_stmt {
		return tasks_is_voidptr_expr(expr.expr)
	}
	if expr.kind == .cast_expr && string(expr.typ) == 'voidptr' {
		return true
	}
	if expr.kind == .call_expr && !expr.is_method && expr.name == 'voidptr' {
		return true
	}
	return false
}

fn tasks_classify_ptr_operand(tree &MemFlatTree, raw &MemFlatNode, local_ifaces []string, io_alias string) PtrOperandKind {
	if isnil(raw) {
		return .other
	}
	expr := unwrap_par_expr(raw)
	if tasks_is_voidptr_expr(expr) {
		return .void_or_nil
	}
	// Explicit `&x` where x is a struct value.
	if expr.kind == .prefix_expr && expr.op == .amp {
		inner_typ := string(tree.memory_expr_type(expr.right, 12))
		if inner_typ != '' && !inner_typ.starts_with('&')
			&& !tasks_is_primitive_or_container_base(inner_typ)
			&& !tasks_is_known_iface_name(inner_typ, local_ifaces, io_alias) {
			sym := tree.sym(tree.fully_unaliased_type(MemFlatType(inner_typ)))
			if sym.kind == .struct_ || (sym.kind == .placeholder && inner_typ.len > 0
				&& is_nominal_struct_spelling(inner_typ)) {
				return .struct_ptr
			}
		}
		return .other
	}
	raw_typ := string(tree.memory_expr_type(expr, 12))
	if raw_typ == 'voidptr' {
		return .void_or_nil
	}
	base := tasks_strip_pointer_base(raw_typ)
	if base == '' || tasks_is_primitive_or_container_base(base)
		|| tasks_is_known_iface_name(base, local_ifaces, io_alias) {
		return .other
	}
	sym := tree.sym(tree.fully_unaliased_type(MemFlatType(base)))
	if sym.kind == .struct_ {
		return .struct_ptr
	}
	if sym.kind == .placeholder && is_nominal_struct_spelling(base) {
		return .struct_ptr
	}
	return .other
}

fn is_nominal_struct_spelling(base string) bool {
	mut start := 0
	for i := 0; i < base.len; i++ {
		if base[i] == `.` {
			start = i + 1
		}
	}
	if start >= base.len {
		return false
	}
	ch := base[start]
	return ch >= `A` && ch <= `Z`
}

// --- Rule 1: mem-struct-ptr-eq-hazard (vlang/v#33854) ---

fn check_struct_ptr_eq_stmts(stmts []&MemFlatNode, local_ifaces []string, io_alias string, sev config.Severity, mut mc MemoryChecker) {
	for stmt in stmts {
		check_struct_ptr_eq_node(stmt, local_ifaces, io_alias, sev, mut mc)
	}
}

fn check_struct_ptr_eq_node(raw &MemFlatNode, local_ifaces []string, io_alias string, sev config.Severity, mut mc MemoryChecker) {
	if isnil(raw) {
		return
	}
	match raw.kind {
		.infix_expr {
			if raw.op in [.eq, .ne] {
				lk := tasks_classify_ptr_operand(mc.tree, raw.left, local_ifaces, io_alias)
				rk := tasks_classify_ptr_operand(mc.tree, raw.right, local_ifaces, io_alias)
				if lk == .struct_ptr && rk == .struct_ptr {
					mc.emit('mem-struct-ptr-eq-hazard', sev, raw.pos.line_nr, raw.pos.col,
						'comparing &Struct pointers with == or != lowers to a deep by-value struct dereference on V 0.5.3; cast both operands with voidptr(...) for pointer identity')
				}
			}
			check_struct_ptr_eq_node(raw.left, local_ifaces, io_alias, sev, mut mc)
			check_struct_ptr_eq_node(raw.right, local_ifaces, io_alias, sev, mut mc)
		}
		.expr_stmt, .return_stmt, .assert_stmt, .par_expr, .postfix_expr, .cast_expr, .as_cast,
		.dump_expr, .likely, .selector_expr {
			check_struct_ptr_eq_node(raw.expr, local_ifaces, io_alias, sev, mut mc)
			check_struct_ptr_eq_stmts(raw.exprs, local_ifaces, io_alias, sev, mut mc)
		}
		.prefix_expr {
			check_struct_ptr_eq_node(raw.right, local_ifaces, io_alias, sev, mut mc)
			check_struct_ptr_eq_stmts(raw.or_block.stmts, local_ifaces, io_alias, sev, mut mc)
		}
		.assign_stmt {
			check_struct_ptr_eq_stmts(raw.lefts, local_ifaces, io_alias, sev, mut mc)
			check_struct_ptr_eq_stmts(raw.rights, local_ifaces, io_alias, sev, mut mc)
		}
		.call_expr {
			check_struct_ptr_eq_node(raw.left, local_ifaces, io_alias, sev, mut mc)
			for arg in raw.args {
				aexpr := if !isnil(arg.expr) { arg.expr } else { arg }
				check_struct_ptr_eq_node(aexpr, local_ifaces, io_alias, sev, mut mc)
			}
			check_struct_ptr_eq_stmts(raw.or_block.stmts, local_ifaces, io_alias, sev, mut mc)
		}
		.index_expr {
			check_struct_ptr_eq_node(raw.left, local_ifaces, io_alias, sev, mut mc)
			check_struct_ptr_eq_node(raw.index, local_ifaces, io_alias, sev, mut mc)
			check_struct_ptr_eq_stmts(raw.or_expr.stmts, local_ifaces, io_alias, sev, mut mc)
		}
		.if_expr {
			for b in raw.branches {
				check_struct_ptr_eq_node(b.cond, local_ifaces, io_alias, sev, mut mc)
				check_struct_ptr_eq_stmts(b.stmts, local_ifaces, io_alias, sev, mut mc)
			}
		}
		.if_guard_expr {
			check_struct_ptr_eq_node(raw.expr, local_ifaces, io_alias, sev, mut mc)
			check_struct_ptr_eq_stmts(raw.rights, local_ifaces, io_alias, sev, mut mc)
		}
		.match_expr {
			check_struct_ptr_eq_node(raw.cond, local_ifaces, io_alias, sev, mut mc)
			for b in raw.branches {
				check_struct_ptr_eq_stmts(b.exprs, local_ifaces, io_alias, sev, mut mc)
				check_struct_ptr_eq_stmts(b.stmts, local_ifaces, io_alias, sev, mut mc)
			}
		}
		.for_stmt, .for_in_stmt {
			check_struct_ptr_eq_node(raw.cond, local_ifaces, io_alias, sev, mut mc)
			check_struct_ptr_eq_stmts(raw.stmts, local_ifaces, io_alias, sev, mut mc)
		}
		.for_c_stmt {
			check_struct_ptr_eq_node(raw.init, local_ifaces, io_alias, sev, mut mc)
			check_struct_ptr_eq_node(raw.cond, local_ifaces, io_alias, sev, mut mc)
			check_struct_ptr_eq_node(raw.inc, local_ifaces, io_alias, sev, mut mc)
			check_struct_ptr_eq_stmts(raw.stmts, local_ifaces, io_alias, sev, mut mc)
		}
		.block, .defer_stmt, .unsafe_expr, .or_expr, .lock_expr, .comptime_for {
			check_struct_ptr_eq_node(raw.expr, local_ifaces, io_alias, sev, mut mc)
			check_struct_ptr_eq_stmts(raw.stmts, local_ifaces, io_alias, sev, mut mc)
		}
		.array_init {
			check_struct_ptr_eq_stmts(raw.exprs, local_ifaces, io_alias, sev, mut mc)
		}
		.struct_init {
			check_struct_ptr_eq_node(raw.update_expr, local_ifaces, io_alias, sev, mut mc)
			for f in raw.init_fields {
				check_struct_ptr_eq_node(f.expr, local_ifaces, io_alias, sev, mut mc)
			}
		}
		.map_init {
			check_struct_ptr_eq_stmts(raw.keys, local_ifaces, io_alias, sev, mut mc)
			check_struct_ptr_eq_stmts(raw.vals, local_ifaces, io_alias, sev, mut mc)
		}
		.anon_fn {
			if !isnil(raw.decl) {
				check_struct_ptr_eq_stmts(raw.decl.stmts, local_ifaces, io_alias, sev, mut mc)
			}
		}
		.lambda_expr {
			check_struct_ptr_eq_node(raw.expr, local_ifaces, io_alias, sev, mut mc)
		}
		else {}
	}
}

// --- Rule 2: mem-interface-box-leak (vlang/v#33855) ---

fn tasks_collect_iface_param_slots(stmts []&MemFlatNode, local_ifaces []string, io_alias string, mut slots []IfaceParamSlot) {
	for stmt in stmts {
		if stmt.kind != .fn_decl || stmt.language != .v {
			continue
		}
		recv_type := if stmt.is_method && !isnil(stmt.receiver) {
			strip_generic_type_base(string(stmt.receiver.typ))
		} else {
			''
		}
		for idx, p in stmt.params {
			if tasks_is_known_iface_name(string(p.typ), local_ifaces, io_alias) {
				slots << IfaceParamSlot{
					fn_name:   stmt.short_name
					recv_type: recv_type
					is_method: stmt.is_method
					param_idx: idx
				}
			}
		}
	}
}

fn tasks_is_vlib_io_call(call &MemFlatNode, io_alias string, names []string) bool {
	if io_alias == '' || call.kind != .call_expr || call.is_method || call.language != .v {
		return false
	}
	for n in names {
		if call.name == n {
			return true
		}
	}
	return false
}

fn tasks_arg_is_already_interface_or_nil(tree &MemFlatTree, raw &MemFlatNode, local_ifaces []string, io_alias string) bool {
	expr := unwrap_par_expr(raw)
	if expr.kind == .nil || expr.kind == .none {
		return true
	}
	typ := string(tree.memory_expr_type(expr, 12))
	return tasks_is_known_iface_name(typ, local_ifaces, io_alias)
}

fn check_iface_box_stmts(stmts []&MemFlatNode, local_ifaces []string, io_alias string, slots []IfaceParamSlot, sev config.Severity, mut mc MemoryChecker) {
	for stmt in stmts {
		check_iface_box_node(stmt, local_ifaces, io_alias, slots, sev, mut mc)
	}
}

fn check_iface_box_node(raw &MemFlatNode, local_ifaces []string, io_alias string, slots []IfaceParamSlot, sev config.Severity, mut mc MemoryChecker) {
	if isnil(raw) {
		return
	}
	match raw.kind {
		.cast_expr {
			if tasks_is_known_iface_name(string(raw.typ), local_ifaces, io_alias)
				&& !tasks_arg_is_already_interface_or_nil(mc.tree, raw.expr, local_ifaces, io_alias) {
				mc.emit('mem-interface-box-leak', sev, raw.pos.line_nr, raw.pos.col,
					'boxing a concrete value into an interface heap-allocates a 16-byte wrapper via memdup and leaks under V 0.5.3 -gc none')
			}
			check_iface_box_node(raw.expr, local_ifaces, io_alias, slots, sev, mut mc)
		}
		.call_expr {
			if tasks_is_vlib_io_call(raw, io_alias, known_vlib_io_box_fns[..]) {
				mc.emit('mem-interface-box-leak', sev, raw.pos.line_nr, raw.pos.col,
					'calling vlib io helper boxes concrete readers/writers into interfaces and leaks 16 bytes per call under V 0.5.3 -gc none')
			} else if !raw.is_method && !raw.has_local_callee
				&& tasks_is_known_iface_name(raw.name, local_ifaces, io_alias)
				&& raw.args.len == 1 {
				aexpr := if !isnil(raw.args[0].expr) { raw.args[0].expr } else { raw.args[0] }
				if !tasks_arg_is_already_interface_or_nil(mc.tree, aexpr, local_ifaces, io_alias) {
					mc.emit('mem-interface-box-leak', sev, raw.pos.line_nr, raw.pos.col,
						'boxing a concrete value into an interface heap-allocates a 16-byte wrapper via memdup and leaks under V 0.5.3 -gc none')
				}
			} else if slots.len > 0 && raw.language == .v {
				recv_base := if raw.is_method {
					strip_generic_type_base(string(mc.tree.memory_expr_type(raw.left, 12)))
				} else {
					''
				}
				for slot in slots {
					if slot.is_method != raw.is_method || slot.fn_name != raw.name {
						continue
					}
					if slot.is_method && slot.recv_type != '' && recv_base != ''
						&& slot.recv_type != recv_base {
						continue
					}
					if slot.param_idx < raw.args.len {
						arg := raw.args[slot.param_idx]
						aexpr := if !isnil(arg.expr) { arg.expr } else { arg }
						if !tasks_arg_is_already_interface_or_nil(mc.tree, aexpr, local_ifaces,
							io_alias) {
							mc.emit('mem-interface-box-leak', sev, aexpr.pos.line_nr, aexpr.pos.col,
								'passing a concrete struct or &Struct to an interface parameter boxes the wrapper via memdup and leaks 16 bytes under V 0.5.3 -gc none')
						}
					}
				}
			}
			check_iface_box_node(raw.left, local_ifaces, io_alias, slots, sev, mut mc)
			for arg in raw.args {
				aexpr := if !isnil(arg.expr) { arg.expr } else { arg }
				check_iface_box_node(aexpr, local_ifaces, io_alias, slots, sev, mut mc)
			}
			check_iface_box_stmts(raw.or_block.stmts, local_ifaces, io_alias, slots, sev, mut mc)
		}
		.expr_stmt, .return_stmt, .assert_stmt, .par_expr, .postfix_expr, .as_cast, .dump_expr,
		.likely, .selector_expr {
			check_iface_box_node(raw.expr, local_ifaces, io_alias, slots, sev, mut mc)
			check_iface_box_stmts(raw.exprs, local_ifaces, io_alias, slots, sev, mut mc)
		}
		.prefix_expr {
			check_iface_box_node(raw.right, local_ifaces, io_alias, slots, sev, mut mc)
			check_iface_box_stmts(raw.or_block.stmts, local_ifaces, io_alias, slots, sev, mut mc)
		}
		.assign_stmt {
			check_iface_box_stmts(raw.lefts, local_ifaces, io_alias, slots, sev, mut mc)
			check_iface_box_stmts(raw.rights, local_ifaces, io_alias, slots, sev, mut mc)
		}
		.infix_expr {
			check_iface_box_node(raw.left, local_ifaces, io_alias, slots, sev, mut mc)
			check_iface_box_node(raw.right, local_ifaces, io_alias, slots, sev, mut mc)
		}
		.index_expr {
			check_iface_box_node(raw.left, local_ifaces, io_alias, slots, sev, mut mc)
			check_iface_box_node(raw.index, local_ifaces, io_alias, slots, sev, mut mc)
			check_iface_box_stmts(raw.or_expr.stmts, local_ifaces, io_alias, slots, sev, mut mc)
		}
		.if_expr {
			for b in raw.branches {
				check_iface_box_node(b.cond, local_ifaces, io_alias, slots, sev, mut mc)
				check_iface_box_stmts(b.stmts, local_ifaces, io_alias, slots, sev, mut mc)
			}
		}
		.if_guard_expr {
			check_iface_box_node(raw.expr, local_ifaces, io_alias, slots, sev, mut mc)
			check_iface_box_stmts(raw.rights, local_ifaces, io_alias, slots, sev, mut mc)
		}
		.match_expr {
			check_iface_box_node(raw.cond, local_ifaces, io_alias, slots, sev, mut mc)
			for b in raw.branches {
				check_iface_box_stmts(b.exprs, local_ifaces, io_alias, slots, sev, mut mc)
				check_iface_box_stmts(b.stmts, local_ifaces, io_alias, slots, sev, mut mc)
			}
		}
		.for_stmt, .for_in_stmt {
			check_iface_box_node(raw.cond, local_ifaces, io_alias, slots, sev, mut mc)
			check_iface_box_stmts(raw.stmts, local_ifaces, io_alias, slots, sev, mut mc)
		}
		.for_c_stmt {
			check_iface_box_node(raw.init, local_ifaces, io_alias, slots, sev, mut mc)
			check_iface_box_node(raw.cond, local_ifaces, io_alias, slots, sev, mut mc)
			check_iface_box_node(raw.inc, local_ifaces, io_alias, slots, sev, mut mc)
			check_iface_box_stmts(raw.stmts, local_ifaces, io_alias, slots, sev, mut mc)
		}
		.block, .defer_stmt, .unsafe_expr, .or_expr, .lock_expr, .comptime_for {
			check_iface_box_node(raw.expr, local_ifaces, io_alias, slots, sev, mut mc)
			check_iface_box_stmts(raw.stmts, local_ifaces, io_alias, slots, sev, mut mc)
		}
		.array_init {
			check_iface_box_stmts(raw.exprs, local_ifaces, io_alias, slots, sev, mut mc)
		}
		.struct_init {
			check_iface_box_node(raw.update_expr, local_ifaces, io_alias, slots, sev, mut mc)
			for f in raw.init_fields {
				check_iface_box_node(f.expr, local_ifaces, io_alias, slots, sev, mut mc)
			}
		}
		.map_init {
			check_iface_box_stmts(raw.keys, local_ifaces, io_alias, slots, sev, mut mc)
			check_iface_box_stmts(raw.vals, local_ifaces, io_alias, slots, sev, mut mc)
		}
		.anon_fn {
			if !isnil(raw.decl) {
				check_iface_box_stmts(raw.decl.stmts, local_ifaces, io_alias, slots, sev, mut mc)
			}
		}
		.lambda_expr {
			check_iface_box_node(raw.expr, local_ifaces, io_alias, slots, sev, mut mc)
		}
		else {}
	}
}

// --- Rule 3: mem-io-break-hazard (vlang/v#33857) ---

fn or_block_has_unconditional_break(ob MemFlatOr) bool {
	if ob.kind != .block || ob.stmts.len == 0 {
		return false
	}
	if ob.err_used || stmts_use_ident(ob.stmts, 'err') {
		return false
	}
	for stmt in ob.stmts {
		if stmt.kind == .branch_stmt && stmt.op == .key_break {
			return true
		}
	}
	return false
}

fn check_io_break_stmts(stmts []&MemFlatNode, loop_depth int, io_alias string, sev config.Severity, mut mc MemoryChecker) {
	for stmt in stmts {
		check_io_break_node(stmt, loop_depth, io_alias, sev, mut mc)
	}
}

fn check_io_break_node(raw &MemFlatNode, loop_depth int, io_alias string, sev config.Severity, mut mc MemoryChecker) {
	if isnil(raw) {
		return
	}
	match raw.kind {
		.call_expr {
			if tasks_is_vlib_io_call(raw, io_alias, known_vlib_io_swallow_fns[..]) {
				mc.emit('mem-io-break-hazard', sev, raw.pos.line_nr, raw.pos.col,
					'vlib io.cp()/io.read_all() silently swallows non-EOF read errors via or { break }; use an explicit read loop checking for EOF')
			} else if loop_depth > 0 && raw.is_method
				&& raw.name in ['read', 'read_ctx', 'read_from']!
				&& or_block_has_unconditional_break(raw.or_block) {
				mc.emit('mem-io-break-hazard', sev, raw.or_block.pos.line_nr, raw.or_block.pos.col,
					'unconditional break in a .read() or-block silently swallows non-EOF I/O errors; check for EOF explicitly and propagate other errors')
			}
			check_io_break_node(raw.left, loop_depth, io_alias, sev, mut mc)
			for arg in raw.args {
				aexpr := if !isnil(arg.expr) { arg.expr } else { arg }
				check_io_break_node(aexpr, loop_depth, io_alias, sev, mut mc)
			}
			check_io_break_stmts(raw.or_block.stmts, loop_depth, io_alias, sev, mut mc)
		}
		.for_stmt, .for_in_stmt {
			check_io_break_node(raw.cond, loop_depth, io_alias, sev, mut mc)
			check_io_break_stmts(raw.stmts, loop_depth + 1, io_alias, sev, mut mc)
		}
		.for_c_stmt {
			check_io_break_node(raw.init, loop_depth, io_alias, sev, mut mc)
			check_io_break_node(raw.cond, loop_depth, io_alias, sev, mut mc)
			check_io_break_node(raw.inc, loop_depth, io_alias, sev, mut mc)
			check_io_break_stmts(raw.stmts, loop_depth + 1, io_alias, sev, mut mc)
		}
		.expr_stmt, .return_stmt, .assert_stmt, .par_expr, .postfix_expr, .cast_expr, .as_cast,
		.dump_expr, .likely, .selector_expr {
			check_io_break_node(raw.expr, loop_depth, io_alias, sev, mut mc)
			check_io_break_stmts(raw.exprs, loop_depth, io_alias, sev, mut mc)
		}
		.prefix_expr {
			check_io_break_node(raw.right, loop_depth, io_alias, sev, mut mc)
			check_io_break_stmts(raw.or_block.stmts, loop_depth, io_alias, sev, mut mc)
		}
		.assign_stmt {
			check_io_break_stmts(raw.lefts, loop_depth, io_alias, sev, mut mc)
			check_io_break_stmts(raw.rights, loop_depth, io_alias, sev, mut mc)
		}
		.infix_expr {
			check_io_break_node(raw.left, loop_depth, io_alias, sev, mut mc)
			check_io_break_node(raw.right, loop_depth, io_alias, sev, mut mc)
		}
		.index_expr {
			check_io_break_node(raw.left, loop_depth, io_alias, sev, mut mc)
			check_io_break_node(raw.index, loop_depth, io_alias, sev, mut mc)
			check_io_break_stmts(raw.or_expr.stmts, loop_depth, io_alias, sev, mut mc)
		}
		.if_expr {
			for b in raw.branches {
				check_io_break_node(b.cond, loop_depth, io_alias, sev, mut mc)
				check_io_break_stmts(b.stmts, loop_depth, io_alias, sev, mut mc)
			}
		}
		.if_guard_expr {
			check_io_break_node(raw.expr, loop_depth, io_alias, sev, mut mc)
			check_io_break_stmts(raw.rights, loop_depth, io_alias, sev, mut mc)
		}
		.match_expr {
			check_io_break_node(raw.cond, loop_depth, io_alias, sev, mut mc)
			for b in raw.branches {
				check_io_break_stmts(b.exprs, loop_depth, io_alias, sev, mut mc)
				check_io_break_stmts(b.stmts, loop_depth, io_alias, sev, mut mc)
			}
		}
		.block, .defer_stmt, .unsafe_expr, .or_expr, .lock_expr, .comptime_for {
			check_io_break_node(raw.expr, loop_depth, io_alias, sev, mut mc)
			check_io_break_stmts(raw.stmts, loop_depth, io_alias, sev, mut mc)
		}
		.array_init {
			check_io_break_stmts(raw.exprs, loop_depth, io_alias, sev, mut mc)
		}
		.struct_init {
			check_io_break_node(raw.update_expr, loop_depth, io_alias, sev, mut mc)
			for f in raw.init_fields {
				check_io_break_node(f.expr, loop_depth, io_alias, sev, mut mc)
			}
		}
		.map_init {
			check_io_break_stmts(raw.keys, loop_depth, io_alias, sev, mut mc)
			check_io_break_stmts(raw.vals, loop_depth, io_alias, sev, mut mc)
		}
		.anon_fn {
			if !isnil(raw.decl) {
				check_io_break_stmts(raw.decl.stmts, 0, io_alias, sev, mut mc)
			}
		}
		.lambda_expr {
			check_io_break_node(raw.expr, 0, io_alias, sev, mut mc)
		}
		else {}
	}
}

fn tasks_stmts_have_spawn(stmts []&MemFlatNode) bool {
	for s in stmts {
		if tasks_node_has_spawn(s) {
			return true
		}
	}
	return false
}

fn tasks_node_has_spawn(raw &MemFlatNode) bool {
	if isnil(raw) {
		return false
	}
	match raw.kind {
		.spawn_expr, .go_expr {
			return true
		}
		.expr_stmt, .return_stmt, .prefix_expr, .cast_expr, .as_cast, .par_expr, .selector_expr,
		.dump_expr {
			if tasks_node_has_spawn(raw.expr) || tasks_node_has_spawn(raw.left)
				|| tasks_node_has_spawn(raw.right) {
				return true
			}
			return tasks_stmts_have_spawn(raw.exprs)
		}
		.call_expr {
			return tasks_node_has_spawn(raw.left) || tasks_stmts_have_spawn(raw.args)
				|| tasks_stmts_have_spawn(raw.or_block.stmts)
		}
		.assign_stmt {
			return tasks_stmts_have_spawn(raw.lefts) || tasks_stmts_have_spawn(raw.rights)
		}
		.infix_expr {
			return tasks_node_has_spawn(raw.left) || tasks_node_has_spawn(raw.right)
		}
		.index_expr {
			return tasks_node_has_spawn(raw.left) || tasks_node_has_spawn(raw.index)
				|| tasks_stmts_have_spawn(raw.or_expr.stmts)
		}
		.if_expr {
			for b in raw.branches {
				if tasks_node_has_spawn(b.cond) || tasks_stmts_have_spawn(b.stmts) {
					return true
				}
			}
		}
		.if_guard_expr {
			return tasks_node_has_spawn(raw.expr) || tasks_stmts_have_spawn(raw.rights)
		}
		.match_expr {
			if tasks_node_has_spawn(raw.cond) {
				return true
			}
			for b in raw.branches {
				if tasks_stmts_have_spawn(b.exprs) || tasks_stmts_have_spawn(b.stmts) {
					return true
				}
			}
		}
		.for_stmt, .for_in_stmt, .for_c_stmt {
			return tasks_node_has_spawn(raw.init) || tasks_node_has_spawn(raw.cond)
				|| tasks_node_has_spawn(raw.inc) || tasks_stmts_have_spawn(raw.stmts)
		}
		.block, .defer_stmt, .unsafe_expr, .or_expr, .lock_expr, .comptime_for {
			return tasks_node_has_spawn(raw.expr) || tasks_stmts_have_spawn(raw.stmts)
		}
		.array_init {
			return tasks_stmts_have_spawn(raw.exprs) || tasks_node_has_spawn(raw.init_expr)
		}
		.struct_init {
			if tasks_node_has_spawn(raw.update_expr) {
				return true
			}
			for f in raw.init_fields {
				if tasks_node_has_spawn(f.expr) {
					return true
				}
			}
		}
		.map_init {
			return tasks_stmts_have_spawn(raw.keys) || tasks_stmts_have_spawn(raw.vals)
		}
		else {}
	}
	return false
}

fn tasks_unwrap_init(raw &MemFlatNode) &MemFlatNode {
	if isnil(raw) {
		return raw
	}
	cur := unwrap_par_expr(raw)
	if !isnil(cur) && (cur.kind == .unsafe_expr || (cur.kind == .block && cur.is_unsafe)) {
		if !isnil(cur.expr) && cur.expr.kind != .empty_expr {
			return tasks_unwrap_init(cur.expr)
		}
		if cur.stmts.len == 1 {
			st0 := cur.stmts[0]
			if !isnil(st0) && st0.kind == .expr_stmt && !isnil(st0.expr) {
				return tasks_unwrap_init(st0.expr)
			}
			return tasks_unwrap_init(st0)
		}
	}
	return cur
}

fn tasks_is_stack_local_binding(b &MemFlatNode) bool {
	if isnil(b) || b.is_arg {
		return false
	}
	tstr := string(b.typ)
	if tstr.starts_with('&') || tstr.starts_with('[]') || tstr.starts_with('chan ')
		|| tstr.starts_with('map[') || tstr == 'voidptr' || tstr == 'byteptr'
		|| tstr == 'charptr' {
		return false
	}
	init := tasks_unwrap_init(b.expr)
	if isnil(init) || init.kind == .empty_expr {
		return false
	}
	if (init.kind == .array_init && !init.is_fixed) || init.kind in [.chan_init, .map_init] {
		return false
	}
	if init.kind == .prefix_expr && init.op == .amp {
		return false
	}
	if init.kind == .cast_expr {
		ct := string(init.typ)
		if ct.starts_with('&') || ct == 'voidptr' {
			return false
		}
	}
	if init.kind == .call_expr {
		cname := short_fn_name(init.name)
		if cname in ['voidptr', 'malloc', 'vcalloc', 'calloc', 'new_waitgroup', 'new_mutex',
			'new_rwmutex', 'new_cond', 'new_semaphore', 'new_once']! {
			return false
		}
	}
	return true
}

// Mirrors V 0.5.3 transform.v `mark_spawn_argument_address_escapes`:
// tracks stack-local bindings whose address (&x) flows into a local alias or
// stack-held aggregate/slice, and reports only when that local (or `mut x`)
// reaches an argument of `spawn` / `go` under -gc none.
// Explicit heap struct allocations (`mut w := &Arg{ f: &x }`) do NOT propagate
// `&x` into `amp_sources[w]` in V 0.5.3, so they are intentionally excluded.
struct SpawnEscapeState {
mut:
	// var_key -> stack-local var_keys whose address is held by var_key
	sources map[uint][]uint
	// var_key -> display name of stack local
	names map[uint]string
}

fn (mut st SpawnEscapeState) add_source(holder uint, src uint) {
	if holder == 0 || src == 0 {
		return
	}
	mut cur := st.sources[holder]
	if src !in cur {
		cur << src
		st.sources[holder] = cur
	}
}

fn (mut st SpawnEscapeState) free() {
	for _, mut arr in st.sources {
		unsafe { arr.free() }
	}
	unsafe {
		st.sources.free()
		st.names.free()
	}
}

fn tasks_collect_direct_amp_locals(raw &MemFlatNode, mut st SpawnEscapeState, mut out []uint) {
	if isnil(raw) {
		return
	}
	match raw.kind {
		.prefix_expr {
			if raw.op == .amp {
				target := unwrap_par_expr(raw.right)
				if !isnil(target) {
					// Explicit heap allocation `&Struct{...}` stops aggregate provenance
					// in V 0.5.3 transform.v (`escape_aggregate_address_sources`).
					if target.kind == .struct_init {
						return
					}
					if target.kind == .ident {
						if b := target.bound_var() {
							if tasks_is_stack_local_binding(b) {
								key := uint(b)
								st.names[key] = target.name
								if key !in out {
									out << key
								}
							}
						}
						return
					}
					if target.kind == .index_expr {
						// `&arr[i]`: address of heap-backed slice element is safe itself,
						// EXCEPT any stack-local address stored INTO `arr` flows through it.
						base := unwrap_par_expr(target.left)
						if !isnil(base) && base.kind == .ident {
							if b := base.bound_var() {
								for s in st.sources[uint(b)] {
									if s !in out {
										out << s
									}
								}
							}
						}
						return
					}
				}
			}
			tasks_collect_direct_amp_locals(raw.right, mut st, mut out)
		}
		.ident {
			if b := raw.bound_var() {
				for s in st.sources[uint(b)] {
					if s !in out {
						out << s
					}
				}
			}
		}
		.call_expr {
			if !raw.is_method && raw.name in ['voidptr', 'byteptr', 'charptr']! {
				for a in raw.args {
					aexpr := if !isnil(a) && !isnil(a.expr) { a.expr } else { a }
					tasks_collect_direct_amp_locals(aexpr, mut st, mut out)
				}
			}
		}
		.expr_stmt, .block, .cast_expr, .as_cast, .par_expr, .unsafe_expr {
			tasks_collect_direct_amp_locals(raw.expr, mut st, mut out)
			for s in raw.stmts {
				tasks_collect_direct_amp_locals(s, mut st, mut out)
			}
		}
		.struct_init {
			tasks_collect_direct_amp_locals(raw.update_expr, mut st, mut out)
			for f in raw.init_fields {
				tasks_collect_direct_amp_locals(f.expr, mut st, mut out)
			}
		}
		.array_init {
			tasks_collect_direct_amp_locals(raw.init_expr, mut st, mut out)
			for e in raw.exprs {
				tasks_collect_direct_amp_locals(e, mut st, mut out)
			}
		}
		.map_init {
			for v in raw.vals {
				tasks_collect_direct_amp_locals(v, mut st, mut out)
			}
		}
		.index_expr {
			base := unwrap_par_expr(raw.left)
			if !isnil(base) && base.kind == .ident {
				if b := base.bound_var() {
					for s in st.sources[uint(b)] {
						if s !in out {
							out << s
						}
					}
				}
			}
		}
		.selector_expr {
			tasks_collect_direct_amp_locals(raw.left, mut st, mut out)
		}
		else {}
	}
}

fn tasks_lhs_root_binding(raw &MemFlatNode) uint {
	if isnil(raw) {
		return 0
	}
	n := unwrap_par_expr(raw)
	if n.kind == .ident {
		if b := n.bound_var() {
			return uint(b)
		}
		return uint(n)
	}
	if n.kind in [.index_expr, .selector_expr] {
		return tasks_lhs_root_binding(n.left)
	}
	return 0
}

fn check_spawn_stack_addr_fn(stmts []&MemFlatNode, sev config.Severity, mut mc MemoryChecker) {
	mut st := SpawnEscapeState{}
	defer { st.free() }
	// Pass 1: collect local alias/aggregate address provenance across the function body
	// (mirrors V's fixed-point scan_escape_pass before evaluating spawn arguments).
	collect_spawn_escape_stmts(stmts, mut st)
	// Pass 2: check every spawn/go call argument against collected provenance.
	emit_spawn_escape_stmts(stmts, mut st, sev, mut mc)
}

fn collect_spawn_escape_stmts(stmts []&MemFlatNode, mut st SpawnEscapeState) {
	for s in stmts {
		collect_spawn_escape_node(s, mut st)
	}
}

fn collect_spawn_escape_node(raw &MemFlatNode, mut st SpawnEscapeState) {
	if isnil(raw) {
		return
	}
	match raw.kind {
		.assign_stmt {
			for i := 0; i < raw.lefts.len && i < raw.rights.len; i++ {
				lhs := raw.lefts[i]
				rhs := unwrap_par_expr(raw.rights[i])
				holder := tasks_lhs_root_binding(lhs)
				if holder != 0 && !isnil(rhs) {
					mut srcs := []uint{}
					tasks_collect_direct_amp_locals(rhs, mut st, mut srcs)
					for s in srcs {
						st.add_source(holder, s)
					}
					unsafe { srcs.free() }
				}
			}
			collect_spawn_escape_stmts(raw.rights, mut st)
		}
		.infix_expr {
			if raw.op == .left_shift {
				holder := tasks_lhs_root_binding(raw.left)
				if holder != 0 {
					mut srcs := []uint{}
					tasks_collect_direct_amp_locals(raw.right, mut st, mut srcs)
					for s in srcs {
						st.add_source(holder, s)
					}
					unsafe { srcs.free() }
				}
			}
			collect_spawn_escape_node(raw.left, mut st)
			collect_spawn_escape_node(raw.right, mut st)
		}
		.expr_stmt, .return_stmt, .prefix_expr, .cast_expr, .as_cast, .par_expr, .selector_expr,
		.dump_expr, .spawn_expr, .go_expr {
			collect_spawn_escape_node(raw.expr, mut st)
			collect_spawn_escape_node(raw.call_expr, mut st)
			collect_spawn_escape_node(raw.left, mut st)
			collect_spawn_escape_node(raw.right, mut st)
			collect_spawn_escape_stmts(raw.exprs, mut st)
		}
		.call_expr {
			collect_spawn_escape_node(raw.left, mut st)
			collect_spawn_escape_stmts(raw.args, mut st)
			collect_spawn_escape_stmts(raw.or_block.stmts, mut st)
		}
		.if_expr {
			for b in raw.branches {
				collect_spawn_escape_node(b.cond, mut st)
				collect_spawn_escape_stmts(b.stmts, mut st)
			}
		}
		.if_guard_expr {
			collect_spawn_escape_node(raw.expr, mut st)
			collect_spawn_escape_stmts(raw.rights, mut st)
		}
		.match_expr {
			collect_spawn_escape_node(raw.cond, mut st)
			for b in raw.branches {
				collect_spawn_escape_stmts(b.exprs, mut st)
				collect_spawn_escape_stmts(b.stmts, mut st)
			}
		}
		.for_stmt, .for_in_stmt, .for_c_stmt {
			collect_spawn_escape_node(raw.init, mut st)
			collect_spawn_escape_node(raw.cond, mut st)
			collect_spawn_escape_node(raw.inc, mut st)
			collect_spawn_escape_stmts(raw.stmts, mut st)
		}
		.block, .defer_stmt, .unsafe_expr, .or_expr, .lock_expr, .comptime_for {
			collect_spawn_escape_node(raw.expr, mut st)
			collect_spawn_escape_stmts(raw.stmts, mut st)
		}
		else {}
	}
}

fn emit_spawn_escape_stmts(stmts []&MemFlatNode, mut st SpawnEscapeState, sev config.Severity, mut mc MemoryChecker) {
	for s in stmts {
		emit_spawn_escape_node(s, mut st, sev, mut mc)
	}
}

fn emit_spawn_escape_node(raw &MemFlatNode, mut st SpawnEscapeState, sev config.Severity, mut mc MemoryChecker) {
	if isnil(raw) {
		return
	}
	match raw.kind {
		.spawn_expr, .go_expr {
			call := if !isnil(raw.call_expr) { raw.call_expr } else { raw.expr }
			if !isnil(call) && call.kind == .call_expr {
				for a in call.args {
					if isnil(a) {
						continue
					}
					aexpr := if !isnil(a.expr) { a.expr } else { a }
					u := unwrap_par_expr(aexpr)
					// Case 1: `spawn f(mut local)` passes the address of `local` directly.
					if a.is_mut && !isnil(u) && u.kind == .ident {
						if b := u.bound_var() {
							if tasks_is_stack_local_binding(b) {
								mc.emit('mem-spawn-stack-addr-leak', sev, u.pos.line_nr, u.pos.col,
									'passing `mut local` to `spawn` promotes the stack local to heap via memdup without free under V 0.5.3 -gc none; allocate explicitly with `&T{...}` + `free()`')
								continue
							}
						}
					}
					// Case 2: `&local`, `voidptr(&local)`, or a local aggregate/slice holding `&local`.
					mut srcs := []uint{}
					tasks_collect_direct_amp_locals(aexpr, mut st, mut srcs)
					for s in srcs {
						_ = s
						mc.emit('mem-spawn-stack-addr-leak', sev, aexpr.pos.line_nr,
							aexpr.pos.col, 'passing address of a stack local into `spawn` promotes it to heap via memdup without free under V 0.5.3 -gc none; allocate explicitly with `&T{...}` + `free()` or heap-allocate the argument struct (`&Arg{...}`)')
					}
					unsafe { srcs.free() }
				}
			}
		}
		.expr_stmt, .return_stmt, .prefix_expr, .cast_expr, .as_cast, .par_expr, .selector_expr,
		.dump_expr {
			emit_spawn_escape_node(raw.expr, mut st, sev, mut mc)
			emit_spawn_escape_node(raw.left, mut st, sev, mut mc)
			emit_spawn_escape_node(raw.right, mut st, sev, mut mc)
			emit_spawn_escape_stmts(raw.exprs, mut st, sev, mut mc)
		}
		.call_expr {
			emit_spawn_escape_node(raw.left, mut st, sev, mut mc)
			emit_spawn_escape_stmts(raw.args, mut st, sev, mut mc)
			emit_spawn_escape_stmts(raw.or_block.stmts, mut st, sev, mut mc)
		}
		.assign_stmt {
			emit_spawn_escape_stmts(raw.lefts, mut st, sev, mut mc)
			emit_spawn_escape_stmts(raw.rights, mut st, sev, mut mc)
		}
		.infix_expr {
			emit_spawn_escape_node(raw.left, mut st, sev, mut mc)
			emit_spawn_escape_node(raw.right, mut st, sev, mut mc)
		}
		.index_expr {
			emit_spawn_escape_node(raw.left, mut st, sev, mut mc)
			emit_spawn_escape_node(raw.index, mut st, sev, mut mc)
			emit_spawn_escape_stmts(raw.or_expr.stmts, mut st, sev, mut mc)
		}
		.if_expr {
			for b in raw.branches {
				emit_spawn_escape_node(b.cond, mut st, sev, mut mc)
				emit_spawn_escape_stmts(b.stmts, mut st, sev, mut mc)
			}
		}
		.if_guard_expr {
			emit_spawn_escape_node(raw.expr, mut st, sev, mut mc)
			emit_spawn_escape_stmts(raw.rights, mut st, sev, mut mc)
		}
		.match_expr {
			emit_spawn_escape_node(raw.cond, mut st, sev, mut mc)
			for b in raw.branches {
				emit_spawn_escape_stmts(b.exprs, mut st, sev, mut mc)
				emit_spawn_escape_stmts(b.stmts, mut st, sev, mut mc)
			}
		}
		.for_stmt, .for_in_stmt, .for_c_stmt {
			emit_spawn_escape_node(raw.init, mut st, sev, mut mc)
			emit_spawn_escape_node(raw.cond, mut st, sev, mut mc)
			emit_spawn_escape_node(raw.inc, mut st, sev, mut mc)
			emit_spawn_escape_stmts(raw.stmts, mut st, sev, mut mc)
		}
		.block, .defer_stmt, .unsafe_expr, .or_expr, .lock_expr, .comptime_for {
			emit_spawn_escape_node(raw.expr, mut st, sev, mut mc)
			emit_spawn_escape_stmts(raw.stmts, mut st, sev, mut mc)
		}
		else {}
	}
}

fn tasks_collect_uninit_voidptr_structs(ast &flat.FlatAst, mut out []string) {
	if isnil(ast) || ast.file_node_ids.len == 0 {
		return
	}
	for raw_id in ast.file_node_ids {
		for id in ast.children_of(ast.node(flat.NodeId(raw_id))) {
			n := ast.node(id)
			if n.kind != .struct_decl {
				continue
			}
			sname := strip_generic_type_base(short_fn_name(n.value_text()))
			if sname == '' || sname in out {
				continue
			}
			for cid in ast.children_of(n) {
				f := ast.node(cid)
				if f.kind != .field_decl {
					continue
				}
				if struct_field_type_text(f) == 'voidptr' && ast.children_of(f).len == 0 {
					out << sname
					break
				}
			}
		}
	}
}

fn check_uninit_voidptr_array_stmts(stmts []&MemFlatNode, uninit_structs []string, sev config.Severity, mut mc MemoryChecker) {
	for s in stmts {
		check_uninit_voidptr_array_node(s, uninit_structs, sev, mut mc)
	}
}

fn check_uninit_voidptr_array_node(raw &MemFlatNode, uninit_structs []string, sev config.Severity, mut mc MemoryChecker) {
	if isnil(raw) {
		return
	}
	match raw.kind {
		.array_init {
			if !raw.is_fixed && raw.has_len && !raw.has_init {
				ename := short_fn_name(raw.elem_type.idx())
				if ename != '' && ename in uninit_structs {
					mc.emit('mem-uninit-voidptr-hazard', sev, raw.pos.line_nr, raw.pos.col,
						'allocating []Struct{len: ...} without init: when the struct has a voidptr field with no default triggers V uninitialized reference-field notices; add `= unsafe { nil }` or `init:`')
				}
			}
			check_uninit_voidptr_array_node(raw.len_expr, uninit_structs, sev, mut mc)
			check_uninit_voidptr_array_node(raw.cap_expr, uninit_structs, sev, mut mc)
			check_uninit_voidptr_array_node(raw.init_expr, uninit_structs, sev, mut mc)
			check_uninit_voidptr_array_stmts(raw.exprs, uninit_structs, sev, mut mc)
		}
		.expr_stmt, .return_stmt, .prefix_expr, .cast_expr, .as_cast, .par_expr, .selector_expr,
		.dump_expr, .spawn_expr, .go_expr {
			check_uninit_voidptr_array_node(raw.expr, uninit_structs, sev, mut mc)
			check_uninit_voidptr_array_node(raw.call_expr, uninit_structs, sev, mut mc)
			check_uninit_voidptr_array_node(raw.left, uninit_structs, sev, mut mc)
			check_uninit_voidptr_array_node(raw.right, uninit_structs, sev, mut mc)
			check_uninit_voidptr_array_stmts(raw.exprs, uninit_structs, sev, mut mc)
		}
		.call_expr {
			check_uninit_voidptr_array_node(raw.left, uninit_structs, sev, mut mc)
			check_uninit_voidptr_array_stmts(raw.args, uninit_structs, sev, mut mc)
			check_uninit_voidptr_array_stmts(raw.or_block.stmts, uninit_structs, sev, mut mc)
		}
		.assign_stmt {
			check_uninit_voidptr_array_stmts(raw.lefts, uninit_structs, sev, mut mc)
			check_uninit_voidptr_array_stmts(raw.rights, uninit_structs, sev, mut mc)
		}
		.infix_expr {
			check_uninit_voidptr_array_node(raw.left, uninit_structs, sev, mut mc)
			check_uninit_voidptr_array_node(raw.right, uninit_structs, sev, mut mc)
		}
		.index_expr {
			check_uninit_voidptr_array_node(raw.left, uninit_structs, sev, mut mc)
			check_uninit_voidptr_array_node(raw.index, uninit_structs, sev, mut mc)
			check_uninit_voidptr_array_stmts(raw.or_expr.stmts, uninit_structs, sev, mut mc)
		}
		.if_expr {
			for b in raw.branches {
				check_uninit_voidptr_array_node(b.cond, uninit_structs, sev, mut mc)
				check_uninit_voidptr_array_stmts(b.stmts, uninit_structs, sev, mut mc)
			}
		}
		.if_guard_expr {
			check_uninit_voidptr_array_node(raw.expr, uninit_structs, sev, mut mc)
			check_uninit_voidptr_array_stmts(raw.rights, uninit_structs, sev, mut mc)
		}
		.match_expr {
			check_uninit_voidptr_array_node(raw.cond, uninit_structs, sev, mut mc)
			for b in raw.branches {
				check_uninit_voidptr_array_stmts(b.exprs, uninit_structs, sev, mut mc)
				check_uninit_voidptr_array_stmts(b.stmts, uninit_structs, sev, mut mc)
			}
		}
		.for_stmt, .for_in_stmt, .for_c_stmt {
			check_uninit_voidptr_array_node(raw.init, uninit_structs, sev, mut mc)
			check_uninit_voidptr_array_node(raw.cond, uninit_structs, sev, mut mc)
			check_uninit_voidptr_array_node(raw.inc, uninit_structs, sev, mut mc)
			check_uninit_voidptr_array_stmts(raw.stmts, uninit_structs, sev, mut mc)
		}
		.block, .defer_stmt, .unsafe_expr, .or_expr, .lock_expr, .comptime_for {
			check_uninit_voidptr_array_node(raw.expr, uninit_structs, sev, mut mc)
			check_uninit_voidptr_array_stmts(raw.stmts, uninit_structs, sev, mut mc)
		}
		.struct_init {
			check_uninit_voidptr_array_node(raw.update_expr, uninit_structs, sev, mut mc)
			for f in raw.init_fields {
				check_uninit_voidptr_array_node(f.expr, uninit_structs, sev, mut mc)
			}
		}
		.map_init {
			check_uninit_voidptr_array_stmts(raw.keys, uninit_structs, sev, mut mc)
			check_uninit_voidptr_array_stmts(raw.vals, uninit_structs, sev, mut mc)
		}
		.anon_fn {
			if !isnil(raw.decl) {
				check_uninit_voidptr_array_stmts(raw.decl.stmts, uninit_structs, sev, mut mc)
			}
		}
		.lambda_expr {
			check_uninit_voidptr_array_node(raw.expr, uninit_structs, sev, mut mc)
		}
		else {}
	}
}
