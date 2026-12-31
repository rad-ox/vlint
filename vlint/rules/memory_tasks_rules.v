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
	iface_close_sev := mc.gc_none_severity('mem-interface-close-leak')
	io_break_sev := mc.severity('mem-io-break-hazard')
	result_ierror_sev := mc.severity('mem-result-ierror-hazard')
	spawn_addr_sev := mc.gc_none_severity('mem-spawn-stack-addr-leak')
	hidden_memdup_sev := mc.gc_none_severity('mem-hidden-memdup-leak')
	concurrent_slice_sev := mc.severity('mem-concurrent-slice-hazard')
	uninit_voidptr_sev := mc.severity('mem-uninit-voidptr-hazard')
	vlib_log_sev := mc.gc_none_severity('mem-vlib-log-leak')
	os_list_sev := mc.gc_none_severity('mem-vlib-os-list-leak')
	if ptr_eq_sev == .off && iface_box_sev == .off && io_break_sev == .off
		&& result_ierror_sev == .off && spawn_addr_sev == .off && hidden_memdup_sev == .off
		&& concurrent_slice_sev == .off && uninit_voidptr_sev == .off && vlib_log_sev == .off
		&& os_list_sev == .off && iface_close_sev == .off {
		return
	}
	if iface_close_sev != .off {
		check_interface_close_methods(tree.ast, iface_close_sev, mut mc)
		check_interface_close_calls(tree, iface_close_sev, mut mc)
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
	if hidden_memdup_sev != .off {
		for stmt in tree.root.stmts {
			if stmt.kind == .fn_decl && !stmt.no_body {
				check_hidden_memdup_fn(stmt, hidden_memdup_sev, mut mc)
			}
		}
	}
	if concurrent_slice_sev != .off {
		check_concurrent_slice_hazards(tree, concurrent_slice_sev, mut mc)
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

fn is_interface_close_method(node &flat.Node) bool {
	return node.kind == .interface_field && node.op == .dot && node.value == 'close'
}

fn check_interface_close_methods(ast &flat.FlatAst, sev config.Severity, mut mc MemoryChecker) {
	if isnil(ast) {
		return
	}
	for n in ast.nodes {
		if n.kind != .interface_decl || n.generic_params().len != 0 {
			continue
		}
		for id in ast.children_of(n) {
			method := ast.node(id)
			if is_interface_close_method(method) {
				line0, col0 := flat_pos_line_col(ast, mc.src, method.pos)
				mc.emit('mem-interface-close-leak', sev, line0, col0,
					'interface close() on a by-value interface can leak 16 bytes via memdup under V 0.5.3 -gc none (V-08); rename to shutdown() or dispose()')
			}
		}
	}
}

// Only known public C-backend vlib interfaces declaring close() in V 0.5.3.
fn is_vlib_close_interface(mod string, name string) bool {
	return match mod {
		'db' { name == 'Driver' }
		'db.redis' { name == 'Redis' }
		'io.fs' { name == 'File' }
		'net' { name == 'Connection' }
		'net.http' { name == 'H3UdpTransport' }
		'os.notify' { name == 'FdNotifier' }
		'pool' { name == 'ConnectionPoolable' }
		else { false }
	}
}

fn close_receiver_type(raw &MemFlatNode) string {
	receiver := unwrap_par_expr(raw)
	if receiver.kind == .cast_expr && !receiver.has_arg {
		return string(receiver.typ)
	}
	if receiver.kind == .ident {
		binding := receiver.bound_var() or { return '' }
		// A narrowing may dispatch to a concrete type; don't guess where it applies.
		if binding.may_be_smartcast {
			return ''
		}
		if binding.is_arg {
			return if binding.is_mut { '' } else { string(binding.typ) }
		}
		if binding.typ != MemFlatType('') {
			return string(binding.typ)
		}
		if !isnil(binding.expr) {
			init := unwrap_par_expr(binding.expr)
			if init.kind == .cast_expr && !init.has_arg {
				return string(init.typ)
			}
		}
	}
	return ''
}

fn check_interface_close_calls(tree &MemFlatTree, sev config.Severity, mut mc MemoryChecker) {
	if tree.close_calls.len == 0 || tree.ast.file_node_ids.len == 0 {
		return
	}
	ast := tree.ast
	root := ast.node(flat.NodeId(ast.file_node_ids.last()))
	mut unqualified := map[string]bool{}
	defer { unsafe { unqualified.free() } }
	for id in ast.children_of(root) {
		n := ast.node(id)
		if n.kind == .interface_decl && n.generic_params().len == 0 {
			for child in ast.children_of(n) {
				if is_interface_close_method(ast.node(child)) {
					unqualified[n.value_text()] = true
					break
				}
			}
		} else if n.kind == .import_decl && import_root_segment(n.value) !in mc.shadowed_vlib {
			for child in ast.children_of(n) {
				name := ast.node(child).value_text()
				if is_vlib_close_interface(n.value, name) {
					unqualified[name] = true
				}
			}
		}
	}
	for call in tree.close_calls {
		if call.borrowed_close_recv {
			continue
		}
		typ := close_receiver_type(call.left)
		dot := typ.index_u8(`.`)
		is_close_interface := if dot >= 0 {
			alias := unsafe { typ.substr_unsafe(0, dot) }
			mod := tree.imports[alias] or { continue }
			import_root_segment(mod) !in mc.shadowed_vlib
				&& is_vlib_close_interface(mod, unsafe { typ.substr_unsafe(dot + 1, typ.len) })
		} else {
			typ in unqualified
		}
		if is_close_interface {
			mc.emit('mem-interface-close-leak', sev, call.pos.line_nr, call.pos.col,
				'calling close() on a by-value interface can leak a 16-byte wrapper via memdup under V 0.5.3 -gc none (V-08); use a borrowed receiver or close the concrete value')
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

// ============================================================================
// mem-hidden-memdup-leak (V 0.5.3 -gc none)
// ============================================================================

struct HiddenMemdupEdge {
	src uint
	dst uint
}

struct HiddenMemdupState {
mut:
	static_locals   map[uint]bool
	amp_call_pos    map[uint]MemFlatPos
	returned_locals map[uint]bool
	copy_edges      []HiddenMemdupEdge
}

fn (mut st HiddenMemdupState) free() {
	unsafe {
		st.static_locals.free()
		st.amp_call_pos.free()
		st.returned_locals.free()
		st.copy_edges.free()
	}
}

fn is_c_non_escaping_mem_helper(name string) bool {
	return name in ['C.memcpy', 'C.memmove', 'C.memset', 'C.memcmp', 'voidptr', 'byteptr', 'charptr']!
}

fn hidden_memdup_unwrap_root_ident(raw &MemFlatNode) &MemFlatNode {
	mut cur := unwrap_par_expr(raw)
	for !isnil(cur) {
		if cur.kind == .selector_expr {
			cur = unwrap_par_expr(cur.expr)
			continue
		}
		if cur.kind in [.cast_expr, .unsafe_expr, .as_cast] {
			cur = unwrap_par_expr(cur.expr)
			continue
		}
		break
	}
	return cur
}

fn hidden_memdup_collect_value_idents(raw &MemFlatNode, mut out map[uint]bool) {
	if isnil(raw) {
		return
	}
	u := unwrap_par_expr(raw)
	match u.kind {
		.ident {
			if b := u.bound_var() {
				out[uint(b)] = true
			}
		}
		.struct_init {
			hidden_memdup_collect_value_idents(u.update_expr, mut out)
			for f in u.init_fields {
				hidden_memdup_collect_value_idents(f.expr, mut out)
			}
		}
		.cast_expr, .unsafe_expr, .as_cast {
			hidden_memdup_collect_value_idents(u.expr, mut out)
		}
		else {}
	}
}

fn hidden_memdup_record_copy_edges(dst uint, rhs &MemFlatNode, mut st HiddenMemdupState) {
	if dst == 0 || isnil(rhs) {
		return
	}
	u := unwrap_par_expr(rhs)
	match u.kind {
		.ident {
			if b := u.bound_var() {
				src := uint(b)
				if src != 0 && src != dst {
					st.copy_edges << HiddenMemdupEdge{src, dst}
				}
			}
		}
		.struct_init {
			hidden_memdup_record_copy_edges(dst, u.update_expr, mut st)
			for f in u.init_fields {
				hidden_memdup_record_copy_edges(dst, f.expr, mut st)
			}
		}
		.cast_expr, .unsafe_expr, .as_cast {
			hidden_memdup_record_copy_edges(dst, u.expr, mut st)
		}
		else {}
	}
}

fn hidden_memdup_unwrap_return_amp(raw &MemFlatNode) &MemFlatNode {
	mut cur := unwrap_par_expr(raw)
	for !isnil(cur) && cur.kind in [.cast_expr, .unsafe_expr, .as_cast] {
		cur = unwrap_par_expr(cur.expr)
	}
	if !isnil(cur) && cur.kind == .prefix_expr && cur.op == .amp {
		return unwrap_par_expr(cur.right)
	}
	return &MemFlatNode(unsafe { nil })
}

fn hidden_memdup_find_amp_on_binding(stmts []&MemFlatNode, target &MemFlatNode, target_name string) ?MemFlatPos {
	for s in stmts {
		if pos := hidden_memdup_find_amp_in_node(s, target, target_name) {
			return pos
		}
	}
	return none
}

fn hidden_memdup_find_amp_in_node(raw &MemFlatNode, target &MemFlatNode, target_name string) ?MemFlatPos {
	if isnil(raw) {
		return none
	}
	match raw.kind {
		.prefix_expr {
			if raw.op == .amp {
				inner := unwrap_par_expr(raw.right)
				if !isnil(inner) && inner.kind == .ident {
					if b := inner.bound_var() {
						if !isnil(target) && voidptr(b) == voidptr(target) {
							return raw.pos
						}
					} else if inner.name == target_name {
						return raw.pos
					}
				}
			}
			return hidden_memdup_find_amp_in_node(raw.right, target, target_name)
		}
		.call_expr {
			if pos := hidden_memdup_find_amp_in_node(raw.left, target, target_name) {
				return pos
			}
			for a in raw.args {
				aexpr := if !isnil(a) && !isnil(a.expr) { a.expr } else { a }
				if pos := hidden_memdup_find_amp_in_node(aexpr, target, target_name) {
					return pos
				}
			}
			return hidden_memdup_find_amp_on_binding(raw.or_block.stmts, target, target_name)
		}
		.assign_stmt {
			for r in raw.rights {
				if pos := hidden_memdup_find_amp_in_node(r, target, target_name) {
					return pos
				}
			}
		}
		.expr_stmt, .return_stmt, .assert_stmt, .par_expr, .cast_expr, .as_cast, .dump_expr,
		.likely, .selector_expr, .postfix_expr {
			if pos := hidden_memdup_find_amp_in_node(raw.expr, target, target_name) {
				return pos
			}
			for e in raw.exprs {
				if pos := hidden_memdup_find_amp_in_node(e, target, target_name) {
					return pos
				}
			}
		}
		.infix_expr {
			if pos := hidden_memdup_find_amp_in_node(raw.left, target, target_name) {
				return pos
			}
			return hidden_memdup_find_amp_in_node(raw.right, target, target_name)
		}
		.if_expr {
			for b in raw.branches {
				if pos := hidden_memdup_find_amp_in_node(b.cond, target, target_name) {
					return pos
				}
				if pos := hidden_memdup_find_amp_on_binding(b.stmts, target, target_name) {
					return pos
				}
			}
		}
		.match_expr {
			if pos := hidden_memdup_find_amp_in_node(raw.cond, target, target_name) {
				return pos
			}
			for b in raw.branches {
				if pos := hidden_memdup_find_amp_on_binding(b.stmts, target, target_name) {
					return pos
				}
			}
		}
		.for_stmt, .for_in_stmt, .for_c_stmt, .block, .defer_stmt, .unsafe_expr, .lock_expr,
		.or_expr {
			if pos := hidden_memdup_find_amp_in_node(raw.expr, target, target_name) {
				return pos
			}
			return hidden_memdup_find_amp_on_binding(raw.stmts, target, target_name)
		}
		.struct_init {
			for f in raw.init_fields {
				if pos := hidden_memdup_find_amp_in_node(f.expr, target, target_name) {
					return pos
				}
			}
		}
		else {}
	}
	return none
}

fn check_hidden_memdup_fn(fn_node &MemFlatNode, sev config.Severity, mut mc MemoryChecker) {
	mut st := HiddenMemdupState{
		copy_edges: []HiddenMemdupEdge{cap: 8}
	}
	unsafe { st.copy_edges.flags.set(.noslices) }
	defer { st.free() }
	scan_hidden_memdup_stmts(fn_node.stmts, mut st, sev, mut mc)
	if st.amp_call_pos.len == 0 || st.returned_locals.len == 0 {
		return
	}
	for _ in 0 .. 4 {
		mut changed := false
		for edge in st.copy_edges {
			if st.returned_locals[edge.dst] && !st.returned_locals[edge.src] {
				st.returned_locals[edge.src] = true
				changed = true
			}
		}
		if !changed {
			break
		}
	}
	for bid, pos in st.amp_call_pos {
		if st.returned_locals[bid] {
			mc.emit('mem-hidden-memdup-leak', sev, pos.line_nr, pos.col,
				'passing &local to a call while local is also returned or stored into a returned struct triggers unfreed memdup promotion under V 0.5.3 -gc none; pass a mut parameter instead')
		}
	}
}

fn scan_hidden_memdup_stmts(stmts []&MemFlatNode, mut st HiddenMemdupState, sev config.Severity, mut mc MemoryChecker) {
	for s in stmts {
		scan_hidden_memdup_node(s, mut st, sev, mut mc)
	}
}

fn scan_hidden_memdup_node(raw &MemFlatNode, mut st HiddenMemdupState, sev config.Severity, mut mc MemoryChecker) {
	if isnil(raw) {
		return
	}
	match raw.kind {
		.spawn_expr, .go_expr {
			// Covered by mem-spawn-stack-addr-leak; avoid duplicate findings.
			return
		}
		.assign_stmt {
			if raw.op == .decl_assign && raw.is_static {
				for l in raw.lefts {
					u := unwrap_par_expr(l)
					if !isnil(u) && u.kind == .ident {
						st.static_locals[uint(u)] = true
					}
				}
			}
			for i, l in raw.lefts {
				if i >= raw.rights.len {
					continue
				}
				rhs := raw.rights[i]
				if raw.op == .decl_assign {
					u := unwrap_par_expr(l)
					if !isnil(u) && u.kind == .ident {
						hidden_memdup_record_copy_edges(uint(u), rhs, mut st)
					}
				} else if raw.op == .assign {
					root := hidden_memdup_unwrap_root_ident(l)
					if !isnil(root) && root.kind == .ident {
						if b := root.bound_var() {
							hidden_memdup_record_copy_edges(uint(b), rhs, mut st)
						}
					}
				}
			}
			for r in raw.rights {
				scan_hidden_memdup_node(r, mut st, sev, mut mc)
			}
		}
		.return_stmt {
			for e in raw.exprs {
				// Pattern A: return &static_var
				amp_target := hidden_memdup_unwrap_return_amp(e)
				if !isnil(amp_target) && amp_target.kind == .ident {
					if b := amp_target.bound_var() {
						if st.static_locals[uint(b)] {
							mc.emit('mem-hidden-memdup-leak', sev, e.pos.line_nr, e.pos.col,
								'returning &static_var emits memdup and breaks static identity under V 0.5.3 -gc none; keep static access inside the function or return by value')
						}
					}
				}
				hidden_memdup_collect_value_idents(e, mut st.returned_locals)
				scan_hidden_memdup_node(e, mut st, sev, mut mc)
			}
		}
		.call_expr {
			if !is_c_non_escaping_mem_helper(raw.name) {
				for a in raw.args {
					if isnil(a) {
						continue
					}
					aexpr := if !isnil(a.expr) { a.expr } else { a }
					u := unwrap_par_expr(aexpr)
					if !isnil(u) && u.kind == .prefix_expr && u.op == .amp {
						inner := unwrap_par_expr(u.right)
						if !isnil(inner) && inner.kind == .ident {
							if b := inner.bound_var() {
								bid := uint(b)
								if tasks_is_stack_local_binding(b) && !st.static_locals[bid]
									&& bid !in st.amp_call_pos {
									st.amp_call_pos[bid] = u.pos
								}
							}
						}
					}
				}
			}
			scan_hidden_memdup_node(raw.left, mut st, sev, mut mc)
			for a in raw.args {
				aexpr := if !isnil(a) && !isnil(a.expr) { a.expr } else { a }
				scan_hidden_memdup_node(aexpr, mut st, sev, mut mc)
			}
			scan_hidden_memdup_stmts(raw.or_block.stmts, mut st, sev, mut mc)
		}
		.for_in_stmt {
			// Pattern C: `for x in s.arr { ... &x ... }`
			if !raw.is_range && raw.val_var != '' && raw.val_var != '_' {
				container := unwrap_par_expr(raw.cond)
				if !isnil(container) && container.kind == .selector_expr {
					if pos := hidden_memdup_find_amp_on_binding(raw.stmts, raw.left, raw.val_var) {
						mc.emit('mem-hidden-memdup-leak', sev, pos.line_nr, pos.col,
							'taking &elem inside `for x in s.field` triggers unfreed memdup promotion under V 0.5.3 -gc none; iterate by index (`for i in 0 .. s.field.len`) and take `&s.field[i]`')
					}
				}
			}
			scan_hidden_memdup_node(raw.cond, mut st, sev, mut mc)
			scan_hidden_memdup_stmts(raw.stmts, mut st, sev, mut mc)
		}
		.expr_stmt, .assert_stmt, .par_expr, .prefix_expr, .postfix_expr, .cast_expr, .as_cast,
		.dump_expr, .likely, .selector_expr {
			scan_hidden_memdup_node(raw.expr, mut st, sev, mut mc)
			scan_hidden_memdup_node(raw.right, mut st, sev, mut mc)
			scan_hidden_memdup_stmts(raw.exprs, mut st, sev, mut mc)
		}
		.infix_expr {
			scan_hidden_memdup_node(raw.left, mut st, sev, mut mc)
			scan_hidden_memdup_node(raw.right, mut st, sev, mut mc)
		}
		.if_expr {
			for b in raw.branches {
				scan_hidden_memdup_node(b.cond, mut st, sev, mut mc)
				scan_hidden_memdup_stmts(b.stmts, mut st, sev, mut mc)
			}
		}
		.if_guard_expr {
			scan_hidden_memdup_node(raw.expr, mut st, sev, mut mc)
			scan_hidden_memdup_stmts(raw.rights, mut st, sev, mut mc)
		}
		.match_expr {
			scan_hidden_memdup_node(raw.cond, mut st, sev, mut mc)
			for b in raw.branches {
				scan_hidden_memdup_stmts(b.stmts, mut st, sev, mut mc)
			}
		}
		.for_stmt, .for_c_stmt, .block, .defer_stmt, .unsafe_expr, .lock_expr, .or_expr {
			scan_hidden_memdup_node(raw.init, mut st, sev, mut mc)
			scan_hidden_memdup_node(raw.cond, mut st, sev, mut mc)
			scan_hidden_memdup_node(raw.inc, mut st, sev, mut mc)
			scan_hidden_memdup_node(raw.expr, mut st, sev, mut mc)
			scan_hidden_memdup_stmts(raw.stmts, mut st, sev, mut mc)
		}
		.struct_init {
			scan_hidden_memdup_node(raw.update_expr, mut st, sev, mut mc)
			for f in raw.init_fields {
				scan_hidden_memdup_node(f.expr, mut st, sev, mut mc)
			}
		}
		else {}
	}
}

// ============================================================================
// mem-concurrent-slice-hazard (V 0.5.3 header.has_slices TSan data race)
// ============================================================================

struct ConcurrentSliceSite {
	bid     uint
	pos     MemFlatPos
	in_loop bool
}

fn tasks_collect_sliced_param_mask(raw &MemFlatNode, param_ids map[uint]int, mut mask &u64) {
	if isnil(raw) {
		return
	}
	match raw.kind {
		.index_expr {
			if !isnil(raw.index) && raw.index.kind == .range_expr {
				root := hidden_memdup_unwrap_root_ident(raw.left)
				if !isnil(root) && root.kind == .ident {
					if b := root.bound_var() {
						if idx := param_ids[uint(b)] {
							if idx >= 0 && idx < 64 {
								unsafe {
									*mask |= u64(1) << u64(idx)
								}
							}
						}
					}
				}
			}
			tasks_collect_sliced_param_mask(raw.left, param_ids, mut mask)
			tasks_collect_sliced_param_mask(raw.index, param_ids, mut mask)
		}
		.call_expr {
			tasks_collect_sliced_param_mask(raw.left, param_ids, mut mask)
			for a in raw.args {
				aexpr := if !isnil(a) && !isnil(a.expr) { a.expr } else { a }
				tasks_collect_sliced_param_mask(aexpr, param_ids, mut mask)
			}
			for s in raw.or_block.stmts {
				tasks_collect_sliced_param_mask(s, param_ids, mut mask)
			}
		}
		.assign_stmt {
			for r in raw.rights {
				tasks_collect_sliced_param_mask(r, param_ids, mut mask)
			}
		}
		.expr_stmt, .return_stmt, .assert_stmt, .par_expr, .prefix_expr, .postfix_expr, .cast_expr,
		.as_cast, .dump_expr, .likely, .selector_expr {
			tasks_collect_sliced_param_mask(raw.expr, param_ids, mut mask)
			tasks_collect_sliced_param_mask(raw.right, param_ids, mut mask)
			for e in raw.exprs {
				tasks_collect_sliced_param_mask(e, param_ids, mut mask)
			}
		}
		.infix_expr {
			tasks_collect_sliced_param_mask(raw.left, param_ids, mut mask)
			tasks_collect_sliced_param_mask(raw.right, param_ids, mut mask)
		}
		.if_expr {
			for b in raw.branches {
				tasks_collect_sliced_param_mask(b.cond, param_ids, mut mask)
				for s in b.stmts {
					tasks_collect_sliced_param_mask(s, param_ids, mut mask)
				}
			}
		}
		.match_expr {
			tasks_collect_sliced_param_mask(raw.cond, param_ids, mut mask)
			for b in raw.branches {
				for s in b.stmts {
					tasks_collect_sliced_param_mask(s, param_ids, mut mask)
				}
			}
		}
		.for_stmt, .for_in_stmt, .for_c_stmt, .block, .defer_stmt, .unsafe_expr, .lock_expr,
		.or_expr {
			tasks_collect_sliced_param_mask(raw.cond, param_ids, mut mask)
			tasks_collect_sliced_param_mask(raw.expr, param_ids, mut mask)
			for s in raw.stmts {
				tasks_collect_sliced_param_mask(s, param_ids, mut mask)
			}
		}
		else {}
	}
}

fn tasks_collect_direct_sliced_bindings(raw &MemFlatNode, mut sliced map[uint]bool) {
	if isnil(raw) {
		return
	}
	match raw.kind {
		.index_expr {
			if !isnil(raw.index) && raw.index.kind == .range_expr {
				root := hidden_memdup_unwrap_root_ident(raw.left)
				if !isnil(root) && root.kind == .ident {
					if b := root.bound_var() {
						sliced[uint(b)] = true
					}
				}
			}
			tasks_collect_direct_sliced_bindings(raw.left, mut sliced)
			tasks_collect_direct_sliced_bindings(raw.index, mut sliced)
		}
		.call_expr {
			tasks_collect_direct_sliced_bindings(raw.left, mut sliced)
			for a in raw.args {
				aexpr := if !isnil(a) && !isnil(a.expr) { a.expr } else { a }
				tasks_collect_direct_sliced_bindings(aexpr, mut sliced)
			}
			for s in raw.or_block.stmts {
				tasks_collect_direct_sliced_bindings(s, mut sliced)
			}
		}
		.assign_stmt {
			for r in raw.rights {
				tasks_collect_direct_sliced_bindings(r, mut sliced)
			}
		}
		.expr_stmt, .return_stmt, .assert_stmt, .par_expr, .prefix_expr, .postfix_expr, .cast_expr,
		.as_cast, .dump_expr, .likely, .selector_expr {
			tasks_collect_direct_sliced_bindings(raw.expr, mut sliced)
			tasks_collect_direct_sliced_bindings(raw.right, mut sliced)
			for e in raw.exprs {
				tasks_collect_direct_sliced_bindings(e, mut sliced)
			}
		}
		.infix_expr {
			tasks_collect_direct_sliced_bindings(raw.left, mut sliced)
			tasks_collect_direct_sliced_bindings(raw.right, mut sliced)
		}
		.if_expr {
			for b in raw.branches {
				tasks_collect_direct_sliced_bindings(b.cond, mut sliced)
				for s in b.stmts {
					tasks_collect_direct_sliced_bindings(s, mut sliced)
				}
			}
		}
		.match_expr {
			tasks_collect_direct_sliced_bindings(raw.cond, mut sliced)
			for b in raw.branches {
				for s in b.stmts {
					tasks_collect_direct_sliced_bindings(s, mut sliced)
				}
			}
		}
		.for_stmt, .for_in_stmt, .for_c_stmt, .block, .defer_stmt, .unsafe_expr, .lock_expr,
		.or_expr {
			tasks_collect_direct_sliced_bindings(raw.cond, mut sliced)
			tasks_collect_direct_sliced_bindings(raw.expr, mut sliced)
			for s in raw.stmts {
				tasks_collect_direct_sliced_bindings(s, mut sliced)
			}
		}
		else {}
	}
}

fn tasks_extract_arg_binding(raw &MemFlatNode) uint {
	if isnil(raw) {
		return 0
	}
	mut u := unwrap_par_expr(raw)
	if !isnil(u) && u.kind == .prefix_expr && u.op == .amp {
		u = unwrap_par_expr(u.right)
	}
	root := hidden_memdup_unwrap_root_ident(u)
	if !isnil(root) && root.kind == .ident {
		if b := root.bound_var() {
			return uint(b)
		}
	}
	return 0
}

fn tasks_scan_concurrent_slice_stmts(stmts []&MemFlatNode, loop_depth int, fn_masks map[string]u64, mut premarked map[uint]bool, mut counts map[uint]int, mut sites []ConcurrentSliceSite) {
	for s in stmts {
		tasks_scan_concurrent_slice_node(s, loop_depth, fn_masks, mut premarked, mut counts,
			mut sites)
	}
}

fn tasks_scan_concurrent_slice_node(raw &MemFlatNode, loop_depth int, fn_masks map[string]u64, mut premarked map[uint]bool, mut counts map[uint]int, mut sites []ConcurrentSliceSite) {
	if isnil(raw) {
		return
	}
	match raw.kind {
		.index_expr {
			if !isnil(raw.index) && raw.index.kind == .range_expr {
				root := hidden_memdup_unwrap_root_ident(raw.left)
				if !isnil(root) && root.kind == .ident {
					if b := root.bound_var() {
						premarked[uint(b)] = true
					}
				}
			}
			tasks_scan_concurrent_slice_node(raw.left, loop_depth, fn_masks, mut premarked, mut
				counts, mut sites)
			tasks_scan_concurrent_slice_node(raw.index, loop_depth, fn_masks, mut premarked, mut
				counts, mut sites)
		}
		.spawn_expr, .go_expr {
			call := if !isnil(raw.call_expr) { raw.call_expr } else { raw.expr }
			if isnil(call) || call.kind != .call_expr {
				return
			}
			// Direct call: `spawn worker(buf, ...)`
			mask := fn_masks[call.name]
			if mask != 0 {
				for i, a in call.args {
					if i >= 64 || (mask & (u64(1) << u64(i))) == 0 {
						continue
					}
					aexpr := if !isnil(a) && !isnil(a.expr) { a.expr } else { a }
					bid := tasks_extract_arg_binding(aexpr)
					if bid != 0 && !premarked[bid] {
						counts[bid] = counts[bid] + 1
						sites << ConcurrentSliceSite{
							bid:     bid
							pos:     call.pos
							in_loop: loop_depth > 0
						}
					}
				}
				return
			}
			// Inline closure: `spawn fn [buf] () { _ = buf[a..b] }()`
			callee := unwrap_par_expr(call.left)
			if !isnil(callee) && callee.kind == .anon_fn && !isnil(callee.decl) {
				mut sliced := map[uint]bool{}
				defer { unsafe { sliced.free() } }
				for s in callee.decl.stmts {
					tasks_collect_direct_sliced_bindings(s, mut sliced)
				}
				for bid, _ in sliced {
					if !premarked[bid] {
						counts[bid] = counts[bid] + 1
						sites << ConcurrentSliceSite{
							bid:     bid
							pos:     call.pos
							in_loop: loop_depth > 0
						}
					}
				}
			}
		}
		.for_stmt, .for_in_stmt, .for_c_stmt {
			tasks_scan_concurrent_slice_node(raw.init, loop_depth, fn_masks, mut premarked, mut
				counts, mut sites)
			tasks_scan_concurrent_slice_node(raw.cond, loop_depth, fn_masks, mut premarked, mut
				counts, mut sites)
			tasks_scan_concurrent_slice_stmts(raw.stmts, loop_depth + 1, fn_masks, mut premarked,
				mut counts, mut sites)
		}
		.assign_stmt {
			for r in raw.rights {
				tasks_scan_concurrent_slice_node(r, loop_depth, fn_masks, mut premarked, mut
					counts, mut sites)
			}
		}
		.call_expr {
			tasks_scan_concurrent_slice_node(raw.left, loop_depth, fn_masks, mut premarked, mut
				counts, mut sites)
			for a in raw.args {
				aexpr := if !isnil(a) && !isnil(a.expr) { a.expr } else { a }
				tasks_scan_concurrent_slice_node(aexpr, loop_depth, fn_masks, mut premarked, mut
					counts, mut sites)
			}
			tasks_scan_concurrent_slice_stmts(raw.or_block.stmts, loop_depth, fn_masks, mut
				premarked, mut counts, mut sites)
		}
		.expr_stmt, .return_stmt, .assert_stmt, .par_expr, .prefix_expr, .postfix_expr, .cast_expr,
		.as_cast, .dump_expr, .likely, .selector_expr {
			tasks_scan_concurrent_slice_node(raw.expr, loop_depth, fn_masks, mut premarked, mut
				counts, mut sites)
			tasks_scan_concurrent_slice_node(raw.right, loop_depth, fn_masks, mut premarked, mut
				counts, mut sites)
			tasks_scan_concurrent_slice_stmts(raw.exprs, loop_depth, fn_masks, mut premarked,
				mut counts, mut sites)
		}
		.infix_expr {
			tasks_scan_concurrent_slice_node(raw.left, loop_depth, fn_masks, mut premarked, mut
				counts, mut sites)
			tasks_scan_concurrent_slice_node(raw.right, loop_depth, fn_masks, mut premarked, mut
				counts, mut sites)
		}
		.if_expr {
			for b in raw.branches {
				tasks_scan_concurrent_slice_node(b.cond, loop_depth, fn_masks, mut premarked, mut
					counts, mut sites)
				tasks_scan_concurrent_slice_stmts(b.stmts, loop_depth, fn_masks, mut premarked,
					mut counts, mut sites)
			}
		}
		.match_expr {
			tasks_scan_concurrent_slice_node(raw.cond, loop_depth, fn_masks, mut premarked, mut
				counts, mut sites)
			for b in raw.branches {
				tasks_scan_concurrent_slice_stmts(b.stmts, loop_depth, fn_masks, mut premarked,
					mut counts, mut sites)
			}
		}
		.block, .defer_stmt, .unsafe_expr, .lock_expr, .or_expr {
			tasks_scan_concurrent_slice_node(raw.expr, loop_depth, fn_masks, mut premarked, mut
				counts, mut sites)
			tasks_scan_concurrent_slice_stmts(raw.stmts, loop_depth, fn_masks, mut premarked,
				mut counts, mut sites)
		}
		else {}
	}
}

fn check_concurrent_slice_hazards(tree &MemFlatTree, sev config.Severity, mut mc MemoryChecker) {
	mut fn_masks := map[string]u64{}
	defer { unsafe { fn_masks.free() } }
	for stmt in tree.root.stmts {
		if stmt.kind != .fn_decl || stmt.no_body || stmt.is_method || stmt.params.len == 0 {
			continue
		}
		mut param_ids := map[uint]int{}
		for i, p in stmt.params {
			if !isnil(p) {
				param_ids[uint(p)] = i
			}
		}
		mut mask := u64(0)
		for s in stmt.stmts {
			tasks_collect_sliced_param_mask(s, param_ids, mut &mask)
		}
		unsafe { param_ids.free() }
		if mask != 0 && stmt.short_name != '' {
			fn_masks[stmt.short_name] = mask
		}
	}
	for stmt in tree.root.stmts {
		if stmt.kind != .fn_decl || stmt.no_body || !tasks_stmts_have_spawn(stmt.stmts) {
			continue
		}
		mut premarked := map[uint]bool{}
		mut counts := map[uint]int{}
		mut emitted := map[uint]bool{}
		mut sites := []ConcurrentSliceSite{cap: 8}
		unsafe { sites.flags.set(.noslices) }
		tasks_scan_concurrent_slice_stmts(stmt.stmts, 0, fn_masks, mut premarked, mut counts,
			mut sites)
		for site in sites {
			if (site.in_loop || counts[site.bid] >= 2) && !emitted[site.bid] {
				emitted[site.bid] = true
				mc.emit('mem-concurrent-slice-hazard', sev, site.pos.line_nr, site.pos.col,
					'concurrently sub-slicing a shared array across spawned tasks races on header.has_slices in V 0.5.3; pre-mark on the coordinator before spawn (`_ = unsafe { buf[0..0] }`)')
			}
		}
		unsafe {
			premarked.free()
			counts.free()
			emitted.free()
			sites.free()
		}
	}
}
