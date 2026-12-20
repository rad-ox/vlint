module rules

import v.flat
import vlint.config

enum PointerAllocator {
	unknown
	wide
	aligned_win
	standard
	libc
	libc_cast
}

enum PointerRelease {
	unknown
	v_free
	libc_free
	aligned_win
}

struct PointerOwner {
	binding   &MemFlatNode
	allocator PointerAllocator
}

struct PointerFlow {
	live   bool = true
	leaked bool
}

fn pointer_builtin_shadowed(stmts []&MemFlatNode, name string) bool {
	for stmt in stmts {
		if stmt.kind == .fn_decl && stmt.language == .v && !stmt.is_method
			&& !stmt.is_static_type_method && stmt.short_name == name {
			return true
		}
		if stmt.kind == .block && pointer_builtin_shadowed(stmt.stmts, name) {
			return true
		}
	}
	return false
}

fn stat_excluded_branch(cond string, taken bool) bool {
	s := trim_ascii_spaces(cond)
	for op in [`|`, `&`] {
		if i := split_condition(s, op) {
			left := stat_excluded_branch(unsafe { s.substr_unsafe(0, i) }, taken)
			right := stat_excluded_branch(unsafe { s.substr_unsafe(i + 2, s.len) }, taken)
			return if (op == `&`) == taken { left || right } else { left && right }
		}
	}
	if s.len > 1 && s[0] == `(` && s[s.len - 1] == `)` {
		return stat_excluded_branch(unsafe { s.substr_unsafe(1, s.len - 1) }, taken)
	}
	if s.len > 1 && s[0] == `!` {
		return stat_excluded_branch(unsafe { s.substr_unsafe(1, s.len) }, !taken)
	}
	return taken && s in ['windows', 'freestanding', 'syscalls']
}

fn pointer_value(raw &MemFlatNode) &MemFlatNode {
	expr := unwrap_par_expr(raw)
	if (expr.kind == .unsafe_expr || (expr.kind == .block && expr.is_unsafe))
		&& expr.stmts.len == 1 && expr.stmts[0].kind == .expr_stmt {
		return unwrap_par_expr(expr.stmts[0].expr)
	}
	return expr
}

fn (mc &MemoryChecker) wide_call(expr &MemFlatNode) bool {
	return expr.kind == .call_expr && expr.is_method && expr.name == 'to_wide'
		&& expr.args.len == 0 && expr.or_block.kind == .absent
		&& mc.tree.memory_expr_type(expr.left, 12).idx() == 'string'
}

fn (mc &MemoryChecker) wide_borrower(name string, arg int) bool {
	// Unknown C functions can retain pointers; only classify known input positions.
	return match name {
		'C.CreateFileW', 'C.GetFileAttributesW', 'C.GetFileAttributesExW', 'C.DeleteFileW',
		'C.SetFileAttributesW', 'C.GetFullPathNameW', 'C._wopen', 'C.lstrlenW', 'C.wcslen' {
			arg == 0
		}
		'C.MoveFileExW', 'C.MoveFileW', 'C.CopyFileW', 'C.wcscmp', 'C.wcsncmp', 'C._wfopen' {
			arg < 2
		}
		else { mc.pol.is_non_owning_string_sink(name) }
	}
}

fn (mut mc MemoryChecker) wide_leak(expr &MemFlatNode, sev config.Severity) {
	mc.emit('mem-to-wide-buf-leak', sev, expr.pos.line_nr, expr.pos.col,
		'string.to_wide() buffer is not freed or transferred under -gc none')
}

fn (mut mc MemoryChecker) check_discarded_wide(raw &MemFlatNode) {
	sev := mc.gc_none_severity('mem-to-wide-buf-leak')
	if sev != .off {
		expr := pointer_value(raw)
		if mc.wide_call(expr) {
			mc.wide_leak(expr, sev)
		}
	}
}

fn (mc &MemoryChecker) unwrap_pointer_cast(raw &MemFlatNode) &MemFlatNode {
	mut expr := pointer_value(raw)
	for expr.kind == .cast_expr {
		expr = pointer_value(expr.expr)
	}
	return expr
}

fn (mc &MemoryChecker) is_libc_allocator_call(expr &MemFlatNode) bool {
	if expr.kind != .call_expr || expr.is_method || expr.has_local_callee || expr.is_static_method
		|| expr.or_block.kind != .absent || expr.language != .foreign {
		return false
	}
	if (expr.name == 'C.malloc' && expr.args.len == 1)
		|| (expr.name == 'C.calloc' && expr.args.len == 2)
		|| (expr.name == 'C.realloc' && expr.args.len == 2)
		|| (expr.name == 'C.aligned_alloc' && expr.args.len == 2)
		|| (expr.name == 'C.strdup' && expr.args.len == 1)
		|| (expr.name == 'C.strndup' && expr.args.len == 2) {
		return true
	}
	if expr.name == 'C.realpath' && expr.args.len == 2 {
		resolved := pointer_value(expr.args[1].expr)
		return resolved.kind == .nil
	}
	return false
}

fn (mc &MemoryChecker) pointer_allocator(expr &MemFlatNode) PointerAllocator {
	if expr.kind == .call_expr && !expr.is_method && !expr.has_local_callee
		&& !expr.is_static_method && expr.or_block.kind == .absent {
		if expr.language == .foreign {
			if expr.name == 'C._aligned_malloc' && expr.args.len == 2 {
				return .aligned_win
			}
			if mc.is_libc_allocator_call(expr) {
				return .libc
			}
		} else if expr.args.len == 1 && (expr.name == 'builtin.vcalloc'
			|| (expr.name == 'vcalloc' && !mc.local_vcalloc)) {
			return .standard
		}
	}
	if mc.libc_v_free_sev != .off && expr.kind == .cast_expr {
		inner := mc.unwrap_pointer_cast(expr)
		if mc.is_libc_allocator_call(inner) {
			return .libc_cast
		}
	}
	return .unknown
}

fn (mc &MemoryChecker) pointer_release(call &MemFlatNode) PointerRelease {
	if call.kind != .call_expr || call.is_method || call.has_local_callee || call.is_static_method
		|| call.args.len != 1 {
		return .unknown
	}
	if call.language == .foreign && call.name == 'C._aligned_free' {
		return .aligned_win
	}
	if call.name == 'C.free' {
		return .libc_free
	}
	if call.name == 'builtin.free' || (call.name == 'free' && !mc.local_free) {
		return .v_free
	}
	return .unknown
}

fn (mut mc MemoryChecker) check_pointer_mismatch(call &MemFlatNode, allocator PointerAllocator, release PointerRelease) {
	if mc.aligned_alloc_sev != .off
		&& ((allocator in [.standard, .libc] && release == .aligned_win)
			|| (allocator == .aligned_win && release in [.v_free, .libc_free])) {
		mc.emit('ffi-aligned-alloc-hazard', mc.aligned_alloc_sev, call.pos.line_nr, call.pos.col,
			'allocator and deallocator are incompatible; use _aligned_free only for _aligned_malloc')
	}
	if mc.libc_v_free_sev != .off && allocator in [.libc, .libc_cast] && release == .v_free {
		mc.emit('ffi-libc-v-free-mismatch', mc.libc_v_free_sev, call.pos.line_nr, call.pos.col,
			'libc allocation is released with V free(); use C.free() instead')
	}
}

fn is_posix_stat_os_call(name string, argc int) bool {
	return match name {
		'os.stat', 'os.lstat', 'os.is_dir', 'os.is_file', 'os.is_link', 'os.file_size',
		'os.is_executable', 'os.file_last_mod_unix', 'os.inode', 'os.rmdir_all',
		'os.ensure_folder_is_writable' {
			argc == 1
		}
		'os.mkdir_all' {
			argc == 1 || argc == 2
		}
		'os.same_file', 'os.copy_file', 'os.walk', 'os.walk_dir', 'os.mmap_open' {
			argc == 2
		}
		'os.cp' {
			argc == 2 || argc == 3
		}
		'os.cp_all', 'os.walk_with_context', 'os.posix_set_permission_bit' {
			argc == 3
		}
		else {
			false
		}
	}
}

fn (mut mc MemoryChecker) check_pointer_call(call &MemFlatNode) {
	if !mc.stat_excluded && !call.is_method && !call.has_local_callee
		&& call.language == .v && is_posix_stat_os_call(call.name, call.args.len) {
		mc.emit('mem-posix-stat-leak', mc.gc_none_severity('mem-posix-stat-leak'), call.pos.line_nr,
			call.pos.col,
			'V 0.5.3 can leak the libc stat buffer under -gc none (vlang/v#33522)')
	}
	if call.language == .foreign {
		sev := mc.gc_none_severity('mem-to-wide-buf-leak')
		if sev != .off {
			for i, arg in call.args {
				expr := pointer_value(arg.expr)
				if mc.wide_borrower(call.name, i) && mc.wide_call(expr) {
					mc.wide_leak(expr, sev)
				}
			}
		}
	}
	if mc.has_pointer_pair_checks() {
		release := mc.pointer_release(call)
		if release != .unknown {
			mc.check_pointer_mismatch(call, mc.pointer_allocator(pointer_value(call.args[0].expr)),
				release)
		}
	}
}

fn (mut mc MemoryChecker) check_pointer_assignment(stmt &MemFlatNode, rest []&MemFlatNode) {
	if stmt.lefts.len != stmt.rights.len {
		return
	}
	wide_sev := mc.gc_none_severity('mem-to-wide-buf-leak')
	for i, lhs in stmt.lefts {
		if lhs.kind != .ident {
			continue
		}
		rhs := pointer_value(stmt.rights[i])
		if lhs.is_blank_ident() {
			mc.check_discarded_wide(rhs)
			continue
		}
		if stmt.op != .decl_assign {
			continue
		}
		if wide_sev != .off && mc.wide_call(rhs) {
			flow := mc.pointer_scope(rest, PointerOwner{lhs, .wide})
			if flow.live || flow.leaked {
				mc.wide_leak(rhs, wide_sev)
			}
		} else if mc.has_pointer_pair_checks() {
			allocator := mc.pointer_allocator(rhs)
			if allocator != .unknown {
				mc.pointer_scope(rest, PointerOwner{lhs, allocator})
			}
		}
	}
}

fn pointer_is_binding(raw &MemFlatNode, binding &MemFlatNode) bool {
	expr := unwrap_par_expr(raw)
	return expr.kind == .ident && expr.binding == binding
}

fn (mc &MemoryChecker) pointer_mentions(node &MemFlatNode, binding &MemFlatNode) bool {
	return mc.pointer_reference(node, binding, false)
}

fn (mc &MemoryChecker) pointer_changes(node &MemFlatNode, owner PointerOwner) bool {
	return mc.pointer_reference(node, owner.binding, owner.allocator == .wide)
}

fn (mc &MemoryChecker) pointer_reference(node &MemFlatNode, binding &MemFlatNode, allow_wide_borrows bool) bool {
	if isnil(node) || node.pos.pos < binding.pos.pos || binding.references == 0 {
		return false
	}
	if node.kind == .ident && node.binding == binding {
		return true
	}
	if node.kind == .infix_expr && node.op in [.eq, .ne]
		&& ((pointer_value(node.left).kind == .nil && pointer_is_binding(node.right, binding))
			|| (pointer_value(node.right).kind == .nil && pointer_is_binding(node.left, binding))) {
		return false
	}
	if allow_wide_borrows && node.kind == .call_expr && node.language == .foreign {
		for i, arg in node.args {
			if mc.wide_borrower(node.name, i) && pointer_is_binding(arg.expr, binding) {
				continue
			}
			if mc.pointer_reference(arg.expr, binding, allow_wide_borrows) {
				return true
			}
		}
		for stmt in node.or_block.stmts {
			if mc.pointer_reference(stmt, binding, allow_wide_borrows) {
				return true
			}
		}
		return false
	}
	if node.kind == .assign_stmt && node.op != .decl_assign {
		for lhs in node.lefts {
			if mc.pointer_reference(lhs, binding, allow_wide_borrows) {
				return true
			}
		}
	}
	for child in [node.expr, node.left, node.right, node.arg, node.cond, node.index, node.low,
		node.high, node.extra, node.init, node.inc, node.cap_expr, node.len_expr, node.init_expr,
		node.update_expr]! {
		if child != node && child.kind != .empty_stmt && mc.pointer_reference(child, binding, allow_wide_borrows) {
			return true
		}
	}
	for children in [node.stmts, node.exprs, node.args, node.rights, node.branches, node.init_fields,
		node.inherited_vars, node.lockeds, node.indices, node.keys, node.vals, node.or_block.stmts]! {
		for child in children {
			if mc.pointer_reference(child, binding, allow_wide_borrows) {
				return true
			}
		}
	}
	return false
}

fn (mc &MemoryChecker) pointer_reassigned(node &MemFlatNode, binding &MemFlatNode) bool {
	if isnil(node) || node.pos.pos < binding.pos.pos || binding.references == 0 {
		return false
	}
	if node.kind == .assign_stmt && node.op != .decl_assign {
		for lhs in node.lefts {
			if pointer_is_binding(lhs, binding) {
				return true
			}
		}
	}
	for child in [node.expr, node.left, node.right, node.arg, node.cond, node.index, node.low,
		node.high, node.extra, node.init, node.inc, node.cap_expr, node.len_expr, node.init_expr,
		node.update_expr]! {
		if child != node && child.kind != .empty_stmt && mc.pointer_reassigned(child, binding) {
			return true
		}
	}
	for children in [node.stmts, node.exprs, node.args, node.rights, node.branches, node.init_fields,
		node.inherited_vars, node.lockeds, node.indices, node.keys, node.vals, node.or_block.stmts]! {
		for child in children {
			if mc.pointer_reassigned(child, binding) {
				return true
			}
		}
	}
	return false
}

fn (mc &MemoryChecker) returns_libc_tos(stmt &MemFlatNode, binding &MemFlatNode) &MemFlatNode {
	for raw in stmt.exprs {
		expr := pointer_value(raw)
		if expr.kind == .call_expr && !expr.is_method && !expr.has_local_callee
			&& expr.language == .v && expr.name in ['tos', 'tos2', 'tos3', 'builtin.tos', 'builtin.tos2',
			'builtin.tos3'] && expr.args.len >= 1 {
			first := mc.unwrap_pointer_cast(expr.args[0].expr)
			if pointer_is_binding(first, binding) {
				return expr
			}
		}
	}
	return unsafe { nil }
}

fn (mut mc MemoryChecker) pointer_scope(stmts []&MemFlatNode, owner PointerOwner) PointerFlow {
	mut leaked := false
	for i, stmt in stmts {
		if stmt.kind == .defer_stmt {
			if owner.allocator == .wide && mc.pointer_defer_frees(stmt.stmts, owner.binding) {
				return PointerFlow{ live: false, leaked: leaked }
			}
			if owner.allocator != .wide && mc.pointer_mentions(stmt, owner.binding) {
				mut changed := false
				for later in stmts[i + 1..] {
					if owner.allocator in [.libc, .libc_cast] {
						if mc.pointer_reassigned(later, owner.binding) {
							changed = true
							break
						}
					} else if mc.pointer_mentions(later, owner.binding) {
						changed = true
						break
					}
				}
				if !changed {
					mc.pointer_scope(stmt.stmts, owner)
				}
				return PointerFlow{ live: false, leaked: leaked }
			}
		}
		flow := mc.pointer_step(stmt, owner)
		leaked = leaked || flow.leaked
		if !flow.live {
			return PointerFlow{ live: false, leaked: leaked }
		}
	}
	return PointerFlow{ leaked: leaked }
}

fn (mc &MemoryChecker) pointer_defer_frees(stmts []&MemFlatNode, binding &MemFlatNode) bool {
	for stmt in stmts {
		if stmt.kind == .block && stmt.branches.len == 0 && mc.pointer_defer_frees(stmt.stmts, binding) {
			return true
		}
		if stmt.kind == .expr_stmt {
			call := pointer_value(stmt.expr)
			if mc.pointer_release(call) in [.v_free, .libc_free]
				&& pointer_is_binding(call.args[0].expr, binding) {
				return true
			}
		}
		if mc.pointer_mentions(stmt, binding) || stmt.kind in [.return_stmt, .goto_stmt, .branch_stmt] {
			return false
		}
	}
	return false
}

fn (mut mc MemoryChecker) pointer_branches(branches []&MemFlatNode, exhaustive bool, owner PointerOwner) PointerFlow {
	mut any_live := false
	mut all_live := true
	mut leaked := false
	mut fallthrough_live := true
	for branch in branches {
		if branch.cond.kind == .bool_literal && branch.cond.val == 'false' {
			continue
		}
		fallthrough_live = fallthrough_live && !mc.pointer_changes(branch.cond, owner)
		mut label_escapes := false
		for label in branch.exprs {
			label_escapes = label_escapes || mc.pointer_changes(label, owner)
		}
		flow := if !fallthrough_live || label_escapes {
			PointerFlow{ live: false }
		} else {
			mc.pointer_scope(branch.stmts, owner)
		}
		any_live = any_live || flow.live
		all_live = all_live && flow.live
		leaked = leaked || flow.leaked
		if branch.cond.kind == .bool_literal && branch.cond.val == 'true' {
			return PointerFlow{ live: if owner.allocator == .wide { any_live } else { all_live }, leaked: leaked }
		}
	}
	live := if owner.allocator in [.wide, .libc, .libc_cast] {
		any_live || (!exhaustive && fallthrough_live)
	} else {
		all_live
	}
	return PointerFlow{ live: live, leaked: leaked }
}

fn (mut mc MemoryChecker) pointer_step(stmt &MemFlatNode, owner PointerOwner) PointerFlow {
	match stmt.kind {
		.return_stmt {
			if mc.libc_v_free_sev != .off && owner.allocator in [.libc, .libc_cast] {
				tos_call := mc.returns_libc_tos(stmt, owner.binding)
				if !isnil(tos_call) {
					mc.emit('ffi-libc-v-free-mismatch', mc.libc_v_free_sev, tos_call.pos.line_nr,
						tos_call.pos.col,
						'libc allocation is returned as an owned V string via tos(); clone with tos_clone() and release with C.free()')
				}
			}
			return PointerFlow{
				live:   false
				leaked: owner.allocator == .wide
					&& !mc.pointer_changes(stmt, owner)
			}
		}
		.branch_stmt {
			return PointerFlow{
				live:   false
				leaked: owner.allocator == .wide
					&& !mc.pointer_changes(stmt, owner)
			}
		}
		.goto_stmt {
			return PointerFlow{ live: false }
		}
		.block {
			if stmt.branches.len > 0 {
				return mc.pointer_branches(stmt.branches, stmt.has_else, owner)
			}
			return mc.pointer_scope(stmt.stmts, owner)
		}
		.expr_stmt {
			expr := unwrap_par_expr(stmt.expr)
			match expr.kind {
				.if_expr {
					return mc.pointer_branches(expr.branches, expr.has_else, owner)
				}
				.match_expr {
					if !mc.pointer_mentions(expr.cond, owner.binding) {
						return mc.pointer_branches(expr.branches, true, owner)
					}
				}
				.unsafe_expr, .lock_expr {
					return mc.pointer_scope(expr.stmts, owner)
				}
				.call_expr {
					release := mc.pointer_release(expr)
					if release != .unknown
						&& (owner.allocator != .wide || release in [.v_free, .libc_free])
						&& pointer_is_binding(expr.args[0].expr, owner.binding) {
						mc.check_pointer_mismatch(expr, owner.allocator, release)
						return PointerFlow{ live: false }
					}
					if !expr.is_method && !expr.has_local_callee && expr.name in [
						'panic',
						'exit',
					] {
						return PointerFlow{ live: false }
					}
				}
				else {}
			}
		}
		else {}
	}
	return PointerFlow{ live: !mc.pointer_changes(stmt, owner) }
}

fn check_pointer_pairs(file_path string, src string, ast &flat.FlatAst, aligned_sev config.Severity, libc_v_free_sev config.Severity, findings []config.Finding) []config.Finding {
	has_aligned := aligned_sev != .off && (src.contains('_aligned_free') || src.contains('_aligned_malloc'))
	has_libc := libc_v_free_sev != .off
		&& (src.contains('C.malloc') || src.contains('C.calloc') || src.contains('C.realloc')
			|| src.contains('C.aligned_alloc') || src.contains('C.strdup')
			|| src.contains('C.strndup') || src.contains('C.realpath'))
	if !has_aligned && !has_libc {
		return findings
	}
	mut tree := mem_flat_tree(ast)
	defer { tree.release() }
	mut mc := MemoryChecker{
		tree:              tree
		file_path:         file_path
		src:               src
		aligned_alloc_sev: aligned_sev
		libc_v_free_sev:   libc_v_free_sev
		local_free:        pointer_builtin_shadowed(tree.root.stmts, 'free')
		local_vcalloc:     pointer_builtin_shadowed(tree.root.stmts, 'vcalloc')
		findings:          findings
	}
	mc.walk_stmts(tree.root.stmts)
	unsafe { mc.no_cap_decl_depth.free() }
	return mc.findings
}
