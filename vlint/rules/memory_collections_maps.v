module rules

import v.flat
import vlint.config
import strings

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

struct MapExitLoop {
	parent   int // enclosing loop in the same function, -1 for none
	depth    int
	same_map int    // enclosing loop over the same map, -1 for none
	key      string // owned storage key of a two-variable for-in container, else ''
	label    string
	cond     &MemFlatNode
mut:
	deletes bool // the body deletes from the iterated map, so V iterates over a copy
}

struct MapExit {
	loop   int // innermost loop around the exit
	target int // depth of the outermost loop whose release the exit skips
	line   int
	col    int
}

// MapExitScan walks a file once. Whether a loop copies its map is known only after
// its whole body, so exits are collected first and judged at the end. The type of
// the container is read only for loops that delete from it.
struct MapExitScan {
	tree    &MemFlatTree
	layouts &StructLayouts
	dir     string // view of the linted path, for struct index keys
	mod     string // view of the module name, for struct index keys
mut:
	loops      []MapExitLoop
	exits      []MapExit
	active     map[string]int // storage key -> innermost loop iterating it
	labels     map[string]int // label -> innermost loop carrying it
	current    int = -1 // innermost loop
	captured   map[string]bool // captures of the current function literal -> `mut`
	base       int             // first loop of the current function
	keyed      int             // enclosing loops with a key in the current function
	propagates bool
	recorded   bool // the current statement already has an exit
}

fn map_storage_expr(raw &MemFlatNode) &MemFlatNode {
	mut cur := unsafe { &MemFlatNode(raw) }
	for !isnil(cur) && cur.or_block.kind == .absent {
		if cur.kind in [.par_expr, .cast_expr, .as_cast, .expr_stmt] {
			cur = cur.expr
		} else if cur.kind == .prefix_expr && cur.op in [.amp, .mul] {
			cur = cur.right
		} else {
			break
		}
	}
	return cur
}

fn (t &MemFlatTree) is_map_type(typ MemFlatType) bool {
	mut current := typ
	for _ in 0 .. 4 {
		current = t.fully_unaliased_type(MemFlatType(current.idx()))
	}
	return t.sym(current).kind == .map
}

fn (t &MemFlatTree) iterates_map(raw &MemFlatNode, fuel int) bool {
	if fuel == 0 {
		return false
	}
	expr := map_storage_expr(raw)
	if isnil(expr) {
		return false
	}
	if expr.kind == .map_init {
		return true
	}
	typ := t.memory_expr_type(expr, 12)
	if typ.idx() != '' {
		return t.is_map_type(typ)
	}
	if expr.kind == .ident {
		// An untyped map literal has no type text; follow the local to it.
		if binding := expr.bound_var() {
			return t.iterates_map(binding.expr, fuel - 1)
		}
	} else if expr.kind == .selector_expr {
		// A generic receiver is typed Box[T] while the declaration is Box.
		owner := t.memory_expr_type(expr.expr, 12)
		info := t.sym(MemFlatType(strip_generic_type_base(string(owner))))
		for field in info.fields {
			if field.name == expr.field_name {
				return t.is_map_type(field.typ)
			}
		}
	}
	return false
}

// lowers_to_temporary reports a binding that V 0.5.3 reaches through an implicit
// dereference: a delete through it goes via a temporary and no map copy is made.
// direct says that the binding is the map itself, not the root of a field chain.
fn (s &MapExitScan) lowers_to_temporary(expr &MemFlatNode, direct bool) bool {
	binding := expr.bound_var() or { return false }
	// The parser marks an explicit `mut x &T` parameter with the `&` operator.
	mut_pointer_param := binding.is_arg && binding.is_mut && binding.op == .amp
	if is_mut := s.captured[expr.name] {
		// A literal gets a plain copy of a capture by value. A `mut` capture keeps
		// parameters and pointers as pointers, and holds any other value itself.
		return is_mut && (mut_pointer_param
			|| (direct && !binding.is_arg && !s.tree.memory_expr_type(binding, 8).is_any_kind_of_pointer()))
	}
	if !isnil(binding.decl) && binding.decl.kind == .for_in_stmt {
		return binding.decl.val_is_mut && voidptr(binding.decl.left) == voidptr(binding)
			&& (direct || s.tree.memory_expr_type(binding, 8).is_any_kind_of_pointer())
	}
	return mut_pointer_param
}

// write_map_storage_key mirrors the compiler: only names and field chains identify
// a map, and a parenthesis or dereference inside a chain does not.
fn (s &MapExitScan) write_map_storage_key(expr &MemFlatNode, direct bool, mut sb strings.Builder) bool {
	if isnil(expr) || expr.or_block.kind != .absent {
		return false
	}
	if expr.kind == .ident {
		sb.write_string(expr.name)
		return expr.name != '' && !s.lowers_to_temporary(expr, direct)
	}
	if expr.kind != .selector_expr || !s.write_map_storage_key(expr.expr, false, mut sb) {
		return false
	}
	sb.write_u8(`.`)
	sb.write_string(expr.field_name)
	return true
}

// map_storage_key returns an owned key, or '' when the expression does not name a
// map that the loop would copy.
fn (s &MapExitScan) map_storage_key(raw &MemFlatNode) string {
	mut sb := strings.new_builder(32)
	defer { unsafe { sb.free() } }
	if !s.write_map_storage_key(map_storage_expr(raw), true, mut sb) {
		return ''
	}
	return copy_collections_builder(mut sb)
}

// layout_struct_key names the struct type of expr in the cross-file struct index,
// following by-value fields. The result is owned, or '' when the type is unknown.
fn (s &MapExitScan) layout_struct_key(expr &MemFlatNode, fuel int) string {
	typ := s.tree.memory_expr_type(expr, 12)
	if typ.idx() != '' {
		mut name := strip_generic_type_base(string(typ))
		if name.len > s.mod.len && name[s.mod.len] == `.` && name.starts_with(s.mod) {
			name = unsafe { name.substr_unsafe(s.mod.len + 1, name.len) }
		}
		key := struct_layout_key(s.dir, s.mod, name)
		if key in s.layouts.structs {
			return key
		}
		unsafe { key.free() }
		return ''
	}
	if fuel == 0 || expr.kind != .selector_expr {
		return ''
	}
	owner := s.layout_struct_key(expr.expr, fuel - 1)
	if owner == '' {
		return ''
	}
	defer { unsafe { owner.free() } }
	dir, mod := key_split_dir_mod(owner)
	for field in s.layouts.structs[owner].map_fields {
		if field.name == expr.field_name && !field.direct_map {
			return s.layouts.resolve_target_struct_key(dir, mod, field.target_mod,
				field.target_type)
		}
	}
	return ''
}

// layout_map_field finds a map field of a struct declared in another file of the module.
fn (s &MapExitScan) layout_map_field(expr &MemFlatNode) bool {
	if isnil(s.layouts) || expr.kind != .selector_expr {
		return false
	}
	owner := s.layout_struct_key(expr.expr, 4)
	if owner == '' {
		return false
	}
	defer { unsafe { owner.free() } }
	for field in s.layouts.structs[owner].map_fields {
		if field.name == expr.field_name {
			return field.direct_map
		}
	}
	return false
}

fn (mut s MapExitScan) record(target int, pos MemFlatPos) {
	if s.keyed == 0 || s.recorded {
		return
	}
	s.recorded = true
	s.exits << MapExit{
		loop:   s.current
		target: target
		line:   pos.line_nr
		col:    pos.col
	}
}

fn (mut s MapExitScan) stmts(stmts []&MemFlatNode) {
	recorded := s.recorded
	mut label := ''
	for stmt in stmts {
		s.recorded = false
		if stmt.kind in [.for_stmt, .for_c_stmt, .for_in_stmt] {
			s.loop_stmt(stmt, label)
		} else {
			s.visit(stmt)
		}
		label = if stmt.kind == .goto_label { stmt.name } else { '' }
	}
	s.recorded = recorded
}

fn (mut s MapExitScan) loop_stmt(n &MemFlatNode, label string) {
	// The header runs outside this loop.
	s.visit(n.init)
	s.visit(n.cond)
	s.visit(n.high)
	s.visit(n.inc)
	key := if n.kind == .for_in_stmt && !n.is_range && n.key_var != '' {
		s.map_storage_key(n.cond)
	} else {
		''
	}
	parent := s.current
	index := s.loops.len
	outer_same := if key != '' { s.active[key] or { -1 } } else { -1 }
	outer_label := if label != '' { s.labels[label] or { -1 } } else { -1 }
	s.loops << MapExitLoop{
		parent:   parent
		depth:    if parent >= 0 { s.loops[parent].depth + 1 } else { 1 }
		same_map: if outer_same >= s.base { outer_same } else { -1 }
		key:      key
		label:    label
		cond:     n.cond
	}
	if key != '' {
		s.active[key] = index
		s.keyed++
	}
	if label != '' {
		s.labels[label] = index
	}
	s.current = index
	s.stmts(n.stmts)
	s.current = parent
	if label != '' {
		s.labels[label] = outer_label
	}
	if key != '' {
		s.keyed--
		s.active[key] = outer_same
		same := s.loops[index].same_map
		if same >= 0 && s.loops[index].deletes {
			s.loops[same].deletes = true
		}
	}
}

// Deletes and exits inside a function literal belong to the literal alone.
fn (mut s MapExitScan) function(n &MemFlatNode) {
	current := s.current
	base := s.base
	keyed := s.keyed
	propagates := s.propagates
	s.current = -1
	s.base = s.loops.len
	s.keyed = 0
	// Without an option or result type (main, tests) a propagation panics.
	s.propagates = n.return_type.has_option_or_result()
	// A literal sees only what it captures; a declaration captures nothing.
	mut captured := s.captured.move()
	for capture in n.inherited_vars {
		s.captured[capture.name] = capture.is_mut
	}
	s.stmts(n.stmts)
	unsafe { s.captured.free() }
	s.captured = captured.move()
	unsafe { captured.free() }
	s.current = current
	s.base = base
	s.keyed = keyed
	s.propagates = propagates
}

fn (mut s MapExitScan) branch(n &MemFlatNode) {
	// A plain break or continue stays in its own loop, which then releases the copy.
	if n.label == '' {
		return
	}
	index := s.labels[n.label] or { return }
	if index < s.base {
		return
	}
	// V places a labelled break target after the release, even for the loop's own label.
	after := if n.op == .key_continue { 1 } else { 0 }
	s.record(s.loops[index].depth + after, n.pos)
}

fn (mut s MapExitScan) delete_call(receiver &MemFlatNode) {
	if s.keyed == 0 {
		return
	}
	key := s.map_storage_key(receiver)
	if key == '' {
		return
	}
	defer { unsafe { key.free() } }
	index := s.active[key] or { return }
	if index >= s.base {
		s.loops[index].deletes = true
	}
}

fn (mut s MapExitScan) visit_all(nodes []&MemFlatNode) {
	for node in nodes {
		s.visit(node)
	}
}

// visit follows syntax edges only: identifiers also link back to their initializers.
fn (mut s MapExitScan) visit(n &MemFlatNode) {
	if isnil(n) || voidptr(n) == voidptr(s.tree.empty) {
		return
	}
	match n.kind {
		.fn_decl, .anon_fn {
			s.function(n)
			return
		}
		.lambda_expr {
			return
		}
		.for_stmt, .for_c_stmt, .for_in_stmt {
			s.loop_stmt(n, '')
			return
		}
		.branch_stmt {
			s.branch(n)
			return
		}
		.return_stmt {
			s.record(1, n.pos)
		}
		.call_expr {
			if n.is_method && n.name == 'delete' {
				s.delete_call(n.left)
			}
		}
		else {}
	}
	if s.propagates && (n.or_block.kind == .propagate || n.or_mode == .propagate) {
		s.record(1, if n.or_block.kind == .propagate { n.or_block.pos } else { n.pos })
	}
	if n.kind != .ident && !n.is_unsafe {
		s.visit(n.expr)
	}
	for child in [n.left, n.right, n.init, n.cond, n.inc, n.extra, n.arg, n.low, n.high, n.cap_expr,
		n.len_expr, n.init_expr, n.update_expr]! {
		s.visit(child)
	}
	if n.indices.len == 0 {
		s.visit(n.index)
	}
	if n.branches.len > 0 {
		s.visit_all(n.branches)
	} else if n.kind != .or_expr {
		s.stmts(n.stmts)
	}
	for children in [n.exprs, n.args, n.lefts, n.rights, n.fields, n.init_fields, n.lockeds, n.indices,
		n.keys, n.vals, n.fwidth_exprs, n.precision_exprs]! {
		s.visit_all(children)
	}
	s.stmts(n.or_block.stmts)
}

// report emits the leaking exits. It indexes the source lines once: looking each
// line up from the start of the file would be quadratic in the number of exits.
fn (s &MapExitScan) report(copying []int, sev config.Severity, mut mc MemoryChecker) {
	mut starts := []int{cap: 64}
	mut first := map[int]int{} // line -> its first finding, to fingerprint a line once
	unsafe { starts.flags.set(.noslices) }
	defer {
		unsafe {
			starts.free()
			first.free()
		}
	}
	for exit in s.exits {
		if copying[exit.loop] < exit.target {
			continue
		}
		if starts.len == 0 {
			starts << 0
			for i, b in mc.src {
				if b == `\n` {
					starts << i + 1
				}
			}
		}
		line := exit.line + 1
		mut fingerprint := ''
		if at := first[line] {
			fingerprint = mc.findings[at].fingerprint.clone()
		} else {
			start := starts[exit.line]
			mut end := if line < starts.len { starts[line] - 1 } else { mc.src.len }
			if line < starts.len && end > start && mc.src[end - 1] == `\r` {
				end--
			}
			text := unsafe { mc.src.substr_unsafe(start, end) }
			fingerprint = config.make_fingerprint(mc.file_path, 'mem-map-delete-exit-leak', text)
			first[line] = mc.findings.len
		}
		mc.findings << config.Finding{
			file:        mc.file_path
			line:        line
			col:         exit.col + 1
			rule_id:     'mem-map-delete-exit-leak'
			severity:    sev
			message:     'this exit skips the release of the map copy V 0.5.3 makes for this loop (it deletes from the iterated map), leaking it under -gc none; record the result, break, and return after the loop, or collect the keys and delete after the loop'
			fingerprint: fingerprint
			related:     []config.RelatedLocation{}
		}
	}
}

// mem-map-delete-exit-leak: V 0.5.3 iterates over a copy of a map whose loop body deletes
// from it, and releases the copy after the loop. Exits that jump past that point leak it.
fn check_map_delete_exit_leaks(tree &MemFlatTree, sev config.Severity, mut mc MemoryChecker, layouts &StructLayouts) {
	mut s := MapExitScan{
		tree:     tree
		layouts:  unsafe { layouts }
		dir:      struct_layout_dir(mc.file_path)
		mod:      if isnil(tree.ast) { 'main' } else { struct_layout_module(tree.ast) }
		loops:    []MapExitLoop{cap: 16}
		exits:    []MapExit{cap: 16}
		active:   map[string]int{}
		labels:   map[string]int{}
		captured: map[string]bool{}
	}
	unsafe {
		s.loops.flags.set(.noslices)
		s.exits.flags.set(.noslices)
	}
	s.stmts(tree.root.stmts)
	// Depth of the innermost copying loop around each loop; parents come first.
	mut copying := []int{cap: s.loops.len}
	for loop in s.loops {
		copying << if loop.deletes
			&& (tree.iterates_map(loop.cond, 8) || s.layout_map_field(map_storage_expr(loop.cond))) {
			loop.depth
		} else if loop.parent >= 0 {
			copying[loop.parent]
		} else {
			0
		}
	}
	s.report(copying, sev, mut mc)
	unsafe {
		copying.free()
		for loop in s.loops {
			loop.key.free()
		}
		s.loops.free()
		s.exits.free()
		s.active.free()
		s.labels.free()
		s.captured.free()
	}
}
