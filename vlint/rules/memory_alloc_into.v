module rules

import vlint.config

// check_into_direct_alloc reports direct heap allocations inside *_into functions,
// reusing the allocation classifiers from mem-loop-* rules.
fn check_into_direct_alloc(file_path string, src string, tree &MemFlatTree, pol config.Policy) []config.Finding {
	sev := pol.effective_severity('mem-into-direct-alloc', file_path)
	if sev == .off {
		return []config.Finding{}
	}
	mut out := []config.Finding{cap: 4}
	unsafe { out.flags.set(.noslices) }
	for stmt in tree.root.stmts {
		if stmt.kind == .fn_decl && !stmt.no_body && stmt.short_name.ends_with('_into') {
			mut str_vars := map[string]bool{}
			mut alloc_clone_vars := map[string]bool{}
			for p in stmt.params {
				if param_is_string(p) {
					str_vars[p.name] = true
					alloc_clone_vars[p.name] = true
				} else if is_allocating_clone_type(string(p.typ)) {
					alloc_clone_vars[p.name] = true
				}
			}
			walk_into_stmts(file_path, src, sev, tree, stmt.stmts, mut str_vars, mut
				alloc_clone_vars, mut out)
			unsafe {
				str_vars.free()
				alloc_clone_vars.free()
			}
		}
	}
	return out
}

fn is_allocating_clone_type(raw_typ string) bool {
	mut t := trim_ascii_spaces(raw_typ)
	for t.starts_with('&') {
		t = unsafe { t.substr_unsafe(1, t.len) }
	}
	return t == 'string' || t.starts_with('[]') || t.starts_with('map[')
}

fn is_zero_int_literal(raw &MemFlatNode) bool {
	if isnil(raw) {
		return false
	}
	u := unwrap_par_expr(raw)
	return u.kind == .integer_literal && (u.val == '0' || u.val == '')
}

fn array_init_allocates_in_into(raw &MemFlatNode) bool {
	if raw.is_fixed {
		return false
	}
	if raw.exprs.len > 0 {
		return true
	}
	has_nonzero_len := raw.has_len && !is_zero_int_literal(raw.len_expr)
	has_nonzero_cap := raw.has_cap && !is_zero_int_literal(raw.cap_expr)
	return has_nonzero_len || has_nonzero_cap
}

fn is_allocating_clone_receiver(tree &MemFlatTree, recv &MemFlatNode, alloc_clone_vars map[string]bool) bool {
	if isnil(recv) {
		return false
	}
	u := unwrap_par_expr(recv)
	if u.kind in [.string_literal, .string_inter_literal, .array_init, .map_init] {
		return true
	}
	if u.kind == .ident && u.name in alloc_clone_vars {
		return true
	}
	typ := string(tree.memory_expr_type(u, 8))
	return typ != '' && is_allocating_clone_type(typ)
}

fn emit_into_alloc(file_path string, src string, sev config.Severity, line0 int, col0 int, msg string, mut out []config.Finding) {
	line := line0 + 1
	col := col0 + 1
	line_txt := mem_flat_line_at(src, line)
	out << config.Finding{
		file:        file_path
		line:        line
		col:         col
		rule_id:     'mem-into-direct-alloc'
		severity:    sev
		message:     msg
		fingerprint: config.make_fingerprint(file_path, 'mem-into-direct-alloc', line_txt)
	}
}

fn walk_into_stmts(file_path string, src string, sev config.Severity, tree &MemFlatTree, stmts []&MemFlatNode, mut str_vars map[string]bool, mut alloc_clone_vars map[string]bool, mut out []config.Finding) {
	for stmt in stmts {
		if isnil(stmt) {
			continue
		}
		match stmt.kind {
			.expr_stmt {
				walk_into_expr(file_path, src, sev, tree, stmt.expr, str_vars, alloc_clone_vars, mut
					out)
			}
			.return_stmt {
				for e in stmt.exprs {
					walk_into_expr(file_path, src, sev, tree, e, str_vars, alloc_clone_vars, mut out)
				}
			}
			.assert_stmt {
				walk_into_expr(file_path, src, sev, tree, stmt.expr, str_vars, alloc_clone_vars, mut
					out)
			}
			.assign_stmt {
				if stmt.op == .plus_assign && stmt.lefts.len == 1 && stmt.rights.len == 1 {
					lhs0 := stmt.lefts[0]
					if lhs0.kind == .ident && (lhs0.name in str_vars
						|| top_level_rhs_is_string_concat(stmt.rights[0])) {
						emit_into_alloc(file_path, src, sev, stmt.pos.line_nr, stmt.pos.col,
							"string '+=' inside *_into function allocates a heap string; write into the caller buffer",
							mut out)
					}
				}
				for rhs in stmt.rights {
					walk_into_expr(file_path, src, sev, tree, rhs, str_vars, alloc_clone_vars, mut
						out)
				}
				if stmt.op == .decl_assign && stmt.lefts.len == 1 && stmt.rights.len == 1 {
					lhs0 := stmt.lefts[0]
					if lhs0.kind == .ident {
						if top_level_rhs_is_string_concat(stmt.rights[0]) {
							str_vars[lhs0.name] = true
							alloc_clone_vars[lhs0.name] = true
						} else {
							rtyp := string(tree.memory_expr_type(stmt.rights[0], 8))
							if rtyp != '' && is_allocating_clone_type(rtyp) {
								alloc_clone_vars[lhs0.name] = true
							}
						}
					}
				}
			}
			.block, .unsafe_expr, .lock_expr, .defer_stmt {
				walk_into_stmts(file_path, src, sev, tree, stmt.stmts, mut str_vars, mut
					alloc_clone_vars, mut out)
			}
			.for_stmt, .for_c_stmt, .for_in_stmt {
				walk_into_expr(file_path, src, sev, tree, stmt.cond, str_vars, alloc_clone_vars, mut
					out)
				walk_into_stmts(file_path, src, sev, tree, stmt.stmts, mut str_vars, mut
					alloc_clone_vars, mut out)
			}
			.if_expr, .match_expr {
				walk_into_expr(file_path, src, sev, tree, stmt.cond, str_vars, alloc_clone_vars, mut
					out)
				for br in stmt.branches {
					walk_into_branch(file_path, src, sev, tree, br, str_vars, alloc_clone_vars, mut
						out)
				}
			}
			else {}
		}
	}
}

fn walk_into_branch(file_path string, src string, sev config.Severity, tree &MemFlatTree, br &MemFlatNode, str_vars map[string]bool, alloc_clone_vars map[string]bool, mut out []config.Finding) {
	walk_into_expr(file_path, src, sev, tree, br.cond, str_vars, alloc_clone_vars, mut out)
	mut local_str := str_vars.clone()
	mut local_clone := alloc_clone_vars.clone()
	walk_into_stmts(file_path, src, sev, tree, br.stmts, mut local_str, mut local_clone, mut out)
	unsafe {
		local_str.free()
		local_clone.free()
	}
}

fn walk_into_expr(file_path string, src string, sev config.Severity, tree &MemFlatTree, raw &MemFlatNode, str_vars map[string]bool, alloc_clone_vars map[string]bool, mut out []config.Finding) {
	if isnil(raw) {
		return
	}
	match raw.kind {
		.array_init {
			if array_init_allocates_in_into(raw) {
				emit_into_alloc(file_path, src, sev, raw.pos.line_nr, raw.pos.col,
					'dynamic slice allocation inside *_into function; reuse the caller-supplied buffer',
					mut out)
			}
			walk_into_expr(file_path, src, sev, tree, raw.len_expr, str_vars, alloc_clone_vars, mut
				out)
			walk_into_expr(file_path, src, sev, tree, raw.cap_expr, str_vars, alloc_clone_vars, mut
				out)
			walk_into_expr(file_path, src, sev, tree, raw.init_expr, str_vars, alloc_clone_vars, mut
				out)
			for e in raw.exprs {
				walk_into_expr(file_path, src, sev, tree, e, str_vars, alloc_clone_vars, mut out)
			}
		}
		.struct_init {
			if raw.has_update_expr {
				walk_into_expr(file_path, src, sev, tree, raw.update_expr, str_vars,
					alloc_clone_vars, mut out)
			}
			for field in raw.init_fields {
				fexpr := if !isnil(field.expr) { field.expr } else { field }
				walk_into_expr(file_path, src, sev, tree, fexpr, str_vars, alloc_clone_vars, mut
					out)
			}
		}
		.string_inter_literal {
			emit_into_alloc(file_path, src, sev, raw.pos.line_nr, raw.pos.col,
				'string interpolation inside *_into function allocates a heap string; format into the caller buffer',
				mut out)
			for e in raw.exprs {
				walk_into_expr(file_path, src, sev, tree, e, str_vars, alloc_clone_vars, mut out)
			}
		}
		.infix_expr {
			if raw.op == .plus && (top_level_rhs_is_string_concat(raw)
				|| (raw.left.kind == .ident && raw.left.name in str_vars)
				|| (raw.right.kind == .ident && raw.right.name in str_vars)) {
				emit_into_alloc(file_path, src, sev, raw.pos.line_nr, raw.pos.col,
					'string concatenation inside *_into function allocates a heap string; write into the caller buffer',
					mut out)
			} else {
				walk_into_expr(file_path, src, sev, tree, raw.left, str_vars, alloc_clone_vars, mut
					out)
				walk_into_expr(file_path, src, sev, tree, raw.right, str_vars, alloc_clone_vars, mut
					out)
			}
		}
		.call_expr {
			if raw.is_method && ((raw.name == 'clone'
				&& is_allocating_clone_receiver(tree, raw.left, alloc_clone_vars))
				|| is_allocating_loop_method(raw.name)) {
				emit_into_alloc(file_path, src, sev, raw.pos.line_nr, raw.pos.col,
					'allocating method call inside *_into function; write into the caller buffer',
					mut out)
			}
			walk_into_expr(file_path, src, sev, tree, raw.left, str_vars, alloc_clone_vars, mut out)
			for arg in raw.args {
				aexpr := if !isnil(arg.expr) { arg.expr } else { arg }
				walk_into_expr(file_path, src, sev, tree, aexpr, str_vars, alloc_clone_vars, mut out)
			}
			if raw.or_block.kind == .block {
				mut local_str := str_vars.clone()
				mut local_clone := alloc_clone_vars.clone()
				walk_into_stmts(file_path, src, sev, tree, raw.or_block.stmts, mut local_str, mut
					local_clone, mut out)
				unsafe {
					local_str.free()
					local_clone.free()
				}
			}
		}
		.par_expr, .cast_expr, .as_cast, .dump_expr, .likely, .selector_expr, .postfix_expr {
			walk_into_expr(file_path, src, sev, tree, raw.expr, str_vars, alloc_clone_vars, mut out)
		}
		.prefix_expr {
			walk_into_expr(file_path, src, sev, tree, raw.right, str_vars, alloc_clone_vars, mut
				out)
		}
		.index_expr {
			walk_into_expr(file_path, src, sev, tree, raw.left, str_vars, alloc_clone_vars, mut out)
			walk_into_expr(file_path, src, sev, tree, raw.index, str_vars, alloc_clone_vars, mut out)
		}
		.if_expr, .match_expr {
			walk_into_expr(file_path, src, sev, tree, raw.cond, str_vars, alloc_clone_vars, mut out)
			for br in raw.branches {
				walk_into_branch(file_path, src, sev, tree, br, str_vars, alloc_clone_vars, mut out)
			}
		}
		.unsafe_expr, .block {
			mut local_str := str_vars.clone()
			mut local_clone := alloc_clone_vars.clone()
			walk_into_stmts(file_path, src, sev, tree, raw.stmts, mut local_str, mut local_clone,
				mut out)
			unsafe {
				local_str.free()
				local_clone.free()
			}
		}
		else {}
	}
}
