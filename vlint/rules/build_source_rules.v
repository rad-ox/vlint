module rules

import v.flat
import v.token
import vlint.config

struct ProdScanFlags {
mut:
	prod            bool
	expect_cflags   bool
	expansions_left int = 512
}

fn (mut flags ProdScanFlags) scan_v_args(text string, global map[string]BuildFlagValue, local map[string]BuildFlagValue, depth int) {
	if depth > 16 {
		return
	}
	mut start := 0
	for start < text.len {
		if text[start] in [` `, `\t`, `\n`, `\r`, `\\`] {
			start++
			continue
		}
		quote := text[start]
		quoted := quote in [`'`, `"`]
		word_start := if quoted { start + 1 } else { start }
		mut end := word_start
		for end < text.len && (if quoted {
			text[end] != quote
		} else {
			!build_word_break(text[end])
		}) {
			end++
		}
		word := unsafe { text.substr_unsafe(word_start, end) }
		start = if quoted || end == start { end + 1 } else { end }
		close := build_variable_end(word, 0)
		if close >= 0 && close == word.len - 1 && flags.expansions_left > 0 {
			name := unsafe { word.substr_unsafe(2, close) }
			val := local[name] or { global[name] }
			if val.text != '' {
				flags.expansions_left--
				if quoted && flags.expect_cflags {
					flags.expect_cflags = false
				} else {
					flags.scan_v_args(val.text, global, local, depth + 1)
				}
			}
		} else if flags.expect_cflags {
			flags.expect_cflags = false
		} else if word == '-cflags' || word == '-ldflags' || word == '-o' || word == '-path' {
			flags.expect_cflags = true
		} else if word == '-prod' {
			flags.prod = true
		} else if word in ['run', 'test'] {
			break
		}
	}
}

fn recipe_uses_prod(command string, global map[string]BuildFlagValue, local map[string]BuildFlagValue) bool {
	mut start := 0
	for start < command.len {
		end := next_build_shell_break(command, start)
		part := unsafe { command.substr_unsafe(start, end) }
		if args := build_compiler_args(part, true) {
			mut flags := ProdScanFlags{}
			vflags := local['VFLAGS'] or { global['VFLAGS'] }
			flags.scan_v_args(vflags.text, global, local, 0)
			flags.scan_v_args(args, global, local, 0)
			if flags.prod {
				return true
			}
		}
		if end < command.len && command[end] == `#` {
			break
		}
		start = end + 1
	}
	return false
}

// build_sources_use_prod reports whether any policy build file contains a V -prod build command.
pub fn build_sources_use_prod(build_sources map[string]string) bool {
	for _, content in build_sources {
		mut vars := build_flag_variables(content)
		defer { vars.free() }
		mut target := ''
		mut pos := 0
		mut command_end := -1
		for pos < content.len {
			mut end := pos
			for end < content.len && content[end] != `\n` {
				end++
			}
			mut line_end := end
			if line_end > pos && content[line_end - 1] == `\r` {
				line_end--
			}
			raw_line := unsafe { content.substr_unsafe(pos, line_end) }
			if pos > command_end {
				command_end = build_command_end(content, pos)
				command := trim_ascii_spaces(unsafe { content.substr_unsafe(pos, command_end) })
				if command.len > 0 && command[0] != `#` {
					if raw_line.len > 0 && raw_line[0] != `\t` && vars.scoped.len > 0 {
						target = build_recipe_target(command) or { target }
					}
					mut local := scoped_build_flags(target, vars)
					matched := recipe_uses_prod(command, vars.global, local)
					free_build_flag_values(mut local)
					if matched {
						return true
					}
				}
			}
			pos = if end < content.len { end + 1 } else { content.len }
		}
	}
	return false
}

fn is_test_source_path(file_path string) bool {
	return file_path.ends_with('_test.v') || file_path.ends_with('_test.c.v')
}

fn emit_build_finding(file_path string, src string, ast &flat.FlatAst, rule_id string, sev config.Severity, pos token.Pos, msg string, mut out []config.Finding) {
	line0, col0 := flat_pos_line_col(ast, src, pos)
	line_text := config.line_at(src, line0 + 1)
	defer { unsafe { line_text.free() } }
	out << config.Finding{
		file:        file_path
		line:        line0 + 1
		col:         col0 + 1
		rule_id:     rule_id
		severity:    sev
		message:     msg
		fingerprint: config.make_fingerprint(file_path, rule_id, line_text)
	}
}

// check_prod_asserts reports assert statements in non-test files when the build profile uses -prod.
pub fn check_prod_asserts(file_path string, src string, ast &flat.FlatAst, pol config.Policy, prod_mode bool) []config.Finding {
	if !prod_mode || is_test_source_path(file_path) {
		return []config.Finding{}
	}
	sev := pol.effective_severity('build-prod-assert-hazard', file_path)
	if sev == .off {
		return []config.Finding{}
	}
	mut out := []config.Finding{cap: 4}
	unsafe { out.flags.set(.noslices) }
	for raw_id in ast.file_node_ids {
		walk_prod_asserts(file_path, src, ast, sev, flat.NodeId(raw_id), mut out)
	}
	return out
}

fn walk_prod_asserts(file_path string, src string, ast &flat.FlatAst, sev config.Severity, id flat.NodeId, mut out []config.Finding) {
	if id < 0 {
		return
	}
	n := ast.node(id)
	if n.kind == .assert_stmt {
		emit_build_finding(file_path, src, ast, 'build-prod-assert-hazard', sev, n.pos,
			'assert is stripped in V -prod builds; replace with an explicit error return or panic check', mut
			out)
		return
	}
	for child in ast.children_of(n) {
		walk_prod_asserts(file_path, src, ast, sev, child, mut out)
	}
}

struct SumTypeRecord {
	variants []string
}

// TypeAliases indexes intra-root type alias targets and sum-type variant lists.
pub struct TypeAliases {
mut:
	aliases   map[string]string
	sum_types []SumTypeRecord
	colliding map[string]bool
	finalized bool
}

// free releases owned alias keys, values, sum-type records, and collision keys.
pub fn (mut idx TypeAliases) free() {
	unsafe {
		for _, v in idx.aliases {
			v.free()
		}
		idx.aliases.free()
		for st in idx.sum_types {
			for v in st.variants {
				v.free()
			}
			(&array(&st.variants)).free()
		}
		idx.sum_types.free()
		idx.colliding.free()
	}
}

fn is_builtin_type_name(name string) bool {
	return name in ['int', 'i8', 'i16', 'i32', 'i64', 'i128', 'u8', 'u16', 'u32', 'u64', 'u128',
		'f32', 'f64', 'bool', 'string', 'byte', 'rune', 'voidptr', 'charptr', 'byteptr', 'usize',
		'isize', 'any', 'nil', 'none', 'chan', 'void']!
}

fn collect_file_import_aliases(a &flat.FlatAst) map[string]string {
	mut imports := map[string]string{}
	for file_id in a.file_node_ids {
		for id in a.children_of(a.node(flat.NodeId(file_id))) {
			n := a.node(id)
			if n.kind == .import_decl {
				target := short_fn_name(n.value)
				alias := n.typ_text()
				imports[if alias == '' { target } else { alias }] = target
			}
		}
	}
	return imports
}

fn qualified_type_key(mod string, raw_name string, imports map[string]string) string {
	name := trim_ascii_spaces(raw_name)
	if name == '' {
		return ''.clone()
	}
	dot := name.index_u8(`.`)
	if dot >= 0 {
		prefix := unsafe { name.substr_unsafe(0, dot) }
		suffix := unsafe { name.substr_unsafe(dot + 1, name.len) }
		resolved_mod := imports[prefix] or { prefix }
		return '${resolved_mod}.${suffix}'
	}
	if is_builtin_type_name(name) || mod == '' {
		return name.clone()
	}
	return '${mod}.${name}'
}

fn node_source_type_text(src string, n &flat.Node) string {
	vt := n.value_text()
	if vt != '' {
		return trim_ascii_spaces(vt)
	}
	tt := n.typ_text()
	if tt != '' {
		return trim_ascii_spaces(tt)
	}
	if n.pos.offset >= 0 && n.pos.end > n.pos.offset && n.pos.end <= src.len {
		return trim_ascii_spaces(unsafe { src.substr_unsafe(n.pos.offset, n.pos.end) })
	}
	return ''
}

// collect indexes type aliases and sum-type variants from one parsed AST unit.
pub fn (mut idx TypeAliases) collect(path string, src string, a &flat.FlatAst) {
	_ = path
	idx.finalized = false
	mod := comptime_module(a)
	imports := collect_file_import_aliases(a)
	defer { unsafe { imports.free() } }
	for raw_id in a.file_node_ids {
		for id in a.children_of(a.node(flat.NodeId(raw_id))) {
			n := a.node(id)
			if n.kind != .type_decl {
				continue
			}
			children := a.children_of(n)
			if children.len == 0 {
				target := trim_ascii_spaces(n.typ_text())
				if n.value != '' && target != '' && !target.starts_with('fn ')
					&& !target.starts_with('fn(') {
					key := qualified_type_key(mod, n.value, imports)
					if key !in idx.aliases {
						idx.aliases[key] = qualified_type_key(mod, target, imports)
					}
					unsafe { key.free() }
				}
			} else if children.len >= 2 {
				mut variants := []string{cap: children.len}
				unsafe { variants.flags.set(.noslices) }
				for child_id in children {
					vname := node_source_type_text(src, a.node(child_id))
					if vname != '' {
						variants << qualified_type_key(mod, vname, imports)
					}
				}
				if variants.len >= 2 {
					if idx.sum_types.cap == 0 {
						idx.sum_types = []SumTypeRecord{cap: 4}
						unsafe { idx.sum_types.flags.set(.noslices) }
					}
					idx.sum_types << SumTypeRecord{
						variants: variants
					}
				} else {
					unsafe {
						for v in variants {
							v.free()
						}
						(&array(&variants)).free()
					}
				}
			}
		}
	}
}

fn clone_sum_type_variants(src []string) []string {
	mut out := []string{cap: src.len}
	unsafe { out.flags.set(.noslices) }
	for v in src {
		if v.len > 0 {
			out << v.clone()
		}
	}
	return out
}

// merge copies another shard's type-alias index without borrowing parser storage.
pub fn (mut idx TypeAliases) merge(other TypeAliases) {
	idx.finalized = false
	for k, v in other.aliases {
		if k !in idx.aliases {
			idx.aliases[k] = v.clone()
		}
	}
	for st in other.sum_types {
		if idx.sum_types.cap == 0 {
			idx.sum_types = []SumTypeRecord{cap: 4}
			unsafe { idx.sum_types.flags.set(.noslices) }
		}
		idx.sum_types << SumTypeRecord{
			variants: clone_sum_type_variants(st.variants)
		}
	}
}

fn (idx &TypeAliases) resolve_key(key string) string {
	mut cur := key
	for _ in 0 .. idx.aliases.len + 1 {
		next := idx.aliases[cur] or { return cur.clone() }
		if next == cur {
			return cur.clone()
		}
		cur = next
	}
	return cur.clone()
}

// resolve follows intra-root type aliases transitively with a cycle bound.
// Returns an owned string that the caller must free under -gc none.
pub fn (idx &TypeAliases) resolve(mod string, raw_type string) string {
	imports := map[string]string{}
	defer { unsafe { imports.free() } }
	key := qualified_type_key(mod, raw_type, imports)
	defer { unsafe { key.free() } }
	return idx.resolve_key(key)
}

fn (mut idx TypeAliases) finalize_collisions() {
	if idx.finalized {
		return
	}
	unsafe { idx.colliding.free() }
	idx.colliding = map[string]bool{}
	for st in idx.sum_types {
		mut seen := map[string]string{}
		for vkey in st.variants {
			canon := idx.resolve_key(vkey)
			if prev := seen[canon] {
				if vkey in idx.aliases {
					idx.colliding[vkey] = true
				}
				if prev in idx.aliases {
					idx.colliding[prev] = true
				}
			} else {
				seen[canon] = vkey
			}
			unsafe { canon.free() }
		}
		unsafe { seen.free() }
	}
	idx.finalized = true
}

fn (idx &TypeAliases) is_colliding_aliased_variant(mod string, raw_type string, imports map[string]string) bool {
	key := qualified_type_key(mod, raw_type, imports)
	defer { unsafe { key.free() } }
	return key in idx.aliases && key in idx.colliding
}

// check_sum_type_aliases reports sum types with alias-equivalent variants and `is` checks on colliding aliased variants.
pub fn check_sum_type_aliases(file_path string, src string, ast &flat.FlatAst, pol config.Policy, aliases &TypeAliases) []config.Finding {
	sev := pol.effective_severity('build-sum-alias-hazard', file_path)
	if sev == .off {
		return []config.Finding{}
	}
	mut local_aliases := TypeAliases{}
	defer { local_aliases.free() }
	mut effective := if !isnil(aliases) {
		unsafe { aliases }
	} else {
		local_aliases.collect(file_path, src, ast)
		&local_aliases
	}
	if !effective.finalized {
		// Safety fallback when callers construct TypeAliases without calling merge/finalize.
		mut temp := TypeAliases{}
		defer { temp.free() }
		temp.merge(*effective)
		temp.finalize_collisions()
		return check_sum_type_aliases_with_final(file_path, src, ast, sev, &temp)
	}
	return check_sum_type_aliases_with_final(file_path, src, ast, sev, effective)
}

// finalize computes the set of aliased variants that actually collide in at least one sum type.
pub fn (mut idx TypeAliases) finalize() {
	idx.finalize_collisions()
}

fn check_sum_type_aliases_with_final(file_path string, src string, ast &flat.FlatAst, sev config.Severity, aliases &TypeAliases) []config.Finding {
	mod := comptime_module(ast)
	imports := collect_file_import_aliases(ast)
	defer { unsafe { imports.free() } }
	mut out := []config.Finding{cap: 4}
	unsafe { out.flags.set(.noslices) }
	for raw_id in ast.file_node_ids {
		walk_sum_type_aliases(file_path, src, ast, mod, imports, aliases, sev, flat.NodeId(raw_id), mut
			out)
	}
	return out
}

fn is_expr_rhs_type_name(src string, n &flat.Node) string {
	vt := n.value_text()
	if vt != '' {
		return trim_ascii_spaces(vt)
	}
	if n.pos.offset >= 0 && n.pos.end > n.pos.offset && n.pos.end <= src.len {
		raw := unsafe { src.substr_unsafe(n.pos.offset, n.pos.end) }
		idx := raw.last_index(' is ') or { return '' }
		return trim_ascii_spaces(unsafe { raw.substr_unsafe(idx + 4, raw.len) })
	}
	return ''
}

fn walk_sum_type_aliases(file_path string, src string, ast &flat.FlatAst, mod string, imports map[string]string, aliases &TypeAliases, sev config.Severity, id flat.NodeId, mut out []config.Finding) {
	if id < 0 {
		return
	}
	n := ast.node(id)
	match n.kind {
		.type_decl {
			children := ast.children_of(n)
			if children.len >= 2 {
				mut seen := map[string]bool{}
				defer { unsafe { seen.free() } }
				for child_id in children {
					child := ast.node(child_id)
					vname := node_source_type_text(src, child)
					if vname == '' {
						continue
					}
					vkey := qualified_type_key(mod, vname, imports)
					canon := aliases.resolve_key(vkey)
					unsafe { vkey.free() }
					if canon in seen {
						emit_build_finding(file_path, src, ast, 'build-sum-alias-hazard', sev,
							child.pos,
							'sum-type variant collapses to the same base type as an earlier variant; V 0.5.3 `is` expands across alias-equivalent variants while `match` uses exact tags',
							mut out)
					} else {
						seen[canon] = true
					}
					unsafe { canon.free() }
				}
			}
		}
		.is_expr {
			rhs := is_expr_rhs_type_name(src, n)
			if rhs != '' && aliases.is_colliding_aliased_variant(mod, rhs, imports) {
				emit_build_finding(file_path, src, ast, 'build-sum-alias-hazard', sev, n.pos,
					'`is` tests a colliding aliased sum-type variant; in V 0.5.3 `is` matches all alias-equivalent variants while `match` checks exact type tags',
					mut out)
			}
		}
		else {}
	}
	for child in ast.children_of(n) {
		walk_sum_type_aliases(file_path, src, ast, mod, imports, aliases, sev, child, mut out)
	}
}
