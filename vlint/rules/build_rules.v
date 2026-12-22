module rules

import strings
import v.flat
import v.token
import vlint.config

pub struct ParsedUnit {
pub:
	path string
	src  string
	ast  &flat.FlatAst
}

fn flat_pos_line_col(a &flat.FlatAst, src string, pos token.Pos) (int, int) {
	if p := a.source_position(pos) {
		return p.line - 1, p.column - 1
	}
	mut line := 0
	mut col := 0
	for i := 0; i < src.len && i < pos.offset; i++ {
		if src[i] == `\n` {
			line++
			col = 0
		} else {
			col++
		}
	}
	return line, col
}

// check_comptime_symmetry checks for mismatched comptime guards across all parsed V units.
pub fn check_comptime_symmetry(units []ParsedUnit, pol config.Policy) []config.Finding {
	if !needs_comptime_prepare(pol) {
		return []config.Finding{}
	}
	mut enabled := false
	for unit in units {
		if pol.effective_severity('build-comptime-guard-mismatch', unit.path) != .off {
			enabled = true
			break
		}
	}
	if !enabled {
		return []config.Finding{}
	}
	mut decls := ComptimeDecls{}
	defer { decls.free() }
	for unit in units {
		decls.collect(unit.path, unit.ast)
	}
	mut out := []config.Finding{cap: 8}
	unsafe { out.flags.set(.noslices) }
	for u in units {
		findings := check_file_comptime(u, pol, decls)
		out << findings
		unsafe { findings.free() }
	}
	return out
}

fn comptime_attrs(a &flat.FlatAst) map[int]string {
	mut attrs := map[int]string{}
	for n in a.nodes {
		if n.kind != .directive || !n.value.starts_with('@attributes:') {
			continue
		}
		for attr in n.generic_params() {
			if attr.starts_with('if ') {
				flag := trim_ascii_spaces(unsafe { attr.substr_unsafe(3, attr.len) })
				if attrs.len == 0 {
					attrs.reserve(4)
				}
				attrs[unsafe { n.value.substr_unsafe(12, n.value.len) }.int()] = flag
			}
		}
	}
	return attrs
}

struct ComptimeGuard {
	text    string
	negated bool
}

struct ComptimeAlternative {
	condition string
	next      int
}

// ComptimeDecls indexes declarations by language/namespace, module and symbol.
// Each symbol has a 1-based chain of alternatives or a zero head for a fallback.
pub struct ComptimeDecls {
mut:
	heads        map[string]int
	alternatives []ComptimeAlternative
}

// free releases the owned symbol keys and guard conditions.
pub fn (mut index ComptimeDecls) free() {
	unsafe {
		for alt in index.alternatives {
			alt.condition.free()
		}
		index.alternatives.free()
		index.heads.free()
	}
}

fn (mut index ComptimeDecls) add(key string, condition string) {
	head := index.heads[key] or { -1 }
	if head == 0 {
		return
	}
	if condition == '' {
		index.heads[key] = 0
		return
	}
	guard := ComptimeGuard{ text: condition }
	opposite := ComptimeGuard{condition, true}
	for cursor := head; cursor > 0; cursor = index.alternatives[cursor - 1].next {
		old := ComptimeGuard{ text: index.alternatives[cursor - 1].condition }
		if condition_proves(guard, old) {
			return
		}
		if condition_proves(opposite, old) {
			index.heads[key] = 0
			return
		}
		if common := common_comptime_guard(guard, old) {
			index.add(key, common)
			return
		}
	}
	if index.alternatives.cap == 0 {
		index.alternatives = []ComptimeAlternative{cap: 8}
		unsafe { index.alternatives.flags.set(.noslices) }
	}
	index.alternatives << ComptimeAlternative{condition.clone(), head}
	index.heads[key] = index.alternatives.len
}

// merge copies a shard's declaration index without borrowing any parser storage.
pub fn (mut index ComptimeDecls) merge(other ComptimeDecls) {
	if other.heads.len == 0 {
		return
	}
	index.heads.reserve(u32(index.heads.len + other.heads.len))
	for key, head in other.heads {
		if head == 0 {
			index.add(key, '')
		}
		for cursor := head; cursor > 0; cursor = other.alternatives[cursor - 1].next {
			index.add(key, other.alternatives[cursor - 1].condition)
		}
	}
}

fn comptime_module(a &flat.FlatAst) string {
	for file_id in a.file_node_ids {
		for id in a.children_of(a.node(flat.NodeId(file_id))) {
			n := a.node(id)
			if n.kind == .module_decl {
				return n.value
			}
		}
	}
	return 'main'
}

fn file_comptime_guard(path string) string {
	mut start := 0
	for i, ch in path {
		if ch in [`/`, `\\`] {
			start = i + 1
		}
	}
	file := unsafe { path.substr_unsafe(start, path.len) }
	if !file.ends_with('.v') {
		return ''
	}
	mut end := file.len - if file.ends_with('.c.v') { 4 } else { 2 }
	stem := unsafe { file.substr_unsafe(0, end) }
	if stem.ends_with('_test') {
		end -= 5
	}
	// V prefers the first _notd_ marker to any _d_ marker in the basename.
	notd := file.index('_notd_') or { -1 }
	flag_start := if notd >= 0 {
		notd + 6
	} else {
		(file.index('_d_') or { return '' }) + 3
	}
	if flag_start >= end || !(file[flag_start].is_letter() || file[flag_start] == `_`) {
		return ''
	}
	flag := unsafe { file.substr_unsafe(flag_start, end) }
	for ch in flag {
		if !ch.is_alnum() && ch != `_` {
			return ''
		}
	}
	negation := if notd >= 0 { '!' } else { '' }
	return '${negation}${flag} ?'
}

// collect indexes both feature-guarded declarations and declarations with no feature dependency.
pub fn (mut index ComptimeDecls) collect(path string, a &flat.FlatAst) {
	inherited := file_comptime_guard(path)
	defer { unsafe { inherited.free() } }
	// A conditional test stub cannot supply a fallback for a production declaration.
	if inherited != '' && (path.ends_with('_test.v') || path.ends_with('_test.c.v')) {
		return
	}
	attrs := comptime_attrs(a)
	defer { unsafe { attrs.free() } }
	mod := comptime_module(a)
	mut count := 0
	for n in a.nodes {
		if n.kind in [.fn_decl, .c_fn_decl] {
			count++
		}
	}
	index.heads.reserve(u32(index.heads.len + count))
	for raw_id in a.file_node_ids {
		collect_comptime_decls(a, flat.NodeId(raw_id), mod, inherited, attrs, mut index)
	}
}

// check_file_comptime resolves this file's calls against the batch declaration index.
pub fn check_file_comptime(u ParsedUnit, pol config.Policy, decls ComptimeDecls) []config.Finding {
	sev_comptime := pol.effective_severity('build-comptime-guard-mismatch', u.path)
	if sev_comptime == .off || decls.alternatives.len == 0 {
		return []config.Finding{}
	}
	attrs := comptime_attrs(u.ast)
	mod := comptime_module(u.ast)
	inherited := file_comptime_guard(u.path)
	mut active := []ComptimeGuard{cap: 8}
	mut out := []config.Finding{cap: 8}
	unsafe {
		active.flags.set(.noslices)
		out.flags.set(.noslices)
	}
	defer {
		unsafe {
			active.free()
			attrs.free()
			inherited.free()
		}
	}
	if inherited != '' {
		active << ComptimeGuard{ text: inherited }
	}
	for raw_id in u.ast.file_node_ids {
		check_unit_calls(u, flat.NodeId(raw_id), mod, flat.NodeId(-1), sev_comptime, decls, attrs,
			mut active, mut out)
	}
	return out
}

fn collect_comptime_decls(a &flat.FlatAst, id flat.NodeId, mod string, inherited string, attrs map[int]string, mut decls ComptimeDecls) {
	if id < 0 {
		return
	}
	n := a.node(id)
	match n.kind {
		.fn_decl, .c_fn_decl {
			is_c := n.value.starts_with('C:')
			if !is_c && (n.value.starts_with('JS:') || n.value.starts_with('JS.')) {
				return
			}
			is_method := n.is_static_type_method() || (n.children_count > 0
				&& a.child_node(n, 0).kind == .param && a.child_node(n, 0).op == .dot)
			space := if is_c {
				'C'
			} else if is_method {
				'method'
			} else {
				'fn'
			}
			owner := if is_c { '' } else { mod }
			key := comptime_key(space, owner, short_fn_name(n.value))
			// V elides calls to void @[if] functions, but not references to absent declarations.
			attr := if n.kind == .fn_decl && n.typ_text() in ['', 'void'] {
				''
			} else {
				attrs[int(id)]
			}
			condition := combine_comptime_guard(inherited, attr, false)
			defer {
				unsafe {
					key.free()
					condition.free()
				}
			}
			decls.add(key, if attr == '' { inherited } else { condition })
		}
		.comptime_if {
			collect_comptime_branch(a, n, 0, mod, inherited, attrs, mut decls)
			collect_comptime_branch(a, n, 1, mod, inherited, attrs, mut decls)
		}
		.file, .block {
			for child in a.children_of(n) {
				collect_comptime_decls(a, child, mod, inherited, attrs, mut decls)
			}
		}
		else {}
	}
}

fn collect_comptime_branch(a &flat.FlatAst, n &flat.Node, branch int, mod string, inherited string, attrs map[int]string, mut decls ComptimeDecls) {
	if branch >= n.children_count {
		return
	}
	flag := if n.value.contains('?') { n.value } else { '' }
	condition := combine_comptime_guard(inherited, flag, branch == 1)
	defer { unsafe { condition.free() } }
	collect_comptime_decls(a, a.child(n, branch), mod, if flag == '' {
		inherited
	} else {
		condition
	}, attrs, mut decls)
}

fn combine_comptime_guard(inherited string, condition string, negated bool) string {
	if condition == '' {
		return ''
	}
	mut text := strings.new_builder(inherited.len + condition.len + 9)
	defer { unsafe { text.free() } }
	if inherited != '' {
		text.write_u8(`(`)
		text.write_string(inherited)
		text.write_string(') && ')
	}
	if negated {
		text.write_u8(`!`)
	}
	text.write_u8(`(`)
	text.write_string(condition)
	text.write_u8(`)`)
	return text.str()
}

fn comptime_key(space string, mod string, name string) string {
	return '${space}:${mod}:${name}'
}

fn check_unit_calls(u ParsedUnit, id flat.NodeId, mod string, enclosing_fn flat.NodeId, sev config.Severity, decls ComptimeDecls, attrs map[int]string, mut active []ComptimeGuard, mut out []config.Finding) {
	if id < 0 {
		return
	}
	n := u.ast.node(id)
	fn_id := if n.kind in [.fn_decl, .fn_literal] { id } else { enclosing_fn }
	if n.kind == .comptime_if {
		for branch in 0 .. n.children_count {
			active << ComptimeGuard{n.value, branch == 1}
			check_unit_calls(u, u.ast.child(n, branch), mod, fn_id, sev, decls, attrs, mut
				active, mut out)
			active.delete_last()
		}
		return
	}
	fn_flag := attrs[int(id)]
	if fn_flag != '' {
		active << ComptimeGuard{fn_flag, false}
	}
	if n.kind == .call && n.children_count > 0 {
		callee := u.ast.child(n, 0)
		if decls.call_requires_guard(u.ast, callee, mod, fn_id, active) {
			line0, col0 := flat_pos_line_col(u.ast, u.src, n.pos)
			line_text := config.line_at(u.src, line0 + 1)
			out << config.Finding{
				file:        u.path
				line:        line0 + 1
				col:         col0 + 1
				rule_id:     'build-comptime-guard-mismatch'
				severity:    sev
				message:     'call to comptime-guarded symbol outside matching \$if flag ? guard'
				fingerprint: config.make_fingerprint(u.path, 'build-comptime-guard-mismatch',
					line_text)
			}
			unsafe { line_text.free() }
		}
	}
	for child in u.ast.children_of(n) {
		check_unit_calls(u, child, mod, fn_id, sev, decls, attrs, mut active, mut out)
	}
	if fn_flag != '' {
		active.delete_last()
	}
}

fn (index ComptimeDecls) call_requires_guard(a &flat.FlatAst, id flat.NodeId, mod string, fn_id flat.NodeId, active []ComptimeGuard) bool {
	callee := a.node(id)
	mut space := 'fn'
	mut owner := mod
	if callee.kind == .selector && callee.children_count == 1 {
		receiver := a.child_node(callee, 0)
		space = 'method'
		if receiver.kind == .ident && !a.formatter_local_sels[int(id)] {
			if receiver.value == 'C' {
				space = 'C'
				owner = ''
			} else if target := imported_comptime_module(a, receiver.value) {
				space = 'fn'
				owner = target
			}
		}
		if space == 'method' {
			owner = receiver_comptime_module(a, receiver, fn_id) or { mod }
		}
	} else if callee.kind != .ident {
		return false
	}
	name := short_fn_name(callee.value)
	key := comptime_key(space, owner, name)
	defer { unsafe { key.free() } }
	mut head := index.heads[key] or { -1 }
	if head < 0 && callee.kind == .ident && mod != 'builtin' {
		builtin_key := comptime_key('fn', 'builtin', name)
		head = index.heads[builtin_key] or { -1 }
		unsafe { builtin_key.free() }
	}
	if head <= 0 {
		return false
	}
	for cursor := head; cursor > 0; cursor = index.alternatives[cursor - 1].next {
		alt := index.alternatives[cursor - 1]
		if active_proves(active, ComptimeGuard{ text: alt.condition }) {
			return false
		}
	}
	return true
}

fn receiver_comptime_module(a &flat.FlatAst, receiver &flat.Node, fn_id flat.NodeId) ?string {
	if receiver.kind == .selector && receiver.children_count == 1 {
		base := a.child_node(receiver, 0)
		if base.kind == .ident && receiver.value.len > 0 && receiver.value[0].is_capital() {
			return imported_comptime_module(a, base.value)
		}
	} else if receiver.kind == .ident && fn_id >= 0 {
		for child in a.children_of(a.node(fn_id)) {
			param := a.node(child)
			if param.kind == .param && param.value == receiver.value {
				typ := param.typ_text()
				if dot := typ.index('.') {
					mut start := 0
					for i := 0; i < dot; i++ {
						if typ[i] == `&` || typ[i] == ` ` {
							start = i + 1
						}
					}
					return imported_comptime_module(a, unsafe { typ.substr_unsafe(start, dot) })
				}
				return none
			}
		}
	}
	return none
}

fn imported_comptime_module(a &flat.FlatAst, receiver string) ?string {
	for file_id in a.file_node_ids {
		for id in a.children_of(a.node(flat.NodeId(file_id))) {
			n := a.node(id)
			if n.kind == .import_decl && n.typ_text() == receiver {
				return short_fn_name(n.value)
			}
		}
	}
	return none
}

fn is_imported_receiver(a &flat.FlatAst, callee &flat.Node) bool {
	receiver := a.child_node(callee, 0)
	if receiver.kind != .ident {
		return false
	}
	for file_id in a.file_node_ids {
		for id in a.children_of(a.node(flat.NodeId(file_id))) {
			n := a.node(id)
			if n.kind == .import_decl && (short_fn_name(n.value) == receiver.value
				|| n.typ_text() == receiver.value) {
				return true
			}
		}
	}
	return false
}

fn condition_operator(s string, op u8) int {
	mut depth := 0
	for i := 0; i < s.len; i++ {
		match s[i] {
			`(` { depth++ }
			`)` { depth-- }
			else {
				if depth == 0 && s[i] == op && i + 1 < s.len && s[i + 1] == op {
					return i
				}
			}
		}
	}
	return -1
}

fn split_condition(s string, op u8) ?int {
	i := condition_operator(s, op)
	if i < 0 {
		return none
	}
	return i
}

struct ComptimeExpr {
	left  ComptimeGuard
	right ComptimeGuard
	op    u8
}

fn comptime_expr(guard ComptimeGuard) ComptimeExpr {
	mut s := trim_ascii_spaces(guard.text)
	mut negated := guard.negated
	for {
		mut op := u8(`|`)
		mut split := condition_operator(s, op)
		if split < 0 {
			op = `&`
			split = condition_operator(s, op)
		}
		if split >= 0 {
			return ComptimeExpr{
				left:  ComptimeGuard{unsafe { s.substr_unsafe(0, split) }, negated}
				right: ComptimeGuard{unsafe { s.substr_unsafe(split + 2, s.len) }, negated}
				op:    if negated {
					if op == `|` { u8(`&`) } else { u8(`|`) }
				} else {
					op
				}
			}
		}
		if s.len > 1 && s[0] == `!` && s[1] != `=` {
			s = trim_ascii_spaces(unsafe { s.substr_unsafe(1, s.len) })
			negated = !negated
		} else if wrapped_condition(s) {
			s = trim_ascii_spaces(unsafe { s.substr_unsafe(1, s.len - 1) })
		} else {
			return ComptimeExpr{
				left: ComptimeGuard{s, negated}
			}
		}
	}
}

fn wrapped_condition(s string) bool {
	if s.len < 2 || s[0] != `(` || s[s.len - 1] != `)` {
		return false
	}
	mut depth := 0
	for i := 0; i < s.len - 1; i++ {
		if s[i] == `(` {
			depth++
		} else if s[i] == `)` {
			depth--
			if depth == 0 {
				return false
			}
		}
	}
	return depth == 1
}

fn condition_proves(condition ComptimeGuard, required ComptimeGuard) bool {
	if condition.text == required.text && condition.negated == required.negated {
		return true
	}
	c := comptime_expr(condition)
	r := comptime_expr(required)
	if c.op == `|` {
		return condition_proves(c.left, required) && condition_proves(c.right, required)
	}
	if r.op == `&` {
		return condition_proves(condition, r.left) && condition_proves(condition, r.right)
	}
	if c.op == `&` {
		return condition_proves(c.left, required) || condition_proves(c.right, required)
	}
	if r.op == `|` {
		return condition_proves(condition, r.left) || condition_proves(condition, r.right)
	}
	return c.left.negated == r.left.negated && same_comptime_atom(c.left.text, r.left.text)
}

fn common_comptime_guard(left ComptimeGuard, right ComptimeGuard) ?string {
	l := comptime_expr(left)
	r := comptime_expr(right)
	if l.op == `&` && r.op == `&` && l.left.text == r.left.text
		&& condition_proves(ComptimeGuard{l.right.text, !l.right.negated}, r.right) {
		return l.left.text
	}
	return none
}

fn same_comptime_atom(left string, right string) bool {
	if left == right {
		return true
	}
	mut i := 0
	mut j := 0
	for {
		for i < left.len && left[i] in [` `, `\t`] {
			i++
		}
		for j < right.len && right[j] in [` `, `\t`] {
			j++
		}
		if i >= left.len || j >= right.len {
			return (i == left.len && (j == right.len || (j + 1 == right.len && right[j] == `?`)))
				|| (j == right.len && i + 1 == left.len && left[i] == `?`)
		}
		if left[i] != right[j] {
			return false
		}
		i++
		j++
	}
}

fn active_proves(active []ComptimeGuard, required ComptimeGuard) bool {
	for guard in active {
		if condition_proves(guard, required) {
			return true
		}
	}
	r := comptime_expr(required)
	return match r.op {
		`&` { active_proves(active, r.left) && active_proves(active, r.right) }
		`|` { active_proves(active, r.left) || active_proves(active, r.right) }
		else { false }
	}
}

fn short_fn_name(name string) string {
	mut idx := name.len - 1
	for idx >= 0 {
		if name[idx] == `.` || name[idx] == `:` {
			return unsafe { name.substr_unsafe(idx + 1, name.len) }
		}
		idx--
	}
	return name
}

// check_build_file checks V toolchain commands and build flags.
pub fn check_build_file(file_path string, content string, pol config.Policy) []config.Finding {
	sev_vet_stdout := pol.effective_severity('build-vet-stdout-unchecked', file_path)
	sev_prod_fp := pol.effective_severity('build-prod-fp-contract-hazard', file_path)
	sev_fast_math := pol.effective_severity('build-fast-math-fp-conflict', file_path)
	sev_prod_lto := pol.effective_severity('build-prod-lto-perf', file_path)
	if sev_vet_stdout == .off && sev_prod_fp == .off && sev_fast_math == .off && sev_prod_lto == .off {
		return []config.Finding{}
	}

	flags := if sev_prod_fp != .off { global_ffp_variables(content) } else { map[string]bool{} }
	defer { unsafe { flags.free() } }
	global_ffp_contract_off := flags['CFLAGS'] || flags['VFLAGS']
	mut vars := if sev_fast_math != .off || sev_prod_lto != .off {
		build_flag_variables(content)
	} else {
		BuildFlagVariables{}
	}
	defer { vars.free() }
	mut target := ''
	mut out := []config.Finding{cap: (content.count('\n') + 1) * 4}
	mut line_nr := 1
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
		trimmed := trim_ascii_spaces(raw_line)

		if trimmed.len > 0 && trimmed[0] != `#` {
			if sev_vet_stdout != .off && is_v_vet_line(trimmed) && !vet_checks_stdout(trimmed) {
				out << config.Finding{
					file:        file_path
					line:        line_nr
					col:         1
					rule_id:     'build-vet-stdout-unchecked'
					severity:    sev_vet_stdout
					message:     'v vet exits 0 even with notices/warnings on stderr; capture combined output and fail if non-empty'
					fingerprint: config.make_fingerprint(file_path, 'build-vet-stdout-unchecked',
						raw_line)
				}
			}
		}
		if ((sev_prod_fp != .off && !global_ffp_contract_off) || sev_fast_math != .off
			|| sev_prod_lto != .off) && pos > command_end {
			command_end = build_command_end(content, pos)
			command := trim_ascii_spaces(unsafe { content.substr_unsafe(pos, command_end) })
			if sev_prod_fp != .off && !global_ffp_contract_off && command.len > 0
				&& command[0] != `#` && is_v_prod_line(command)
				&& !recipe_has_ffp_contract_off(command, flags) {
				out << config.Finding{
					file:        file_path
					line:        line_nr
					col:         1
					rule_id:     'build-prod-fp-contract-hazard'
					severity:    sev_prod_fp
					message:     'v -prod build missing -ffp-contract=off to prevent cross-arch FMA drift'
					fingerprint: config.make_fingerprint(file_path, 'build-prod-fp-contract-hazard',
						raw_line)
				}
			}
			if (sev_fast_math != .off || sev_prod_lto != .off) && command.len > 0 && command[0] != `#` {
				if raw_line.len > 0 && raw_line[0] != `\t` && vars.scoped.len > 0 {
					target = build_recipe_target(command) or { target }
				}
				mut local := scoped_build_flags(target, vars)
				defer { free_build_flag_values(mut local) }
				if sev_fast_math != .off && recipe_enables_fast_math(command, vars.global, local) {
					out << config.Finding{
						file:        file_path
						line:        line_nr
						col:         1
						rule_id:     'build-fast-math-fp-conflict'
						severity:    sev_fast_math
						message:     'fast-math build flag (-ffast-math / -Ofast / /fp:fast) breaks IEEE-754 NaN/Inf guards (e.g. math.is_nan/is_inf); remove or isolate to a dedicated benchmark recipe'
						fingerprint: config.make_fingerprint(file_path, 'build-fast-math-fp-conflict',
							raw_line)
					}
				}
				if sev_prod_lto != .off && recipe_enables_prod_lto(command, vars.global, local) {
					out << config.Finding{
						file:        file_path
						line:        line_nr
						col:         1
						rule_id:     'build-prod-lto-perf'
						severity:    sev_prod_lto
						message:     'v -prod enables LTO on monolithic C output; pass -cflags -fno-lto unless cross-TU LTO is intentional'
						fingerprint: config.make_fingerprint(file_path, 'build-prod-lto-perf',
							raw_line)
					}
				}
			}
		}
		pos = end + 1
		line_nr++
	}
	return out
}

fn build_command_end(content string, start int) int {
	mut end := start
	for end < content.len {
		if content[end] == `\n` {
			last := if end > start && content[end - 1] == `\r` { end - 1 } else { end }
			if last == start || content[last - 1] != `\\` {
				break
			}
		}
		end++
	}
	return end
}

fn global_ffp_variables(content string) map[string]bool {
	mut vars := map[string]bool{}
	vars.reserve(u32(content.count('\n') + 1))
	mut pos := 0
	for pos < content.len {
		end := build_command_end(content, pos)
		if content[pos] != `\t` {
			line := trim_ascii_spaces(unsafe { content.substr_unsafe(pos, end) })
			record_ffp_assignment(line, mut vars)
		}
		pos = end + 1
	}
	return vars
}

fn record_ffp_assignment(raw string, mut vars map[string]bool) {
	if a := build_assignment(raw) {
		if a.op != '?=' || a.name !in vars {
			has_flag := a.value.contains('-ffp-contract=off')
			vars[a.name] = has_flag || (a.op == '+=' && vars[a.name])
		}
	}
}

struct BuildAssignment {
	name  string
	op    string
	value string
}

fn build_assignment(raw string) ?BuildAssignment {
	mut line := raw
	if line.starts_with('export ') || line.starts_with('override ') {
		start := if line.starts_with('export ') { 7 } else { 9 }
		line = trim_ascii_spaces(unsafe { line.substr_unsafe(start, line.len) })
	}
	mut name_end := 0
	for name_end < line.len && (line[name_end].is_alnum() || line[name_end] in [`_`, `-`, `.`]) {
		name_end++
	}
	if name_end == 0 {
		return none
	}
	name := unsafe { line.substr_unsafe(0, name_end) }
	assignment := trim_ascii_spaces(unsafe { line.substr_unsafe(name_end, line.len) })
	for op in ['=', ':=', '::=', '+=', '?=']! {
		if assignment.starts_with(op) {
			end := assignment.index('#') or { assignment.len }
			return BuildAssignment{name, op, unsafe { assignment.substr_unsafe(op.len, end) }}
		}
	}
	return none
}

fn build_variable_end(command string, start int) int {
	if start < 0 || command.len - start <= 2 || command[start] != `$` || command[start + 1] !in [
		`(`,
		`{`,
	] {
		return -1
	}
	close := if command[start + 1] == `(` { u8(`)`) } else { u8(`}`) }
	mut end := start + 2
	for end < command.len && command[end] != close {
		end++
	}
	return if end < command.len { end } else { -1 }
}

fn recipe_has_ffp_contract_off(command string, vars map[string]bool) bool {
	if command.contains('-ffp-contract=off') {
		return true
	}
	for i := 0; command.len - i > 2; i++ {
		end := build_variable_end(command, i)
		if end >= 0 && vars[unsafe { command.substr_unsafe(i + 2, end) }] {
			return true
		}
	}
	return false
}

struct BuildTargetHead {
	name string
	body string
}

fn build_target_head(line string) ?BuildTargetHead {
	delim := line.index(':') or { return none }
	name := trim_ascii_spaces(unsafe { line.substr_unsafe(0, delim) })
	if name == '' || name.contains('=') || name.contains('#') {
		return none
	}
	return BuildTargetHead{name, trim_ascii_spaces(unsafe { line.substr_unsafe(delim + 1, line.len) })}
}

fn build_recipe_target(line string) ?string {
	if _ := build_assignment(line) {
		return none
	}
	head := build_target_head(line)?
	if _ := build_assignment(head.body) {
		return none
	}
	return head.name
}

struct BuildFlagValue {
	text  string
	owned bool
}

struct ScopedBuildAssignment {
	target     string
	assignment BuildAssignment
}

struct BuildFlagVariables {
mut:
	global map[string]BuildFlagValue
	scoped []ScopedBuildAssignment
}

fn free_build_flag_values(mut vars map[string]BuildFlagValue) {
	unsafe {
		for _, val in vars {
			if val.owned {
				val.text.free()
			}
		}
		vars.free()
	}
}

fn (mut vars BuildFlagVariables) free() {
	free_build_flag_values(mut vars.global)
	unsafe { vars.scoped.free() }
}

fn record_build_flag(a BuildAssignment, mut values map[string]BuildFlagValue) {
	old := values[a.name] or {
		values[a.name] = BuildFlagValue{a.value, false}
		return
	}
	if a.op == '?=' {
		return
	}
	values[a.name] = if a.op == '+=' {
		BuildFlagValue{old.text + ' ' + a.value, true}
	} else {
		BuildFlagValue{a.value, false}
	}
	if old.owned {
		unsafe { old.text.free() }
	}
}

fn build_flag_variables(content string) BuildFlagVariables {
	mut vars := BuildFlagVariables{}
	mut pos := 0
	for pos < content.len {
		end := build_command_end(content, pos)
		if content[pos] != `\t` {
			line := trim_ascii_spaces(unsafe { content.substr_unsafe(pos, end) })
			if a := build_assignment(line) {
				record_build_flag(a, mut vars.global)
			} else if head := build_target_head(line) {
				if a := build_assignment(head.body) {
					if vars.scoped.cap == 0 {
						vars.scoped = []ScopedBuildAssignment{cap: 8}
						unsafe { vars.scoped.flags.set(.noslices) }
					}
					vars.scoped << ScopedBuildAssignment{head.name, a}
				}
			}
		}
		pos = end + 1
	}
	return vars
}

struct FastMathFlags {
mut:
	fast            bool
	finite          bool
	msvc            bool
	expansions_left int = 512
}

fn build_word_break(c u8) bool {
	return c in [` `, `\t`, `\n`, `\r`, `'`, `"`, `\\`, `;`, `&`, `|`, `<`, `>`]
}

fn (mut fp FastMathFlags) scan_flags(text string, global map[string]BuildFlagValue, local map[string]BuildFlagValue, depth int) {
	if depth > 16 {
		return
	}
	mut start := 0
	for start < text.len {
		if build_word_break(text[start]) {
			start++
			continue
		}
		mut end := start
		for end < text.len && !build_word_break(text[end]) {
			end++
		}
		word := unsafe { text.substr_unsafe(start, end) }
		match word {
			'-ffast-math', '-Ofast', '-fast-math' { fp.fast = true }
			'-fno-fast-math' { fp.fast = false }
			'-ffinite-math-only' { fp.finite = true }
			'-fno-finite-math-only' { fp.finite = false }
			'/fp:fast' { fp.msvc = true }
			'/fp:precise', '/fp:strict' { fp.msvc = false }
			else {
				close := build_variable_end(word, 0)
				if close >= 0 && close == word.len - 1 && fp.expansions_left > 0 {
					name := unsafe { word.substr_unsafe(2, close) }
					val := local[name] or { global[name] }
					if val.text.len > 0 {
						fp.expansions_left--
						fp.scan_flags(val.text, global, local, depth + 1)
					}
				}
			}
		}
		start = end
	}
}

fn next_build_shell_break(command string, start int) int {
	mut quote := u8(0)
	mut i := start
	for i < command.len {
		c := command[i]
		if c == `\\` && quote != `'` {
			i += 2
			continue
		}
		if quote != 0 {
			if c == quote {
				quote = 0
			}
		} else if c in [`'`, `"`] {
			quote = c
		} else if c in [`;`, `|`] || (c == `&` && (i == start || command[i - 1] !in [
			`<`,
			`>`,
		]))
			|| (c == `#` && (i == start || build_word_break(command[i - 1]))) {
			return i
		}
		i++
	}
	return command.len
}

fn build_compiler_args(command string, v_only bool) ?string {
	mut start := 0
	for start < command.len {
		if build_word_break(command[start]) || command[start] in [`@`, `-`, `+`] {
			start++
			continue
		}
		mut end := start
		for end < command.len && !build_word_break(command[end]) {
			end++
		}
		word := unsafe { command.substr_unsafe(start, end) }
		slash := word.last_index('/') or { -1 }
		name := unsafe { word.substr_unsafe(slash + 1, word.len) }
		if name in ['v', 'v.exe', '$(V)', '\${V}'] {
			for end < command.len && build_word_break(command[end]) {
				end++
			}
			mut sub_end := end
			for sub_end < command.len && !build_word_break(command[sub_end]) {
				sub_end++
			}
			sub := unsafe { command.substr_unsafe(end, sub_end) }
			if sub == '' || sub in ['version', 'vet', 'fmt', 'doctor', 'help', 'doc', 'repl', '-version',
				'--version', '-h', '--help'] {
				return none
			}
			return unsafe { command.substr_unsafe(end, command.len) }
		}
		if !v_only && name in ['cc', 'gcc', 'clang', 'cl', 'cl.exe', 'c++', 'g++', 'clang++', '$(CC)',
			'\${CC}', '$(CXX)', '\${CXX}'] {
			return unsafe { command.substr_unsafe(end, command.len) }
		}
		if word.contains('=') {
			for end < command.len {
				c := command[end]
				if c in [`'`, `"`] {
					end++
					for end < command.len && command[end] != c {
						if c == `"` && command[end] == `\\` && end + 1 < command.len {
							end += 2
							continue
						}
						end++
					}
					if end < command.len {
						end++
					}
					continue
				}
				if build_word_break(c) {
					break
				}
				end++
			}
			start = end
			continue
		}
		if name !in ['env', 'ccache', 'sccache', 'exec'] {
			return none
		}
		start = end
	}
	return none
}

fn scoped_build_flags(target string, vars BuildFlagVariables) map[string]BuildFlagValue {
	mut local := map[string]BuildFlagValue{}
	for item in vars.scoped {
		if target == item.target {
			a := item.assignment
			if a.op == '+=' && a.name !in local {
				local[a.name] = BuildFlagValue{vars.global[a.name].text, false}
			}
			record_build_flag(a, mut local)
		}
	}
	return local
}

fn recipe_enables_fast_math(command string, global map[string]BuildFlagValue, local map[string]BuildFlagValue) bool {
	mut start := 0
	for start < command.len {
		end := next_build_shell_break(command, start)
		part := unsafe { command.substr_unsafe(start, end) }
		if _ := build_compiler_args(part, false) {
			mut fp := FastMathFlags{}
			for name in ['CFLAGS', 'VFLAGS', 'MODE_FLAGS']! {
				val := local[name] or { global[name] }
				fp.scan_flags(val.text, global, local, 0)
			}
			fp.scan_flags(part, global, local, 0)
			if fp.fast || fp.finite || fp.msvc {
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

struct ProdLtoFlags {
mut:
	prod            bool
	no_default_lto  bool
	lto             i8
	object_input    bool
	expect_cflags   bool
	expansions_left int = 512
}

fn (mut flags ProdLtoFlags) scan_cflags(text string) {
	mut start := 0
	for start < text.len {
		if build_word_break(text[start]) {
			start++
			continue
		}
		mut end := start
		for end < text.len && !build_word_break(text[end]) {
			end++
		}
		word := unsafe { text.substr_unsafe(start, end) }
		if word == '-fno-lto' {
			flags.lto = -1
		} else if word == '-flto' || word.starts_with('-flto=') {
			flags.lto = 1
		} else if !word.starts_with('-') && (word.ends_with('.o') || word.ends_with('.obj')) {
			flags.object_input = true
		}
		start = end
	}
}

fn (mut flags ProdLtoFlags) scan_v_args(text string, global map[string]BuildFlagValue, local map[string]BuildFlagValue, depth int) {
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
					flags.scan_cflags(val.text)
					flags.expect_cflags = false
				} else {
					flags.scan_v_args(val.text, global, local, depth + 1)
				}
			}
		} else if flags.expect_cflags {
			flags.scan_cflags(word)
			flags.expect_cflags = false
		} else if word == '-cflags' || word == '-ldflags' {
			flags.expect_cflags = true
		} else if word == '-prod' {
			flags.prod = true
		} else if word in ['-no-prod-options', '-parallel-cc', '-shared'] {
			flags.no_default_lto = true
		} else if word in ['run', 'test'] {
			break
		}
	}
}

fn recipe_enables_prod_lto(command string, global map[string]BuildFlagValue, local map[string]BuildFlagValue) bool {
	mut start := 0
	for start < command.len {
		end := next_build_shell_break(command, start)
		part := unsafe { command.substr_unsafe(start, end) }
		if args := build_compiler_args(part, true) {
			mut flags := ProdLtoFlags{}
			vflags := local['VFLAGS'] or { global['VFLAGS'] }
			flags.scan_v_args(vflags.text, global, local, 0)
			flags.scan_v_args(args, global, local, 0)
			if flags.prod && !flags.object_input && flags.lto >= 0
				&& (!flags.no_default_lto || flags.lto > 0) {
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

fn trim_ascii_spaces(s string) string {
	mut l := 0
	mut r := s.len
	for l < r && (s[l] == ` ` || s[l] == `\t`) {
		l++
	}
	for r > l && (s[r - 1] == ` ` || s[r - 1] == `\t`) {
		r--
	}
	return unsafe { s.substr_unsafe(l, r) }
}

fn is_v_vet_line(line string) bool {
	return line.contains('v vet') || line.contains('$(V) vet') || line.contains("$(V)' vet")
		|| line.contains('$(V)" vet')
}

fn vet_checks_stdout(line string) bool {
	return line.contains('out=') || line.contains('$(v vet') || line.contains('test -z')
		|| line.contains('[ -z') || line.contains('[ -n') || line.contains(' | ')
		|| line.contains(' |& ')
}

fn is_v_prod_line(line string) bool {
	return (line.contains('$(V)') || line.starts_with('v ')
		|| line.starts_with('@v ') || line.contains(' v ')) && line.contains('-prod')
}
