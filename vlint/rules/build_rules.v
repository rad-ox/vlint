module rules

import arena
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
	// What the v and C compiler lines enable, per first line of a command.
	mut verdicts := []u8{}
	defer { unsafe { verdicts.free() } }
	if sev_fast_math != .off || sev_prod_lto != .off {
		verdicts = []u8{len: content.count('\n') + 1}
		read_build_verdicts(content, sev_fast_math != .off, sev_prod_lto != .off, mut verdicts)
	}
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
			verdict := if verdicts.len > 0 { verdicts[line_nr - 1] } else { u8(0) }
			if verdict & fast_math_verdict != 0 {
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
			if verdict & prod_lto_verdict != 0 {
				out << config.Finding{
					file:        file_path
					line:        line_nr
					col:         1
					rule_id:     'build-prod-lto-perf'
					severity:    sev_prod_lto
					message:     'v -prod enables LTO on monolithic C output; pass -cflags -fno-lto unless cross-TU LTO is intentional'
					fingerprint: config.make_fingerprint(file_path, 'build-prod-lto-perf', raw_line)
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

// BuildFlagValue is the value type of the reference reader in build_source_rules.v.
struct BuildFlagValue {
	text  string
	owned bool
}

// The readers below expand variables as a v command would see them. A value is cut
// into units that read the same on their own, and each read of a range of units is
// kept, so that a value shared by many commands and targets is not read again for
// each. Everything they allocate is released with the arena of the caller.

const fast_math_verdict = u8(1)
const prod_lto_verdict = u8(2)

// BuildUnits cuts a value for one way of splitting it into words: every word that
// names an assigned variable is a unit of its own.
struct BuildUnits {
mut:
	cuts      []int // Unit boundaries, from 0 to the length of text.
	ref_units []int // Units that name an assigned variable, ascending.
	ref_names []int // The variable named there.
	node      int   // First cache node of the units.
}

// name_unit makes the word from..to, which names a variable, a unit.
fn (mut units BuildUnits) name_unit(from int, to int, id int) {
	if units.cuts.last() < from {
		units.cuts << from
	}
	units.ref_units << units.cuts.len - 1
	units.ref_names << id
	units.cuts << to
}

// finish ends the last unit, takes cache nodes from node on and returns the next one.
fn (mut units BuildUnits) finish(len int, node int) int {
	if units.cuts.len == 1 || units.cuts.last() < len {
		units.cuts << len
	}
	units.node = node
	return node + 4 * units.cuts.len
}

// BuildValue is the value of a variable: what its assignments contribute.
struct BuildValue {
	text   string
	parts  []string // Views of the file, joined by one blank in text.
	starts []int    // Where each part stands in text.
mut:
	words BuildUnits // Split as the fast-math reader does, at quotes too.
	args  BuildUnits // Split as V arguments: a quoted one stays whole.
	name  int = -1 // Of a target value: targets with the same value share it.
	open  bool // A quoted word runs past the end.
	after bool // A target value that follows the global value of its variable.
	// An open quoted word of a global value takes in the start of a target value that
	// follows it. Each side keeps what that word does when it is an option value.
	quote     int         // Where the open word of a global value starts.
	tail      BuildEffect // Of the open word, or of that word and its continuation.
	close_ref u8          // Closes the open word as a reference, or 0.
	continued bool        // Its text starts inside the open word of the global value.
	skipped   bool        // The whole word is a reference, to no variable.
	prods     []int       // Where -prod stands as a V argument, ascending.
	same      int         // The first value that a read cannot tell from this one.
	numbered  bool        // A global value that stands for all that read alike.
}

// BuildTarget is what the recipes of one target see of the variables it assigns.
struct BuildTarget {
mut:
	local  map[int]int      // Value per variable.
	parts  map[int][]string // Its own views of the file, joined in that value.
	values int              // The values again, as a map in sets: the first that reads alike.
	refers int              // The part of that map whose values name other variables.
	// The names whose global value this target replaces rather than adds to.
	replaced int
}

// BuildIndex holds the assignments of one build file.
struct BuildIndex {
	content string
mut:
	ids      map[string]int // Every assigned name.
	defaults []int          // Value of the global assignments of a name, or -1.
	values   []BuildValue
	scoped   map[string][]BuildAssignment // Per target.
	contexts map[string]int               // Number of every target.
	targets  []BuildTarget                // The first one assigns nothing.
	interned map[string]int               // Target values by name and content.
	shapes   map[string]int               // Target values by what reading them does.
	nodes    int
	bit      []int     // Bit of a name that some target assigns, or -1.
	sets     BuildSets // Sets of those bits.
	// Per name, from 1, a number shared by the global values that no target assigns and
	// that read alike; 0 for a name without one.
	alike []int
	words []int       // Per name, the bits that reading its global value can lead to.
	args  []int       // The same when it is read as V arguments.
	masks map[int]int // The same per cache node.
	// The global values that some target replaces, per bit. words and args stop at
	// them: whether they are read is up to the target.
	cut     int
	through map[u64]int // Bits that the values in a part of such a map lead to.
}

fn apply_value_part(a BuildAssignment, mut parts []string) {
	if parts.len > 0 && a.op == '?=' {
		return
	}
	if a.op != '+=' {
		parts.clear()
	}
	parts << a.value
}

fn new_build_index(content string) &BuildIndex {
	mut assigned := map[string][]string{}
	mut index := &BuildIndex{
		content: content
	}
	mut pos := 0
	for pos < content.len {
		end := build_command_end(content, pos)
		if content[pos] != `\t` {
			line := trim_ascii_spaces(unsafe { content.substr_unsafe(pos, end) })
			if a := build_assignment(line) {
				if a.name !in assigned {
					assigned[a.name] = []string{}
				}
				apply_value_part(a, mut assigned[a.name])
			} else if head := build_target_head(line) {
				if a := build_assignment(head.body) {
					index.scoped[head.name] << a
				}
			}
		}
		pos = end + 1
	}
	for name, _ in assigned {
		index.ids[name] = index.ids.len
	}
	for _, items in index.scoped {
		for a in items {
			if a.name !in index.ids {
				index.ids[a.name] = index.ids.len
			}
		}
	}
	index.defaults = []int{len: index.ids.len, init: -1}
	for name, parts in assigned {
		id := index.ids[name]
		value := index.add_value(parts, false, -1)
		index.defaults[id] = value
	}
	index.bit = []int{len: index.defaults.len, init: -1}
	mut count := 0
	for _, items in index.scoped {
		for a in items {
			id := index.ids[a.name]
			if index.bit[id] < 0 {
				index.bit[id] = count
				count++
			}
		}
	}
	index.sets = new_build_sets(count)
	index.alike = []int{len: index.defaults.len}
	if count > 0 {
		index.number_alike_globals()
	}
	index.targets << BuildTarget{}
	for target, items in index.scoped {
		index.add_target(target, items)
	}
	if count > 0 {
		index.index_target_names()
	}
	return index
}

// reference returns the variable that a whole word names.
fn (index &BuildIndex) reference(word string) ?int {
	close := build_variable_end(word, 0)
	if close < 0 || close != word.len - 1 {
		return none
	}
	return index.ids[unsafe { word.substr_unsafe(2, close) }] or { return none }
}

// add_value cuts a value into units, so that only those naming a variable that a
// target assigns are read again for it.
fn (mut index BuildIndex) add_value(parts []string, after bool, name int) int {
	mut starts := []int{cap: parts.len}
	mut at := 0
	for part in parts {
		starts << at
		at += part.len + 1
	}
	mut value := BuildValue{
		text:   parts.join(' ')
		parts:  parts
		starts: starts
		after:  after
		name:   name
	}
	text := value.text
	if name >= 0 && after && index.values[index.defaults[name]].open {
		at = index.continue_word(mut value, index.values[index.defaults[name]])
	} else {
		at = 0
	}
	value.args.cuts << at
	value.words.cuts << 0
	for at < text.len {
		if text[at] in [` `, `\t`, `\n`, `\r`, `\\`] {
			at++
			continue
		}
		word_start, end, next := build_token(text, at, text.len)
		quoted := text[at] in [`'`, `"`]
		if name < 0 && quoted && end == text.len {
			value.open_word(at)
		}
		word := unsafe { text.substr_unsafe(word_start, end) }
		reference := index.reference(word) or { -1 }
		if reference >= 0 {
			value.args.name_unit(at, if next < text.len { next } else { text.len }, reference)
		}
		if word == '-prod' {
			value.prods << word_start
		}
		at = next
	}
	// The open word is the last unit, so that a value continuing it reads the others.
	if value.open && value.args.cuts.last() < value.quote {
		value.args.cuts << value.quote
	}
	at = 0
	for at < text.len {
		if build_word_break(text[at]) {
			at++
			continue
		}
		mut stop := at
		for stop < text.len && !build_word_break(text[stop]) {
			stop++
		}
		if id := index.reference(unsafe { text.substr_unsafe(at, stop) }) {
			value.words.name_unit(at, stop, id)
		}
		at = stop
	}
	index.nodes = value.args.finish(text.len, index.nodes)
	index.nodes = value.words.finish(text.len, index.nodes)
	value.same = index.values.len
	if name >= 0 {
		mut key := index.value_shape(value)
		key += '${name} ${after} ${text == ''} ${value.continued} '
		key += '${value.skipped} ${value.tail.lto} ${value.tail.object_input}'
		if known := index.shapes[key] {
			value.same = known
		} else {
			index.shapes[key] = value.same
		}
	}
	index.values << value
	return index.values.len - 1
}

// value_shape writes what reading a value does, word by word: first as V arguments,
// then as the fast-math reader takes it. A name with a number is written as that, so
// that values naming any of the global values that read alike have one shape.
fn (index &BuildIndex) value_shape(value BuildValue) string {
	text := value.text
	mut shape := strings.new_builder(text.len * 2 + 64)
	defer { unsafe { shape.free() } }
	mut at := value.args.cuts[0]
	mut last_prod := -1
	for at < text.len {
		if text[at] in [` `, `\t`, `\n`, `\r`, `\\`] {
			at++
			continue
		}
		word_start, end, next := build_token(text, at, text.len)
		word := unsafe { text.substr_unsafe(word_start, end) }
		mut new_line := false
		if word == '-prod' {
			new_line = last_prod < 0 || value.on_new_line(last_prod, word_start)
			last_prod = word_start
		}
		index.write_argument_shape(mut shape, word, text[at] in [`'`, `"`], new_line)
		at = next
	}
	at = 0
	for at < text.len {
		if build_word_break(text[at]) {
			at++
			continue
		}
		mut stop := at
		for stop < text.len && !build_word_break(text[stop]) {
			stop++
		}
		word := unsafe { text.substr_unsafe(at, stop) }
		mut switches := BuildEffect{}
		if id := index.reference(word) {
			shape.write_u8(`f`)
			index.write_name(mut shape, id)
			shape.write_u8(` `)
		} else if switches.add_fast_switch(word) {
			shape.write_u8(`f`)
			shape.write_string(word)
			shape.write_u8(` `)
		}
		at = stop
	}
	return shape.str()
}

// write_name writes a referenced variable as a shape tells it apart.
fn (index &BuildIndex) write_name(mut shape strings.Builder, id int) {
	if index.alike[id] > 0 {
		shape.write_u8(`#`)
		shape.write_decimal(index.alike[id])
	} else {
		shape.write_decimal(id)
	}
}

// number_alike_globals numbers the global values that no target assigns and that read
// alike, also when the expansion or depth limit cuts a read. Where their -prod words
// stand differs: reads keep those as holes. A value in a cycle has no number. A name
// written in a value counts by its number, else by itself, so the names that a value
// writes are numbered before it.
fn (mut index BuildIndex) number_alike_globals() {
	count := index.defaults.len
	mut waiting := []int{len: count} // Written names that may still get a number.
	mut users := [][]int{len: count}
	mut queue := []int{cap: count}
	for id in 0 .. count {
		at := index.defaults[id]
		if at < 0 || index.bit[id] >= 0 {
			continue
		}
		value := index.values[at]
		// A name that some target assigns never has a number.
		for names in [value.args.ref_names, value.words.ref_names]! {
			for name in names {
				if index.bit[name] < 0 {
					waiting[id]++
					users[name] << id
				}
			}
		}
		if waiting[id] == 0 {
			queue << id
		}
	}
	mut numbers := map[string]int{}
	for i := 0; i < queue.len; i++ {
		id := queue[i]
		value := index.values[index.defaults[id]]
		// An empty value is not expanded at all.
		mut key := index.value_shape(value)
		key += if value.text == '' { 'empty' } else { '' }
		if key !in numbers {
			numbers[key] = numbers.len + 1
		}
		index.alike[id] = numbers[key]
		index.values[index.defaults[id]].numbered = true
		for user in users[id] {
			waiting[user]--
			if waiting[user] == 0 {
				queue << user
			}
		}
	}
}

// open_word records the quoted word at a byte, which runs past the end of the value.
fn (mut value BuildValue) open_word(at int) {
	value.open = true
	value.quote = at
	tail := unsafe { value.text.substr_unsafe(at + 1, value.text.len) }
	value.tail.add_cflag_words(tail)
	if tail.starts_with('$(') && tail.index_u8(`)`) < 0 {
		value.close_ref = `)`
	} else if tail.starts_with('\${') && tail.index_u8(`}`) < 0 {
		value.close_ref = `}`
	}
}

// continue_word records what a target value adds to the open word of the global value
// it follows, and returns where its own words start.
fn (index &BuildIndex) continue_word(mut value BuildValue, shared BuildValue) int {
	close := value.text.index_u8(shared.text[shared.quote])
	len := if close < 0 { value.text.len } else { close }
	head := unsafe { value.text.substr_unsafe(0, len) }
	value.continued = true
	value.tail = shared.tail
	value.tail.add_cflag_words(head)
	value.skipped = shared.close_ref != 0 && head.len > 0
		&& head.index_u8(shared.close_ref) == head.len - 1
	return if close < 0 { len } else { close + 1 }
}

// on_new_line reports whether a byte of a value stands on a later line than another.
fn (value BuildValue) on_new_line(from int, to int) bool {
	return part_at(value.starts, from) != part_at(value.starts, to)
		|| unsafe { value.text.substr_unsafe(from, to) }.index_u8(`\n`) >= 0
}

// write_argument_shape writes what read_v_words can tell about a word: the variable it
// names, the option it is, and what it does as the value of one.
fn (index &BuildIndex) write_argument_shape(mut shape strings.Builder, word string, quoted bool, new_line bool) {
	reference := index.reference(word) or { -1 }
	if reference >= 0 {
		shape.write_u8(if quoted { `q` } else { `v` })
		index.write_name(mut shape, reference)
	} else if word == '-prod' {
		shape.write_u8(if new_line { `P` } else { `p` })
	} else if word in ['-cflags', '-ldflags', '-o', '-path', '-no-prod-options', '-parallel-cc',
		'-shared', 'run', 'test'] {
		shape.write_string(word)
	} else {
		mut effect := BuildEffect{}
		effect.add_cflag_words(word)
		close := build_variable_end(word, 0)
		shape.write_u8(if close >= 0 && close == word.len - 1 { `u` } else { `w` })
		shape.write_decimal(effect.lto)
		shape.write_u8(if effect.object_input { `o` } else { `.` })
	}
	shape.write_u8(` `)
}

// build_token reads the word at a byte that is no blank: its start, its end and
// where the next one can start.
fn build_token(text string, at int, to int) (int, int, int) {
	quote := text[at]
	quoted := quote in [`'`, `"`]
	word_start := if quoted { at + 1 } else { at }
	mut end := word_start
	for end < to && (if quoted {
		text[end] != quote
	} else {
		!build_word_break(text[end])
	}) {
		end++
	}
	return word_start, end, if quoted || end == at { end + 1 } else { end }
}

// index_target_names records, per variable, the target-assigned names that reading its
// global value can lead to. A value that some target replaces is left to selected_values,
// and those of targets are followed there: a name that only they refer to makes no
// difference to any other target.
fn (mut index BuildIndex) index_target_names() {
	mut replaced := 0
	for target in index.targets {
		replaced = index.sets.unite(replaced, target.replaced)
	}
	mut words := [][]int{len: index.ids.len}
	mut args := [][]int{len: index.ids.len}
	mut own := []int{len: index.ids.len}
	for id in 0 .. index.ids.len {
		if index.bit[id] >= 0 {
			own[id] = index.sets.leaf(index.bit[id], 1)
		}
		at := index.defaults[id]
		if at < 0 {
			continue
		}
		value := index.values[at]
		if value.words.ref_names.len == 0 && value.args.ref_names.len == 0 {
			continue
		}
		if index.sets.restrict(replaced, own[id]) != 0 {
			index.cut = index.sets.unite(index.cut, index.sets.leaf(index.bit[id], at + 1))
		} else {
			words[id] << value.words.ref_names
			args[id] << value.args.ref_names
		}
	}
	index.words = index.sets.reach(words, own)
	index.args = index.sets.reach(args, own)
}

// BuildSets holds sets of bit numbers, and maps from them, as binary tries in which
// equal subtrees are one node, so that they cost what they do not share. Zero is empty
// at every level, and a leaf at level 0 is the value itself.
pub struct BuildSets {
pub:
	height int
mut:
	pairs        []map[u64]int // Node of a pair of subtrees, per level.
	left         []int
	right        []int
	unions       map[u64]int
	restrictions map[u64]int
}

// new_build_sets makes room for the bit numbers below count.
pub fn new_build_sets(count int) BuildSets {
	mut height := 0
	for (1 << height) < count {
		height++
	}
	return BuildSets{
		height: height
		pairs:  []map[u64]int{len: height + 1, init: map[u64]int{}}
		left:   [0]
		right:  [0]
	}
}

// children returns the two subtrees of a node above level 0.
pub fn (sets &BuildSets) children(node int) (int, int) {
	return sets.left[node], sets.right[node]
}

// size is the number of nodes made.
pub fn (sets &BuildSets) size() int {
	return sets.left.len - 1
}

fn (mut sets BuildSets) node(level int, left int, right int) int {
	if left == 0 && right == 0 {
		return 0
	}
	key := u64(left) << 32 | u64(right)
	if known := sets.pairs[level][key] {
		return known
	}
	sets.left << left
	sets.right << right
	sets.pairs[level][key] = sets.left.len - 1
	return sets.left.len - 1
}

// leaf maps one bit number to a value that is not zero.
pub fn (mut sets BuildSets) leaf(bit int, value int) int {
	mut at := value
	for level in 1 .. sets.height + 1 {
		at = if (bit >> (level - 1)) & 1 == 0 {
			sets.node(level, at, 0)
		} else {
			sets.node(level, 0, at)
		}
	}
	return at
}

// unite joins two sets, or two maps of different bit numbers.
pub fn (mut sets BuildSets) unite(a int, b int) int {
	return sets.unite_at(sets.height, a, b)
}

fn (mut sets BuildSets) unite_at(level int, a int, b int) int {
	if a == b || b == 0 {
		return a
	}
	if a == 0 {
		return b
	}
	key := if a < b { u64(a) << 32 | u64(b) } else { u64(b) << 32 | u64(a) }
	if known := sets.unions[key] {
		return known
	}
	left := sets.unite_at(level - 1, sets.left[a], sets.left[b])
	right := sets.unite_at(level - 1, sets.right[a], sets.right[b])
	out := sets.node(level, left, right)
	sets.unions[key] = out
	return out
}

// restrict is the part of a map whose bit numbers are in a set. Equal parts are one.
pub fn (mut sets BuildSets) restrict(set int, values int) int {
	return sets.restrict_at(sets.height, set, values)
}

fn (mut sets BuildSets) restrict_at(level int, set int, values int) int {
	if set == 0 || values == 0 {
		return 0
	}
	if level == 0 {
		return values
	}
	key := u64(set) << 32 | u64(values)
	if known := sets.restrictions[key] {
		return known
	}
	left := sets.restrict_at(level - 1, sets.left[set], sets.left[values])
	right := sets.restrict_at(level - 1, sets.right[set], sets.right[values])
	out := sets.node(level, left, right)
	sets.restrictions[key] = out
	return out
}

// reach gives every node the union of its own set and those of the nodes it leads to.
pub fn (mut sets BuildSets) reach(edges [][]int, own []int) []int {
	mut out := []int{len: edges.len}
	mut order := []int{len: edges.len} // When a node was first seen, from 1.
	mut low := []int{len: edges.len}
	mut done := []bool{len: edges.len}
	mut next := []int{len: edges.len}
	mut path := []int{cap: edges.len}
	mut open := []int{cap: edges.len} // Seen nodes whose cycle is not complete.
	mut seen := 0
	for root in 0 .. edges.len {
		if order[root] > 0 {
			continue
		}
		path << root
		for path.len > 0 {
			node := path.last()
			if order[node] == 0 {
				seen++
				order[node] = seen
				low[node] = seen
				open << node
			}
			if next[node] < edges[node].len {
				child := edges[node][next[node]]
				next[node]++
				if order[child] == 0 {
					path << child
				} else if !done[child] && order[child] < low[node] {
					low[node] = order[child]
				}
				continue
			}
			path.delete_last()
			if path.len > 0 && low[node] < low[path.last()] {
				low[path.last()] = low[node]
			}
			if low[node] != order[node] {
				continue
			}
			// The open nodes from this one on lead to each other; what they lead to
			// outside is done.
			mut first := open.len - 1
			for open[first] != node {
				first--
			}
			mut set := 0
			for i in first .. open.len {
				set = sets.unite(set, own[open[i]])
				for child in edges[open[i]] {
					if done[child] {
						set = sets.unite(set, out[child])
					}
				}
			}
			for i in first .. open.len {
				out[open[i]] = set
				done[open[i]] = true
			}
			open.trim(first)
		}
	}
	return out
}

// value_key is the same for the values that are cut and read alike: it holds the name,
// the lengths of the parts and their text.
fn value_key(id int, after bool, parts []string) string {
	lengths := parts.map(it.len.str())
	return '${id} ${after} ${lengths.join(',')} ${parts.join(' ')}'
}

// context returns the number of a target, or 0 when it assigns nothing.
fn (index &BuildIndex) context(target string) int {
	return index.contexts[target] or { 0 }
}

// add_target makes the values that the recipes of a target see. A value that only adds
// to the global one does not copy it: every target shares it.
fn (mut index BuildIndex) add_target(target string, items []BuildAssignment) {
	mut parts := map[int][]string{}
	mut after := map[int]bool{}
	for a in items {
		id := index.ids[a.name]
		if id !in parts {
			mut first := []string{}
			if a.op == '+=' {
				if index.defaults[id] >= 0 {
					after[id] = true
				} else {
					first << ''
				}
			}
			parts[id] = first
		}
		if a.op == '?=' {
			if after[id] {
				continue
			}
		} else if a.op != '+=' {
			after[id] = false
		}
		apply_value_part(a, mut parts[id])
	}
	mut out := BuildTarget{}
	for id, list in parts {
		key := value_key(id, after[id], list)
		if key !in index.interned {
			index.interned[key] = index.add_value(list, after[id], id)
		}
		value := index.interned[key]
		out.local[id] = value
		out.parts[id] = list
		// Targets whose values read the same share the reads of what refers to them.
		written := index.values[value]
		leaf := index.sets.leaf(index.bit[id], written.same + 1)
		out.values = index.sets.unite(out.values, leaf)
		if written.words.ref_names.len > 0 || written.args.ref_names.len > 0 {
			out.refers = index.sets.unite(out.refers, leaf)
		}
		if !after[id] && index.defaults[id] >= 0 {
			out.replaced = index.sets.unite(out.replaced, index.sets.leaf(index.bit[id], 1))
		}
	}
	index.targets << out
	index.contexts[target] = index.targets.len - 1
}

// named_at returns the first named unit from low on, as an index in ref_units.
fn named_at(units BuildUnits, low int) int {
	mut first := 0
	mut last := units.ref_units.len
	for first < last {
		middle := (first + last) / 2
		if units.ref_units[middle] < low {
			first = middle + 1
		} else {
			last = middle
		}
	}
	return first
}

// unit_mask is the bits that the units low..high lead to, given those per name.
fn (mut index BuildIndex) unit_mask(units BuildUnits, reach []int, low int, high int, node int) int {
	key := units.node + node
	if known := index.masks[key] {
		return known
	}
	mut mask := 0
	if high - low == 1 {
		for i := named_at(units, low); i < units.ref_units.len && units.ref_units[i] < high; i++ {
			mask = index.sets.unite(mask, reach[units.ref_names[i]])
		}
	} else {
		middle := (low + high) / 2
		left := index.unit_mask(units, reach, low, middle, 2 * node)
		mask = index.sets.unite(left, index.unit_mask(units, reach, middle, high, 2 * node +
			1))
	}
	index.masks[key] = mask
	return mask
}

// value_reach is the bits that the values in a part of a map, without the bit numbers
// in skip, lead to by the names they write themselves.
fn (mut index BuildIndex) value_reach(level int, part int, skip int, fast bool) int {
	if part == 0 || (level == 0 && skip != 0) {
		return 0
	}
	// At level 0 the part is a value, above it a node of the map.
	key := u64(part) << 33 | u64(skip) << 2 | u64(level == 0) << 1 | u64(fast)
	skip_left, skip_right := index.sets.children(skip)
	// What skips nothing, or forks, is kept. A single path is walked again, or every
	// target replacing a name would keep it for every part.
	kept := skip == 0 || (skip_left != 0 && skip_right != 0)
	if kept {
		if known := index.through[key] {
			return known
		}
	}
	mut out := 0
	if level == 0 {
		value := index.values[part - 1]
		names := if fast { value.words.ref_names } else { value.args.ref_names }
		for id in names {
			out = index.sets.unite(out, if fast { index.words[id] } else { index.args[id] })
		}
	} else {
		left, right := index.sets.children(part)
		first := index.value_reach(level - 1, left, skip_left, fast)
		out = index.sets.unite(first, index.value_reach(level - 1, right, skip_right, fast))
	}
	if kept {
		index.through[key] = out
	}
	return out
}

// selected_values returns what a target assigns to the names that reading the units
// low..high can lead to, as a map. Only the values the target selects are followed: its
// own, and a global one unless it replaces it.
fn (mut index BuildIndex) selected_values(units BuildUnits, low int, high int, node int, context int, fast bool, depth int) int {
	refers := index.targets[context].refers
	replaced := index.targets[context].replaced
	height := index.sets.height
	reach := if fast { index.words } else { index.args }
	mut mask := index.unit_mask(units, reach, low, high, node)
	// Each round follows at least one more level, and reads end at a depth of 16: this
	// also bounds the work for a long chain.
	for _ in depth .. 17 {
		own := index.value_reach(height, index.sets.restrict(mask, refers), 0, fast)
		global := index.value_reach(height, index.sets.restrict(mask, index.cut), replaced, fast)
		grown := index.sets.unite(mask, index.sets.unite(own, global))
		if grown == mask {
			break
		}
		mask = grown
	}
	return index.sets.restrict(mask, index.targets[context].values)
}

enum BuildReading {
	fast_math
	prod_lto
	prod_origin
}

// BuildEffect is what reading some words changes. A later switch overrides an earlier one.
struct BuildEffect {
mut:
	fast           i8 // 1 on, -1 off, 0 untouched.
	finite         i8
	msvc           i8
	lto            i8
	prod           bool
	no_default_lto bool
	object_input   bool
}

fn (mut e BuildEffect) add(next BuildEffect) {
	if next.fast != 0 {
		e.fast = next.fast
	}
	if next.finite != 0 {
		e.finite = next.finite
	}
	if next.msvc != 0 {
		e.msvc = next.msvc
	}
	if next.lto != 0 {
		e.lto = next.lto
	}
	e.prod = e.prod || next.prod
	e.no_default_lto = e.no_default_lto || next.no_default_lto
	e.object_input = e.object_input || next.object_input
}

// add_fast_switch applies a compiler flag that turns fast-math on or off, if it is one.
fn (mut e BuildEffect) add_fast_switch(word string) bool {
	match word {
		'-ffast-math', '-Ofast', '-fast-math' { e.fast = 1 }
		'-fno-fast-math' { e.fast = -1 }
		'-ffinite-math-only' { e.finite = 1 }
		'-fno-finite-math-only' { e.finite = -1 }
		'/fp:fast' { e.msvc = 1 }
		'/fp:precise', '/fp:strict' { e.msvc = -1 }
		else { return false }
	}

	return true
}

fn (mut e BuildEffect) add_cflag(word string) {
	if word == '-fno-lto' {
		e.lto = -1
	} else if word == '-flto' || word.starts_with('-flto=') {
		e.lto = 1
	} else if !word.starts_with('-') && (word.ends_with('.o') || word.ends_with('.obj')) {
		e.object_input = true
	}
}

// BuildMemo is what reading some units did.
struct BuildMemo {
	budget  int // Expansions left before.
	left    int // Expansions left after.
	expect  bool
	stopped bool // `run` or `test` ended the value.
	effect  BuildEffect
	holes   int // Its -prod words in target values, as a set of holes.
	below   int // Those in the value itself or below its references, relative to it.
}

// BuildHoles is a set of -prod words that stand elsewhere for another target sharing
// a read. It is one word of a value, the words below one of its references, or the
// union of other sets, which are shared and never copied.
struct BuildHoles {
	name   int = -1 // The target value it starts at; -1 relative to the value read.
	at     int   // Number of the -prod word, or of the reference.
	child  int   // The set below that reference, or 0 for a -prod word.
	joined []int // The sets of a union, ascending.
}

// BuildSpan is a stretch of a build file.
struct BuildSpan {
	offset int
	len    int
}

struct BuildReader {
	reading BuildReading
mut:
	index      &BuildIndex = unsafe { nil }
	context    int // Target of the command being read.
	effect     BuildEffect
	expect     bool // The next word is the value of an option.
	expansions int
	memo       map[u64]BuildMemo
	cflags     map[int]BuildEffect // Per value passed as a quoted -cflags.
	// The -prod origin reading: the words taken, and the first word of each line that
	// takes one from a variable, in file order.
	recipe     int = -1 // Word using the variable being read; -1 in recipe text.
	recipe_len int
	flags      map[int]bool
	recipes    []BuildSpan
	last       int = -1 // Offset of the line end after the last recipe.
	// A -prod word in a target value, or in a global one that reads like others,
	// stands elsewhere in the file for another target sharing a read of it, so reads
	// keep it as a hole: the references that lead to it and its number.
	nesting   int          // Reads being made.
	holes     []int        // Sets found by them that start at a target value.
	below     []int        // Sets found by them relative to the value being read.
	hole_sets []BuildHoles // Set i + 1.
	leaf_ids  map[u64]int  // Set of one relative word or reference.
	union_ids map[string]int
	rooted    map[u64]int  // A relative set, started at a target value.
	replayed  map[u64]bool // Sets already placed, per target.
	placed    map[u64]bool // Relative sets already placed, per global value.
}

// enter selects the variables that the recipes of a target see.
fn (mut r BuildReader) enter(target string) {
	r.context = r.index.context(target)
}

fn (mut r BuildReader) reset() {
	r.effect = BuildEffect{}
	r.expect = false
	r.expansions = 512
}

// value_of returns the value that a reference to a variable stands for, or -1.
fn (r &BuildReader) value_of(id int) int {
	if r.context > 0 {
		if local := r.index.targets[r.context].local[id] {
			return local
		}
	}
	return r.index.defaults[id]
}

fn (mut r BuildReader) variable(name string, depth int) {
	id := r.index.ids[name] or { return }
	at := r.value_of(id)
	if at >= 0 {
		r.read_value(id, at, depth)
	}
}

// read_value reads the value that a reference, or a flag variable, stands for.
fn (mut r BuildReader) read_value(id int, at int, depth int) {
	value := r.index.values[at]
	// An empty value has nothing to read.
	if depth > 16 || (!value.after && value.text == '') {
		return
	}
	if value.after {
		shared := r.index.values[r.index.defaults[id]]
		end := r.units(shared).cuts.len - 1
		if value.continued && r.reading != .fast_math {
			if r.read_prefix(shared, 0, end, end - 1, 1, depth) {
				return
			}
			r.read_continued_word(value)
		} else if r.read_units(shared, 0, end, 1, depth) {
			return
		}
	}
	r.read_units(value, 0, r.units(value).cuts.len - 1, 1, depth)
}

fn (r &BuildReader) units(value BuildValue) BuildUnits {
	return if r.reading == .fast_math { value.words } else { value.args }
}

// read_prefix reads the units of a value before end, in the ranges that a read of all
// of them is cut into.
fn (mut r BuildReader) read_prefix(value BuildValue, low int, high int, end int, node int, depth int) bool {
	if high <= end {
		return r.read_units(value, low, high, node, depth)
	}
	if low >= end {
		return false
	}
	middle := (low + high) / 2
	return r.read_prefix(value, low, middle, end, 2 * node, depth)
		|| r.read_prefix(value, middle, high, end, 2 * node + 1, depth)
}

// read_continued_word reads the quoted word that a target value continues. It holds a
// blank, so it is no option: it can only be the value of one.
fn (mut r BuildReader) read_continued_word(value BuildValue) {
	if r.expect && !(value.skipped && r.expansions > 0) {
		if r.reading == .prod_lto {
			r.effect.add(value.tail)
		}
		r.expect = false
	}
}

// read_units reads the units low..high of a value and reports whether `run` or `test`
// ended it. A read is made once for all targets that give its names the same values.
fn (mut r BuildReader) read_units(value BuildValue, low int, high int, node int, depth int) bool {
	units := r.units(value)
	mut key := u64(units.node + node) << 8 | u64(depth) << 3 | u64(r.expect) << 2
	named := named_at(units, low)
	pure := named >= units.ref_units.len || units.ref_units[named] >= high
	if r.expansions == 0 {
		// No reference is expanded any more, so no target differs.
		key |= 2
	} else if r.context > 0 && !pure {
		key |= u64(r.index.selected_values(units, low, high, node, r.context,
			r.reading == .fast_math, depth)) << 40
	}
	if known := r.memo[key] {
		// Or the expansion limit cuts the read at the same place again.
		if pure || r.expansions == known.budget
			|| (known.left > 0 && r.expansions > known.budget - known.left) {
			r.expansions -= known.budget - known.left
			r.expect = known.expect
			r.effect.add(known.effect)
			// Some words of global values, those of target values and the recipe that
			// uses them can be new.
			r.fill_holes(known.holes)
			if known.below > 0 && r.nesting > 0 {
				r.below << known.below
			}
			if known.effect.prod && r.reading == .prod_origin {
				r.add_recipe(r.recipe, r.recipe_len)
			}
			return known.stopped
		}
	}
	budget := r.expansions
	before := r.effect
	r.effect = BuildEffect{}
	mark := r.holes.len
	mark_below := r.below.len
	r.nesting++
	mut stopped := false
	if high - low > 1 {
		middle := (low + high) / 2
		stopped = r.read_units(value, low, middle, 2 * node, depth)
			|| r.read_units(value, middle, high, 2 * node + 1, depth)
	} else if r.reading == .fast_math {
		r.read_fast_words(value.text, units.cuts[low], units.cuts[high], depth)
	} else {
		// A unit that names a variable is that one reference.
		stopped = r.read_v_words(value, units.cuts[low], units.cuts[high], named, depth)
	}
	r.nesting--
	mut below := r.take_holes(mut r.below, mark_below)
	if below > 0 && value.name >= 0 {
		r.holes << r.root_holes(value.name, below)
		below = 0
	}
	holes := r.take_holes(mut r.holes, mark)
	r.memo[key] = BuildMemo{
		budget:  budget
		left:    r.expansions
		expect:  r.expect
		stopped: stopped
		effect:  r.effect
		holes:   holes
		below:   below
	}
	if holes > 0 {
		// Reading them placed them for this target.
		r.replayed[u64(holes) << 32 | u64(r.context)] = true
		if r.nesting > 0 {
			r.holes << holes
		}
	}
	if below > 0 && r.nesting > 0 {
		r.below << below
	}
	mut effect := before
	effect.add(r.effect)
	r.effect = effect
	return stopped
}

// hole_leaf returns the relative set of one -prod word, or of what a reference leads to.
fn (mut r BuildReader) hole_leaf(at int, child int) int {
	key := u64(at) << 32 | u64(child)
	if known := r.leaf_ids[key] {
		return known
	}
	r.hole_sets << BuildHoles{
		at:    at
		child: child
	}
	r.leaf_ids[key] = r.hole_sets.len
	return r.hole_sets.len
}

// take_holes removes the sets found from mark on and returns their union.
fn (mut r BuildReader) take_holes(mut found []int, mark int) int {
	if found.len == mark {
		return 0
	}
	mut sets := found[mark..].clone()
	found.trim(mark)
	return r.join_holes(mut sets)
}

// join_holes returns the union of some sets, or 0 for none, without their members.
fn (mut r BuildReader) join_holes(mut sets []int) int {
	if sets.len == 0 {
		return 0
	}
	sets.sort()
	mut kept := 1
	for set in sets {
		if set != sets[kept - 1] {
			sets[kept] = set
			kept++
		}
	}
	sets.trim(kept)
	if kept == 1 {
		return sets[0]
	}
	key := sets.map(it.str()).join(',')
	if known := r.union_ids[key] {
		return known
	}
	r.hole_sets << BuildHoles{
		joined: sets
	}
	r.union_ids[key] = r.hole_sets.len
	return r.hole_sets.len
}

// root_holes starts a relative set at the target value of name.
fn (mut r BuildReader) root_holes(name int, set int) int {
	key := u64(name) << 32 | u64(set)
	if known := r.rooted[key] {
		return known
	}
	holes := r.hole_sets[set - 1]
	mut root := 0
	if holes.joined.len > 0 {
		mut sets := holes.joined.map(r.root_holes(name, it))
		root = r.join_holes(mut sets)
	} else {
		r.hole_sets << BuildHoles{
			name:  name
			at:    holes.at
			child: holes.child
		}
		root = r.hole_sets.len
	}
	r.rooted[key] = root
	return root
}

// fill_holes records the words of a hole set where the current target writes them.
fn (mut r BuildReader) fill_holes(set int) {
	if set == 0 {
		return
	}
	if r.nesting > 0 {
		r.holes << set
	}
	r.replay_holes(set)
}

// replay_holes places a set that starts at target values, each part once per target.
fn (mut r BuildReader) replay_holes(set int) {
	key := u64(set) << 32 | u64(r.context)
	if key in r.replayed {
		return
	}
	r.replayed[key] = true
	holes := r.hole_sets[set - 1]
	if holes.joined.len > 0 {
		for joined in holes.joined {
			r.replay_holes(joined)
		}
		return
	}
	local := r.index.values[r.index.targets[r.context].local[holes.name]]
	if holes.child == 0 {
		r.add_flag(r.target_offset(holes.name, local.prods[holes.at]))
	} else {
		r.place_holes(holes.child, r.index.defaults[local.args.ref_names[holes.at]])
	}
}

// place_holes places a relative set in a global value and the values it refers to.
fn (mut r BuildReader) place_holes(set int, at int) {
	key := u64(set) << 32 | u64(at)
	if key in r.placed {
		return
	}
	r.placed[key] = true
	holes := r.hole_sets[set - 1]
	if holes.joined.len > 0 {
		for joined in holes.joined {
			r.place_holes(joined, at)
		}
		return
	}
	value := r.index.values[at]
	if holes.child == 0 {
		r.add_flag(r.offset_of(value, value.prods[holes.at]))
	} else {
		r.place_holes(holes.child, r.index.defaults[value.args.ref_names[holes.at]])
	}
}

fn (mut r BuildReader) add_flag(offset int) {
	if offset >= 0 {
		r.flags[offset] = true
	}
}

// target_offset returns where the current target writes a byte of its value of name.
fn (r &BuildReader) target_offset(name int, at int) int {
	target := r.index.targets[r.context]
	value := r.index.values[target.local[name]]
	return r.part_offset(target.parts[name], value.starts, at)
}

// read_fast_words reads compiler flags for the fast-math switches.
fn (mut r BuildReader) read_fast_words(text string, from int, to int, depth int) {
	mut start := from
	for start < to {
		if build_word_break(text[start]) {
			start++
			continue
		}
		mut end := start
		for end < to && !build_word_break(text[end]) {
			end++
		}
		word := unsafe { text.substr_unsafe(start, end) }
		if !r.effect.add_fast_switch(word) {
			close := build_variable_end(word, 0)
			if close >= 0 && close == word.len - 1 && r.expansions > 0 {
				name := unsafe { word.substr_unsafe(2, close) }
				if id := r.index.ids[name] {
					at := r.value_of(id)
					if at >= 0 && (r.index.values[at].after || r.index.values[at].text != '') {
						r.expansions--
						r.read_value(id, at, depth + 1)
					}
				}
			}
		}
		start = end
	}
}

// read_v_words reads V arguments, expanding the variables written as whole words, and
// reports whether `run` or `test` ended them. slot is the number of the reference that
// from..to is, if it is one.
fn (mut r BuildReader) read_v_words(value BuildValue, from int, to int, slot int, depth int) bool {
	text := value.text
	// The end of the line of the last hole: one hole per line is enough.
	mut held := 0
	mut start := from
	for start < to {
		if text[start] in [` `, `\t`, `\n`, `\r`, `\\`] {
			start++
			continue
		}
		quoted := text[start] in [`'`, `"`]
		word_start, end, next := build_token(text, start, to)
		word := unsafe { text.substr_unsafe(word_start, end) }
		start = next
		close := build_variable_end(word, 0)
		if close >= 0 && close == word.len - 1 && r.expansions > 0 {
			name := unsafe { word.substr_unsafe(2, close) }
			id := r.index.ids[name] or { continue }
			at := r.value_of(id)
			if at < 0 || (!r.index.values[at].after && r.index.values[at].text == '') {
				continue
			}
			r.expansions--
			if quoted && r.expect {
				if r.reading == .prod_lto {
					r.effect.add(r.cflags_of(id, at))
				}
				r.expect = false
				continue
			}
			outer := r.reading == .prod_origin && r.recipe < 0
			if outer {
				r.recipe = r.offset_of(value, word_start)
				r.recipe_len = word.len
			}
			mark := r.below.len
			r.read_value(id, at, depth + 1)
			if outer {
				r.recipe = -1
			}
			// Words of a global value that reads like others: what leads there from
			// this value finds them, when it too stands for others.
			below := r.take_holes(mut r.below, mark)
			if below > 0 && (value.name >= 0 || value.numbered) {
				r.below << r.hole_leaf(slot, below)
			}
		} else if r.expect {
			if r.reading == .prod_lto {
				r.effect.add_cflag_words(word)
			}
			r.expect = false
		} else if word == '-cflags' || word == '-ldflags'
			|| (r.reading == .prod_origin && (word == '-o' || word == '-path')) {
			r.expect = true
		} else if word == '-prod' {
			r.effect.prod = true
			if r.reading == .prod_origin {
				r.add_flag(if value.name < 0 {
					r.offset_of(value, word_start)
				} else {
					r.target_offset(value.name, word_start)
				})
				if (value.name >= 0 || value.numbered) && word_start >= held {
					// By number: targets sharing this read write it elsewhere.
					r.below << r.hole_leaf(part_at(value.prods, word_start) - 1, 0)
					held = word_start
					part_end := value_part_end(value, word_start)
					for held < part_end && text[held] != `\n` {
						held++
					}
				}
				r.add_recipe(r.recipe, r.recipe_len)
			}
		} else if r.reading == .prod_lto
			&& word in ['-no-prod-options', '-parallel-cc', '-shared'] {
			r.effect.no_default_lto = true
		} else if word in ['run', 'test'] {
			return true
		}
	}
	return false
}

// add_cflag_words applies the C compiler flags of one -cflags or -ldflags value.
fn (mut e BuildEffect) add_cflag_words(text string) {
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
		e.add_cflag(unsafe { text.substr_unsafe(start, end) })
		start = end
	}
}

// cflags_of is add_cflag_words of a whole value, made once.
fn (mut r BuildReader) cflags_of(id int, at int) BuildEffect {
	if known := r.cflags[at] {
		return known
	}
	mut effect := BuildEffect{}
	value := r.index.values[at]
	if value.after {
		effect = r.cflags_of(id, r.index.defaults[id])
	}
	effect.add_cflag_words(value.text)
	r.cflags[at] = effect
	return effect
}

// part_at returns the number of parts that start at or before a byte of a value.
fn part_at(starts []int, at int) int {
	mut low := 0
	mut high := starts.len
	for low < high {
		middle := (low + high) / 2
		if starts[middle] <= at {
			low = middle + 1
		} else {
			high = middle
		}
	}
	return low
}

fn value_part_end(value BuildValue, at int) int {
	part := part_at(value.starts, at) - 1
	return value.starts[part] + value.parts[part].len
}

// part_offset returns where a byte of joined parts stands in the file, or -1.
fn (r &BuildReader) part_offset(parts []string, starts []int, at int) int {
	low := part_at(starts, at)
	if low == 0 || at >= starts[low - 1] + parts[low - 1].len {
		return -1
	}
	return int(u64(parts[low - 1].str) - u64(r.index.content.str)) + at - starts[low - 1]
}

// offset_of returns where a byte of a value stands in the file, or -1.
fn (r &BuildReader) offset_of(value BuildValue, at int) int {
	return r.part_offset(value.parts, value.starts, at)
}

// add_recipe keeps the first recipe word of each line. Words come in file order.
fn (mut r BuildReader) add_recipe(offset int, len int) {
	if offset <= r.last {
		return
	}
	r.recipes << BuildSpan{offset, len}
	mut end := offset
	for end < r.index.content.len && r.index.content[end] != `\n` {
		end++
	}
	r.last = end
}

// recipe_target follows the rule lines: the target of the command at pos.
fn recipe_target(content string, pos int, command string, current string) string {
	blank := content[pos] == `\n` || (content[pos] == `\r`
		&& (pos + 1 == content.len || content[pos + 1] == `\n`))
	if blank || content[pos] == `\t` {
		return current
	}
	return build_recipe_target(command) or { current }
}

fn build_word_break(c u8) bool {
	return c in [` `, `\t`, `\n`, `\r`, `'`, `"`, `\\`, `;`, `&`, `|`, `<`, `>`]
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

fn (mut r BuildReader) recipe_enables_fast_math(part string) bool {
	r.reset()
	for name in ['CFLAGS', 'VFLAGS', 'MODE_FLAGS']! {
		r.variable(name, 0)
	}
	r.read_fast_words(part, 0, part.len, 0)
	return r.effect.fast > 0 || r.effect.finite > 0 || r.effect.msvc > 0
}

// recipe_enables_prod_lto reads one v command whose arguments are args.
fn (mut r BuildReader) recipe_enables_prod_lto(args string) bool {
	r.reset()
	r.variable('VFLAGS', 0)
	r.read_v_words(BuildValue{ text: args }, 0, args.len, 0, 0)
	flags := r.effect
	return flags.prod && !flags.object_input && flags.lto >= 0
		&& (!flags.no_default_lto || flags.lto > 0)
}

// read_build_verdicts marks, per first line of a command, what its compiler lines enable.
fn read_build_verdicts(content string, fast_math bool, prod_lto bool, mut verdicts []u8) {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	index := new_build_index(content)
	mut fast := BuildReader{
		reading: .fast_math
		index:   index
	}
	mut lto := BuildReader{
		reading: .prod_lto
		index:   index
	}
	mut target := ''
	mut line := 0
	mut pos := 0
	for pos < content.len {
		end := build_command_end(content, pos)
		command := trim_ascii_spaces(unsafe { content.substr_unsafe(pos, end) })
		if command.len > 0 && command[0] != `#` {
			if index.scoped.len > 0 {
				target = recipe_target(content, pos, command, target)
			}
			if fast_math {
				fast.enter(target)
			}
			if prod_lto {
				lto.enter(target)
			}
			mut start := 0
			for start < command.len {
				stop := next_build_shell_break(command, start)
				part := unsafe { command.substr_unsafe(start, stop) }
				if fast_math && verdicts[line] & fast_math_verdict == 0 {
					if _ := build_compiler_args(part, false) {
						if fast.recipe_enables_fast_math(part) {
							verdicts[line] |= fast_math_verdict
						}
					}
				}
				if prod_lto && verdicts[line] & prod_lto_verdict == 0 {
					if args := build_compiler_args(part, true) {
						if lto.recipe_enables_prod_lto(args) {
							verdicts[line] |= prod_lto_verdict
						}
					}
				}
				if stop < command.len && command[stop] == `#` {
					break
				}
				start = stop + 1
			}
		}
		for i in pos .. end {
			if content[i] == `\n` {
				line++
			}
		}
		line++
		pos = end + 1
	}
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

fn unsafe_fn_attrs(a &flat.FlatAst) map[int]bool {
	mut attrs := map[int]bool{}
	for n in a.nodes {
		if n.kind != .directive || !n.value.starts_with('@attributes:') {
			continue
		}
		for attr in n.generic_params() {
			if trim_ascii_spaces(attr) == 'unsafe' {
				attrs[unsafe { n.value.substr_unsafe(12, n.value.len) }.int()] = true
			}
		}
	}
	return attrs
}

// check_unsafe_calls reports calls to @[unsafe] functions or methods outside an
// `unsafe { ... }` block or an enclosing `@[unsafe]` function.
pub fn check_unsafe_calls(path string, src string, a &flat.FlatAst, pol config.Policy, layouts &StructLayouts) []config.Finding {
	sev := pol.effective_severity('build-unsafe-call-hazard', path)
	if sev == .off || isnil(a) || isnil(layouts) || !layouts.has_any_unsafe_fns() {
		return []config.Finding{}
	}
	dir := struct_layout_dir(path)
	mod := struct_layout_module(a)
	mut imports := map[string]string{}
	collect_file_imports(a, mut imports)
	attrs := unsafe_fn_attrs(a)
	mut out := []config.Finding{cap: 4}
	unsafe { out.flags.set(.noslices) }
	defer {
		unsafe {
			for _, v in imports {
				v.free()
			}
			imports.free()
			attrs.free()
		}
	}
	for raw_id in a.file_node_ids {
		walk_unsafe_calls(path, src, a, flat.NodeId(raw_id), dir, mod, imports, attrs, layouts,
			false, sev, mut out)
	}
	return out
}

fn walk_unsafe_calls(path string, src string, a &flat.FlatAst, id flat.NodeId, dir string, mod string, imports map[string]string, attrs map[int]bool, layouts &StructLayouts, in_unsafe bool, sev config.Severity, mut out []config.Finding) {
	if id < 0 {
		return
	}
	n := a.node(id)
	mut next_unsafe := in_unsafe
	if n.kind == .fn_decl {
		next_unsafe = attrs[int(id)]
	} else if n.kind == .block && n.value == 'unsafe' {
		next_unsafe = true
	}
	if !next_unsafe && n.kind == .call && n.children_count > 0 {
		callee_id := a.child(n, 0)
		if layouts.is_unsafe_flat_call(a, callee_id, dir, mod, imports) {
			line0, col0 := flat_pos_line_col(a, src, n.pos)
			line_text := config.line_at(src, line0 + 1)
			out << config.Finding{
				file:        path
				line:        line0 + 1
				col:         col0 + 1
				rule_id:     'build-unsafe-call-hazard'
				severity:    sev
				message:     'calling @[unsafe] function outside an unsafe { ... } block or @[unsafe] function'
				fingerprint: config.make_fingerprint('build-unsafe-call-hazard', path, line_text)
			}
			unsafe { line_text.free() }
		}
	}
	for child in a.children_of(n) {
		walk_unsafe_calls(path, src, a, child, dir, mod, imports, attrs, layouts, next_unsafe, sev,
			mut out)
	}
}
