module rules

import arena
import v.flat
import v.token

enum MemFlatKind {
	empty_expr
	empty_stmt
	node_error
	ident
	expr_stmt
	fn_decl
	anon_fn
	lambda_expr
	assign_stmt
	for_in_stmt
	for_c_stmt
	for_stmt
	return_stmt
	block
	defer_stmt
	assert_stmt
	branch_stmt
	goto_stmt
	goto_label
	const_decl
	array_init
	array_decompose
	struct_init
	map_init
	call_expr
	selector_expr
	index_expr
	range_expr
	string_inter_literal
	string_literal
	integer_literal
	float_literal
	char_literal
	bool_literal
	if_expr
	if_guard_expr
	match_expr
	par_expr
	infix_expr
	prefix_expr
	postfix_expr
	unsafe_expr
	cast_expr
	as_cast
	or_expr
	lock_expr
	select_expr
	dump_expr
	spawn_expr
	go_expr
	enum_val
	at_expr
	assoc
	chan_init
	concat_expr
	likely
	nil
	none
	type_node
	comment
	semicolon_stmt
	comptime_for
	offset_of
	c_temp_var
	comptime_type
	debugger_stmt
}

enum MemFlatOrMode {
	absent
	propagate
	block
}

enum MemFlatLanguage {
	v
	foreign
}

enum MemFlatDeferMode {
	scoped
	function
}

struct MemFlatPos {
	pos     i32
	len     i32
	line_nr i32
	col     i32
}

struct MemFlatOr {
	kind     MemFlatOrMode
	stmts    []&MemFlatNode
	pos      MemFlatPos
	err_used bool
}

@[heap]
struct MemFlatNode {
mut:
	kind                  MemFlatKind
	pos                   MemFlatPos
	end_pos               int
	name_pos              MemFlatPos
	kv_pos                MemFlatPos
	vv_pos                MemFlatPos
	op                    token.Token
	mode                  MemFlatDeferMode
	language              MemFlatLanguage
	or_mode               MemFlatOrMode
	or_block              MemFlatOr
	or_expr               MemFlatOr
	binding               &MemFlatNode = unsafe { nil }
	parent_loop_defer     &MemFlatNode = unsafe { nil }
	expr                  &MemFlatNode = unsafe { nil }
	left                  &MemFlatNode = unsafe { nil }
	right                 &MemFlatNode = unsafe { nil }
	arg                   &MemFlatNode = unsafe { nil }
	cond                  &MemFlatNode = unsafe { nil }
	index                 &MemFlatNode = unsafe { nil }
	low                   &MemFlatNode = unsafe { nil }
	high                  &MemFlatNode = unsafe { nil }
	extra                 &MemFlatNode = unsafe { nil }
	init                  &MemFlatNode = unsafe { nil }
	inc                   &MemFlatNode = unsafe { nil }
	cap_expr              &MemFlatNode = unsafe { nil }
	len_expr              &MemFlatNode = unsafe { nil }
	init_expr             &MemFlatNode = unsafe { nil }
	update_expr           &MemFlatNode = unsafe { nil }
	decl                  &MemFlatNode = unsafe { nil }
	stmt                  &MemFlatNode = unsafe { nil }
	call_expr             &MemFlatNode = unsafe { nil }
	receiver              &MemFlatNode = unsafe { nil }
	references            int
	local_slice_uses      int
	local_flag_uses       int
	stmts                 []&MemFlatNode
	exprs                 []&MemFlatNode
	args                  []&MemFlatNode
	params                []&MemFlatNode
	vars                  []&MemFlatNode
	lefts                 []&MemFlatNode
	rights                []&MemFlatNode
	branches              []&MemFlatNode
	fields                []&MemFlatNode
	init_fields           []&MemFlatNode
	inherited_vars        []&MemFlatNode
	lockeds               []&MemFlatNode
	indices               []&MemFlatNode
	keys                  []&MemFlatNode
	vals                  []&MemFlatNode
	fwidth_exprs          []&MemFlatNode
	precision_exprs       []&MemFlatNode
	name                  string
	short_name            string
	mod                   string
	field_name            string
	val                   string
	label                 string
	key_var               string
	val_var               string
	typ                   MemFlatType
	elem_type             MemFlatType
	return_type           MemFlatType
	idx                   int
	is_arg                bool
	is_mut                bool
	is_auto_deref         bool
	is_method             bool
	is_static_type_method bool
	is_static_method      bool
	is_static             bool
	is_variadic           bool
	is_fixed              bool
	is_range              bool
	is_inf                bool
	is_raw                bool
	is_unsafe             bool
	rec_mut               bool
	val_is_mut            bool
	no_body               bool
	has_local_callee      bool
	has_cap               bool
	has_len               bool
	has_init              bool
	declared_in_loop      bool
	captures_loop_local   bool
	has_update_expr       bool
	may_be_smartcast      bool
	borrowed_close_recv   bool
	has_else              bool
	has_cond              bool
	has_inc               bool
	has_arg               bool
	has_low               bool
	has_high              bool
	direct_array_access   bool
}

fn (n &MemFlatNode) bound_var() ?&MemFlatNode {
	if isnil(n.binding) { return none }
	return n.binding
}

fn (n &MemFlatNode) is_blank_ident() bool {
	return n.kind == .ident && n.name == '_'
}

type MemFlatType = string

fn (typ MemFlatType) idx() string {
	s := string(typ)
	mut start := 0
	for start < s.len && s[start] in [`&`, `?`, `!`] { start++ }
	return unsafe { s.substr_unsafe(start, s.len) }
}

fn (typ MemFlatType) has_option_or_result() bool {
	return string(typ).starts_with('?') || string(typ).starts_with('!')
}

enum MemFlatTypeFlag {
	option
	result
}

fn (typ MemFlatType) clear_flag(flag MemFlatTypeFlag) MemFlatType {
	s := string(typ)
	if s.len > 0 && ((flag == .option && s[0] == `?`) || (flag == .result && s[0] == `!`)) {
		return MemFlatType(unsafe { s.substr_unsafe(1, s.len) })
	}
	return typ
}

fn (typ MemFlatType) is_any_kind_of_pointer() bool {
	s := string(typ)
	return s.starts_with('&') || s in ['voidptr', 'byteptr', 'charptr']
}

fn (typ MemFlatType) is_int() bool {
	return string(typ) in ['int', 'i8', 'i16', 'i32', 'i64', 'isize', 'u8', 'u16', 'u32', 'u64',
		'usize', 'rune']
}

fn (typ MemFlatType) is_number() bool {
	return typ.is_int() || string(typ) in ['f32', 'f64', 'int_literal', 'float_literal']
}

enum MemFlatTypeKind {
	placeholder
	array
	array_fixed
	map
	struct_
	enum_
}

struct MemFlatTypeInfo {
	kind       MemFlatTypeKind
	elem_type  MemFlatType
	key_type   MemFlatType
	value_type MemFlatType
	fields     []&MemFlatNode
	embeds     []&MemFlatNode
	name       string
	mod        string
}

struct MemFlatTypeDecl {
	kind flat.NodeKind
	node &MemFlatNode
}

struct MemFlatUndo {
	name string
	old  &MemFlatNode = unsafe { nil }
}

struct MemFlatList {
	items []&MemFlatNode
}

@[heap]
pub struct MemFlatTree {
	ast    &flat.FlatAst
	empty  &MemFlatNode
	scoped bool
mut:
	root              &MemFlatNode = unsafe { nil }
	active_loop_defer &MemFlatNode = unsafe { nil }
	loop_depth        int
	module_name       string
	bindings          map[string]&MemFlatNode
	types             map[string]MemFlatTypeDecl
	imports           map[string]string
	direct_functions  map[int]bool
	decl_nodes        map[int]&MemFlatNode
	close_calls       []&MemFlatNode
	undos             []MemFlatUndo
	allocations       []voidptr
	lists             []MemFlatList
}

fn new_mem_flat_tree(ast &flat.FlatAst) &MemFlatTree {
	empty_nodes := mem_flat_empty_nodes()
	empty := &MemFlatNode{
		stmts:           empty_nodes
		exprs:           empty_nodes
		args:            empty_nodes
		params:          empty_nodes
		vars:            empty_nodes
		lefts:           empty_nodes
		rights:          empty_nodes
		branches:        empty_nodes
		fields:          empty_nodes
		init_fields:     empty_nodes
		inherited_vars:  empty_nodes
		lockeds:         empty_nodes
		indices:         empty_nodes
		keys:            empty_nodes
		vals:            empty_nodes
		fwidth_exprs:    empty_nodes
		precision_exprs: empty_nodes
		or_block:        MemFlatOr{ stmts: empty_nodes }
		or_expr:         MemFlatOr{ stmts: empty_nodes }
	}
	scoped := arena.active()
	mut tree := &MemFlatTree{
		ast:         ast
		empty:       empty
		scoped:      scoped
		root:        empty
		undos:       []MemFlatUndo{cap: 16}
		allocations: []voidptr{cap: if scoped { 0 } else { ast.nodes.len }}
		lists:       []MemFlatList{cap: 16}
	}
	unsafe {
		tree.allocations.flags.set(.noslices)
		tree.lists.flags.set(.noslices)
		tree.undos.flags.set(.noslices)
	}
	if ast.file_node_ids.len == 0 { return tree }
	root := ast.node(flat.NodeId(ast.file_node_ids.last()))
	ids := ast.children_of(root)
	for id in ids {
		n := ast.node(id)
		if n.kind == .module_decl { tree.module_name = n.value_text() }
		if n.kind == .import_decl {
			name := n.value_text()
			alias := n.typ_text()
			tree.imports[if alias == '' { scoped_short_name(name) } else { alias }] = name
		}
	}
	if ast.source_buffers.len > 0 && ast.source_buffers.last().contains('direct_array_access') {
		for attr in ast.nodes {
			if attr.kind == .directive && attr.value.starts_with('@attributes:')
				&& 'direct_array_access' in attr.generic_params() {
				tree.direct_functions[unsafe { attr.value.substr_unsafe(12, attr.value.len) }.int()] = true
			}
		}
	}
	for id in ids {
		n := ast.node(id)
		if n.kind in [.struct_decl, .type_decl, .enum_decl] {
			tree.types[n.value_text()] = MemFlatTypeDecl{n.kind, tree.node(id)}
		}
	}
	return tree
}

// build_mem_flat_tree lowers a parsed FlatAst into a reusable semantic tree inside the active arena.
pub fn build_mem_flat_tree(ast &flat.FlatAst) &MemFlatTree {
	return mem_flat_tree(ast)
}

fn mem_flat_tree(ast &flat.FlatAst) &MemFlatTree {
	mut tree := new_mem_flat_tree(ast)
	if ast.file_node_ids.len == 0 { return tree }
	root := ast.node(flat.NodeId(ast.file_node_ids.last()))
	ids := ast.children_of(root)
	mut result := tree.new_node(root)
	result.stmts = tree.list(ids.len)
	for id in ids {
		node := ast.node(id)
		if decl := tree.types[node.value_text()] {
			if node.kind == decl.kind {
				result.stmts << decl.node
				continue
			}
		}
		result.stmts << tree.node(id)
	}
	tree.root = result
	return tree
}

fn (mut t MemFlatTree) release() {
	if t.scoped { return }
	unsafe {
		for ptr in t.allocations { free(ptr) }
		t.allocations.free()
		for mut list in t.lists { list.items.free() }
		t.lists.free()
		t.undos.free()
		t.bindings.free()
		t.types.free()
		t.direct_functions.free()
		t.decl_nodes.free()
		t.close_calls.free()
		t.imports.free()
		free(t.empty)
		free(t)
	}
}

fn (mut t MemFlatTree) list(capacity int) []&MemFlatNode {
	if capacity == 0 { return mem_flat_empty_nodes() }
	list := []&MemFlatNode{cap: capacity}
	if !t.scoped { t.lists << MemFlatList{ items: list } }
	return list
}

fn mem_flat_empty_nodes() []&MemFlatNode {
	return unsafe { array{ element_size: int(sizeof(voidptr)) } }
}

fn (t &MemFlatTree) source_pos(p token.Pos) MemFlatPos {
	resolved := t.ast.source_position(p) or { return MemFlatPos{ pos: -1 } }
	return MemFlatPos{p.offset, p.end - p.offset, resolved.line - 1, resolved.column - 1}
}

fn (t &MemFlatTree) anchor_after(left token.Pos, fallback token.Pos) MemFlatPos {
	if left.id != fallback.id || t.ast.source_buffers.len == 0 {
		return t.source_pos(fallback)
	}
	src := t.ast.source_buffers.last()
	mut at := left.end
	for at >= 0 && at < src.len {
		match src[at] {
			` `, `\t`, `\n`, `\r` { at++ }
			`/` {
				if at + 1 >= src.len { break }
				if src[at + 1] == `/` {
					at += 2
					for at < src.len && src[at] != `\n` { at++ }
				} else if src[at + 1] == `*` {
					at += 2
					mut depth := 1
					for at + 1 < src.len && depth > 0 {
						if src[at] == `/` && src[at + 1] == `*` {
							depth++
							at += 2
						} else if src[at] == `*` && src[at + 1] == `/` {
							depth--
							at += 2
						} else {
							at++
						}
					}
				} else {
					break
				}
			}
			else { break }
		}
	}
	if at < 0 || at >= src.len { return t.source_pos(fallback) }
	return t.source_pos(token.new_span(left.id, at, at + 1))
}

fn (mut t MemFlatTree) new_node(n &flat.Node) &MemFlatNode {
	empty := t.empty
	out := &MemFlatNode{
		...*empty
		pos:         t.source_pos(n.pos)
		end_pos:     n.pos.end
		expr:        empty
		left:        empty
		right:       empty
		arg:         empty
		cond:        empty
		index:       empty
		low:         empty
		high:        empty
		extra:       empty
		init:        empty
		inc:         empty
		cap_expr:    empty
		len_expr:    empty
		init_expr:   empty
		update_expr: empty
		stmt:        empty
		receiver:    empty
		typ:         MemFlatType(n.typ_text())
		val:         n.value_text()
		name:        n.value_text()
		mod:         t.module_name
		is_mut:      n.is_mut
	}
	if !t.scoped { t.allocations << voidptr(out) }
	return out
}

fn (mut t MemFlatTree) bind(mut n MemFlatNode) {
	if n.name == '' || n.name == '_' { return }
	n.declared_in_loop = t.loop_depth > 0
	old := t.bindings[n.name] or { unsafe { nil } }
	t.undos << MemFlatUndo{n.name, old}
	t.bindings[n.name] = n
}

fn (mut t MemFlatTree) leave(mark int) {
	for t.undos.len > mark {
		undo := t.undos.pop()
		if isnil(undo.old) {
			t.bindings.delete(undo.name)
		} else {
			t.bindings[undo.name] = undo.old
		}
	}
}

fn (mut t MemFlatTree) nodes(ids []flat.NodeId) []&MemFlatNode {
	mut list := t.list(ids.len)
	for id in ids { list << t.node(id) }
	return list
}

fn (mut t MemFlatTree) statements(ids []flat.NodeId) []&MemFlatNode {
	mut list := t.list(ids.len)
	for id in ids {
		node := t.node(id)
		if node.kind in [.if_expr, .match_expr, .lock_expr, .select_expr] {
			mut stmt := t.new_node(t.ast.node(id))
			stmt.kind = .expr_stmt
			stmt.expr = node
			list << stmt
		} else {
			list << node
		}
	}
	return list
}

fn (mut t MemFlatTree) scoped_nodes(ids []flat.NodeId) []&MemFlatNode {
	mark := t.undos.len
	defer { t.leave(mark) }
	return t.statements(ids)
}

fn mem_flat_child(ids []flat.NodeId, i int) flat.NodeId {
	return if i >= 0 && i < ids.len { ids[i] } else { flat.empty_node }
}

fn mem_flat_op(op flat.Op) token.Token {
	return match op {
		.assign { .assign }
		.left_shift { .left_shift }
		.plus_assign { .plus_assign }
		.plus { .plus }
		.minus { .minus }
		.mul { .mul }
		.div { .div }
		.mod { .mod }
		.amp { .amp }
		.not { .not }
		.eq { .eq }
		.ne { .ne }
		.lt { .lt }
		.le { .le }
		.gt { .gt }
		.ge { .ge }
		.inc { .inc }
		.dec { .dec }
		.logical_and { .and }
		.logical_or { .logical_or }
		.pipe { .pipe }
		.xor { .xor }
		.bit_not { .bit_not }
		.right_shift { .right_shift }
		.right_shift_unsigned { .right_shift_unsigned }
		.power { .power }
		else { .unknown }
	}
}

fn (t &MemFlatTree) fully_unaliased_type(typ MemFlatType) MemFlatType {
	mut current := typ
	for _ in 0 .. 24 {
		if current.has_option_or_result() || current.is_any_kind_of_pointer() { break }
		decl := t.types[string(current)] or { break }
		if decl.kind != .type_decl || decl.node.typ == current { break }
		current = decl.node.typ
	}
	return current
}

fn (t &MemFlatTree) sym(typ MemFlatType) MemFlatTypeInfo {
	text := typ.idx()
	if text.starts_with('[]') {
		return MemFlatTypeInfo{ kind: .array, elem_type: MemFlatType(unsafe { text.substr_unsafe(2, text.len) }) }
	}

	start := if text.starts_with('map[') {
		4
	} else if text.starts_with('[') {
		1
	} else {
		0
	}
	if start > 0 {
		mut depth := 0
		for i in start .. text.len {
			if text[i] == `[` { depth++ }
			if text[i] == `]` {
				if depth > 0 {
					depth--
					continue
				}
				elem := MemFlatType(unsafe { text.substr_unsafe(i + 1, text.len) })
				if start == 1 { return MemFlatTypeInfo{ kind: .array_fixed, elem_type: elem } }
				return MemFlatTypeInfo{ kind: .map, key_type: MemFlatType(unsafe { text.substr_unsafe(start, i) }), value_type: elem }
			}
		}
	}
	decl := t.types[text] or { return MemFlatTypeInfo{ name: text, mod: t.module_name } }
	return MemFlatTypeInfo{
		kind:   if decl.kind == .struct_decl {
			.struct_
		} else if decl.kind == .enum_decl {
			.enum_
		} else {
			.placeholder
		}
		name:   text
		mod:    t.module_name
		fields: decl.node.fields
		embeds: decl.node.exprs
	}
}

fn array_backing_free_target(call &MemFlatNode, empty &MemFlatNode) &MemFlatNode {
	if !call.is_method || call.name != 'free' || call.args.len != 0 { return empty }
	cast := unwrap_par_expr(call.left)
	if cast.kind != .cast_expr || cast.typ != MemFlatType('&array') { return empty }
	address := unwrap_par_expr(cast.expr)
	if address.kind != .prefix_expr || address.op != .amp { return empty }
	return unwrap_par_expr(address.right)
}

fn count_local_slice_use(raw &MemFlatNode) {
	n := unwrap_par_expr(raw)
	if n.kind == .ident {
		if bound := n.bound_var() {
			unsafe { (&MemFlatNode(bound)).local_slice_uses++ }
		}
	}
}

fn note_possible_smartcast(raw &MemFlatNode) {
	n := unwrap_par_expr(raw)
	if n.kind == .ident {
		if bound := n.bound_var() {
			unsafe { (&MemFlatNode(bound)).may_be_smartcast = true }
		}
	}
}

fn mem_flat_embedded(n &flat.Node) bool {
	flags := n.generic_params()
	return flags.len > 0 && flags[0].index_u8(`e`) >= 0
}

fn (mut t MemFlatTree) text(value string) string {
	if !t.scoped && value != '' {
		t.allocations << voidptr(value.str)
	}
	return value
}

fn (t &MemFlatTree) has_err(id flat.NodeId) bool {
	n := t.ast.node(id)
	if n.kind == .ident && n.value_text() == 'err' { return true }
	for i, child in t.ast.children_of(n) {
		if n.kind == .or_expr && i != 0 { continue }
		if t.has_err(child) { return true }
	}
	return false
}

fn (mut t MemFlatTree) node(id flat.NodeId) &MemFlatNode {
	return t.node_with_ident_use(id, true)
}

fn (t &MemFlatTree) note_loop_defer_capture(name string) {
	if isnil(t.active_loop_defer) {
		return
	}
	binding := t.bindings[name] or { return }
	if !binding.declared_in_loop {
		return
	}
	// A binding introduced in the defer body is local to each execution, not a capture.
	mut capture := unsafe { &MemFlatNode(t.active_loop_defer) }
	for !isnil(capture) && binding.pos.pos < capture.pos.pos {
		capture.captures_loop_local = true
		capture = unsafe { &MemFlatNode(capture.parent_loop_defer) }
	}
}

fn (mut t MemFlatTree) node_with_ident_use(id flat.NodeId, ident_use bool) &MemFlatNode {
	n := t.ast.node(id)
	if n.kind == .empty { return t.empty }
	ids := t.ast.children_of(n)
	mut out := t.new_node(n)
	out.op = mem_flat_op(n.op)
	if n.kind == .fn_decl {
		t.decl_nodes[int(id)] = out
	}
	match n.kind {
		.ident {
			out.kind = .ident
			out.binding = t.bindings[out.name] or { unsafe { nil } }
			if !isnil(out.binding) {
				unsafe { (&MemFlatNode(out.binding)).references++ }
				if ident_use { t.note_loop_defer_capture(out.name) }
			}
		}
		.int_literal { out.kind = .integer_literal }
		.string_literal {
			out.kind = .string_literal
			if t.ast.source_buffers.len > 0 {
				src := t.ast.source_buffers.last()
				out.is_raw = n.pos.offset >= 0 && n.pos.offset < src.len && src[n.pos.offset] == `r`
			}
		}
		.bool_literal { out.kind = .bool_literal }
		.float_literal { out.kind = .float_literal }
		.char_literal { out.kind = .char_literal }
		.nil_literal { out.kind = .nil }
		.none_expr { out.kind = .none }
		.enum_val { out.kind = .enum_val }
		.expr_stmt {
			out.kind = .expr_stmt
			out.expr = t.node(mem_flat_child(ids, 0))
		}
		.param, .field_decl, .field_init, .const_field {
			out.expr = t.node(mem_flat_child(ids, 0))
			out.is_arg = n.kind == .param
			out.is_auto_deref = out.is_arg && n.is_mut && out.typ.is_any_kind_of_pointer()
			if out.is_auto_deref {
				out.typ = MemFlatType(unsafe { string(out.typ).substr_unsafe(1, string(out.typ).len) })
			}
			if n.kind == .field_decl && mem_flat_embedded(n) && out.typ == MemFlatType('') {
				out.typ = MemFlatType(out.name)
			}
		}
		.fn_decl, .fn_literal, .c_fn_decl {
			out.kind = if n.kind == .fn_literal { .anon_fn } else { .fn_decl }
			out.direct_array_access = int(id) in t.direct_functions
			out.language = if n.kind == .c_fn_decl || out.name.starts_with('JS.') {
				.foreign
			} else {
				.v
			}
			out.name_pos = out.pos
			out.return_type = out.typ
			out.short_name = scoped_short_name(out.name)
			out.is_static_type_method = n.is_static_type_method()
			out.no_body = out.name == 'missing_body' || n.kind == .c_fn_decl
				|| (n.kind == .fn_decl && n.is_mut) || out.name in t.ast.disabled_fns
			out.decl = out
			mark := t.undos.len
			defer { t.leave(mark) }
			mut start := 0
			if n.kind == .fn_literal {
				for start < ids.len && t.ast.node(ids[start]).kind == .ident { start++ }
				out.inherited_vars = t.nodes(ids[..start])
			}
			depth := t.loop_depth
			t.loop_depth = 0
			defer { t.loop_depth = depth }
			mut param_end := start
			for param_end < ids.len && t.ast.node(ids[param_end]).kind == .param { param_end++ }
			out.params = t.list(param_end - start)
			for start < ids.len && t.ast.node(ids[start]).kind == .param {
				raw_param := t.ast.node(ids[start])
				mut param := t.node(ids[start])
				if raw_param.op == .dot {
					out.receiver = param
					out.is_method = true
					out.rec_mut = param.is_mut
				} else {
					out.params << param
					if string(param.typ).starts_with('...') { out.is_variadic = true }
				}
				t.bind(mut param)
				start++
			}
			close_mark := t.close_calls.len
			out.stmts = t.statements(ids[start..])
			// A mut capture is stored by reference inside this closure.
			for capture in out.inherited_vars {
				if !capture.is_mut || isnil(capture.binding) { continue }
				for i in close_mark .. t.close_calls.len {
					mut call := t.close_calls[i]
					receiver := unwrap_par_expr(call.left)
					if receiver.kind == .ident && receiver.binding == capture.binding {
						call.borrowed_close_recv = true
					}
				}
			}
		}
		.lambda_expr {
			out.kind = .lambda_expr
			if ids.len == 2 && t.ast.node(ids[0]).kind == .ident {
				mark := t.undos.len
				defer { t.leave(mark) }
				mut param := t.node_with_ident_use(ids[0], false)
				t.bind(mut param)
				out.name = param.name
				out.expr = t.node(ids[1])
			}
		}
		.decl_assign, .assign, .selector_assign, .index_assign {
			out.kind = .assign_stmt
			if n.kind == .decl_assign {
				out.op = .decl_assign
				out.is_static = n.value == 'static'
			}
			t.assignment(mut out, ids)
		}
		.for_stmt {
			mark := t.undos.len
			defer { t.leave(mark) }
			t.loop_depth++
			defer { t.loop_depth-- }
			out.kind = if out.val == 'c_style' { .for_c_stmt } else { .for_stmt }
			out.init = t.node(mem_flat_child(ids, 0))
			out.cond = t.node(mem_flat_child(ids, 1))
			out.inc = t.node(mem_flat_child(ids, 2))
			out.has_init = voidptr(out.init) != voidptr(t.empty)
			out.has_cond = voidptr(out.cond) != voidptr(t.empty)
			out.has_inc = voidptr(out.inc) != voidptr(t.empty)
			out.is_inf = !out.has_cond
			if ids.len > 3 { out.stmts = t.statements(ids[3..]) }
		}
		.for_in_stmt {
			mark := t.undos.len
			defer { t.leave(mark) }
			out.kind = .for_in_stmt
			mut first := t.node_with_ident_use(mem_flat_child(ids, 0), false)
			mut second := t.node_with_ident_use(mem_flat_child(ids, 1), false)
			container := t.node(mem_flat_child(ids, 2))
			val := if voidptr(second) == voidptr(t.empty) { first } else { second }
			out.left = val
			out.val_var = val.name
			out.vv_pos = val.pos
			if voidptr(second) != voidptr(t.empty) {
				out.key_var = first.name
				out.kv_pos = first.pos
			}
			out.val_is_mut = n.op == .amp
			out.cond = container
			mut start := 3
			if out.name == '4' {
				out.high = t.node(mem_flat_child(ids, 3))
				out.is_range = true
				start = 4
			} else if container.kind == .range_expr {
				out.cond = container.low
				out.high = container.high
				out.is_range = true
			}
			t.loop_depth++
			defer { t.loop_depth-- }
			if voidptr(first) != voidptr(t.empty) {
				first.decl = out
				t.bind(mut first)
			}
			if voidptr(second) != voidptr(t.empty) {
				second.decl = out
				t.bind(mut second)
			}
			if ids.len > start { out.stmts = t.statements(ids[start..]) }
		}
		.return_stmt {
			out.kind = .return_stmt
			out.exprs = t.nodes(ids)
		}
		.block {
			out.kind = .block
			out.is_unsafe = out.name == 'unsafe'
			out.stmts = t.scoped_nodes(ids)
			if out.is_unsafe && out.stmts.len == 1 && out.stmts[0].kind == .expr_stmt {
				out.expr = out.stmts[0].expr
			}
		}
		.defer_stmt {
			out.kind = .defer_stmt
			out.mode = if out.name == 'function' { .function } else { .scoped }
			active := t.active_loop_defer
			if out.mode == .function && t.loop_depth > 0 {
				out.parent_loop_defer = active
				t.active_loop_defer = out
			}
			out.stmts = t.node(mem_flat_child(ids, 0)).stmts
			t.active_loop_defer = active
		}
		.assert_stmt {
			out.kind = .assert_stmt
			out.expr = t.node(mem_flat_child(ids, 0))
			out.extra = t.node(mem_flat_child(ids, 1))
		}
		.break_stmt, .continue_stmt {
			out.kind = .branch_stmt
			out.op = if n.kind == .break_stmt { .key_break } else { .key_continue }
			out.label = out.name
		}
		.goto_stmt { out.kind = .goto_stmt }
		.label_stmt { out.kind = .goto_label }
		.const_decl {
			out.kind = .const_decl
			out.fields = t.nodes(ids)
		}
		.struct_decl {
			out.fields = t.nodes(ids)
			out.exprs = t.list(ids.len)
			for i, field in out.fields {
				if mem_flat_embedded(t.ast.node(ids[i])) { out.exprs << field }
			}
		}
		.array_init, .array_literal {
			out.kind = .array_init
			if n.kind == .array_init && out.typ == MemFlatType('') {
				out.typ = MemFlatType(out.name)
			}
			out.is_fixed = n.kind == .array_init && string(out.typ).starts_with('[') && !string(out.typ).starts_with('[]')
			out.elem_type = t.sym(out.typ).elem_type
			out.exprs = t.list(ids.len)
			for child in ids {
				c := t.ast.node(child)
				if c.kind == .field_init {
					e := t.node(t.ast.child(c, 0))
					match c.value_text() {
						'cap' {
							out.cap_expr = e
							out.has_cap = true
						}
						'len' {
							out.len_expr = e
							out.has_len = true
						}
						'init' {
							out.init_expr = e
							out.has_init = true
						}
						else { out.exprs << e }
					}
				} else {
					if c.kind == .prefix && c.value_text() == '...' {
						out.has_update_expr = true
						out.update_expr = t.node(t.ast.child(c, 0))
					} else {
						out.exprs << t.node(child)
					}
				}
			}
		}
		.map_init {
			out.kind = .map_init
			if out.typ == MemFlatType('') { out.typ = MemFlatType(out.name) }
			out.keys = t.list(ids.len)
			out.vals = t.list(ids.len)
			for i, child in ids {
				raw := t.ast.node(child)
				if i % 2 == 0 && raw.kind == .prefix && raw.value_text() == '...' {
					out.has_update_expr = true
					out.update_expr = t.node(t.ast.child(raw, 0))
				} else if i % 2 == 0 {
					out.keys << t.node(child)
				} else if raw.kind != .empty {
					out.vals << t.node(child)
				}
			}
		}
		.struct_init {
			out.kind = .struct_init
			if out.typ == MemFlatType('') { out.typ = MemFlatType(out.name) }
			out.init_fields = t.nodes(ids)
		}
		.call {
			out.kind = .call_expr
			callee := t.ast.node(mem_flat_child(ids, 0))
			out.name = callee.value_text()
			out.has_local_callee = callee.kind == .ident && out.name in t.bindings
			if out.has_local_callee { t.note_loop_defer_capture(out.name) }
			out.is_static_method = callee.is_static_type_method() || out.name.contains(flat.static_type_method_name_marker)
			if callee.kind == .selector {
				receiver_id := t.ast.child(callee, 0)
				receiver := t.ast.node(receiver_id)
				qualifier := receiver.value_text()
				imported := if receiver.kind == .ident && qualifier !in t.bindings {
					t.imports[qualifier] or { '' }
				} else {
					''
				}
				if receiver.kind == .ident && qualifier in ['C', 'JS'] {
					out.language = .foreign
					out.name = t.text('${qualifier}.${out.name}')
				} else if imported != '' {
					out.name = t.text('${imported}.${out.name}')
				} else if receiver.kind == .ident && qualifier !in t.bindings && qualifier in t.types {
					out.name = t.text(flat.encode_static_type_method_name(qualifier, out.name))
					out.is_static_method = true
				} else {
					out.left = t.node(receiver_id)
					out.is_method = true
				}
				// Legacy rule locations point at the named member, not the receiver.
				if callee.pos.is_valid() && out.is_method {
					out.pos = t.source_pos(token.new_span(callee.pos.id, callee.pos.end - out.name.len, callee.pos.end))
				}
			} else if callee.kind != .ident {
				out.left = t.node(mem_flat_child(ids, 0))
			}
			out.args = t.list(ids.len)
			for i in 1 .. ids.len {
				arg := t.ast.node(ids[i])
				mut item := t.new_node(arg)
				item.expr = t.node(ids[i])
				out.args << item
			}
			if out.is_method && out.name == 'close' && out.args.len == 0 {
				t.close_calls << out
			}
			if out.is_method && out.args.len == 0 && out.name in ['clear', 'free'] {
				count_local_slice_use(out.left)
				count_local_slice_use(array_backing_free_target(out, t.empty))
			}
		}
		.selector {
			out.kind = .selector_expr
			out.field_name = out.name
			out.expr = t.node(mem_flat_child(ids, 0))
			if out.field_name in ['len', 'cap'] { count_local_slice_use(out.expr) }
		}
		.index {
			out.kind = .index_expr
			out.left = t.node(mem_flat_child(ids, 0))
			if out.name == 'range' {
				mut r := t.new_node(n)
				r.kind = .range_expr
				r.low = t.node(mem_flat_child(ids, 1))
				r.high = t.node(mem_flat_child(ids, 2))
				r.has_low = voidptr(r.low) != voidptr(t.empty)
				r.has_high = voidptr(r.high) != voidptr(t.empty)
				out.index = r
			} else {
				out.index = t.node(mem_flat_child(ids, 1))
				if ids.len > 2 { out.indices = t.nodes(ids[1..]) }
			}
		}
		.range {
			out.kind = .range_expr
			out.low = t.node(mem_flat_child(ids, 0))
			out.high = t.node(mem_flat_child(ids, 1))
			out.has_low = voidptr(out.low) != voidptr(t.empty)
			out.has_high = voidptr(out.high) != voidptr(t.empty)
		}
		.string_interp {
			out.kind = .string_inter_literal
			if out.pos.col > 0 {
				out.pos = t.source_pos(token.new_span(n.pos.id, n.pos.offset - 1, n.pos.end))
			}
			out.exprs = t.list(ids.len)
			out.fwidth_exprs = t.list(ids.len)
			out.precision_exprs = t.list(ids.len)
			for child in ids {
				segment := t.ast.node(child)
				if segment.kind == .directive && segment.value_text() == 'string_interp_format' {
					out.exprs << t.node(t.ast.child(segment, 0))
					if segment.children_count > 1 {
						out.fwidth_exprs << t.node(t.ast.child(segment, 1))
					}
					if segment.children_count > 2 {
						out.precision_exprs << t.node(t.ast.child(segment, 2))
					}
				} else if segment.kind != .string_literal || !segment.has_literal_interpolation_text() {
					out.exprs << t.node(child)
				}
			}
		}
		.infix, .in_expr, .is_expr {
			out.kind = .infix_expr
			if n.kind == .in_expr { out.op = if out.val == '!in' { .not_in } else { .key_in } }
			out.pos = t.anchor_after(t.ast.node(mem_flat_child(ids, 0)).pos, n.pos)
			out.left = t.node(mem_flat_child(ids, 0))
			out.right = t.node(mem_flat_child(ids, 1))
			if n.kind == .is_expr { note_possible_smartcast(out.left) }
			if out.op == .left_shift { count_local_slice_use(out.left) }
		}
		.prefix {
			mut operand := t.node(mem_flat_child(ids, 0))
			if n.op == .not && operand.kind == .infix_expr && operand.op == .key_in {
				operand.op = .not_in
				return operand
			}
			out.kind = .prefix_expr
			out.right = operand
			if out.op == .not { count_local_flag_use(operand) }
		}
		.postfix {
			mut inner := t.node(mem_flat_child(ids, 0))
			if inner.kind == .array_init && n.op == .not {
				inner.is_fixed = true
				return inner
			}
			out.kind = .postfix_expr
			out.expr = inner
		}
		.paren, .dump_expr, .cast_expr, .as_expr, .spawn_expr {
			out.kind = match n.kind {
				.paren { .par_expr }
				.cast_expr { .cast_expr }
				.as_expr { .as_cast }
				.spawn_expr { .spawn_expr }
				else { .dump_expr }
			}
			if n.kind == .cast_expr && out.typ == MemFlatType('') {
				out.typ = MemFlatType(out.name)
			}
			out.expr = t.node(mem_flat_child(ids, 0))
			if n.kind == .cast_expr && ids.len > 1 {
				out.has_arg = true
				out.arg = t.node(ids[1])
			}
			if n.kind == .spawn_expr { out.call_expr = out.expr }
		}
		.if_expr {
			return t.if_node(id, mut out)
		}
		.match_stmt {
			out.kind = .match_expr
			out.cond = t.node(mem_flat_child(ids, 0))
			note_possible_smartcast(out.cond)
			out.branches = t.list(ids.len)
			for i in 1 .. ids.len { out.branches << t.node(ids[i]) }
		}
		.match_branch, .select_branch {
			count := if n.kind == .select_branch {
				if out.val == 'else' { 0 } else { 1 }
			} else {
				out.val.int()
			}
			split := if count >= 0 && count <= ids.len { count } else { 0 }
			out.exprs = t.nodes(ids[..split])
			if n.kind == .select_branch && split == 1 { out.stmt = out.exprs[0] }
			out.stmts = t.scoped_nodes(ids[split..])
		}
		.select_stmt {
			out.kind = .select_expr
			out.branches = t.nodes(ids)
		}
		.or_expr {
			mut inner := t.node(mem_flat_child(ids, 0))
			fallback := t.ast.node(mem_flat_child(ids, 1))
			mode := if fallback.kind == .block {
				MemFlatOrMode.block
			} else {
				MemFlatOrMode.propagate
			}
			position := t.anchor_after(t.ast.node(mem_flat_child(ids, 0)).pos, fallback.pos)
			statements := t.scoped_nodes(t.ast.children_of(fallback))
			or_block := MemFlatOr{ kind: mode, pos: position, stmts: statements, err_used: t.has_err(mem_flat_child(ids, 1)) }
			if voidptr(inner) == voidptr(t.empty) { return out }
			inner.or_expr = or_block
			inner.or_block = or_block
			if inner.kind !in [.call_expr, .ident, .index_expr, .selector_expr, .prefix_expr] {
				// Propagation syntactically wraps arbitrary expressions; preserve the
				// operand and traverse any fallback rather than pretending it is a call.
				out.kind = .or_expr
				out.or_mode = mode
				out.expr = inner
				out.stmts = statements
				return out
			}
			return inner
		}
		.assoc {
			out.kind = .struct_init
			out.typ = MemFlatType(out.name)
			out.has_update_expr = true
			out.update_expr = t.node(mem_flat_child(ids, 0))
			if ids.len > 1 { out.init_fields = t.nodes(ids[1..]) }
		}
		.lock_expr {
			out.kind = .lock_expr
			if ids.len > 0 {
				out.lockeds = t.nodes(ids[..ids.len - 1])
				out.stmts = t.node(ids.last()).stmts
			}
		}
		.comptime_for { out.kind = .comptime_for }
		.debugger_stmt { out.kind = .debugger_stmt }
		.comptime_if {
			out.kind = .block
			out.stmts = t.statements(ids)
			out.branches = out.stmts
			out.has_else = ids.len > 1 && t.ast.node(ids[1]).kind != .empty
		}
		else {
			if ids.len > 0 { out.kind = .node_error }
		}
	}
	return out
}

fn (mut t MemFlatTree) expression(id flat.NodeId) &MemFlatNode {
	mut n := t.node(id)
	if n.kind == .block && n.is_unsafe { n.kind = .unsafe_expr }
	return n
}

fn (mut t MemFlatTree) assignment(mut out MemFlatNode, ids []flat.NodeId) {
	if ids.len < 2 { return }
	count := if out.val == '' { 1 } else { out.val.int() }
	nleft := if count > 0 && count < ids.len { count } else { 1 }
	nright := ids.len - nleft
	out.lefts = t.list(nleft)
	out.rights = t.list(nright)
	for i := 0; i < nleft || i < nright; i++ {
		if i < nleft {
			out.lefts << t.node_with_ident_use(ids[if i < nright { 2 * i } else { nright + i }],
				out.op != .decl_assign)
		}
		if i < nright {
			out.rights << t.expression(ids[if i < nleft { 2 * i + 1 } else { nleft + i }])
		}
	}
	if out.op == .decl_assign {
		for i, mut binding in out.lefts {
			if binding.kind == .ident {
				if nleft == nright { binding.expr = out.rights[i] }
				t.bind(mut binding)
			}
		}
	} else if out.op == .assign {
		for lhs in out.lefts { count_local_flag_use(lhs) }
	}
}

fn count_local_flag_use(raw &MemFlatNode) {
	n := unwrap_par_expr(raw)
	if n.kind == .ident {
		if bound := n.bound_var() {
			unsafe { (&MemFlatNode(bound)).local_flag_uses++ }
		}
	}
}

fn (mut t MemFlatTree) if_node(id flat.NodeId, mut out MemFlatNode) &MemFlatNode {
	out.kind = .if_expr
	mut count := 0
	mut next := id
	for int(next) >= 0 {
		segment := t.ast.node(next)
		if segment.kind == .empty { break }
		count++
		next = if segment.kind == .if_expr {
			mem_flat_child(t.ast.children_of(segment), 2)
		} else {
			flat.empty_node
		}
	}
	out.branches = t.list(count)
	mut current := id
	for {
		n := t.ast.node(current)
		ids := t.ast.children_of(n)
		if n.kind != .if_expr {
			mut branch := t.new_node(n)
			branch.stmts = t.scoped_nodes(ids)
			out.branches << branch
			out.has_else = true
			break
		}
		mark := t.undos.len
		mut branch := t.new_node(n)
		branch.cond = t.node(mem_flat_child(ids, 0))
		if branch.cond.kind == .assign_stmt && branch.cond.op == .decl_assign {
			mut guard := t.new_node(t.ast.node(mem_flat_child(ids, 0)))
			guard.kind = .if_guard_expr
			guard.vars = branch.cond.lefts
			if branch.cond.rights.len > 0 { guard.expr = branch.cond.rights[0] }
			for mut binder in guard.vars { binder.expr = guard }
			branch.cond = guard
		}
		branch.stmts = t.statements(t.ast.children_of(t.ast.node(mem_flat_child(ids, 1))))
		out.branches << branch
		t.leave(mark)
		if ids.len < 3 || int(ids[2]) < 0 || t.ast.node(ids[2]).kind == .empty { break }
		current = ids[2]
	}
	return out
}
