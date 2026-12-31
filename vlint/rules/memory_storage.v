module rules

import arena
import v.flat
import vlint.config

struct StorageFunction {
	id    int
	path  string
	decl  &MemFlatNode
	table &MemFlatTree
}

pub struct StorageDecl {
	name   string
	module string
	node   flat.NodeId
	slots  int
}

struct IndexedStorageFunction {
	id    int
	path  string
	decl  StorageDecl
	slots []StorageSummary
}

struct StorageDependency {
	name  string
	mod   string
	index int
}

struct StorageSummary {
mut:
	eligible     bool
	locally_safe bool
	proven       bool
	dependencies []StorageDependency
}

// StorageProgram holds borrowed parser nodes for storage-effect proofs. Callers
// register all parsed files before querying it; no declarations are inferred
// from file names or from unresolved call spellings.
pub struct StorageProgram {
mut:
	trees        []&MemFlatTree
	functions    map[string][]StorageFunction
	proven       map[u64]bool
	next_id      int
	index        map[string][]IndexedStorageFunction
	summaries    &arena.Arena = unsafe { nil }
	capturing    bool
	dependencies []StorageDependency
}

// storage_declarations indexes the same free functions as semantic lowering.
pub fn storage_declarations(a &flat.FlatAst) []StorageDecl {
	mut out := []StorageDecl{cap: 8}
	unsafe { out.flags.set(.noslices) }
	if a.file_node_ids.len == 0 { return out }
	ids := a.children_of(a.node(flat.NodeId(a.file_node_ids.last())))
	mut module_name := ''
	for id in ids {
		n := a.node(id)
		if n.kind == .module_decl { module_name = n.value_text() }
	}
	for id in ids {
		index_storage_decl(a, id, module_name, mut out)
	}
	return out
}

fn index_storage_decl(a &flat.FlatAst, id flat.NodeId, module_name string, mut out []StorageDecl) {
	n := a.node(id)
	if n.kind == .block || n.kind == .comptime_if {
		for child in a.children_of(n) {
			index_storage_decl(a, child, module_name, mut out)
		}
	} else if n.kind == .fn_decl && !n.value_text().starts_with('JS.')
		&& n.value_text() != 'missing_body' && !n.is_mut && n.value_text() !in a.disabled_fns
		&& !n.is_static_type_method() {
		first := a.child_node(n, 0)
		if first.kind == .param && first.op == .dot { return }
		mut slots := 0
		for child in a.children_of(n) {
			if a.node(child).kind != .param { break }
			slots++
		}
		out << StorageDecl{scoped_short_name(n.value_text()), module_name, id, slots}
	}
}

// storage_decls_have_slots reports whether any indexed declaration has at least one parameter slot.
pub fn storage_decls_have_slots(decls []StorageDecl) bool {
	for d in decls {
		if d.slots > 0 {
			return true
		}
	}
	return false
}

// index_declarations copies the compact file index out of the parser's scope.
pub fn (mut p StorageProgram) index_declarations(path string, summaries &arena.Arena, decls []StorageDecl) {
	p.summaries = summaries
	if decls.len == 0 { return }
	module_name := decls[0].module.clone()
	for decl in decls {
		if decl.name !in p.index {
			mut candidates := []IndexedStorageFunction{cap: 2}
			unsafe { candidates.flags.set(.noslices) }
			p.index[decl.name] = candidates
		}
		p.next_id++
		unsafe {
			p.index[decl.name] << IndexedStorageFunction{
				id:    p.next_id
				path:  path
				decl:  StorageDecl{ ...decl, name: '', module: module_name }
				slots: []StorageSummary{len: decl.slots * 2}
			}
		}
	}
}

// summarize_storage lowers the file's declared proof providers while the
// parser scope is still live. The batch keeps only ordered proof dependencies.
pub fn (mut p StorageProgram) summarize_storage(path string, ast &flat.FlatAst, decls []StorageDecl) {
	mut table := new_mem_flat_tree(ast)
	for declaration in decls {
		if declaration.slots == 0 { continue }
		candidates := p.index[declaration.name]
		for f in candidates {
			if f.path != path || f.decl.node != declaration.node { continue }
			mut body := table.node(declaration.node)
			for index in 0 .. declaration.slots {
				for effect in [StorageEffect.non_retaining, .read_only] {
					slot := index * 2 + int(effect)
					mut summary := unsafe { &StorageSummary(f.slots.data) + slot }
					p.summarize_slot(table, body, f.path, index, effect, mut summary)
				}
			}
			break
		}
	}
}

// summarize_storage_with_tree reuses an already lowered MemFlatTree without mutating it.
pub fn (mut p StorageProgram) summarize_storage_with_tree(path string, tree &MemFlatTree, decls []StorageDecl) {
	for declaration in decls {
		if declaration.slots == 0 { continue }
		body := tree.decl_nodes[int(declaration.node)] or { continue }
		candidates := p.index[declaration.name]
		for f in candidates {
			if f.path != path || f.decl.node != declaration.node { continue }
			for index in 0 .. declaration.slots {
				for effect in [StorageEffect.non_retaining, .read_only] {
					slot := index * 2 + int(effect)
					mut summary := unsafe { &StorageSummary(f.slots.data) + slot }
					p.summarize_slot(tree, body, f.path, index, effect, mut summary)
				}
			}
			break
		}
	}
}

// merge_prepared borrows immutable declarations and their not-yet-replayed slots.
// The source arenas must remain live, and only the merged program may replay them.
pub fn (mut p StorageProgram) merge_prepared(other &StorageProgram) {
	if !isnil(other.summaries) {
		p.summaries = other.summaries
	}
	for name, functions in other.index {
		mut candidates := p.index[name]
		unsafe { candidates.flags.set(.noslices) }
		for f in functions {
			p.next_id++
			candidates << IndexedStorageFunction{
				...f
				id: p.next_id
			}
		}
		p.index[name] = candidates
	}
}

// order_prepared restores source order after sibling preparation was split across workers.
pub fn (mut p StorageProgram) order_prepared() {
	for _, mut candidates in p.index {
		candidates.sort(a.path < b.path)
	}
}

fn copy_storage_slots(src []StorageSummary) []StorageSummary {
	if src.len == 0 {
		return []StorageSummary{}
	}
	mut dst := []StorageSummary{len: src.len}
	for i, s in src {
		dst[i] = s
	}
	return dst
}

// clone_for_lint copies the prepared storage index with fresh per-worker proof slots
// inside the caller's active arena so file-sharded workers can lint concurrently.
pub fn (p &StorageProgram) clone_for_lint() StorageProgram {
	mut cloned := StorageProgram{
		next_id:   p.next_id
		summaries: p.summaries
	}
	for name, functions in p.index {
		mut candidates := []IndexedStorageFunction{cap: functions.len}
		unsafe { candidates.flags.set(.noslices) }
		for f in functions {
			candidates << IndexedStorageFunction{
				...f
				slots: copy_storage_slots(f.slots)
			}
		}
		cloned.index[name] = candidates
	}
	return cloned
}

// check_file_memory shares a read-only semantic tree across all memory rule families.
pub fn check_file_memory(file string, src string, ast &flat.FlatAst, pol config.Policy, mut storage StorageProgram, layouts &StructLayouts) []config.Finding {
	return check_file_memory_with_tree(file, src, ast, unsafe { nil }, pol, mut storage, layouts)
}

// check_file_memory_with_tree reuses cached_tree when non-nil instead of lowering ast again.
pub fn check_file_memory_with_tree(file string, src string, ast &flat.FlatAst, cached_tree &MemFlatTree, pol config.Policy, mut storage StorageProgram, layouts &StructLayouts) []config.Finding {
	return check_file_memory_traced(file, src, ast, cached_tree, pol, mut storage, layouts, false)
}

// check_file_memory_traced is check_file_memory_with_tree with optional finding traces.
pub fn check_file_memory_traced(file string, src string, ast &flat.FlatAst, cached_tree &MemFlatTree, pol config.Policy, mut storage StorageProgram, layouts &StructLayouts, trace bool) []config.Finding {
	return check_file_memory_with_imports(file, src, ast, cached_tree, pol, mut storage, layouts,
		trace, map[string]bool{})
}

fn check_file_memory_with_imports(file string, src string, ast &flat.FlatAst, cached_tree &MemFlatTree, pol config.Policy, mut storage StorageProgram, layouts &StructLayouts, trace bool, shadowed_vlib map[string]bool) []config.Finding {
	mut tree := if isnil(cached_tree) { mem_flat_tree(ast) } else { unsafe { cached_tree } }
	defer {
		if isnil(cached_tree) {
			tree.release()
		}
	}
	mut scoped := check_scoped_alloc_tree(file, src, tree, pol, mut storage)
	mem := check_memory_tree_traced(file, src, tree, pol, layouts, trace, shadowed_vlib)
	alloc := check_alloc_tree(file, src, tree, pol)
	unsafe { scoped.flags.set(.noslices) }
	append_owned_findings(mut scoped, mem)
	append_owned_findings(mut scoped, alloc)
	return scoped
}

fn append_owned_findings(mut dst []config.Finding, src []config.Finding) {
	dst << src
	unsafe { src.free() }
}

// add_file registers the free-function declarations from one parsed file.
pub fn (mut p StorageProgram) add_file(path string, file &flat.FlatAst) {
	mut tree := mem_flat_tree(file)
	unsafe { p.trees.flags.set(.noslices) }
	p.trees << tree
	p.add_tree(path, tree)
}

fn (mut p StorageProgram) add_tree(path string, tree &MemFlatTree) {
	for stmt in tree.root.stmts {
		p.add_mem_flat_decl(path, tree, stmt)
	}
}

fn (mut p StorageProgram) add_mem_flat_decl(path string, tree &MemFlatTree, stmt &MemFlatNode) {
	if stmt.kind == .block {
		for inner in stmt.stmts { p.add_mem_flat_decl(path, tree, inner) }
	} else if stmt.kind == .fn_decl && stmt.language == .v && !stmt.is_method
		&& !stmt.is_static_type_method && !stmt.no_body {
		if stmt.short_name !in p.functions {
			mut candidates := []StorageFunction{cap: 2}
			unsafe { candidates.flags.set(.noslices) }
			p.functions[stmt.short_name] = candidates
		}
		p.next_id++
		unsafe { p.functions[stmt.short_name] << StorageFunction{p.next_id, path, stmt, tree} }
	}
}

// release frees the semantic views, index and proof cache, not the parser ASTs.
pub fn (mut p StorageProgram) release() {
	unsafe {
		for _, candidates in p.functions {
			candidates.free()
		}
		p.functions.free()
		p.proven.free()
		for mut tree in p.trees { tree.release() }
		p.trees.free()
		p.trees = []&MemFlatTree{}
		p.functions = map[string][]StorageFunction{}
		p.proven = map[u64]bool{}
		p.next_id = 0
	}
}

fn scoped_directory(path string) string {
	return unsafe { path.substr_unsafe(0, path.last_index_u8(47) + 1) }
}

fn (p &StorageProgram) resolve(call &MemFlatNode, path string) ?StorageFunction {
	if call.language != .v || call.is_method || call.is_static_method
		|| call.has_local_callee {
		return none
	}
	if call.name !in p.functions {
		return none
	}
	candidates := unsafe { p.functions[call.name] }
	dir := scoped_directory(path)
	mut found := -1
	for i, f in candidates {
		if f.decl.mod == call.mod && scoped_directory(f.path) == dir {
			if found != -1 {
				return none
			}
			found = i
		}
	}
	if found == -1 {
		return none
	}
	return candidates[found]
}

fn scoped_scalar_storage(table &MemFlatTree, typ MemFlatType) bool {
	if typ.idx() == '' || typ.has_option_or_result() {
		return false
	}
	value := table.fully_unaliased_type(typ)
	return !value.is_any_kind_of_pointer() && (value.is_number()
		|| value == MemFlatType('bool') || value == MemFlatType('string')
		|| table.sym(value).kind == .enum_)
}

fn scoped_flat_array(table &MemFlatTree, typ MemFlatType) bool {
	if typ.idx() == '' || typ.has_option_or_result() {
		return false
	}
	info := table.sym(table.fully_unaliased_type(typ))
	if info.kind == .array {
		return scoped_scalar_storage(table, info.elem_type)
	}
	return false
}

enum StorageEffect {
	non_retaining
	read_only
}

struct StorageProof {
	key         u64
	path        string
	declaration int
	flat_array  bool
	effect      StorageEffect
}

fn (proof StorageProof) is_parameter(raw &MemFlatNode) bool {
	expr := unwrap_par_expr(raw)
	if expr.kind == .ident && expr.or_expr.kind == .absent {
		if v := expr.bound_var() {
			return v.pos.pos == proof.declaration
		}
	}
	return false
}

fn (proof StorageProof) is_rooted_in_parameter(raw &MemFlatNode) bool {
	if ident := scoped_place(raw) {
		if v := ident.bound_var() {
			return v.pos.pos == proof.declaration
		}
	}
	return false
}

// Non-retention allows direct reads, in-place writes, and forwarding to
// another proven slot. The stronger read-only proof disallows writes and
// requires a non-mut parameter. Unsupported uses fail either proof.
fn (mut p StorageProgram) proves_storage_effect(call &MemFlatNode, index int, path string, effect StorageEffect, current u64, fuel int) bool {
	if fuel <= 0 {
		return false
	}
	if !isnil(p.summaries) {
		return p.proves_indexed_storage(call, index, path, effect, current, fuel)
	}
	f := p.resolve(call, path) or { return false }
	if index >= f.decl.params.len || f.decl.is_variadic {
		return false
	}
	param := f.decl.params[index]
	if effect == .read_only && (param.is_mut || call.args[index].is_mut) {
		return false
	}
	key := (u64(f.id) << 33) | (u64(index) << 1) | u64(effect)
	// A recursive call may forward the same slot under the same proof.
	if key == current || p.proven[key] {
		return true
	}
	proof := StorageProof{key, f.path, param.pos.pos, scoped_flat_array(f.table, param.typ), effect}
	if !p.safe_stmts(f.decl.stmts, proof, fuel - 1) {
		return false
	}
	p.proven[key] = true
	return true
}

fn (mut p StorageProgram) proves_indexed_storage(call &MemFlatNode, index int, path string, effect StorageEffect, current u64, fuel int) bool {
	if call.language != .v || call.is_method || call.is_static_method || call.has_local_callee
		|| (effect == .read_only && call.args[index].is_mut) {
		return false
	}
	dependency := StorageDependency{call.name, call.mod, index}
	if p.capturing {
		p.dependencies << dependency
		return true
	}
	return p.proves_slot(dependency, path, effect, current, fuel)
}

fn (mut p StorageProgram) proves_slot(dependency StorageDependency, path string, effect StorageEffect, current u64, fuel int) bool {
	if fuel <= 0 { return false }
	candidates := p.index[dependency.name]
	dir := scoped_directory(path)
	mut found := -1
	for i, candidate in candidates {
		if candidate.decl.module == dependency.mod && scoped_directory(candidate.path) == dir {
			if found != -1 { return false }
			found = i
		}
	}
	if found == -1 { return false }
	f := candidates[found]
	index := dependency.index
	if index >= f.decl.slots { return false }
	slot := index * 2 + int(effect)
	mut summary := unsafe { &StorageSummary(f.slots.data) + slot }
	key := (u64(f.id) << 33) | u64(slot)
	if !summary.eligible { return false }
	if key == current || summary.proven { return true }
	// Replay the original short-circuit order, including dependencies visited
	// before a local failure: earlier successful proofs remain cached.
	for child in summary.dependencies {
		if !p.proves_slot(child, f.path, effect, key, fuel - 1) { return false }
	}
	if summary.locally_safe {
		summary.proven = true
	}
	return summary.locally_safe
}

fn (mut p StorageProgram) summarize_slot(table &MemFlatTree, decl &MemFlatNode, path string, index int, effect StorageEffect, mut summary StorageSummary) {
	if decl.is_variadic || index >= decl.params.len
		|| (effect == .read_only && decl.params[index].is_mut) {
		return
	}
	summary.eligible = true
	param := decl.params[index]
	proof := StorageProof{0, path, param.pos.pos, scoped_flat_array(table, param.typ), effect}
	p.capturing = true
	p.dependencies = []StorageDependency{}
	unsafe { p.dependencies.flags.set(.noslices) }
	summary.locally_safe = p.safe_stmts(decl.stmts, proof, 1)
	p.capturing = false
	if p.dependencies.len > 0 {
		p.summaries.push()
		mut dependencies := []StorageDependency{cap: p.dependencies.len}
		for d in p.dependencies {
			dependencies << copy_storage_dependency(d)
		}
		summary.dependencies = dependencies
		p.summaries.pop()
	}
	p.dependencies = []StorageDependency{}
}

fn copy_storage_dependency(d StorageDependency) StorageDependency {
	return StorageDependency{d.name.clone(), d.mod.clone(), d.index}
}

fn (mut p StorageProgram) safe_stmts(stmts []&MemFlatNode, proof StorageProof, fuel int) bool {
	for stmt in stmts {
		if !p.safe_stmt(stmt, proof, fuel) {
			return false
		}
	}
	return true
}

fn (mut p StorageProgram) safe_exprs(exprs []&MemFlatNode, proof StorageProof, fuel int) bool {
	for expr in exprs {
		if !p.safe_expr(expr, proof, fuel) {
			return false
		}
	}
	return true
}

fn (mut p StorageProgram) safe_stmt(stmt &MemFlatNode, proof StorageProof, fuel int) bool {
	match stmt.kind {
		.assign_stmt {
			if proof.effect == .read_only {
				for lhs in stmt.lefts {
					if proof.is_rooted_in_parameter(lhs) {
						return false
					}
				}
			}
			return p.safe_exprs(stmt.lefts, proof, fuel) && p.safe_exprs(stmt.rights, proof, fuel)
		}
		.return_stmt {
			return p.safe_exprs(stmt.exprs, proof, fuel)
		}
		.expr_stmt {
			return p.safe_expr(stmt.expr, proof, fuel)
		}
		.assert_stmt {
			return p.safe_expr(stmt.expr, proof, fuel) && p.safe_expr(stmt.extra, proof, fuel)
		}
		.block, .defer_stmt {
			return p.safe_stmts(stmt.stmts, proof, fuel)
		}
		.for_in_stmt {
			return ((!stmt.is_range && !stmt.val_is_mut && proof.flat_array
				&& proof.is_parameter(stmt.cond))
				|| p.safe_expr(stmt.cond, proof, fuel))
				&& (!stmt.is_range || p.safe_expr(stmt.high, proof, fuel))
				&& p.safe_stmts(stmt.stmts, proof, fuel)
		}
		.for_stmt {
			return (stmt.is_inf || p.safe_expr(stmt.cond, proof, fuel))
				&& p.safe_stmts(stmt.stmts, proof, fuel)
		}
		.for_c_stmt {
			return (!stmt.has_init || p.safe_stmt(stmt.init, proof, fuel))
				&& (!stmt.has_cond || p.safe_expr(stmt.cond, proof, fuel))
				&& (!stmt.has_inc || p.safe_stmt(stmt.inc, proof, fuel))
				&& p.safe_stmts(stmt.stmts, proof, fuel)
		}
		.branch_stmt, .empty_stmt, .semicolon_stmt {
			return true
		}
		else {
			return false
		}
	}
}

fn (mut p StorageProgram) safe_expr(expr &MemFlatNode, proof StorageProof, fuel int) bool {
	match expr.kind {
		.ident {
			if v := expr.bound_var() {
				if v.pos.pos == proof.declaration {
					return false
				}
			}
			return p.safe_stmts(expr.or_expr.stmts, proof, fuel)
		}
		.empty_expr, .at_expr, .bool_literal, .char_literal, .comment, .enum_val,
		.float_literal, .integer_literal, .nil, .none, .string_literal, .type_node {
			return true
		}
		.node_error {
			return false
		}
		.selector_expr {
			return ((proof.is_parameter(expr.expr) && proof.flat_array && (expr.field_name == 'len'
				|| expr.field_name == 'cap')) || p.safe_expr(expr.expr, proof, fuel))
				&& p.safe_stmts(expr.or_block.stmts, proof, fuel)
		}
		.index_expr {
			if !(proof.flat_array && expr.index.kind != .range_expr && expr.indices.len <= 1
				&& proof.is_parameter(expr.left)) && !p.safe_expr(expr.left, proof, fuel) {
				return false
			}
			return (if expr.indices.len > 0 {
				p.safe_exprs(expr.indices, proof, fuel)
			} else {
				p.safe_expr(expr.index, proof, fuel)
			}) && p.safe_stmts(expr.or_expr.stmts, proof, fuel)
		}
		.range_expr {
			return (!expr.has_low || p.safe_expr(expr.low, proof, fuel))
				&& (!expr.has_high || p.safe_expr(expr.high, proof, fuel))
		}
		.infix_expr {
			if proof.effect == .read_only && expr.op == .left_shift
				&& proof.is_rooted_in_parameter(expr.left) {
				return false
			}
			return ((expr.op == .left_shift && proof.flat_array && proof.is_parameter(expr.left))
				|| p.safe_expr(expr.left, proof, fuel)) && p.safe_expr(expr.right, proof, fuel)
		}
		.call_expr {
			if !p.safe_expr(expr.left, proof, fuel) {
				return false
			}
			for i, arg in expr.args {
				if proof.is_parameter(arg.expr) {
					if !p.proves_storage_effect(expr, i, proof.path, proof.effect, proof.key, fuel) {
						return false
					}
				} else if (arg.is_mut && proof.is_rooted_in_parameter(arg.expr))
					|| !p.safe_expr(arg.expr, proof, fuel) {
					return false
				}
			}
			return p.safe_stmts(expr.or_block.stmts, proof, fuel)
		}
		.if_expr {
			for branch in expr.branches {
				if !p.safe_expr(branch.cond, proof, fuel)
					|| !p.safe_stmts(branch.stmts, proof, fuel) {
					return false
				}
			}
			return true
		}
		.match_expr {
			if !p.safe_expr(expr.cond, proof, fuel) {
				return false
			}
			for branch in expr.branches {
				if !p.safe_exprs(branch.exprs, proof, fuel)
					|| !p.safe_stmts(branch.stmts, proof, fuel) {
					return false
				}
			}
			return true
		}
		.par_expr, .if_guard_expr, .as_cast, .dump_expr, .likely {
			return p.safe_expr(expr.expr, proof, fuel)
		}
		.unsafe_expr {
			return proof.effect != .read_only && p.safe_expr(expr.expr, proof, fuel)
		}
		.postfix_expr {
			return (proof.effect != .read_only || !proof.is_rooted_in_parameter(expr.expr))
				&& p.safe_expr(expr.expr, proof, fuel)
		}
		.prefix_expr {
			return !(expr.op == .amp && proof.is_rooted_in_parameter(expr.right))
				&& p.safe_expr(expr.right, proof, fuel)
				&& p.safe_stmts(expr.or_block.stmts, proof, fuel)
		}
		.cast_expr {
			return p.safe_expr(expr.expr, proof, fuel)
				&& (!expr.has_arg || p.safe_expr(expr.arg, proof, fuel))
		}
		.string_inter_literal {
			return p.safe_exprs(expr.exprs, proof, fuel)
				&& p.safe_exprs(expr.fwidth_exprs, proof, fuel)
				&& p.safe_exprs(expr.precision_exprs, proof, fuel)
		}
		.array_init {
			return p.safe_exprs(expr.exprs, proof, fuel)
				&& (!expr.has_cap || p.safe_expr(expr.cap_expr, proof, fuel))
				&& (!expr.has_len || p.safe_expr(expr.len_expr, proof, fuel))
				&& (!expr.has_init || p.safe_expr(expr.init_expr, proof, fuel))
				&& (!expr.has_update_expr || p.safe_expr(expr.update_expr, proof, fuel))
		}
		.map_init {
			return p.safe_exprs(expr.keys, proof, fuel) && p.safe_exprs(expr.vals, proof, fuel)
				&& (!expr.has_update_expr || p.safe_expr(expr.update_expr, proof, fuel))
		}
		.struct_init {
			for field in expr.init_fields {
				if !p.safe_expr(field.expr, proof, fuel) {
					return false
				}
			}
			return !expr.has_update_expr || p.safe_expr(expr.update_expr, proof, fuel)
		}
		// In particular, closures, launches and unsupported executable nodes
		// cannot establish a non-retention proof.
		else {
			return false
		}
	}
}
