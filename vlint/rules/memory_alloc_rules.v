module rules

import v.flat
import strconv
import vlint.config

struct ByteBufState {
	decl_depth int
mut:
	bytestr_called bool
	bytestr_line0  int
	bytestr_col0   int
	freed          bool
	escaped        bool
}

struct DeepArrayState {
mut:
	elem_freed         bool
	elem_escaped       bool
	elem_moved_targets map[string]bool
	has_uncleared_free bool
	free_line0         int
	free_col0          int
}

struct LocalTempSliceState {
mut:
	escaped      bool
	cleared_free bool
	uncleared    bool
}

struct BuilderState {
	arena_owned bool
	decl_depth  int
	decl_line0  int
	decl_col0   int
mut:
	freed   bool
	escaped bool
}

struct CaseConvVarState {
	decl_depth int
	line0      int
	col0       int
mut:
	freed   bool
	escaped bool
}

struct AllocChecker {
	arena_allocations map[int]bool
	tree              &MemFlatTree
	file_path         string
	src               string
	pol               config.Policy
	sev_loop_alloc    config.Severity
	sev_bytestr_buf   config.Severity
	sev_map_keys      config.Severity
	sev_linear_slice  config.Severity
	sev_typed_array   config.Severity
	sev_builder_buf   config.Severity
	sev_loop_concat   config.Severity
	sev_map_values    config.Severity
	sev_loop_defer    config.Severity
	sev_chained_array config.Severity
	sev_loop_case     config.Severity
	sev_for_sorted    config.Severity
	sev_builder_str   config.Severity
	sev_string_bytes  config.Severity
	sev_split_index   config.Severity
mut:
	loop_depth              int
	in_cold_exit            bool
	in_array_chain          bool
	byte_bufs               map[string]ByteBufState
	deep_arrays             map[string]DeepArrayState
	local_temp_slices       map[string]LocalTempSliceState
	loop_elem_owner         map[string]string
	builders                map[string]BuilderState
	case_conv_vars          map[string]CaseConvVarState
	case_conv_exempt_pos    map[int]bool
	for_sorted_pos          map[int]bool
	builder_str_emitted_pos map[int]bool
	rune_loop_vars          map[string]bool
	map_vars                map[string]bool
	string_key_maps         map[string]bool
	str_vars                map[string]bool
	var_decl_depth          map[string]int
	growable_slices         map[string]bool
	current_loop_appended   map[string]bool
	current_loop_reset_vars map[string]bool
	findings                []config.Finding
}

// check_alloc_rules evaluates the allocation and hot-path rules on a parsed V AST file.
pub fn check_alloc_rules(file_path string, src string, ast_file &flat.FlatAst, pol config.Policy) []config.Finding {
	mut tree := mem_flat_tree(ast_file)
	defer { tree.release() }
	return check_alloc_tree(file_path, src, tree, pol)
}

struct GuardedMapLookup {
	map_expr &MemFlatNode
	key      &MemFlatNode
mut:
	read     &MemFlatNode = unsafe { nil }
	in_body  bool
	changed  bool
	modified bool
}

struct CapOnlyCopy {
	pos         MemFlatPos
	declaration int
	until       int
}

struct HotPathRules {
	severity [7]config.Severity
mut:
	cold          bool
	lookup_base   int
	lookups       []GuardedMapLookup
	copies        []CapOnlyCopy
	runes         []MemFlatPos
	rune_bindings map[int]int
	rune_disposed map[int]bool
}

fn check_hot_path_rules(file string, src string, tree &MemFlatTree, pol config.Policy) []config.Finding {
	sev := [
		pol.effective_severity('mem-double-map-perf', file),
		pol.effective_severity('mem-slice-delete-zero-perf', file),
		pol.effective_severity('mem-copy-zero-len-bug', file),
		pol.effective_severity('mem-range-affix-alloc', file),
		if pol.gc_none {
			pol.effective_severity('mem-loop-runes-alloc', file)
		} else {
			config.Severity.off
		},
		pol.effective_severity('mem-range-clone-leak', file),
		pol.effective_severity('mem-map-key-clone-leak', file),
	]!
	if sev[0] == .off && sev[1] == .off && sev[2] == .off && sev[3] == .off && sev[4] == .off
		&& sev[5] == .off && sev[6] == .off {
		return []config.Finding{}
	}
	mut fns := []&MemFlatNode{cap: tree.root.stmts.len}
	for stmt in tree.root.stmts {
		if stmt.kind == .fn_decl && stmt.language == .v {
			fns << stmt
		}
	}
	mut c := ScopedAllocChecker{
		file:     file
		src:      src
		table:    tree
		fns:      fns
		storage:  unsafe { nil }
		scan:     .hot_path
		findings: []config.Finding{cap: 8}
		hot:      HotPathRules{
			severity: sev
			lookups:  []GuardedMapLookup{cap: 4}
			copies:   []CapOnlyCopy{cap: 4}
			runes:    []MemFlatPos{cap: 4}
		}
	}
	unsafe {
		c.loops.flags.set(.noslices)
		c.hot.lookups.flags.set(.noslices)
		c.hot.copies.flags.set(.noslices)
		c.hot.runes.flags.set(.noslices)
		c.findings.flags.set(.noslices)
	}
	defer {
		unsafe {
			fns.free()
			c.loops.free()
			c.loop_types.free()
			c.hot.lookups.free()
			c.hot.copies.free()
			c.hot.runes.free()
			c.hot.rune_bindings.free()
			c.hot.rune_disposed.free()
			for _, positions in c.writes {
				positions.free()
			}
			c.writes.free()
		}
	}
	c.visit_stmts(tree.root.stmts, 0, false)
	for copy in c.hot.copies {
		mut changed := false
		for at in c.writes[copy.declaration] {
			if at > copy.declaration && at < copy.until {
				changed = true
				break
			}
		}
		if !changed {
			c.report_finding('mem-copy-zero-len-bug', sev[2], copy.pos,
				'arrays.copy() into []T{cap: ...} with len == 0 copies zero elements; allocate with len: or populate with <<')
		}
	}
	for pos in c.hot.runes {
		binding := c.hot.rune_bindings[pos.pos] or { pos.pos }
		if binding !in c.hot.rune_disposed {
			c.report_finding('mem-loop-runes-alloc', sev[4], pos,
				'string .runes() allocates a temporary []rune inside loop under -gc none; scan UTF-8 bytes directly or hoist and free')
		}
	}
	unsafe { c.findings.flags.clear(.noslices) }
	return c.findings
}

fn (mut c ScopedAllocChecker) hot_loop_header(frame AllocLoop, stmt &MemFlatNode, root int) {
	cold := c.hot.cold
	c.hot.cold = false
	c.loops << frame
	c.visit_expr(stmt.cond, root, false)
	if stmt.has_inc {
		c.visit_stmt(stmt.inc, root, false)
	}
	c.loops.trim(c.loops.len - 1)
	c.hot.cold = cold
}

fn hot_pure_operand(raw &MemFlatNode) bool {
	expr := unwrap_par_expr(raw)
	return match expr.kind {
		.ident, .integer_literal, .float_literal, .bool_literal, .char_literal, .string_literal {
			expr.or_expr.kind == .absent
		}
		.selector_expr {
			expr.or_block.kind == .absent && hot_pure_operand(expr.expr)
		}
		else { false }
	}
}

fn hot_same_operand(a_raw &MemFlatNode, b_raw &MemFlatNode) bool {
	a := unwrap_par_expr(a_raw)
	b := unwrap_par_expr(b_raw)
	if a.kind != b.kind {
		return false
	}
	return match a.kind {
		.ident { a.name == b.name && a.binding == b.binding }
		.selector_expr { a.field_name == b.field_name && hot_same_operand(a.expr, b.expr) }
		.integer_literal, .float_literal, .bool_literal, .char_literal, .string_literal {
			a.val == b.val && a.is_raw == b.is_raw
		}
		else { false }
	}
}

fn hot_same_index(raw &MemFlatNode, guard GuardedMapLookup) bool {
	expr := unwrap_par_expr(raw)
	return expr.kind == .index_expr && hot_same_operand(expr.left, guard.map_expr)
		&& hot_same_operand(expr.index, guard.key)
}

// An assignment through a projection may change the guarded value, while
// assigning any ancestor (for example `state` in `state.map`) invalidates it.
fn hot_projections(raw &MemFlatNode, operand &MemFlatNode, guard GuardedMapLookup, indexed bool) bool {
	expr := unwrap_par_expr(raw)
	if (indexed && hot_same_index(expr, guard)) || (!indexed && hot_same_operand(expr, operand)) {
		return true
	}
	return match expr.kind {
		.selector_expr { hot_projections(expr.expr, operand, guard, indexed) }
		.index_expr { hot_projections(expr.left, operand, guard, indexed) }
		.prefix_expr { hot_projections(expr.right, operand, guard, indexed) }
		else { false }
	}
}

fn (c &ScopedAllocChecker) hot_type(expr &MemFlatNode) MemFlatType {
	typ := c.expr_type(expr, 24)
	return c.table.fully_unaliased_type(if typ.idx() == '' {
		c.table.memory_expr_type(expr, 12)
	} else {
		typ
	})
}

fn (c &ScopedAllocChecker) hot_collection(raw &MemFlatNode, fuel int) MemFlatTypeKind {
	if fuel == 0 {
		return .placeholder
	}
	typ := c.hot_type(raw)
	if typ.idx() != '' {
		return c.table.sym(typ).kind
	}
	expr := unwrap_par_expr(raw)
	match expr.kind {
		.map_init { return .map }
		.array_init { return if expr.is_fixed { .array_fixed } else { .array } }
		.ident {
			if binding := expr.bound_var() {
				return c.hot_collection(binding.expr, fuel - 1)
			}
		}
		else {}
	}
	return .placeholder
}

fn (mut c ScopedAllocChecker) hot_map_guards(raw &MemFlatNode) {
	expr := unwrap_par_expr(raw)
	if expr.kind != .infix_expr {
		return
	}
	if expr.op == .and {
		c.hot_map_guards(expr.left)
		c.hot_map_guards(expr.right)
	} else if expr.op == .key_in && hot_pure_operand(expr.left) && hot_pure_operand(expr.right)
		&& c.hot_collection(expr.right, 12) == .map {
		c.hot.lookups << GuardedMapLookup{
			map_expr: expr.right
			key:      expr.left
		}
	}
}

fn (mut c ScopedAllocChecker) hot_map_in_key(expr &MemFlatNode) {
	if c.hot.severity[6] == .off {
		return
	}
	key_expr := unwrap_par_expr(expr.left)
	if key_expr.kind == .call_expr && key_expr.is_method && key_expr.name == 'clone'
		&& key_expr.args.len == 0 && c.hot_collection(expr.right, 12) == .map {
		c.report_finding('mem-map-key-clone-leak', c.hot.severity[6], key_expr.pos,
			'map membership check key .clone() allocates and leaks a temporary copy; pass the key directly')
	}
}

fn (mut c ScopedAllocChecker) hot_map_read(expr &MemFlatNode) {
	if c.hot.severity[6] != .off && expr.indices.len == 0 {
		key_expr := unwrap_par_expr(expr.index)
		if key_expr.kind == .call_expr && key_expr.is_method && key_expr.name == 'clone'
			&& key_expr.args.len == 0 {
			coll := c.hot_collection(expr.left, 12)
			if coll == .map
				|| (coll == .placeholder && scoped_is_string(c.hot_type(key_expr.left))) {
				c.report_finding('mem-map-key-clone-leak', c.hot.severity[6], key_expr.pos,
					'map key .clone() allocates and leaks a temporary copy; map writes clone keys internally and reads never take ownership')
			}
		}
	}
	// The nearest matching guard owns the finding.
	for i := c.hot.lookups.len - 1; i >= c.hot.lookup_base; i-- {
		guard := c.hot.lookups[i]
		if guard.in_body && hot_same_index(expr, guard) {
			if !guard.modified && !guard.changed && isnil(guard.read) {
				c.hot.lookups[i].read = expr
			}
			return
		}
	}
}

fn (mut c ScopedAllocChecker) hot_finish_lookups(first int) {
	for i := first; i < c.hot.lookups.len; i++ {
		guard := c.hot.lookups[i]
		if !guard.modified && !isnil(guard.read) {
			c.report_finding('mem-double-map-perf', c.hot.severity[0], guard.read.pos,
				'map lookup after membership check hashes the key twice; use if v := m[k] { ... }')
		}
	}
	c.hot.lookups.trim(first)
}

fn (mut c ScopedAllocChecker) hot_write(raw &MemFlatNode, copy_shape bool) {
	expr := unwrap_par_expr(raw)
	if copy_shape && c.hot.severity[2] != .off && expr.kind == .ident {
		if binding := expr.bound_var() {
			if hot_cap_only(binding.expr) {
				c.note_write(expr, false)
			}
		}
	}
	for i := c.hot.lookup_base; i < c.hot.lookups.len; i++ {
		guard := c.hot.lookups[i]
		if hot_projections(expr, guard.map_expr, guard, true) {
			c.hot.lookups[i].modified = true
		} else if hot_projections(expr, guard.map_expr, guard, false)
			|| hot_projections(expr, guard.key, guard, false)
			|| hot_projections(guard.map_expr, expr, guard, false)
			|| hot_projections(guard.key, expr, guard, false) {
			c.hot.lookups[i].changed = true
		}
	}
}

fn hot_cap_only(raw &MemFlatNode) bool {
	expr := unwrap_par_expr(raw)
	return expr.kind == .array_init && !expr.is_fixed && expr.has_cap && !expr.has_len
		&& !expr.has_update_expr && expr.exprs.len == 0
}

fn hot_arrays_copy(call &MemFlatNode) bool {
	if call.args.len != 2 || !call.args[0].is_mut {
		return false
	}
	if !call.is_method {
		return call.name == 'arrays.copy'
	}
	recv := unwrap_par_expr(call.left)
	return call.name == 'copy' && recv.kind == .ident && recv.name == 'arrays'
		&& isnil(recv.binding)
}

fn (mut c ScopedAllocChecker) hot_copy(call &MemFlatNode, root int) {
	target := unwrap_par_expr(call.args[0].expr)
	if target.kind != .ident {
		return
	}
	if binding := target.bound_var() {
		if !binding.is_arg && hot_cap_only(binding.expr) {
			mut until := call.pos.pos
			// A later write can precede this call on the next iteration.
			for i := root; i < c.loops.len; i++ {
				if binding.pos.pos < c.loops[i].start {
					until = c.loops[i].end
					break
				}
			}
			c.hot.copies << CapOnlyCopy{call.pos, binding.pos.pos, until}
		}
	}
}

fn hot_rune_call(expr &MemFlatNode) bool {
	return expr.kind == .call_expr && expr.is_method && expr.name == 'runes' && expr.args.len == 0
}

fn (mut c ScopedAllocChecker) hot_rune_escape(raw &MemFlatNode) {
	if c.hot.severity[4] == .off {
		return
	}
	expr := unwrap_par_expr(raw)
	if hot_rune_call(expr) {
		c.hot.rune_disposed[expr.pos.pos] = true
	} else if expr.kind == .ident {
		if binding := expr.bound_var() {
			if hot_rune_call(unwrap_par_expr(binding.expr)) {
				c.hot.rune_disposed[binding.pos.pos] = true
			}
		}
	}
}

fn (mut c ScopedAllocChecker) hot_assignment(stmt &MemFlatNode, lhs &MemFlatNode, rhs &MemFlatNode, root int) {
	if c.hot.severity[4] == .off {
		return
	}
	target := unwrap_par_expr(lhs)
	value := unwrap_par_expr(rhs)
	if stmt.op == .decl_assign && target.kind == .ident && !target.is_blank_ident()
		&& hot_rune_call(value) {
		c.hot.rune_bindings[value.pos.pos] = target.pos.pos
	} else if stmt.op == .assign {
		if target.kind in [.selector_expr, .index_expr] {
			c.hot_rune_escape(rhs)
		} else if target.kind == .ident && c.loops.len > root {
			if binding := target.bound_var() {
				if binding.is_arg || binding.pos.pos < c.loops.last().start {
					c.hot_rune_escape(rhs)
				}
			}
		}
	}
}

fn (mut c ScopedAllocChecker) hot_call(call &MemFlatNode, root int) {
	is_copy := hot_arrays_copy(call)
	if is_copy && c.hot.severity[2] != .off {
		c.hot_copy(call, root)
	}
	if call.is_method {
		recv := unwrap_par_expr(call.left)
		in_loop := c.loops.len > root && !c.hot.cold
		if c.hot.severity[1] != .off && in_loop && call.name in ['delete', 'delete_many']
			&& call.args.len >= 1 {
			arg := unwrap_par_expr(call.args[0].expr)
			if arg.kind == .integer_literal && arg.val == '0'
				&& c.hot_collection(recv, 12) == .array {
				c.report_finding('mem-slice-delete-zero-perf', c.hot.severity[1], call.pos,
					'array .delete(0) inside loop shifts remaining elements O(N) per iteration; use a head index or ring buffer')
			}
		}
		if c.hot.severity[3] != .off && call.name in ['starts_with', 'ends_with']
			&& call.args.len == 1 && recv.kind == .index_expr && recv.index.kind == .range_expr
			&& scoped_is_string(c.hot_type(recv.left)) {
			c.report_finding('mem-range-affix-alloc', c.hot.severity[3], call.pos,
				'range slice before .starts_with()/.ends_with() allocates a temporary string; compare bytes at offset directly')
		}
		if c.hot.severity[5] != .off && call.name == 'clone' && call.args.len == 0
			&& recv.kind == .index_expr && recv.index.kind == .range_expr
			&& scoped_is_string(c.hot_type(recv.left)) {
			c.report_finding('mem-range-clone-leak', c.hot.severity[5], call.pos,
				'string range slice already allocates an owned string; remove redundant .clone() to avoid leaking the intermediate slice under -gc none')
		}
		if c.hot.severity[4] != .off {
			if in_loop && hot_rune_call(call) && scoped_is_string(c.hot_type(recv)) {
				c.hot.runes << call.pos
			} else if call.name == 'free' && call.args.len == 0 {
				c.hot_rune_escape(recv)
			}
		}
		if c.hot.lookups.len > c.hot.lookup_base || c.hot.severity[2] != .off {
			may_write := if decl := c.local_fn(call, 24) {
				decl.rec_mut
			} else {
				!c.known_readonly_method(call) && call.name != 'str'
			}
			if may_write {
				for i := c.hot.lookup_base; i < c.hot.lookups.len; i++ {
					guard := c.hot.lookups[i]
					if hot_same_operand(recv, guard.map_expr) && call.name == 'delete'
						&& call.args.len == 1 && hot_same_operand(call.args[0].expr, guard.key) {
						c.hot.lookups[i].modified = true
					}
				}
				c.hot_write(recv, true)
			}
		}
	}
	for i, arg in call.args {
		if arg.is_mut {
			c.hot_write(arg.expr, !(is_copy && i == 0))
		}
		if !is_copy && call.name !in ['print', 'println', 'eprint', 'eprintln', 'dump'] {
			c.hot_rune_escape(arg.expr)
		}
	}
}

fn check_alloc_tree(file_path string, src string, tree &MemFlatTree, pol config.Policy) []config.Finding {
	mut hot := check_hot_path_rules(file_path, src, tree, pol)
	into_findings := check_into_direct_alloc(file_path, src, tree, pol)
	if into_findings.len > 0 {
		unsafe { hot.flags.set(.noslices) }
		append_owned_findings(mut hot, into_findings)
	} else {
		unsafe { into_findings.free() }
	}
	sev_loop_alloc := pol.effective_severity('mem-loop-alloc', file_path)
	sev_bytestr_buf := pol.effective_severity('mem-bytestr-buf-leak', file_path)
	sev_map_keys := pol.effective_severity('mem-map-keys-alloc', file_path)
	sev_linear_slice := pol.effective_severity('mem-linear-slice-perf', file_path)
	sev_typed_array := pol.effective_severity('mem-typed-array-uaf', file_path)
	sev_builder_buf := pol.effective_severity('mem-builder-buf-leak', file_path)
	sev_loop_concat := pol.effective_severity('mem-loop-concat-alloc', file_path)
	sev_map_values := pol.effective_severity('mem-map-values-alloc', file_path)
	sev_loop_defer := pol.effective_severity('mem-loop-defer-hazard', file_path)
	sev_chained_array := pol.effective_severity('mem-chained-array-alloc', file_path)
	sev_loop_case := pol.effective_severity('mem-loop-case-alloc', file_path)
	sev_for_sorted := pol.effective_severity('mem-for-sorted-alloc', file_path)
	sev_builder_str := pol.effective_severity('mem-builder-str-leak', file_path)
	sev_string_bytes := pol.effective_severity('mem-string-bytes-alloc', file_path)
	sev_split_index := pol.effective_severity('mem-split-index-alloc', file_path)
	if sev_bytestr_buf == .off && sev_map_keys == .off && sev_linear_slice == .off && sev_typed_array == .off
		&& sev_builder_buf == .off && sev_loop_concat == .off && sev_map_values == .off && sev_loop_defer == .off
		&& sev_chained_array == .off && sev_loop_case == .off && sev_for_sorted == .off && sev_builder_str == .off
		&& sev_string_bytes == .off && sev_split_index == .off {
		return hot
	}
	mut ac := AllocChecker{
		arena_allocations:       if pol.gc_none && pol.v_range.min_at_least(config.VVersion{0, 5, 3})
			&& tree.hw_imports_arena() && src.contains('push')
			&& (sev_bytestr_buf != .off || sev_builder_buf != .off || sev_builder_str != .off) {
			hardware_arena_allocations(tree)
		} else {
			map[int]bool{}
		}
		tree:                    tree
		file_path:               file_path
		src:                     src
		pol:                     pol
		sev_loop_alloc:          sev_loop_alloc
		sev_bytestr_buf:         sev_bytestr_buf
		sev_map_keys:            sev_map_keys
		sev_linear_slice:        sev_linear_slice
		sev_typed_array:         sev_typed_array
		sev_builder_buf:         sev_builder_buf
		sev_loop_concat:         sev_loop_concat
		sev_map_values:          sev_map_values
		sev_loop_defer:          sev_loop_defer
		sev_chained_array:       sev_chained_array
		sev_loop_case:           sev_loop_case
		sev_for_sorted:          sev_for_sorted
		sev_builder_str:         sev_builder_str
		sev_string_bytes:        sev_string_bytes
		sev_split_index:         sev_split_index
		byte_bufs:               map[string]ByteBufState{}
		deep_arrays:             map[string]DeepArrayState{}
		local_temp_slices:       map[string]LocalTempSliceState{}
		loop_elem_owner:         map[string]string{}
		builders:                map[string]BuilderState{}
		case_conv_vars:          map[string]CaseConvVarState{}
		case_conv_exempt_pos:    map[int]bool{}
		for_sorted_pos:          map[int]bool{}
		builder_str_emitted_pos: map[int]bool{}
		rune_loop_vars:          map[string]bool{}
		map_vars:                map[string]bool{}
		string_key_maps:         map[string]bool{}
		str_vars:                map[string]bool{}
		var_decl_depth:          map[string]int{}
		growable_slices:         map[string]bool{}
		current_loop_appended:   map[string]bool{}
		current_loop_reset_vars: map[string]bool{}
		findings:                []config.Finding{cap: 8}
	}
	unsafe { ac.findings.flags.set(.noslices) }
	ac.walk_stmts(tree.root.stmts)
	append_owned_findings(mut ac.findings, hot)
	unsafe { ac.findings.flags.clear(.noslices) }
	ac.release_deep_arrays()
	unsafe {
		ac.arena_allocations.free()
		ac.byte_bufs.free()
		ac.local_temp_slices.free()
		ac.loop_elem_owner.free()
		ac.builders.free()
		ac.case_conv_vars.free()
		ac.case_conv_exempt_pos.free()
		ac.for_sorted_pos.free()
		ac.builder_str_emitted_pos.free()
		ac.rune_loop_vars.free()
		ac.map_vars.free()
		ac.string_key_maps.free()
		ac.str_vars.free()
		ac.var_decl_depth.free()
		ac.growable_slices.free()
		ac.current_loop_appended.free()
		ac.current_loop_reset_vars.free()
	}
	return ac.findings
}

fn (mut ac AllocChecker) emit(rule_id string, sev config.Severity, line0 int, col0 int, msg string) {
	if sev == .off {
		return
	}
	line := line0 + 1
	col := col0 + 1
	line_txt := mem_flat_line_at(ac.src, line)
	ac.findings << config.Finding{
		file:        ac.file_path
		line:        line
		col:         col
		rule_id:     rule_id
		severity:    sev
		message:     msg
		fingerprint: config.make_fingerprint(ac.file_path, rule_id, line_txt)
	}
}

fn (ac &AllocChecker) deep_array_has_unsafe_escape(st DeepArrayState) bool {
	if st.elem_escaped {
		return true
	}
	for target, _ in st.elem_moved_targets {
		if ts := ac.local_temp_slices[target] {
			if !ts.escaped && ts.cleared_free && !ts.uncleared {
				continue
			}
		}
		return true
	}
	return false
}

fn (mut ac AllocChecker) release_deep_arrays() {
	unsafe {
		for _, entry in ac.deep_arrays { entry.elem_moved_targets.free() }
		ac.deep_arrays.free()
	}
}

fn (mut ac AllocChecker) flush_deep_array(name string) {
	if name !in ac.deep_arrays {
		return
	}
	st := ac.deep_arrays[name]
	if ac.pol.gc_none && ac.sev_typed_array != .off && st.has_uncleared_free
		&& (st.elem_freed || ac.deep_array_has_unsafe_escape(st)) {
		ac.emit('mem-typed-array-uaf', ac.sev_typed_array, st.free_line0, st.free_col0,
			'typed array .free() deep-frees elements already freed or moved without .clear()')
	}
	unsafe { st.elem_moved_targets.free() }
	ac.deep_arrays.delete(name)
}

fn (mut ac AllocChecker) flush_builder(name string) {
	if name !in ac.builders {
		return
	}
	st := ac.builders[name]
	if ac.pol.gc_none && ac.sev_builder_buf != .off && !st.arena_owned && !st.freed && !st.escaped {
		ac.emit('mem-builder-buf-leak', ac.sev_builder_buf, st.decl_line0, st.decl_col0,
			'strings.new_builder() buffer is never freed under -gc none')
	}
	ac.builders.delete(name)
}

fn (mut ac AllocChecker) flush_case_conv_var(name string) {
	if name !in ac.case_conv_vars {
		return
	}
	st := ac.case_conv_vars[name]
	if ac.pol.gc_none && ac.sev_loop_case != .off && !st.freed && !st.escaped {
		ac.emit('mem-loop-case-alloc', ac.sev_loop_case, st.line0, st.col0,
			'case conversion allocates a heap string inside loop under -gc none; bind to a local and free it or hoist if loop-invariant')
	}
	ac.case_conv_vars.delete(name)
}

fn (mut ac AllocChecker) flush_case_conv_at_depth(depth int) {
	mut to_flush := []string{cap: ac.case_conv_vars.len}
	for k, st in ac.case_conv_vars {
		if st.decl_depth >= depth {
			to_flush << k
		}
	}
	for k in to_flush {
		ac.flush_case_conv_var(k)
	}
	// The map owns and frees the names; only the scratch slice backing is owned here.
	to_flush.clear()
	unsafe { to_flush.free() }
}

fn (mut ac AllocChecker) walk_stmts(stmts []&MemFlatNode) {
	mut cleared_in_block := map[string]bool{}
	defer { unsafe { cleared_in_block.free() } }
	ac.walk_stmts_with_cleared(stmts, mut cleared_in_block)
}

fn (mut ac AllocChecker) walk_stmts_with_cleared(stmts []&MemFlatNode, mut cleared_in_block map[string]bool) {
	prev_cold := ac.in_cold_exit
	if ac.loop_depth == 1 && block_ends_with_cold_exit(stmts) {
		ac.in_cold_exit = true
	}
	for stmt in stmts {
		ac.walk_stmt(stmt, mut cleared_in_block)
	}
	ac.in_cold_exit = prev_cold
}

fn (mut ac AllocChecker) walk_stmt(stmt &MemFlatNode, mut cleared_in_block map[string]bool) {
	match stmt.kind {
		.fn_decl {
			mut saved_bufs := ac.byte_bufs.clone()
			mut saved_deep := ac.deep_arrays.clone()
			mut saved_temps := ac.local_temp_slices.clone()
			mut saved_owners := ac.loop_elem_owner.clone()
			mut saved_builders := ac.builders.clone()
			mut saved_cc_vars := ac.case_conv_vars.clone()
			mut saved_cc_ex := ac.case_conv_exempt_pos.clone()
			mut saved_sorted_pos := ac.for_sorted_pos.clone()
			mut saved_builder_str_pos := ac.builder_str_emitted_pos.clone()
			mut saved_runes := ac.rune_loop_vars.clone()
			mut saved_maps := ac.map_vars.clone()
			mut saved_smaps := ac.string_key_maps.clone()
			mut saved_strs := ac.str_vars.clone()
			mut saved_vdepths := ac.var_decl_depth.clone()
			mut saved_slices := ac.growable_slices.clone()
			mut saved_appended := ac.current_loop_appended.clone()
			mut saved_resets := ac.current_loop_reset_vars.clone()
			saved_depth := ac.loop_depth
			saved_cold := ac.in_cold_exit
			saved_chain := ac.in_array_chain
			ac.byte_bufs = map[string]ByteBufState{}
			ac.deep_arrays = map[string]DeepArrayState{}
			ac.local_temp_slices = map[string]LocalTempSliceState{}
			ac.loop_elem_owner = map[string]string{}
			ac.builders = map[string]BuilderState{}
			ac.case_conv_vars = map[string]CaseConvVarState{}
			ac.case_conv_exempt_pos = map[int]bool{}
			ac.for_sorted_pos = map[int]bool{}
			ac.builder_str_emitted_pos = map[int]bool{}
			ac.rune_loop_vars = map[string]bool{}
			ac.map_vars = map[string]bool{}
			ac.string_key_maps = map[string]bool{}
			ac.str_vars = map[string]bool{}
			ac.var_decl_depth = map[string]int{}
			ac.growable_slices = map[string]bool{}
			ac.current_loop_appended = map[string]bool{}
			ac.current_loop_reset_vars = map[string]bool{}
			ac.loop_depth = 0
			ac.in_cold_exit = false
			ac.in_array_chain = false
			for p in stmt.params {
				ac.var_decl_depth[p.name] = 0
				if param_is_map(p) {
					ac.map_vars[p.name] = true
				}
				if param_is_string_key_map(p) {
					ac.string_key_maps[p.name] = true
				}
				if param_is_string(p) {
					ac.str_vars[p.name] = true
				}
			}
			ac.walk_stmts(stmt.stmts)
			if ac.pol.gc_none && ac.sev_bytestr_buf != .off {
				for _, st in ac.byte_bufs {
					if st.bytestr_called && !st.freed && !st.escaped {
						ac.emit('mem-bytestr-buf-leak', ac.sev_bytestr_buf, st.bytestr_line0, st.bytestr_col0,
							'local []u8 buffer converted with .bytestr() without .free() under -gc none')
					}
				}
			}
			if ac.pol.gc_none && ac.sev_typed_array != .off {
				for _, st in ac.deep_arrays {
					if st.has_uncleared_free
						&& (st.elem_freed || ac.deep_array_has_unsafe_escape(st)) {
						ac.emit('mem-typed-array-uaf', ac.sev_typed_array, st.free_line0, st.free_col0,
							'typed array .free() deep-frees elements already freed or moved without .clear()')
					}
				}
			}
			if ac.pol.gc_none && ac.sev_builder_buf != .off {
				for _, st in ac.builders {
					if !st.arena_owned && !st.freed && !st.escaped {
						ac.emit('mem-builder-buf-leak', ac.sev_builder_buf, st.decl_line0, st.decl_col0,
							'strings.new_builder() buffer is never freed under -gc none')
					}
				}
			}
			ac.flush_case_conv_at_depth(0)
			unsafe { ac.byte_bufs.free() }
			ac.byte_bufs = saved_bufs.move()
			unsafe { saved_bufs.free() }
			unsafe { ac.deep_arrays.free() }
			ac.deep_arrays = saved_deep.move()
			unsafe { saved_deep.free() }
			unsafe { ac.local_temp_slices.free() }
			ac.local_temp_slices = saved_temps.move()
			unsafe { saved_temps.free() }
			unsafe { ac.loop_elem_owner.free() }
			ac.loop_elem_owner = saved_owners.move()
			unsafe { saved_owners.free() }
			unsafe { ac.builders.free() }
			ac.builders = saved_builders.move()
			unsafe { saved_builders.free() }
			unsafe { ac.case_conv_vars.free() }
			ac.case_conv_vars = saved_cc_vars.move()
			unsafe { saved_cc_vars.free() }
			unsafe { ac.case_conv_exempt_pos.free() }
			ac.case_conv_exempt_pos = saved_cc_ex.move()
			unsafe { saved_cc_ex.free() }
			unsafe { ac.for_sorted_pos.free() }
			ac.for_sorted_pos = saved_sorted_pos.move()
			unsafe { saved_sorted_pos.free() }
			unsafe { ac.builder_str_emitted_pos.free() }
			ac.builder_str_emitted_pos = saved_builder_str_pos.move()
			unsafe { saved_builder_str_pos.free() }
			unsafe { ac.rune_loop_vars.free() }
			ac.rune_loop_vars = saved_runes.move()
			unsafe { saved_runes.free() }
			unsafe { ac.map_vars.free() }
			ac.map_vars = saved_maps.move()
			unsafe { saved_maps.free() }
			unsafe { ac.string_key_maps.free() }
			ac.string_key_maps = saved_smaps.move()
			unsafe { saved_smaps.free() }
			unsafe { ac.str_vars.free() }
			ac.str_vars = saved_strs.move()
			unsafe { saved_strs.free() }
			unsafe { ac.var_decl_depth.free() }
			ac.var_decl_depth = saved_vdepths.move()
			unsafe { saved_vdepths.free() }
			unsafe { ac.growable_slices.free() }
			ac.growable_slices = saved_slices.move()
			unsafe { saved_slices.free() }
			unsafe { ac.current_loop_appended.free() }
			ac.current_loop_appended = saved_appended.move()
			unsafe { saved_appended.free() }
			unsafe { ac.current_loop_reset_vars.free() }
			ac.current_loop_reset_vars = saved_resets.move()
			unsafe { saved_resets.free() }
			ac.loop_depth = saved_depth
			ac.in_cold_exit = saved_cold
			ac.in_array_chain = saved_chain
		}
		.assign_stmt {
			if ac.pol.gc_none && ac.sev_loop_concat != .off && stmt.op == .plus_assign
				&& ac.loop_depth > 0 && !ac.in_cold_exit && stmt.lefts.len == 1
				&& stmt.rights.len == 1 {
				lhs0 := stmt.lefts[0]
				if lhs0.kind == .ident {
					lhs_name := lhs0.name
					if decl_d := ac.var_decl_depth[lhs_name] {
						if decl_d < ac.loop_depth && lhs_name !in ac.current_loop_reset_vars {
							if lhs_name in ac.str_vars
								|| top_level_rhs_is_string_concat(stmt.rights[0]) {
								ac.emit('mem-loop-concat-alloc', ac.sev_loop_concat, stmt.pos.line_nr, stmt.pos.col,
									"string '+=' inside loop leaks intermediate heap strings under -gc none")
							}
						}
					}
				}
			}
			for i, lhs in stmt.lefts {
				if stmt.op == .assign && i < stmt.rights.len {
					if lhs.kind == .index_expr {
						ac.mark_deep_elem_escape_expr(stmt.rights[i])
						ac.mark_case_conv_exempt_or_escape(stmt.rights[i])
					} else if lhs.kind == .selector_expr {
						ac.mark_case_conv_exempt_or_escape(stmt.rights[i])
					} else if lhs.kind == .ident {
						if decl_d := ac.var_decl_depth[lhs.name] {
							if decl_d < ac.loop_depth {
								ac.mark_case_conv_exempt_or_escape(stmt.rights[i])
							}
						}
					}
				} else if stmt.op == .decl_assign && stmt.lefts.len == 1 && stmt.rights.len == 1
					&& lhs.kind == .ident {
					ac.mark_case_conv_exempt(stmt.rights[0])
				}
				ac.walk_expr(lhs, mut cleared_in_block)
			}
			for rhs in stmt.rights {
				ac.mark_escape_if_bare_ident(rhs)
				ac.walk_expr(rhs, mut cleared_in_block)
			}
			if stmt.op == .decl_assign {
				if stmt.lefts.len > 1 {
					for lhs in stmt.lefts {
						if lhs.kind == .ident {
							ac.flush_deep_array(lhs.name)
							ac.flush_builder(lhs.name)
							ac.flush_case_conv_var(lhs.name)
							ac.byte_bufs.delete(lhs.name)
							ac.growable_slices.delete(lhs.name)
							ac.map_vars.delete(lhs.name)
							ac.string_key_maps.delete(lhs.name)
							ac.str_vars.delete(lhs.name)
							ac.var_decl_depth[lhs.name] = ac.loop_depth
							cleared_in_block.delete(lhs.name)
						}
					}
				} else if stmt.lefts.len == 1 && stmt.rights.len == 1 {
					lhs0 := stmt.lefts[0]
					if lhs0.kind == .ident {
						name := lhs0.name
						rhs := unwrap_par_expr(stmt.rights[0])
						ac.flush_deep_array(name)
						ac.flush_builder(name)
						ac.flush_case_conv_var(name)
						cleared_in_block.delete(name)
						ac.var_decl_depth[name] = ac.loop_depth
						if rhs.kind == .array_init {
							if is_u8_alloc_array_init(rhs) && rhs.pos.pos !in ac.arena_allocations {
								ac.byte_bufs[name] = ByteBufState{
									decl_depth: ac.loop_depth
								}
							} else {
								ac.byte_bufs.delete(name)
							}
							if is_growable_slice_init(rhs) {
								ac.growable_slices[name] = true
							} else {
								ac.growable_slices.delete(name)
							}
						} else {
							ac.byte_bufs.delete(name)
							ac.growable_slices.delete(name)
						}
						if ac.expr_is_deep_freed_array(rhs) {
							ac.deep_arrays[name] = DeepArrayState{}
						}
						ac.local_temp_slices[name] = LocalTempSliceState{}
						if is_new_builder_call(rhs) {
							ac.builders[name] = BuilderState{
								arena_owned: rhs.pos.pos in ac.arena_allocations
								decl_depth:  ac.loop_depth
								decl_line0:  stmt.pos.line_nr
								decl_col0:   stmt.pos.col
							}
						}
						if ac.loop_depth > 0 && !ac.in_cold_exit && ac.is_alloc_case_conv_call(rhs) {
							if rhs.kind == .call_expr {
								ac.case_conv_vars[name] = CaseConvVarState{
									decl_depth: ac.loop_depth
									line0:      rhs.pos.line_nr
									col0:       rhs.pos.col
								}
							}
						}
						if expr_is_map_or_fallback_map(rhs) {
							ac.map_vars[name] = true
							if rhs.kind == .map_init && is_string_key_map_init(ac.src, rhs) {
								ac.string_key_maps[name] = true
							} else {
								ac.string_key_maps.delete(name)
							}
						} else {
							ac.map_vars.delete(name)
							ac.string_key_maps.delete(name)
						}
						if expr_is_provable_string(rhs) {
							ac.str_vars[name] = true
						} else {
							ac.str_vars.delete(name)
						}
					}
				}
			} else if stmt.lefts.len == stmt.rights.len {
				for i, lhs in stmt.lefts {
					if lhs.kind == .ident {
						rhs := unwrap_par_expr(stmt.rights[i])
						if expr_is_map_or_fallback_map(rhs) {
							ac.map_vars[lhs.name] = true
							if rhs.kind == .map_init && is_string_key_map_init(ac.src, rhs) {
								ac.string_key_maps[lhs.name] = true
							} else {
								ac.string_key_maps.delete(lhs.name)
							}
						}
					}
				}
			}
		}
		.for_in_stmt {
			if ac.sev_map_keys != .off && stmt.key_var == '' {
				ac.check_map_keys_for_in(stmt)
			}
			if ac.pol.gc_none && ac.sev_map_values != .off && stmt.key_var == '' {
				ac.check_map_values_for_in(stmt)
			}
			if ac.pol.gc_none && ac.sev_for_sorted != .off {
				ac.check_sorted_for_in(stmt)
			}
			if ac.pol.gc_none && ac.sev_string_bytes != .off && !stmt.val_is_mut {
				ac.check_string_bytes_for_in(stmt)
			}
			ac.walk_expr(stmt.cond, mut cleared_in_block)
			ac.walk_for_in_body(stmt)
		}
		.for_stmt {
			ac.walk_expr(stmt.cond, mut cleared_in_block)
			ac.walk_loop_body(stmt.stmts)
		}
		.for_c_stmt {
			if stmt.has_init {
				ac.walk_stmt(stmt.init, mut cleared_in_block)
			}
			if stmt.has_cond {
				ac.walk_expr(stmt.cond, mut cleared_in_block)
			}
			ac.walk_loop_body(stmt.stmts)
		}
		.expr_stmt {
			ac.walk_expr(stmt.expr, mut cleared_in_block)
		}
		.return_stmt {
			for ex in stmt.exprs {
				ac.mark_escape_if_bare_ident(ex)
				ac.mark_case_conv_exempt_or_escape(ex)
				ac.walk_expr(ex, mut cleared_in_block)
			}
		}
		.block {
			if stmt.is_unsafe {
				ac.walk_stmts_with_cleared(stmt.stmts, mut cleared_in_block)
			} else {
				ac.walk_scoped_stmts(stmt.stmts)
			}
		}
		.defer_stmt {
			if ac.sev_loop_defer != .off && ac.loop_depth > 0 && stmt.mode == .function {
				if !ac.pol.v_caps().loop_defer_fn_multi_run {
					ac.emit('mem-loop-defer-hazard', ac.sev_loop_defer, stmt.pos.line_nr, stmt.pos.col,
						'defer(fn) inside loop runs only once at function exit with a hoisted capture, leaking iterations 0..N-2')
				} else if stmt.captures_loop_local {
					ac.emit('mem-loop-defer-hazard', ac.sev_loop_defer, stmt.pos.line_nr, stmt.pos.col,
						'defer(fn) inside loop captures loop-local variable in shared function-scoped slot, causing repeated free/leak across iterations')
				}
			}
			ac.walk_stmts(stmt.stmts)
		}
		.assert_stmt {
			ac.walk_expr(stmt.expr, mut cleared_in_block)
		}
		else {}
	}
}

fn (mut ac AllocChecker) walk_scoped_stmts(stmts []&MemFlatNode) {
	mut saved_strs := ac.str_vars.clone()
	mut saved_vdepths := ac.var_decl_depth.clone()
	ac.walk_stmts(stmts)
	unsafe { ac.str_vars.free() }
	ac.str_vars = saved_strs.move()
	unsafe { saved_strs.free() }
	unsafe { ac.var_decl_depth.free() }
	ac.var_decl_depth = saved_vdepths.move()
	unsafe { saved_vdepths.free() }
}

fn (mut ac AllocChecker) walk_for_in_body(stmt &MemFlatNode) {
	mut saved_strs := ac.str_vars.clone()
	mut saved_vdepths := ac.var_decl_depth.clone()
	mut saved_owners := ac.loop_elem_owner.clone()
	mut saved_runes := ac.rune_loop_vars.clone()
	if stmt.key_var.len > 0 && stmt.key_var != '_' {
		ac.str_vars.delete(stmt.key_var)
		ac.rune_loop_vars.delete(stmt.key_var)
		ac.var_decl_depth[stmt.key_var] = ac.loop_depth + 1
	}
	if stmt.val_var.len > 0 && stmt.val_var != '_' {
		ac.str_vars.delete(stmt.val_var)
		ac.rune_loop_vars.delete(stmt.val_var)
		ac.var_decl_depth[stmt.val_var] = ac.loop_depth + 1
		cond := unwrap_par_expr(stmt.cond)
		if cond.kind == .ident && cond.name in ac.deep_arrays {
			ac.loop_elem_owner[stmt.val_var] = cond.name
		} else if cond.kind == .call_expr && cond.is_method && cond.name == 'runes'
			&& cond.args.len == 0 {
			ac.rune_loop_vars[stmt.val_var] = true
		}
	}
	ac.walk_loop_body(stmt.stmts)
	unsafe { ac.rune_loop_vars.free() }
	ac.rune_loop_vars = saved_runes.move()
	unsafe { saved_runes.free() }
	unsafe { ac.loop_elem_owner.free() }
	ac.loop_elem_owner = saved_owners.move()
	unsafe { saved_owners.free() }
	unsafe { ac.str_vars.free() }
	ac.str_vars = saved_strs.move()
	unsafe { saved_strs.free() }
	unsafe { ac.var_decl_depth.free() }
	ac.var_decl_depth = saved_vdepths.move()
	unsafe { saved_vdepths.free() }
}

fn (mut ac AllocChecker) walk_loop_body(stmts []&MemFlatNode) {
	mut prev_appended := ac.current_loop_appended.clone()
	mut prev_resets := ac.current_loop_reset_vars.clone()
	prev_cold := ac.in_cold_exit
	mut appended := map[string]bool{}
	mut resets := map[string]bool{}
	collect_loop_body_mutations(stmts, mut appended, mut resets)
	unsafe { ac.current_loop_appended.free() }
	ac.current_loop_appended = appended.move()
	unsafe { appended.free() }
	unsafe { ac.current_loop_reset_vars.free() }
	ac.current_loop_reset_vars = resets.move()
	unsafe { resets.free() }
	ac.in_cold_exit = false
	ac.loop_depth++
	ac.walk_stmts(stmts)
	ac.flush_case_conv_at_depth(ac.loop_depth)
	ac.loop_depth--
	ac.in_cold_exit = prev_cold
	unsafe { ac.current_loop_appended.free() }
	ac.current_loop_appended = prev_appended.move()
	unsafe { prev_appended.free() }
	unsafe { ac.current_loop_reset_vars.free() }
	ac.current_loop_reset_vars = prev_resets.move()
	unsafe { prev_resets.free() }
}

fn (mut ac AllocChecker) walk_if_branch(br &MemFlatNode, mut outer_cleared map[string]bool) {
	mut saved_strs := ac.str_vars.clone()
	mut saved_vdepths := ac.var_decl_depth.clone()
	ac.walk_expr(br.cond, mut outer_cleared)
	if br.cond.kind == .if_guard_expr {
		for gv in br.cond.vars {
			if gv.name.len > 0 && gv.name != '_' {
				ac.str_vars.delete(gv.name)
				ac.var_decl_depth[gv.name] = ac.loop_depth
			}
		}
	}
	if br.stmts.len > 0 {
		last := br.stmts[br.stmts.len - 1]
		if last.kind == .expr_stmt {
			ac.mark_escape_if_bare_ident(last.expr)
		}
	}
	ac.walk_stmts(br.stmts)
	unsafe { ac.str_vars.free() }
	ac.str_vars = saved_strs.move()
	unsafe { saved_strs.free() }
	unsafe { ac.var_decl_depth.free() }
	ac.var_decl_depth = saved_vdepths.move()
	unsafe { saved_vdepths.free() }
}

fn (mut ac AllocChecker) walk_match_branch(br &MemFlatNode) {
	mut saved_strs := ac.str_vars.clone()
	mut saved_vdepths := ac.var_decl_depth.clone()
	if br.stmts.len > 0 {
		last := br.stmts[br.stmts.len - 1]
		if last.kind == .expr_stmt {
			ac.mark_escape_if_bare_ident(last.expr)
		}
	}
	ac.walk_stmts(br.stmts)
	unsafe { ac.str_vars.free() }
	ac.str_vars = saved_strs.move()
	unsafe { saved_strs.free() }
	unsafe { ac.var_decl_depth.free() }
	ac.var_decl_depth = saved_vdepths.move()
	unsafe { saved_vdepths.free() }
}

fn (mut ac AllocChecker) walk_anon_fn(expr &MemFlatNode) {
	for v in expr.inherited_vars {
		ac.mark_buf_and_builder_escaped(v.name)
	}
	for k, _ in ac.byte_bufs {
		if stmts_use_ident(expr.decl.stmts, k) {
			ac.mark_buf_escaped(k)
		}
	}
	for k, _ in ac.builders {
		if stmts_use_ident(expr.decl.stmts, k) {
			ac.mark_builder_escaped(k)
		}
	}
	for k, _ in ac.case_conv_vars {
		if stmts_use_ident(expr.decl.stmts, k) {
			ac.mark_case_conv_var_escaped(k)
		}
	}
	mut saved_strs := ac.str_vars.clone()
	mut saved_vdepths := ac.var_decl_depth.clone()
	saved_depth := ac.loop_depth
	saved_cold := ac.in_cold_exit
	saved_chain := ac.in_array_chain
	mut saved_runes := ac.rune_loop_vars.clone()
	mut saved_appended := ac.current_loop_appended.clone()
	mut saved_resets := ac.current_loop_reset_vars.clone()
	mut saved_owners := ac.loop_elem_owner.clone()
	ac.str_vars = map[string]bool{}
	ac.var_decl_depth = map[string]int{}
	ac.loop_depth = 0
	ac.in_cold_exit = false
	ac.in_array_chain = false
	ac.rune_loop_vars = map[string]bool{}
	ac.current_loop_appended = map[string]bool{}
	ac.current_loop_reset_vars = map[string]bool{}
	ac.loop_elem_owner = map[string]string{}
	for p in expr.decl.params {
		ac.var_decl_depth[p.name] = 0
		if param_is_string(p) {
			ac.str_vars[p.name] = true
		}
	}
	ac.walk_stmts(expr.decl.stmts)
	unsafe { ac.loop_elem_owner.free() }
	ac.loop_elem_owner = saved_owners.move()
	unsafe { saved_owners.free() }
	unsafe { ac.current_loop_reset_vars.free() }
	ac.current_loop_reset_vars = saved_resets.move()
	unsafe { saved_resets.free() }
	unsafe { ac.current_loop_appended.free() }
	ac.current_loop_appended = saved_appended.move()
	unsafe { saved_appended.free() }
	unsafe { ac.rune_loop_vars.free() }
	ac.rune_loop_vars = saved_runes.move()
	unsafe { saved_runes.free() }
	ac.in_array_chain = saved_chain
	ac.in_cold_exit = saved_cold
	ac.loop_depth = saved_depth
	unsafe { ac.var_decl_depth.free() }
	ac.var_decl_depth = saved_vdepths.move()
	unsafe { saved_vdepths.free() }
	unsafe { ac.str_vars.free() }
	ac.str_vars = saved_strs.move()
	unsafe { saved_strs.free() }
}

fn (mut ac AllocChecker) walk_expr(expr &MemFlatNode, mut cleared_in_block map[string]bool) {
	match expr.kind {
		.call_expr {
			mut entered_array_chain := false
			if ac.pol.gc_none && ac.sev_map_values != .off && expr.is_method
				&& (expr.name == 'any' || expr.name == 'all' || expr.name == 'filter') {
				left_u := unwrap_par_expr(expr.left)
				if left_u.kind == .call_expr && left_u.is_method && left_u.name == 'values'
					&& left_u.args.len == 0 && ac.receiver_is_map(left_u.left) {
					ac.emit('mem-map-values-alloc', ac.sev_map_values, expr.pos.line_nr, expr.pos.col,
						'values() allocates a temporary array under -gc none; if receiver is a map, iterate directly with for _, v in m')
				}
			}
			if ac.pol.gc_none && ac.sev_string_bytes != .off && expr.is_method
				&& (expr.name == 'any' || expr.name == 'all' || expr.name == 'filter') {
				left_u := unwrap_par_expr(expr.left)
				if left_u.kind == .call_expr && left_u.is_method && left_u.name == 'bytes'
					&& left_u.args.len == 0 {
					recv_u := unwrap_par_expr(left_u.left)
					if recv_u.kind != .char_literal {
						if expr.name == 'filter' {
							if !(ac.sev_loop_alloc != .off && ac.loop_depth > 0 && !ac.in_cold_exit) {
								ac.emit('mem-string-bytes-alloc', ac.sev_string_bytes, expr.pos.line_nr, expr.pos.col,
									'bytes().filter(...) allocates two temporary []u8 slices under -gc none; if receiver is a string, filter bytes directly into a preallocated []u8')
							}
						} else if !ac.is_v053_fused_bytes_pred(expr, left_u) {
							ac.emit('mem-string-bytes-alloc', ac.sev_string_bytes, expr.pos.line_nr, expr.pos.col,
								'bytes() heap-copies into a temporary []u8 under -gc none; if receiver is a string, scan bytes directly with for i := 0; i < s.len; i++')
						}
					}
				}
			}
			if ac.pol.gc_none && ac.sev_split_index != .off && expr.is_method && expr.args.len == 0
				&& (expr.name == 'first' || expr.name == 'last') {
				left_u := unwrap_par_expr(expr.left)
				if ac.is_split_index_call(left_u)
					&& !ac.split_index_suppressed_by_loop_alloc(left_u.name) {
					ac.emit('mem-split-index-alloc', ac.sev_split_index, expr.pos.line_nr, expr.pos.col, split_index_alloc_message(left_u,
						true))
				}
			}
			if ac.pol.gc_none && ac.sev_chained_array != .off && ac.loop_depth > 0 && !ac.in_cold_exit
				&& !ac.in_array_chain && expr.pos.pos !in ac.for_sorted_pos && expr.is_method
				&& is_outer_array_chain_helper(expr.name) {
				left_u := unwrap_par_expr(expr.left)
				if left_u.kind == .call_expr && left_u.is_method
					&& is_inner_array_chain_helper(left_u.name) {
					ac.emit('mem-chained-array-alloc', ac.sev_chained_array, expr.pos.line_nr, expr.pos.col,
						'chained array helper allocates an anonymous temporary slice in loop under -gc none; use an explicit loop or strings.Builder')
					entered_array_chain = true
				}
			}
			if ac.pol.gc_none && ac.sev_builder_str != .off && expr.is_method {
				ac.check_builder_str_expr(expr.left)
			}
			if ac.pol.gc_none && ac.sev_loop_case != .off && ac.loop_depth > 0 && !ac.in_cold_exit
				&& expr.pos.pos !in ac.case_conv_exempt_pos && ac.is_alloc_case_conv_call(expr) {
				ac.emit('mem-loop-case-alloc', ac.sev_loop_case, expr.pos.line_nr, expr.pos.col,
					'case conversion allocates a heap string inside loop under -gc none; bind to a local and free it or hoist if loop-invariant')
			}
			backing := array_backing_free_target(expr, ac.tree.empty)
			if expr.is_method {
				recv := unwrap_par_expr(expr.left)
				if backing.kind == .ident && backing.name in ac.local_temp_slices {
					mut ts := ac.local_temp_slices[backing.name]
					ts.cleared_free = true
					ac.local_temp_slices[backing.name] = ts
				}
				if recv.kind == .ident {
					vname := recv.name
					if vname in ac.byte_bufs {
						if expr.name == 'free' && expr.args.len == 0 {
							mut st := ac.byte_bufs[vname]
							st.freed = true
							ac.byte_bufs[vname] = st
						} else if expr.name == 'bytestr' && expr.args.len == 0 {
							mut st := ac.byte_bufs[vname]
							if ac.loop_depth == st.decl_depth && !st.bytestr_called {
								st.bytestr_called = true
								st.bytestr_line0 = expr.pos.line_nr
								st.bytestr_col0 = expr.pos.col
								ac.byte_bufs[vname] = st
							}
						}
					}
					if vname in ac.builders && expr.name == 'free' && expr.args.len == 0 {
						mut bst := ac.builders[vname]
						if ac.loop_depth >= bst.decl_depth {
							bst.freed = true
							ac.builders[vname] = bst
						}
					}
					if vname in ac.case_conv_vars && expr.name == 'free' && expr.args.len == 0 {
						mut cc := ac.case_conv_vars[vname]
						if ac.loop_depth >= cc.decl_depth {
							cc.freed = true
							ac.case_conv_vars[vname] = cc
						}
					}
					if vname in ac.local_temp_slices {
						if expr.name == 'clear' && expr.args.len == 0 {
							cleared_in_block[vname] = true
						} else if expr.name == 'free' && expr.args.len == 0 {
							mut ts := ac.local_temp_slices[vname]
							if vname in cleared_in_block {
								ts.cleared_free = true
							} else {
								ts.uncleared = true
							}
							ac.local_temp_slices[vname] = ts
						}
					}
					if vname in ac.deep_arrays {
						if expr.name == 'clear' && expr.args.len == 0 {
							cleared_in_block[vname] = true
						} else if expr.name == 'free' && expr.args.len == 0 {
							if vname !in cleared_in_block {
								mut dst := ac.deep_arrays[vname]
								if !dst.has_uncleared_free {
									dst.has_uncleared_free = true
									dst.free_line0 = expr.pos.line_nr
									dst.free_col0 = expr.pos.col
									ac.deep_arrays[vname] = dst
								}
							}
						}
					}
					if expr.name == 'free' && expr.args.len == 0 {
						if owner := ac.loop_elem_owner[vname] {
							ac.mark_deep_elem_freed(owner)
						}
					}
				} else if recv.kind == .index_expr && expr.name == 'free' && expr.args.len == 0 {
					idx_base := unwrap_par_expr(recv.left)
					if idx_base.kind == .ident && idx_base.name in ac.deep_arrays {
						ac.mark_deep_elem_freed(idx_base.name)
					}
				}
			}
			prev_chain := ac.in_array_chain
			if entered_array_chain {
				ac.in_array_chain = true
			}
			if backing.kind != .ident {
				ac.walk_expr(expr.left, mut cleared_in_block)
			}
			ac.in_array_chain = prev_chain
			is_non_owning_sink := ac.pol.gc_none && ac.sev_builder_str != .off
				&& is_builder_str_non_owning_sink(expr.name, ac.pol)
			for arg in expr.args {
				if is_non_owning_sink {
					ac.check_builder_str_expr(arg.expr)
				}
				if !arg.is_mut {
					ac.mark_escape_if_bare_ident(arg.expr)
					ac.mark_deep_loop_elem_call_arg(arg.expr)
				}
				ac.mark_case_conv_var_escape_if_bare_ident(arg.expr)
				ac.walk_expr(arg.expr, mut cleared_in_block)
			}
			if expr.or_block.kind == .block {
				ac.walk_stmts(expr.or_block.stmts)
			}
		}
		.infix_expr {
			if ac.sev_loop_case != .off && ac.pol.gc_none && ac.loop_depth > 0
				&& ac.pol.v_caps().fused_lower_ascii_lit_eq {
				if fused := ac.tree.fused_literal_comparison_call(expr, 'to_lower_ascii') {
					ac.case_conv_exempt_pos[fused.pos.pos] = true
				}
			}
			if ac.pol.gc_none && ac.sev_builder_str != .off
				&& expr.op in [.eq, .ne, .plus, .key_in, .not_in] {
				ac.check_builder_str_expr(expr.left)
				ac.check_builder_str_expr(expr.right)
			}
			if expr.op == .left_shift {
				ac.mark_escape_if_bare_ident(expr.right)
				ac.mark_case_conv_exempt_or_escape(expr.right)
				lhs := unwrap_par_expr(expr.left)
				if lhs.kind == .ident {
					cleared_in_block.delete(lhs.name)
					if lhs.name in ac.deep_arrays {
						rhs_u := unwrap_par_expr(expr.right)
						if rhs_u.kind == .index_expr {
							ac.mark_deep_elem_escaped(lhs.name)
						}
					}
					ac.mark_deep_elem_escape_expr_to(expr.right, lhs.name, false)
				} else {
					ac.mark_deep_elem_escape_expr_to(expr.right, '', false)
				}
			}
			if ac.sev_linear_slice != .off && ac.loop_depth > 0
				&& (expr.op == .key_in || expr.op == .not_in) {
				if expr.right.kind == .ident {
					sname := expr.right.name
					if sname in ac.growable_slices && sname in ac.current_loop_appended {
						ac.emit('mem-linear-slice-perf', ac.sev_linear_slice, expr.pos.line_nr, expr.pos.col,
							'linear in/!in membership check on slice growing in the same loop')
					}
				}
			}
			ac.walk_expr(expr.left, mut cleared_in_block)
			ac.walk_expr(expr.right, mut cleared_in_block)
		}
		.if_expr {
			for br in expr.branches {
				ac.walk_if_branch(br, mut cleared_in_block)
			}
		}
		.if_guard_expr {
			ac.walk_expr(expr.expr, mut cleared_in_block)
		}
		.match_expr {
			ac.walk_expr(expr.cond, mut cleared_in_block)
			for br in expr.branches {
				ac.walk_match_branch(br)
			}
		}
		.struct_init {
			for f in expr.init_fields {
				ac.mark_escape_if_bare_ident(f.expr)
				ac.mark_case_conv_exempt_or_escape(f.expr)
				ac.walk_expr(f.expr, mut cleared_in_block)
			}
		}
		.array_init {
			for ex in expr.exprs {
				ac.mark_escape_if_bare_ident(ex)
				ac.mark_case_conv_exempt_or_escape(ex)
				ac.walk_expr(ex, mut cleared_in_block)
			}
		}
		.map_init {
			for k in expr.keys {
				ac.mark_escape_if_bare_ident(k)
				ac.walk_expr(k, mut cleared_in_block)
			}
			for v in expr.vals {
				ac.mark_escape_if_bare_ident(v)
				ac.mark_case_conv_exempt_or_escape(v)
				ac.walk_expr(v, mut cleared_in_block)
			}
			if expr.has_update_expr {
				ac.walk_expr(expr.update_expr, mut cleared_in_block)
			}
		}
		.or_expr {
			ac.walk_expr(expr.expr, mut cleared_in_block)
			if expr.or_mode == .block {
				ac.walk_stmts(expr.stmts)
			}
		}
		.lock_expr {
			for l in expr.lockeds {
				ac.walk_expr(l, mut cleared_in_block)
			}
			ac.walk_stmts(expr.stmts)
		}
		.postfix_expr {
			ac.walk_expr(expr.expr, mut cleared_in_block)
		}
		.anon_fn {
			ac.walk_anon_fn(expr)
		}
		.par_expr {
			ac.walk_expr(expr.expr, mut cleared_in_block)
		}
		.selector_expr {
			mut entered_len_chain := false
			if ac.pol.gc_none && ac.sev_builder_str != .off {
				ac.check_builder_str_expr(expr.expr)
			}
			if ac.pol.gc_none && ac.sev_chained_array != .off && expr.field_name == 'len' {
				inner := unwrap_par_expr(expr.expr)
				if inner.kind == .call_expr && inner.is_method && inner.name == 'filter' {
					ac.emit('mem-chained-array-alloc', ac.sev_chained_array, expr.pos.line_nr, expr.pos.col,
						'filter(...).len allocates and leaks a temporary slice under -gc none; use any(...) or count(...)')
					entered_len_chain = true
				}
			}
			prev_chain := ac.in_array_chain
			if entered_len_chain {
				ac.in_array_chain = true
			}
			ac.walk_expr(expr.expr, mut cleared_in_block)
			ac.in_array_chain = prev_chain
			if expr.or_block.kind == .block {
				ac.walk_stmts(expr.or_block.stmts)
			}
		}
		.index_expr {
			if ac.pol.gc_none && ac.sev_split_index != .off && expr.index.kind != .range_expr {
				left_u := unwrap_par_expr(expr.left)
				if ac.is_split_index_call(left_u)
					&& !ac.split_index_suppressed_by_loop_alloc(left_u.name) {
					idx_u := unwrap_par_expr(expr.index)
					is_zero := idx_u.kind == .integer_literal && idx_u.val == '0'
					ac.emit('mem-split-index-alloc', ac.sev_split_index, expr.pos.line_nr, expr.pos.col, split_index_alloc_message(left_u,
						is_zero))
				}
			}
			ac.walk_expr(expr.left, mut cleared_in_block)
			ac.walk_expr(expr.index, mut cleared_in_block)
			if expr.or_expr.kind == .block {
				ac.walk_stmts(expr.or_expr.stmts)
			}
		}
		.prefix_expr {
			ac.walk_expr(expr.right, mut cleared_in_block)
		}
		.cast_expr {
			ac.mark_escape_if_bare_ident(expr.expr)
			ac.walk_expr(expr.expr, mut cleared_in_block)
		}
		.unsafe_expr {
			ac.walk_expr(expr.expr, mut cleared_in_block)
		}
		.string_inter_literal {
			for ex in expr.exprs {
				if ac.pol.gc_none && ac.sev_builder_str != .off {
					ac.check_builder_str_expr(ex)
				}
				ac.walk_expr(ex, mut cleared_in_block)
			}
		}
		else {}
	}
}

fn (mut ac AllocChecker) mark_deep_elem_freed(owner string) {
	if owner in ac.deep_arrays {
		mut st := ac.deep_arrays[owner]
		st.elem_freed = true
		ac.deep_arrays[owner] = st
	}
}

fn (mut ac AllocChecker) mark_deep_elem_escaped(owner string) {
	if owner in ac.deep_arrays {
		mut st := ac.deep_arrays[owner]
		st.elem_escaped = true
		ac.deep_arrays[owner] = st
	}
}

fn (mut ac AllocChecker) mark_deep_elem_moved_to(owner string, target string) {
	if owner in ac.deep_arrays {
		mut st := ac.deep_arrays[owner]
		if target == '' {
			st.elem_escaped = true
		} else {
			st.elem_moved_targets[target] = true
		}
		ac.deep_arrays[owner] = st
	}
}

fn (mut ac AllocChecker) mark_deep_elem_escape_expr(expr &MemFlatNode) {
	ac.mark_deep_elem_escape_expr_to(expr, '', true)
}

fn (mut ac AllocChecker) mark_deep_loop_elem_call_arg(expr &MemFlatNode) {
	inner := unwrap_par_expr(expr)
	match inner.kind {
		.ident {
			if owner := ac.loop_elem_owner[inner.name] {
				ac.mark_deep_elem_moved_to(owner, '')
			}
		}
		.struct_init {
			for f in inner.init_fields {
				ac.mark_deep_loop_elem_call_arg(f.expr)
			}
		}
		else {}
	}
}

fn (mut ac AllocChecker) mark_deep_elem_escape_expr_to(expr &MemFlatNode, target string, allow_bare_ident bool) {
	inner := unwrap_par_expr(expr)
	match inner.kind {
		.ident {
			if allow_bare_ident {
				if owner := ac.loop_elem_owner[inner.name] {
					if owner != target {
						ac.mark_deep_elem_moved_to(owner, target)
					}
				}
			}
		}
		.index_expr {
			base := unwrap_par_expr(inner.left)
			if base.kind == .ident && base.name in ac.deep_arrays && base.name != target {
				ac.mark_deep_elem_moved_to(base.name, target)
			}
		}
		.struct_init {
			for f in inner.init_fields {
				ac.mark_deep_elem_escape_expr_to(f.expr, target, true)
			}
		}
		else {}
	}
}

fn (mut ac AllocChecker) check_sorted_for_in(stmt &MemFlatNode) {
	cond := unwrap_par_expr(stmt.cond)
	if cond.kind == .call_expr && cond.is_method
		&& (cond.name == 'sorted' || cond.name == 'sorted_with_compare') {
		ac.for_sorted_pos[cond.pos.pos] = true
		recv := unwrap_par_expr(cond.left)
		is_temp := match recv.kind {
			.call_expr, .or_expr { true }
			.index_expr { recv.or_expr.kind == .block }
			.selector_expr { recv.or_block.kind == .block }
			else { false }
		}
		if is_temp {
			ac.emit('mem-for-sorted-alloc', ac.sev_for_sorted, stmt.pos.line_nr, stmt.pos.col,
				'.sorted() on temporary allocates and leaks two arrays in for-in under -gc none; bind to mut local, call .sort(), and defer free (use .clear() before .free() if elements escape)')
		} else {
			ac.emit('mem-for-sorted-alloc', ac.sev_for_sorted, stmt.pos.line_nr, stmt.pos.col,
				'.sorted() deep-clones into an anonymous temporary in for-in under -gc none; bind to mut local and defer free (do not mutate caller slice)')
		}
	}
}

fn (mut ac AllocChecker) check_builder_str_expr(expr &MemFlatNode) {
	inner := unwrap_par_expr(expr)
	if inner.kind == .call_expr && inner.is_method && inner.name == 'str' && inner.args.len == 0 {
		recv := unwrap_par_expr(inner.left)
		if recv.kind == .ident && inner.pos.pos !in ac.builder_str_emitted_pos {
			if builder := ac.builders[recv.name] {
				if builder.arena_owned && inner.pos.pos in ac.arena_allocations {
					return
				}
				ac.builder_str_emitted_pos[inner.pos.pos] = true
				ac.emit('mem-builder-str-leak', ac.sev_builder_str, inner.pos.line_nr, inner.pos.col,
					'builder .str() passed to non-owning sink or expression leaks materialized string under -gc none; bind to local and free')
			}
		}
	}
}

fn is_builder_str_non_owning_sink(fn_name string, pol config.Policy) bool {
	sname := short_fn_name(fn_name)
	if sname == 'write_string' || sname == 'writeln' || sname == 'write_file' || sname == 'hexhash'
		|| sname == 'println' || sname == 'print' || sname == 'eprintln' || sname == 'eprint' {
		return true
	}
	return pol.is_non_owning_string_sink(sname)
}

fn (mut ac AllocChecker) check_string_bytes_for_in(stmt &MemFlatNode) {
	cond := unwrap_par_expr(stmt.cond)
	if cond.kind == .call_expr && cond.is_method && cond.name == 'bytes' && cond.args.len == 0 {
		recv_u := unwrap_par_expr(cond.left)
		if recv_u.kind != .char_literal
			&& !(recv_u.kind == .string_literal && ac.pol.v_caps().fused_string_bytes_pred) {
			ac.emit('mem-string-bytes-alloc', ac.sev_string_bytes, stmt.pos.line_nr, stmt.pos.col,
				'bytes() heap-copies into a temporary []u8 under -gc none; if receiver is a string, scan bytes directly with for i := 0; i < s.len; i++')
		}
	}
}

fn (ac &AllocChecker) is_v053_fused_bytes_pred(call &MemFlatNode, bytes_call &MemFlatNode) bool {
	if !ac.pol.v_caps().fused_string_bytes_pred || call.args.len != 1
		|| !ac.tree.is_fusible_string_call(bytes_call, 'bytes') {
		return false
	}
	pred := unwrap_par_expr(call.args[0].expr)
	if pred.kind == .lambda_expr {
		return pred.name != '' && is_v053_pure_byte_predicate(pred.expr, pred.name)
	}
	return is_v053_pure_byte_predicate(pred, 'it')
}

fn is_v053_pure_byte_method(name string) bool {
	return name in ['is_digit', 'is_hex_digit', 'is_oct_digit', 'is_bin_digit', 'is_letter', 'is_alnum',
		'is_space', 'is_capital']
}

fn is_v053_pure_byte_predicate(raw &MemFlatNode, param string) bool {
	expr := unwrap_par_expr(raw)
	if expr.or_block.kind != .absent {
		return false
	}
	match expr.kind {
		.ident { return expr.name == param }
		.char_literal, .integer_literal, .bool_literal { return true }
		.prefix_expr {
			return expr.op in [.not, .bit_not]
				&& is_v053_pure_byte_predicate(expr.right, param)
		}
		.infix_expr {
			if !is_v053_pure_byte_predicate(expr.left, param) {
				return false
			}
			if expr.op == .key_in || expr.op == .not_in {
				items := unwrap_par_expr(expr.right)
				if items.kind != .array_init || items.has_init || items.has_cap || items.has_len {
					return false
				}
				for item in items.exprs {
					if unwrap_par_expr(item).kind !in [.char_literal, .integer_literal] {
						return false
					}
				}
				return true
			}
			return expr.op in [.eq, .ne, .lt, .le, .gt, .ge, .and, .logical_or, .amp, .pipe, .xor]
				&& is_v053_pure_byte_predicate(expr.right, param)
		}
		.call_expr {
			if !expr.is_method || expr.args.len != 0 || !is_v053_pure_byte_method(expr.name) {
				return false
			}
			recv := unwrap_par_expr(expr.left)
			return recv.kind == .ident && recv.name == param
		}
		else { return false }
	}
}

fn (ac &AllocChecker) receiver_is_map(raw &MemFlatNode) bool {
	recv := unwrap_par_expr(raw)
	typ := ac.tree.fully_unaliased_type(ac.tree.memory_expr_type(recv, 12))
	return ac.tree.sym(typ).kind == .map || recv.kind == .map_init
		|| (typ.idx() == '' && recv.kind == .ident && recv.name in ac.map_vars)
}

fn (ac &AllocChecker) is_split_index_call(call &MemFlatNode) bool {
	if call.kind != .call_expr || !call.is_method
		|| call.name !in ['fields', 'split', 'split_into_lines', 'split_any'] {
		return false
	}
	recv := unwrap_par_expr(call.left)
	typ := ac.tree.fully_unaliased_type(ac.tree.memory_expr_type(recv, 12)).idx()
	if typ != '' {
		return typ == 'string'
	}
	return (recv.kind == .ident && recv.name in ac.str_vars) || expr_is_provable_string(recv)
		|| call.name != 'fields'
}

fn (ac &AllocChecker) split_index_suppressed_by_loop_alloc(inner_name string) bool {
	return (inner_name == 'split' || inner_name == 'split_into_lines') && ac.sev_loop_alloc != .off
		&& ac.loop_depth > 0 && !ac.in_cold_exit
}

fn split_index_alloc_message(inner &MemFlatNode, is_first_or_last bool) string {
	if inner.name == 'split' && inner.args.len == 1 && is_first_or_last {
		arg0 := unwrap_par_expr(inner.args[0].expr)
		if arg0.kind == .string_literal && arg0.val.len > 0 {
			return 'indexing into temporary .split() leaks unused tokens under -gc none; use all_before/all_after_last or bind to a local and free'
		}
	}
	return 'indexing into temporary slice leaks unused tokens under -gc none; scan by index or bind to a local and free'
}

fn (mut ac AllocChecker) mark_buf_escaped(name string) {
	if name in ac.byte_bufs {
		mut st := ac.byte_bufs[name]
		st.escaped = true
		ac.byte_bufs[name] = st
	}
}

fn (mut ac AllocChecker) mark_builder_escaped(name string) {
	if name in ac.builders {
		mut st := ac.builders[name]
		st.escaped = true
		ac.builders[name] = st
	}
}

fn (mut ac AllocChecker) mark_temp_slice_escaped(name string) {
	if name in ac.local_temp_slices {
		mut ts := ac.local_temp_slices[name]
		ts.escaped = true
		ac.local_temp_slices[name] = ts
	}
}

fn (mut ac AllocChecker) mark_case_conv_var_escaped(name string) {
	if name in ac.case_conv_vars {
		mut cc := ac.case_conv_vars[name]
		cc.escaped = true
		ac.case_conv_vars[name] = cc
	}
}

fn (mut ac AllocChecker) mark_case_conv_var_escape_if_bare_ident(expr &MemFlatNode) {
	inner := unwrap_par_expr(expr)
	if inner.kind == .ident {
		ac.mark_case_conv_var_escaped(inner.name)
	}
}

fn (mut ac AllocChecker) mark_case_conv_exempt(expr &MemFlatNode) {
	inner := unwrap_par_expr(expr)
	if inner.kind == .call_expr && inner.is_method && inner.args.len == 0
		&& is_case_conv_method(inner.name) {
		ac.case_conv_exempt_pos[inner.pos.pos] = true
	}
}

fn (mut ac AllocChecker) mark_case_conv_exempt_or_escape(expr &MemFlatNode) {
	ac.mark_case_conv_exempt(expr)
	ac.mark_case_conv_var_escape_if_bare_ident(expr)
}

fn (ac &AllocChecker) is_alloc_case_conv_call(expr &MemFlatNode) bool {
	inner := unwrap_par_expr(expr)
	if inner.kind == .call_expr && inner.is_method && inner.args.len == 0
		&& is_case_conv_method(inner.name) {
		recv := unwrap_par_expr(inner.left)
		if recv.kind == .index_expr || recv.kind == .char_literal {
			return false
		}
		if recv.kind == .ident && recv.name in ac.rune_loop_vars {
			return false
		}
		return true
	}
	return false
}

fn is_case_conv_method(name string) bool {
	return name == 'to_lower' || name == 'to_upper' || name == 'to_lower_ascii'
		|| name == 'to_upper_ascii'
}

fn is_outer_array_chain_helper(name string) bool {
	return name == 'filter' || name == 'map' || name == 'sorted' || name == 'join' || name == 'any'
		|| name == 'all'
}

fn is_inner_array_chain_helper(name string) bool {
	return name == 'filter' || name == 'map' || name == 'sorted'
}

fn or_stmts_tail_is_map_init(stmts []&MemFlatNode) bool {
	if stmts.len == 0 {
		return false
	}
	last := stmts[stmts.len - 1]
	if last.kind == .expr_stmt {
		inner := unwrap_par_expr(last.expr)
		return inner.kind == .map_init
	}
	return false
}

fn expr_is_map_or_fallback_map(expr &MemFlatNode) bool {
	match expr.kind {
		.map_init {
			return true
		}
		.call_expr {
			return expr.or_block.kind == .block && or_stmts_tail_is_map_init(expr.or_block.stmts)
		}
		.index_expr {
			return expr.or_expr.kind == .block && or_stmts_tail_is_map_init(expr.or_expr.stmts)
		}
		.selector_expr {
			return expr.or_block.kind == .block && or_stmts_tail_is_map_init(expr.or_block.stmts)
		}
		else {}
	}
	return false
}

fn (mut ac AllocChecker) mark_buf_and_builder_escaped(name string) {
	ac.mark_buf_escaped(name)
	ac.mark_builder_escaped(name)
	ac.mark_temp_slice_escaped(name)
}

fn (mut ac AllocChecker) mark_escape_if_bare_ident(expr &MemFlatNode) {
	if name := unwrap_escape_ident(expr) {
		ac.mark_buf_and_builder_escaped(name)
	}
}

fn unwrap_escape_ident(expr &MemFlatNode) ?string {
	match expr.kind {
		.ident {
			return expr.name
		}
		.par_expr {
			return unwrap_escape_ident(expr.expr)
		}
		.unsafe_expr {
			return unwrap_escape_ident(expr.expr)
		}
		.cast_expr {
			return unwrap_escape_ident(expr.expr)
		}
		.prefix_expr {
			return unwrap_escape_ident(expr.right)
		}
		else {}
	}
	return none
}

fn (ac &AllocChecker) expr_is_deep_freed_array(expr &MemFlatNode) bool {
	match expr.kind {
		.array_init {
			if expr.is_fixed {
				return false
			}
			if expr.elem_type == MemFlatType('string') {
				return true
			}
			if string(expr.elem_type).starts_with('[]') || string(expr.elem_type).starts_with('map[') {
				return true
			}
			if expr.pos.pos >= 0 && expr.pos.pos + 4 <= ac.src.len {
				slice_head := unsafe { ac.src.substr_unsafe(expr.pos.pos, ac.src.len) }
				if slice_head.starts_with('[][]') || slice_head.starts_with('[]map[')
					|| slice_head.starts_with('[]string{') {
					return true
				}
			}
			if expr.exprs.len > 0 {
				first := unwrap_par_expr(expr.exprs[0])
				if first.kind == .string_literal || first.kind == .string_inter_literal {
					return true
				}
			}
			return false
		}
		.call_expr {
			if !expr.is_method {
				return false
			}
			if expr.name == 'fields' || expr.name == 'split_into_lines'
				|| expr.name.starts_with('split') {
				return true
			}
			if expr.name == 'keys' && expr.args.len == 0 {
				recv := unwrap_par_expr(expr.left)
				if recv.kind == .ident && recv.name in ac.string_key_maps {
					return true
				}
			}
			return false
		}
		else {}
	}
	return false
}

fn is_new_builder_call(expr &MemFlatNode) bool {
	if expr.kind == .call_expr && !expr.is_method {
		return short_fn_name(expr.name) == 'new_builder'
	}
	return false
}

fn is_string_key_map_init(src string, init &MemFlatNode) bool {
	if init.pos.pos >= 0 && init.pos.pos + 11 <= src.len {
		if unsafe { src.substr_unsafe(init.pos.pos, init.pos.pos + 11) } == 'map[string]' {
			return true
		}
	}
	if init.keys.len > 0 {
		first_k := unwrap_par_expr(init.keys[0])
		if first_k.kind == .string_literal || first_k.kind == .string_inter_literal {
			return true
		}
	}
	return false
}

fn param_is_string_key_map(p &MemFlatNode) bool {
	return p.typ.idx().starts_with('map[string]')
}

fn param_is_string(p &MemFlatNode) bool {
	return p.typ == MemFlatType('string')
}

fn expr_is_provable_string(expr &MemFlatNode) bool {
	inner := unwrap_par_expr(expr)
	match inner.kind {
		.string_literal, .string_inter_literal {
			return true
		}
		.call_expr {
			return inner.is_method && (inner.name == 'str' || inner.name == 'bytestr'
				|| inner.name == 'trim_space' || inner.name == 'join')
		}
		.infix_expr {
			return inner.op == .plus && expr_is_provable_string(inner.left)
		}
		else {}
	}
	return false
}

fn top_level_rhs_is_string_concat(expr &MemFlatNode) bool {
	inner := unwrap_par_expr(expr)
	match inner.kind {
		.string_literal, .string_inter_literal {
			return true
		}
		.infix_expr {
			return inner.op == .plus && top_level_rhs_is_string_concat(inner.left)
		}
		else {}
	}
	return false
}

fn (mut ac AllocChecker) check_map_keys_for_in(stmt &MemFlatNode) {
	cond := unwrap_par_expr(stmt.cond)
	if cond.kind == .call_expr {
		if cond.is_method && cond.name == 'keys' && cond.args.len == 0 {
			recv := unwrap_par_expr(cond.left)
			if recv.kind == .ident && recv.name in ac.map_vars {
				if !for_body_disallows_direct_map_iteration(stmt.stmts, recv.name) {
					ac.emit('mem-map-keys-alloc', ac.sev_map_keys, stmt.pos.line_nr, stmt.pos.col,
						'for-in iterates over map.keys() allocating a temporary slice; iterate map directly')
				}
			}
		}
	}
}

fn (mut ac AllocChecker) check_map_values_for_in(stmt &MemFlatNode) {
	cond := unwrap_par_expr(stmt.cond)
	if cond.kind == .call_expr {
		if cond.is_method && cond.name == 'values' && cond.args.len == 0 && ac.receiver_is_map(cond.left) {
			recv_name := base_ident_name(cond.left)
			if recv_name == '' || !for_body_disallows_direct_map_iteration(stmt.stmts, recv_name) {
				ac.emit('mem-map-values-alloc', ac.sev_map_values, stmt.pos.line_nr, stmt.pos.col,
					'values() allocates a temporary array under -gc none; if receiver is a map, iterate directly with for _, v in m')
			}
		}
	}
}

fn unwrap_par_expr(expr &MemFlatNode) &MemFlatNode {
	mut cur := unsafe { &MemFlatNode(expr) }
	for {
		if cur.kind == .par_expr {
			cur = cur.expr
			continue
		}
		break
	}
	return cur
}

fn is_u8_alloc_array_init(init &MemFlatNode) bool {
	return !init.is_fixed && (init.has_cap || init.has_len) && init.elem_type == MemFlatType('u8')
}

fn is_growable_slice_init(init &MemFlatNode) bool {
	if init.is_fixed || init.exprs.len > 0 {
		return false
	}
	if init.has_cap && is_small_int_literal(init.cap_expr, 16) {
		return false
	}
	return true
}

fn is_small_int_literal(expr &MemFlatNode, limit int) bool {
	inner := unwrap_par_expr(expr)
	if inner.kind == .integer_literal {
		val := strconv.parse_int(inner.val, 0, 64) or {
			msg := err.msg()
			unsafe {
				err.free()
				msg.free()
			}
			return false
		}
		return val >= 0 && val <= i64(limit)
	}
	return false
}

fn param_is_map(p &MemFlatNode) bool {
	return p.typ.idx().starts_with('map[')
}

fn base_ident_name(expr &MemFlatNode) string {
	match expr.kind {
		.ident {
			return expr.name
		}
		.index_expr {
			return base_ident_name(expr.left)
		}
		.selector_expr {
			return base_ident_name(expr.expr)
		}
		.par_expr {
			return base_ident_name(expr.expr)
		}
		.prefix_expr {
			return base_ident_name(expr.right)
		}
		.unsafe_expr {
			return base_ident_name(expr.expr)
		}
		else {}
	}
	return ''
}

fn expr_is_direct_ident(expr &MemFlatNode, target string) bool {
	match expr.kind {
		.ident {
			return expr.name == target
		}
		.par_expr {
			return expr_is_direct_ident(expr.expr, target)
		}
		.prefix_expr {
			return expr_is_direct_ident(expr.right, target)
		}
		.unsafe_expr {
			return expr_is_direct_ident(expr.expr, target)
		}
		else {}
	}
	return false
}

fn for_body_disallows_direct_map_iteration(stmts []&MemFlatNode, m_name string) bool {
	for stmt in stmts {
		if stmt_disallows_direct_map_iteration(stmt, m_name) {
			return true
		}
	}
	return false
}

fn stmt_disallows_direct_map_iteration(stmt &MemFlatNode, m_name string) bool {
	match stmt.kind {
		.assign_stmt {
			for lhs in stmt.lefts {
				if base_ident_name(lhs) == m_name {
					return true
				}
			}
			for rhs in stmt.rights {
				if expr_disallows_direct_map_iteration(rhs, m_name) {
					return true
				}
			}
		}
		.expr_stmt {
			return expr_disallows_direct_map_iteration(stmt.expr, m_name)
		}
		.return_stmt {
			for ex in stmt.exprs {
				if expr_disallows_direct_map_iteration(ex, m_name) {
					return true
				}
			}
		}
		.block {
			return for_body_disallows_direct_map_iteration(stmt.stmts, m_name)
		}
		.defer_stmt {
			return for_body_disallows_direct_map_iteration(stmt.stmts, m_name)
		}
		.for_in_stmt {
			if expr_disallows_direct_map_iteration(stmt.cond, m_name) {
				return true
			}
			return for_body_disallows_direct_map_iteration(stmt.stmts, m_name)
		}
		.for_stmt {
			if expr_disallows_direct_map_iteration(stmt.cond, m_name) {
				return true
			}
			return for_body_disallows_direct_map_iteration(stmt.stmts, m_name)
		}
		.for_c_stmt {
			if stmt.has_init && stmt_disallows_direct_map_iteration(stmt.init, m_name) {
				return true
			}
			if stmt.has_cond && expr_disallows_direct_map_iteration(stmt.cond, m_name) {
				return true
			}
			return for_body_disallows_direct_map_iteration(stmt.stmts, m_name)
		}
		.assert_stmt {
			return expr_disallows_direct_map_iteration(stmt.expr, m_name)
		}
		else {}
	}
	return false
}

fn expr_disallows_direct_map_iteration(expr &MemFlatNode, m_name string) bool {
	match expr.kind {
		.anon_fn {
			return true
		}
		.postfix_expr {
			if base_ident_name(expr.expr) == m_name {
				return true
			}
			return expr_disallows_direct_map_iteration(expr.expr, m_name)
		}
		.infix_expr {
			if expr.op == .left_shift && base_ident_name(expr.left) == m_name {
				return true
			}
			return expr_disallows_direct_map_iteration(expr.left, m_name)
				|| expr_disallows_direct_map_iteration(expr.right, m_name)
		}
		.call_expr {
			if expr.is_method && base_ident_name(expr.left) == m_name && expr.name != 'len' {
				return true
			}
			if expr_disallows_direct_map_iteration(expr.left, m_name) {
				return true
			}
			for arg in expr.args {
				if expr_is_direct_ident(arg.expr, m_name) {
					return true
				}
				if expr_disallows_direct_map_iteration(arg.expr, m_name) {
					return true
				}
			}
			if expr.or_block.kind == .block && for_body_disallows_direct_map_iteration(expr.or_block.stmts, m_name) {
				return true
			}
		}
		.if_expr {
			for br in expr.branches {
				if expr_disallows_direct_map_iteration(br.cond, m_name) {
					return true
				}
				if for_body_disallows_direct_map_iteration(br.stmts, m_name) {
					return true
				}
			}
		}
		.match_expr {
			if expr_disallows_direct_map_iteration(expr.cond, m_name) {
				return true
			}
			for br in expr.branches {
				if for_body_disallows_direct_map_iteration(br.stmts, m_name) {
					return true
				}
			}
		}
		.par_expr {
			return expr_disallows_direct_map_iteration(expr.expr, m_name)
		}
		.selector_expr {
			return expr_disallows_direct_map_iteration(expr.expr, m_name)
		}
		.index_expr {
			return expr_disallows_direct_map_iteration(expr.left, m_name)
				|| expr_disallows_direct_map_iteration(expr.index, m_name)
		}
		.prefix_expr {
			return expr_disallows_direct_map_iteration(expr.right, m_name)
		}
		.cast_expr {
			return expr_disallows_direct_map_iteration(expr.expr, m_name)
		}
		.unsafe_expr {
			return expr_disallows_direct_map_iteration(expr.expr, m_name)
		}
		.array_init {
			for ex in expr.exprs {
				if expr_disallows_direct_map_iteration(ex, m_name) {
					return true
				}
			}
		}
		.struct_init {
			for f in expr.init_fields {
				if expr_disallows_direct_map_iteration(f.expr, m_name) {
					return true
				}
			}
		}
		.string_inter_literal {
			for ex in expr.exprs {
				if expr_disallows_direct_map_iteration(ex, m_name) {
					return true
				}
			}
		}
		else {}
	}
	return false
}

struct BucketUse {
	index  &MemFlatNode
	value  &MemFlatNode
	pos    MemFlatPos
	append bool
}

// Preserve the key for an indexed append in the write prepass. Ordinary
// rebinding and unknown mutations remain unconditional dependency writes.
fn (mut c ScopedAllocChecker) note_bucket_append(raw &MemFlatNode) {
	expr := unwrap_par_expr(raw)
	if expr.kind == .index_expr && expr.index.kind != .range_expr {
		if place := scoped_place(expr.left) {
			// Keep the borrowed sumtype as-is; boxing the narrowed node
			// creates a heap copy of its operands under -gc none.
			c.bucket_appends[place.pos.pos] = raw
		}
	}
}

// Keep indexed buckets separate from the existing bare-slice mem-linear-slice-perf check.
// A read only counts if the same loop subsequently appends the tested value
// to the same bucket, not just somewhere else in the map.
fn (mut c ScopedAllocChecker) note_bucket_use(expr &MemFlatNode) {
	is_append := expr.op == .left_shift
	if !is_append && expr.op !in [.key_in, .not_in] {
		return
	}
	indexed := unwrap_par_expr(if is_append { expr.left } else { expr.right })
	if indexed.kind != .index_expr {
		return
	}
	index := indexed
	if index.index.kind == .range_expr {
		return
	}
	typ := c.expr_type(index.left, 24)
	if typ.idx() != '' {
		info := c.table.sym(typ)
		if info.kind != .map || c.table.sym(info.value_type).kind != .array {
			return
		}
	} else if !is_append {
		// An unresolved map (for example via a tuple return) can still have
		// an explicit empty slice fallback. Don't guess for a bare index.
		if index.or_expr.kind != .block || index.or_expr.stmts.len == 0 {
			return
		}
		last := index.or_expr.stmts.last()
		if last.kind != .expr_stmt {
			return
		}
		fallback := unwrap_par_expr(last.expr)
		if fallback.kind == .array_init {
			if fallback.is_fixed || fallback.exprs.len != 0 {
				return
			}
		} else {
			return
		}
	}
	c.buckets << BucketUse{
		index:  index
		value:  if is_append { expr.right } else { expr.left }
		pos:    expr.pos
		append: is_append
	}
}

fn (mut c ScopedAllocChecker) finish_buckets(first int) {
	for i := first; i < c.buckets.len; i++ {
		read := c.buckets[i]
		if read.append {
			continue
		}
		for j := i + 1; j < c.buckets.len; j++ {
			write := c.buckets[j]
			if write.append && same_bucket_expr(read.index.left, write.index.left)
				&& same_bucket_expr(read.index.index, write.index.index)
				&& same_bucket_expr(read.value, write.value)
				&& c.bucket_dependencies_unchanged(read, write) {
				c.report(0, read.pos,
					'linear in/!in membership check on a map bucket growing in the same loop; use a set for membership')
				break
			}
		}
	}
	c.buckets.trim(first)
}

fn (c &ScopedAllocChecker) bucket_dependencies_unchanged(read BucketUse, write BucketUse) bool {
	// End before the append's base expression so the append itself isn't
	// mistaken for an intervening write to the map.
	base := scoped_place(write.index.left) or { return false }
	start := read.pos.pos
	end := base.pos.pos
	return start < end && !c.bucket_map_written(read.index, start, end)
		&& !c.bucket_operand_written(read.index.index, start, end)
		&& !c.bucket_operand_written(read.value, start, end)
}

fn (c &ScopedAllocChecker) bucket_map_written(bucket &MemFlatNode, start int, end int) bool {
	place := scoped_place(bucket.left) or { return true }
	if v := place.bound_var() {
		typ := c.expr_type(bucket.left, 24)
		mut integer_key := false
		if typ.idx() != '' {
			info := c.table.sym(typ)
			if info.kind == .map {
				integer_key = c.table.fully_unaliased_type(info.key_type).is_int()
			}
		}
		for at in c.writes[v.pos.pos] {
			if at <= start || at >= end {
				continue
			}
			// A checked lookup avoids constructing an unused AST default;
			// the presence test avoids manufacturing a missing-key error.
			if at in c.bucket_appends {
				if raw_append := c.bucket_appends[at] {
					append := unwrap_par_expr(raw_append)
					if append.kind == .index_expr && same_bucket_expr(bucket.left, append.left)
						&& distinct_bucket_literal(bucket.index, append.index, integer_key) {
						continue
					}
				}
			}
			return true
		}
	}
	return c.bucket_map_index_written(bucket.left, start, end)
}

// The map expression itself may depend on additional index operands.
fn (c &ScopedAllocChecker) bucket_map_index_written(raw &MemFlatNode, start int, end int) bool {
	expr := unwrap_par_expr(raw)
	match expr.kind {
		.selector_expr {
			return c.bucket_map_index_written(expr.expr, start, end)
		}
		.index_expr {
			return c.bucket_map_index_written(expr.left, start, end)
				|| c.bucket_operand_written(expr.index, start, end)
		}
		else {
			return false
		}
	}
}

// Different spellings are not in general different keys (e.g. 1 vs 0x1).
fn distinct_bucket_literal(left &MemFlatNode, right &MemFlatNode, integer_key bool) bool {
	a := unwrap_par_expr(left)
	b := unwrap_par_expr(right)
	match a.kind {
		.integer_literal {
			return integer_key && b.kind == .integer_literal && a.val != b.val
				&& canonical_bucket_decimal(a.val) && canonical_bucket_decimal(b.val)
		}
		.string_literal {
			return b.kind == .string_literal && a.val != b.val && a.val.index_u8(92) == -1
				&& b.val.index_u8(92) == -1
		}
		else {
			return false
		}
	}
}

fn canonical_bucket_decimal(s string) bool {
	if s == '' || (s.len > 1 && s[0] == 48) {
		return false
	}
	for i := 0; i < s.len; i++ {
		if !s[i].is_digit() {
			return false
		}
	}
	return true
}

fn (c &ScopedAllocChecker) bucket_operand_written(raw &MemFlatNode, start int, end int) bool {
	expr := unwrap_par_expr(raw)
	match expr.kind {
		.ident {
			if v := expr.bound_var() {
				for pos in c.writes[v.pos.pos] {
					if pos > start && pos < end {
						return true
					}
				}
			}
		}
		.selector_expr {
			return c.bucket_operand_written(expr.expr, start, end)
		}
		.index_expr {
			return c.bucket_operand_written(expr.left, start, end)
				|| c.bucket_operand_written(expr.index, start, end)
		}
		.infix_expr {
			return c.bucket_operand_written(expr.left, start, end)
				|| c.bucket_operand_written(expr.right, start, end)
		}
		else {}
	}
	return false
}

fn same_bucket_expr(left &MemFlatNode, right &MemFlatNode) bool {
	a := unwrap_par_expr(left)
	b := unwrap_par_expr(right)
	match a.kind {
		.ident {
			if b.kind == .ident && a.name == b.name {
				if av := a.bound_var() {
					bv := b.bound_var() or { return false }
					return av.pos.pos == bv.pos.pos
				}
				return true
			}
		}
		.selector_expr {
			return b.kind == .selector_expr && a.field_name == b.field_name
				&& same_bucket_expr(a.expr, b.expr)
		}
		.index_expr {
			return b.kind == .index_expr && a.or_expr.kind == .absent && b.or_expr.kind == .absent
				&& same_bucket_expr(a.left, b.left) && same_bucket_expr(a.index, b.index)
		}
		.infix_expr {
			return b.kind == .infix_expr && a.op == b.op && same_bucket_expr(a.left, b.left)
				&& same_bucket_expr(a.right, b.right)
		}
		.string_literal {
			return b.kind == .string_literal && a.is_raw == b.is_raw && a.val == b.val
		}
		.integer_literal {
			return b.kind == .integer_literal && a.val == b.val
		}
		.char_literal {
			return b.kind == .char_literal && a.val == b.val
		}
		else {}
	}
	return false
}

fn collect_loop_body_mutations(stmts []&MemFlatNode, mut appended map[string]bool, mut resets map[string]bool) {
	for stmt in stmts {
		match stmt.kind {
			.expr_stmt {
				collect_expr_body_mutations(stmt.expr, mut appended, mut resets)
			}
			.assign_stmt {
				if stmt.op == .assign {
					for lhs in stmt.lefts {
						if lhs.kind == .ident {
							resets[lhs.name] = true
						}
					}
				}
				for rhs in stmt.rights {
					collect_expr_body_mutations(rhs, mut appended, mut resets)
				}
			}
			.return_stmt {
				for ex in stmt.exprs {
					collect_expr_body_mutations(ex, mut appended, mut resets)
				}
			}
			.block {
				collect_loop_body_mutations(stmt.stmts, mut appended, mut resets)
			}
			.defer_stmt {
				collect_loop_body_mutations(stmt.stmts, mut appended, mut resets)
			}
			else {}
		}
	}
}

fn collect_expr_body_mutations(expr &MemFlatNode, mut appended map[string]bool, mut resets map[string]bool) {
	match expr.kind {
		.infix_expr {
			if expr.op == .left_shift && expr.left.kind == .ident {
				appended[expr.left.name] = true
			}
			collect_expr_body_mutations(expr.left, mut appended, mut resets)
			collect_expr_body_mutations(expr.right, mut appended, mut resets)
		}
		.if_expr {
			for br in expr.branches {
				collect_expr_body_mutations(br.cond, mut appended, mut resets)
				collect_loop_body_mutations(br.stmts, mut appended, mut resets)
			}
		}
		.match_expr {
			collect_expr_body_mutations(expr.cond, mut appended, mut resets)
			for br in expr.branches {
				collect_loop_body_mutations(br.stmts, mut appended, mut resets)
			}
		}
		.call_expr {
			collect_expr_body_mutations(expr.left, mut appended, mut resets)
			for arg in expr.args {
				collect_expr_body_mutations(arg.expr, mut appended, mut resets)
			}
			if expr.or_block.kind == .block {
				collect_loop_body_mutations(expr.or_block.stmts, mut appended, mut resets)
			}
		}
		.par_expr {
			collect_expr_body_mutations(expr.expr, mut appended, mut resets)
		}
		.unsafe_expr {
			collect_expr_body_mutations(expr.expr, mut appended, mut resets)
		}
		else {}
	}
}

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
