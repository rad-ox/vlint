module rules

import arena
import v.flat
import v.parser
import v.pref
import vlint.config

fn scoped_fixture_findings(src string, rule_id string) []config.Finding {
	path := 'scoped.v'
	mut p := parser.Parser.new(&pref.Preferences{
		is_fmt:                         true
		preserve_comptime_conditionals: true
	})
	file := p.parse_text(path, src)
	assert p.diagnostics.len == 0, '${p.diagnostics}'
	policy := config.Policy{
		version: 2
		gc_none: true
		rules:   {
			rule_id: config.Severity.warn
		}
	}
	defer { unsafe { policy.rules.free() } }
	return check_scoped_alloc_rules(path, src, file, policy)
}

// Takes ownership of the temporary array of expected lines.
fn assert_scoped_findings(src string, rule string, lines []int) {
	findings := scoped_fixture_findings(src, rule)
	defer {
		unsafe {
			lines.free()
			for item in findings {
				item.fingerprint.free()
			}
			findings.free()
		}
	}
	assert findings.len == lines.len, '${findings}'
	for i, expected in lines {
		assert findings[i].rule_id == rule
		assert findings[i].line == expected
	}
}

fn test_mem_range_result_leak_resolves_direct_and_fallible_same_file_calls() {
	assert_scoped_findings('module demo
struct Reader {
	s string
mut:
	at int
}
fn (mut r Reader) read() !string {
	if r.at >= r.s.len {
		return error("eof")
	}
	r.at++
	return r.s[r.at - 1..r.at]
}
fn read_head(s string) string {
	return if s.len > 1 { s[..1] } else { s[..s.len] }
}
fn discard(mut r Reader, s string) ! {
	_ = r.read()!
	_ = read_head(s)
}
',
		'mem-range-result-leak', [18, 19])
}

fn test_mem_range_result_leak_resolves_error_helpers_and_qualified_static_methods() {
	assert_scoped_findings('module demo
struct Reader {}
struct Other {}
fn missing() IError { return error("empty") }
fn head(s string) !string {
	if s.len == 0 { return missing() }
	return s[..1]
}
fn Reader.cut(s string) string { return s[..1] }
fn Other.cut(s string) string { return s }
fn discard(s string) ! {
	_ = head(s)!
	_ = Reader.cut(s)
	_ = Other.cut(s)
}
',
		'mem-range-result-leak', [12, 13])
}

fn test_mem_range_result_leak_recognizes_local_structs_embedding_builtin_error() {
	assert_scoped_findings('module demo
struct EmptyError {
	Error
}
fn owned(s string) !string {
	if s.len == 0 { return EmptyError{} }
	return s[..1]
}
fn discard(s string) ! {
	_ = owned(s)!
}
',
		'mem-range-result-leak', [10])
}

fn test_mem_range_result_leak_skips_mixed_success_returns_views_other_receivers_and_used_results() {
	assert_scoped_findings('module demo
import external
struct Other {}
struct Reader {
	s string
}
fn (r Reader) read() string { return r.s[..1] }
fn (r Other) read() string { return "other" }
fn mixed(s string) string {
	if s.len == 0 { return "" }
	return s[..1]
}
fn borrowed(s string) string { return s.substr_unsafe(0, 1) }
fn only_error() !string { return error("no result") }
fn discard(r Reader, other Other, s string) ! {
	use(r.read())
	_ = other.read()
	_ = mixed(s)
	_ = borrowed(s)
	_ = only_error()!
	_ = external.read()
}
',
		'mem-range-result-leak', [])
}

fn test_mem_range_result_leak_rejects_borrowed_returns_from_match_arm_conditions() {
	assert_scoped_findings('module demo
fn enabled(flag bool) !bool {
	if flag { return error("not enabled") }
	return false
}
fn scan(s string, flag bool) string {
	return match true {
		enabled(flag) or { return "borrowed" } { s[..1] }
		else { s[1..] }
	}
}
fn discard(s string) {
	_ = scan(s, true)
}
',
		'mem-range-result-leak', [])
}

fn test_mem_range_probe_alloc_detects_probes_in_match_arm_conditions() {
	assert_scoped_findings('module demo
fn probe(s string) bool {
	return match true {
		s[..1].contains("a") { true }
		else { false }
	}
}
',
		'mem-range-probe-alloc', [4])
}

fn test_mem_range_result_leak_checks_returns_from_spawn_arguments() {
	assert_scoped_findings('module demo
fn check(flag bool) !string {
	if flag { return error("blocked") }
	return "ok"
}
fn sink(s string) {}
fn scan(s string, flag bool) string {
	t := spawn sink(check(flag) or { return "borrowed" })
	t.wait()
	return s[..1]
}
fn owned(s string) string {
	t := spawn sink(s)
	t.wait()
	return s[..1]
}
fn discard(s string) {
	_ = scan(s, true)
	_ = owned(s)
}
',
		'mem-range-result-leak', [19])
}

fn test_mem_range_probe_alloc_checks_probes_in_spawn_arguments() {
	assert_scoped_findings('module demo
fn sink(found bool) {}
fn probe(s string, entries []string) {
	t := spawn sink(s[..1].contains("a"))
	t.wait()
	a := spawn sink(entries[..1].contains("a"))
	a.wait()
}
',
		'mem-range-probe-alloc', [4])
}

fn test_mem_range_result_leak_resolves_unwrapped_option_guard_receivers() {
	assert_scoped_findings('module demo
fn own(s ?string) !string {
	if t := s {
		return t[..1]
	}
	return error("missing")
}
fn owned_with_fallback(s ?string, fallback string) string {
	return if t := s { t[..1] } else { fallback[..1] }
}
fn discard(s ?string, fallback string) ! {
	_ = own(s)!
	_ = owned_with_fallback(s, fallback)
}
',
		'mem-range-result-leak', [12, 13])
}

fn test_mem_range_probe_alloc_resolves_only_known_string_guards() {
	assert_scoped_findings('module demo
fn probe(s ?string, entries ?[]string) {
	if t := s {
		use(t[..1].contains("a"))
	}
	if t := entries {
		use(t[..1].contains("a"))
	}
	if t := unresolved() {
		use(t[..1].contains("a"))
	}
}
',
		'mem-range-probe-alloc', [4])
}

fn test_mem_range_result_leak_checks_returns_from_dump_operands() {
	assert_scoped_findings('module demo
fn check(flag bool) !int {
	if flag { return error("blocked") }
	return 1
}
fn scan(s string, flag bool) string {
	n := dump(check(flag) or { return "borrowed" })
	return s[..n]
}
fn owned(s string) string {
	n := dump(1)
	return s[..n]
}
fn discard(s string) {
	_ = scan(s, true)
	_ = owned(s)
}
',
		'mem-range-result-leak', [16])
}

fn test_mem_range_result_leak_checks_returns_from_struct_update_operands() {
	assert_scoped_findings('module demo
struct Bounds {
	n int
}
fn bounds(flag bool) !Bounds {
	if flag { return error("blocked") }
	return Bounds{n: 1}
}
fn scan(s string, flag bool) string {
	b := Bounds{...bounds(flag) or { return "borrowed" }}
	return s[..b.n]
}
fn owned(s string) string {
	initial := Bounds{n: 1}
	b := Bounds{...initial}
	return s[..b.n]
}
fn discard(s string) {
	_ = scan(s, true)
	_ = owned(s)
}
',
		'mem-range-result-leak', [20])
}

fn test_mem_range_result_leak_declines_an_incomplete_return_proof() {
	assert_scoped_findings('module demo
fn opaque(s string) string {
	asm amd64 {
		nop
	}
	return s[..1]
}
fn discard(s string) {
	_ = opaque(s)
}
',
		'mem-range-result-leak', [])
}

fn test_mem_range_probe_alloc_checks_probes_in_dump_operands() {
	assert_scoped_findings('module demo
fn probe(s string, items []string) {
	_ = dump(s[..1].contains("a"))
	_ = dump(items[..1].contains("a"))
}
',
		'mem-range-probe-alloc', [3])
}

fn test_mem_range_probe_alloc_recognizes_string_parameters_inferred_locals_and_fields() {
	assert_scoped_findings('module demo
struct Reader {
	s string
}
fn probe(r &Reader, param string) {
	local := param
	use(param[1..3].index("x"))
	use((local[..3]).index_u8(120))
	use(r.s[1..].contains("x"))
}
',
		'mem-range-probe-alloc', [7, 8, 9])
}

fn test_mem_range_probe_alloc_proves_homogeneous_branch_results() {
	assert_scoped_findings('module demo
fn probe(flag bool, s string) {
	t := if flag { s } else { "x" }
	use(t[..1].contains("x"))
	m := match flag { true { "x" } else { t } }
	use(m[..1].contains("x"))
	unknown := if flag { s } else { unresolved() }
	use(unknown[..1].contains("x"))
	mixed := if flag { s } else { []string{} }
	use(mixed[..1].contains("x"))
}
',
		'mem-range-probe-alloc', [4, 6])
}

fn test_mem_range_probe_alloc_excludes_non_strings_unknown_types_and_non_range_probes() {
	assert_scoped_findings('module demo
struct Reader {
	bytes []u8
}
fn probe(r Reader, words []string, text string) {
	use(r.bytes[1..].contains(4))
	use(words[1..].contains("x"))
	use(unknown[1..].index("x"))
	use(text.index_after("x", 1))
	use(text[1..].starts_with("x"))
}
',
		'mem-range-probe-alloc', [])
}

fn test_mem_linear_slice_perf_checks_map_bucket_membership_with_or_without_a_fallback() {
	assert_scoped_findings('module demo
fn collect(xs []string, k string) {
	mut m := map[string][]string{}
	for x in xs {
		if x !in (m[k] or { []string{} }) {
			m[k] << x
		}
		if x !in m["other"] {
			m["other"] << x
		}
	}
}
',
		'mem-linear-slice-perf', [5, 8])
}

fn test_mem_linear_slice_perf_distinguishes_raw_and_escaped_bucket_keys() {
	assert_scoped_findings("module demo
fn collect(xs []string) {
	mut buckets := map[string][]string{}
	for x in xs {
		if x !in buckets[r'\\t'] {
			buckets['\\t'] << x
		}
		if x !in buckets[r'\\t'] {
			buckets[r'\\t'] << x
		}
		if x !in buckets['\\t'] {
			buckets['\\t'] << x
		}
	}
}",
		'mem-linear-slice-perf', [8, 11])
}

fn test_mem_linear_slice_perf_requires_key_map_and_value_to_stay_unchanged() {
	assert_scoped_findings('module demo
fn work(xs []int) {
	mut m := map[int][]int{}
	mut other := map[int][]int{}
	for v in xs {
		mut k := 0
		mut x := v
		if x !in m[k] {
			k = 1
			m[k] << x
		}
		if x !in m[2] {
			x++
			m[2] << x
		}
		if v !in other[3] {
			other = map[int][]int{}
			other[3] << v
		}
		if v !in m[4] {
			m[4] << v
		}
	}
}
',
		'mem-linear-slice-perf', [20])
}

fn test_mem_linear_slice_perf_recognizes_growth_in_both_orders_of_distinct_bucket_appends() {
	assert_scoped_findings('module demo
fn work(xs []int) {
	mut m := map[int][]int{}
	for x in xs {
		if x !in m[0] {
			m[1] << x
			m[0] << x
		}
	}
	for x in xs {
		if x !in m[0] {
			m[0] << x
			m[1] << x
		}
	}
}
',
		'mem-linear-slice-perf', [5, 11])
}

fn test_mem_linear_slice_perf_does_not_match_unrelated_buckets_values_or_loops() {
	assert_scoped_findings('module demo
fn collect(xs []string, nested [][]string, k string) {
	mut m := map[string][]string{}
	for x in xs {
		if x !in m[k] { m["wrong_key"] << x }
		if x !in m["wrong_value"] { m["wrong_value"] << "other" }
		if x !in nested[0] { nested[0] << x }
		if x !in m["other_loop"] {
			for y in xs { m["other_loop"] << x }
		}
	}
	for x in xs { m[k] << x }
}
',
		'mem-linear-slice-perf', [])
}

fn test_mem_loop_invariant_alloc_follows_invariant_iterables_and_immutable_aliases() {
	assert_scoped_findings('module demo
import drift.model as relpath
import drift.ownership
const sep = "/"
fn work(entries []string, files []string) {
	mut roots := files
	roots.sort()
	for e in entries {
		paths := roots
		for i, f in paths {
			norm := relpath.norm_rel_path(f)
			use(ownership.split_segments(norm))
			use(f.replace(sep, "."))
		}
	}
}
',
		'mem-loop-invariant-alloc', [11, 12, 13])
}

fn test_mem_loop_invariant_alloc_rejects_outer_dependencies_mutation_and_single_loops() {
	assert_scoped_findings('module demo
import drift.model
fn work(entries []string, groups map[string][]string, files []string) {
	mut changing := files.clone()
	for e in entries {
		use(e.split("/"))
		alias := e
		for f in groups[alias] {
			use(f.split("/"))
		}
		mut suffix := ""
		for f in files {
			use(f.replace(e, ""))
			use(f.replace(suffix, ""))
			use(model.norm_rel_path(mut f))
			use(model.norm_rel_path(alias))
		}
		for f in changing {
			use(f.split("/"))
		}
		changing << e
	}
}
',
		'mem-loop-invariant-alloc', [])
}

fn test_mem_loop_invariant_alloc_rejects_unrelated_helpers_with_allowlisted_short_names() {
	assert_scoped_findings('module demo
import elsewhere.ownership
fn split_segments(s string) int {
	println(s)
	return s.len
}
fn work(entries []int, paths []string) {
	for _ in entries {
		for f in paths {
			use(split_segments(f))
			use(f.split("/"))
		}
	}
	for _ in entries {
		for f in paths {
			use(ownership.split_segments(f))
		}
	}
}
',
		'mem-loop-invariant-alloc', [11])
}

fn test_mem_loop_invariant_alloc_rejects_non_builtin_methods_and_records_receiver_writes() {
	assert_scoped_findings('module demo
struct Counter {
	roots []string
mut:
	n int
}
fn (mut c Counter) replace(p string) int {
	c.n++
	return c.n + p.len
}
fn (c Counter) split(p string) int { return c.n + p.len }
fn work(entries []string, paths []string) {
	mut c := Counter{roots: paths}
	for _ in entries {
		for f in paths {
			use(c.replace(f))
			use(c.split(f))
		}
		for f in c.roots {
			use(f.split("/"))
		}
	}
}
',
		'mem-loop-invariant-alloc', [])
}

fn test_mem_loop_invariant_alloc_rejects_iterables_written_through_mutable_bindings() {
	assert_scoped_findings('module demo
fn work(entries []string, stable []string) {
	mut roots := []string{len: 1, init: "a"}
	for e in entries {
		for mut root in roots {
			root = e + root
		}
		for root in roots {
			use(root.split("/"))
		}
		for path in stable {
			use(path.split("/"))
		}
	}
}
',
		'mem-loop-invariant-alloc', [12])
}

fn test_mem_loop_invariant_alloc_does_not_assume_pointer_alias_pointees_are_stable() {
	assert_scoped_findings('module demo
struct State {
mut:
	roots []string
}
fn work(st &State, entries []string) {
	stable := []string{len: 1, init: "stable/path"}
	view := st
	for e in entries {
		unsafe { st.roots[0] = e }
		for rf in view.roots {
			use(rf.split("/"))
		}
		for rf in stable {
			use(rf.split("/"))
		}
	}
}
',
		'mem-loop-invariant-alloc', [15])
}

fn test_mem_loop_invariant_alloc_does_not_assume_aggregate_copies_own_array_storage() {
	assert_scoped_findings('module demo
struct State {
mut:
	roots []string
}
fn work(entries []string) {
	stable := []string{len: 1, init: "stable/path"}
	mut st := State{roots: ["a/b"]}
	view := st
	roots := view.roots
	for e in entries {
		st.roots[0] = e
		for f in view.roots {
			use(f.split("/"))
		}
		for f in roots {
			use(f.split("/"))
		}
		for f in stable {
			use(f.split("/"))
		}
	}
}
',
		'mem-loop-invariant-alloc', [20])
}

fn test_mem_loop_invariant_alloc_rejects_sources_shared_with_a_mutable_aggregate() {
	assert_scoped_findings('module demo
struct State {
mut:
	roots []string
}
fn work(entries []string, roots []string) {
	stable := []string{len: 1, init: "stable/path"}
	mut sink := State{roots: roots}
	for e in entries {
		sink.roots[0] = e
		for f in roots {
			use(f.split("/"))
		}
		for f in stable {
			use(f.split("/"))
		}
	}
}
',
		'mem-loop-invariant-alloc', [15])
}

fn test_mem_loop_invariant_alloc_follows_aggregate_storage_sources_through_aliases() {
	assert_scoped_findings('module demo
struct State {
mut:
	roots []string
}
fn work(entries []string, roots []string) {
	stable := []string{len: 1, init: "stable/path"}
	copy := roots
	mut sink := State{}
	sink.roots = copy
	for e in entries {
		sink.roots[0] = e
		for f in roots {
			use(f.split("/"))
		}
		for f in stable {
			use(f.split("/"))
		}
	}
}
',
		'mem-loop-invariant-alloc', [17])
}

fn test_mem_loop_invariant_alloc_does_not_recommend_hoisting_spawned_calls() {
	assert_scoped_findings('module demo
fn work(entries []string, paths []string) {
	for _ in entries {
		for f in paths {
			job := spawn f.split("/")
			_ = job.wait()
			use(f.split("/"))
		}
	}
}
',
		'mem-loop-invariant-alloc', [7])
}

fn test_mem_loop_invariant_alloc_rejects_storage_retained_by_arrays_maps_and_helpers() {
	assert_scoped_findings('module demo
struct Holder {
mut:
	paths []string
}
fn retain(xs []string) Holder { return Holder{paths: xs} }
fn work(entries []string, array_paths []string, map_paths []string, call_paths []string) {
	stable := []string{len: 1, init: "stable/path"}
	mut rows := [array_paths]
	mut by_key := {"paths": map_paths}
	mut holder := retain(call_paths)
	for e in entries {
		rows[0][0] = e
		by_key["paths"][0] = e
		holder.paths[0] = e
		for f in array_paths {
			use(f.split("/"))
		}
		for f in map_paths {
			use(f.split("/"))
		}
		for f in call_paths {
			use(f.split("/"))
		}
		for f in stable {
			use(f.split("/"))
		}
	}
}
',
		'mem-loop-invariant-alloc', [26])
}

fn test_mem_loop_invariant_alloc_recognizes_shared_storage_returned_by_container_methods() {
	assert_scoped_findings('module demo
fn work(entries []string, rows [][]string) {
	stable := []string{len: 1, init: "stable/path"}
	mut view := rows.first()
	for e in entries {
		view[0] = e
		for row in rows {
			use(row[0].split("/"))
		}
		for f in stable {
			use(f.split("/"))
		}
	}
}
',
		'mem-loop-invariant-alloc', [11])
}

fn test_mem_loop_invariant_alloc_requires_independent_storage_for_call_results() {
	assert_scoped_findings('module demo
struct State {
mut:
	roots []string
}
fn files(st State) []string { return st.roots }
fn work(mut st State, entries []string) {
	view := files(st)
	stable := []string{len: 1, init: "stable/path"}
	for e in entries {
		st.roots[0] = e
		for f in view {
			use(f.split("/"))
		}
		for f in stable {
			use(f.split("/"))
		}
	}
}
',
		'mem-loop-invariant-alloc', [16])
}

fn test_mem_loop_invariant_alloc_declines_both_initializer_and_reassigned_call_storage() {
	assert_scoped_findings('module demo
struct State {
mut:
	roots []string
}
fn files(st State) []string { return st.roots }
fn work(mut st State, entries []string) {
	view := files(st)
	mut rebound := []string{}
	rebound = files(st)
	stable := []string{len: 1, init: "stable/path"}
	for e in entries {
		st.roots[0] = e
		for f in view {
			use(f.split("/"))
		}
		for f in rebound {
			use(f.split("/"))
		}
		for f in stable {
			use(f.split("/"))
		}
	}
}
',
		'mem-loop-invariant-alloc', [21])
}

fn test_mem_loop_invariant_alloc_withholds_indexed_non_scalar_iterables() {
	assert_scoped_findings('module demo
fn work(entries []string, mut paths []string, rows [][]string) {
	stable := []string{len: 1, init: "stable/path"}
	mut buckets := map[string][]string{}
	buckets["main"] = paths
	view := buckets["main"]
	for e in entries {
		paths[0] = e
		for f in buckets["main"] {
			use(f.split("/"))
		}
		for f in rows[0] {
			use(f.split("/"))
		}
		for f in view {
			use(f.split("/"))
		}
		for f in stable {
			use(f.split("/"))
		}
	}
}
',
		'mem-loop-invariant-alloc', [19])
}

fn test_mem_loop_invariant_alloc_distinguishes_direct_reads_readonly_helpers_and_writes() {
	assert_scoped_findings('module demo
fn count(paths []string) int { return paths.len }
fn rewrite(mut paths []string, value string) int {
	if paths.len > 0 {
		paths[0] = value
	}
	return paths.len
}
fn work(entries []string) {
	mut paths := []string{len: 1, init: "stable/path"}
	for _ in entries {
		if paths.len == 0 { continue }
		for f in paths {
			use(f.split("/"))
		}
	}
	for _ in entries {
		if count(paths) == 0 { continue }
		for f in paths {
			use(f.split("/"))
		}
	}
	for e in entries {
		if rewrite(mut paths, e) == 0 { continue }
		for f in paths {
			use(f.split("/"))
		}
	}
}
',
		'mem-loop-invariant-alloc', [14, 20])
}

fn test_mem_loop_invariant_alloc_does_not_prove_contents_of_inner_rows_stable() {
	assert_scoped_findings('module demo
fn work(entries []string, rows [][]string) {
	mut first := rows[0]
	stable := []string{len: 1, init: "stable/path"}
	for _ in entries {
		for row in rows {
			use(row[0].split("/"))
		}
	}
	for e in entries {
		first[0] = e
		for row in rows {
			use(row[0].split("/"))
		}
		for f in stable {
			use(f.split("/"))
		}
	}
}
',
		'mem-loop-invariant-alloc', [16])
}

fn test_mem_loop_invariant_alloc_does_not_assume_formal_parameters_are_disjoint() {
	assert_scoped_findings('module demo
fn two_args(entries []string, view []string, mut xs []string) {
	stable := []string{len: 1, init: "stable/path"}
	for e in entries {
		xs[0] = e
		for f in view {
			use(f.split("/"))
		}
		for f in stable {
			use(f.split("/"))
		}
	}
}
fn work(entries []string) {
	mut xs := ["initial/path"]
	two_args(entries, xs, mut xs)
}
',
		'mem-loop-invariant-alloc', [10])
}

fn test_mem_loop_invariant_alloc_detects_shared_string_storage_written_through_a_field() {
	assert_scoped_findings('module demo
struct Holder {
mut:
	paths []string
}
fn indirect(entries []string, view []string, src []string) {
	mut box := Holder{paths: src}
	view_alias := view
	stable := []string{len: 1, init: "stable/path"}
	for e in entries {
		box.paths[0] = e
		for f in view {
			use(f.split("/"))
		}
		for f in view_alias {
			use(f.split("/"))
		}
		for f in stable {
			use(f.split("/"))
		}
	}
}
fn work(entries []string, xs []string) {
	indirect(entries, xs, xs)
}
',
		'mem-loop-invariant-alloc', [19])
}

fn test_mem_loop_invariant_alloc_detects_shared_string_storage_written_through_a_method() {
	assert_scoped_findings('module demo
struct Holder {
mut:
	paths []string
}
fn (mut h Holder) change(s string) {
	h.paths[0] = s
}
fn indirect(entries []string, view []string, src []string) {
	mut box := Holder{paths: src}
	stable := []string{len: 1, init: "stable/path"}
	for e in entries {
		box.change(e)
		for f in view {
			use(f.split("/"))
		}
		for f in stable {
			use(f.split("/"))
		}
	}
}
fn work(entries []string, xs []string) {
	indirect(entries, xs, xs)
}
',
		'mem-loop-invariant-alloc', [18])
}

fn test_mem_loop_invariant_alloc_detects_shared_string_storage_written_through_a_mutable_argument() {
	assert_scoped_findings('module demo
struct Holder {
mut:
	paths []string
}
fn change(mut h Holder, s string) {
	h.paths[0] = s
}
fn indirect(entries []string, view []string, src []string) {
	mut box := Holder{paths: src}
	stable := []string{len: 1, init: "stable/path"}
	for e in entries {
		change(mut box, e)
		for f in view {
			use(f.split("/"))
		}
		for f in stable {
			use(f.split("/"))
		}
	}
}
fn work(entries []string, xs []string) {
	indirect(entries, xs, xs)
}
',
		'mem-loop-invariant-alloc', [18])
}

fn test_mem_loop_invariant_alloc_detects_shared_string_storage_written_through_a_value_argument() {
	assert_scoped_findings('module demo
struct Holder {
mut:
	paths []string
}
fn change(h Holder, s string) {
	mut tmp := Holder{paths: h.paths}
	tmp.paths[0] = s
}
fn indirect(entries []string, view []string, src []string) {
	box := Holder{paths: src}
	stable := []string{len: 1, init: "stable/path"}
	for e in entries {
		change(box, e)
		for f in view {
			use(f.split("/"))
		}
		for f in stable {
			use(f.split("/"))
		}
	}
}
fn work(entries []string, xs []string) {
	indirect(entries, xs, xs)
}
',
		'mem-loop-invariant-alloc', [19])
}

fn test_mem_loop_invariant_alloc_does_not_assume_unresolved_method_writes_are_disjoint() {
	assert_scoped_findings('module demo
fn work(entries []string, view []string) {
	mut box := unresolved()
	for e in entries {
		box.change(e)
		for f in view {
			use(f.split("/"))
		}
	}
}
',
		'mem-loop-invariant-alloc', [])
}

fn test_mem_loop_invariant_alloc_keeps_hoists_after_writes_to_a_fresh_local_array() {
	assert_scoped_findings('module demo
fn work(entries []string, view []string) {
	for e in entries {
		scratch := ["scratch"]
		_ = scratch[0] == e
		for f in view {
			use(f.split("/"))
		}
	}
	for e in entries {
		mut scratch := ["scratch"]
		scratch[0] = e
		for f in view {
			use(f.split("/"))
		}
	}
}
',
		'mem-loop-invariant-alloc', [7, 14])
}

fn test_mem_loop_invariant_alloc_keeps_hoists_after_writes_to_a_reused_fresh_array() {
	assert_scoped_findings('module demo
fn work(entries []string, view []string) {
	mut scratch := ["scratch"]
	for e in entries {
		scratch[0] = e
		for f in view {
			use(f.split("/"))
		}
	}
}
',
		'mem-loop-invariant-alloc', [7])
}

fn test_mem_loop_invariant_alloc_keeps_rebound_array_writes_in_the_alias_check() {
	assert_scoped_findings('module demo
fn work(entries []string, view []string, src []string) {
	for e in entries {
		mut scratch := ["scratch"]
		scratch = unsafe { src[0..src.len] }
		scratch[0] = e
		for f in view {
			use(f.split("/"))
		}
	}
}
',
		'mem-loop-invariant-alloc', [])
}

fn test_mem_loop_invariant_alloc_keeps_string_hoists_for_disjoint_integer_writes() {
	assert_scoped_findings('module demo
fn work(entries []string, view []string, mut totals []int) {
	for e in entries {
		_ = totals[0] + e.len
		for f in view {
			use(f.split("/"))
		}
	}
	for e in entries {
		totals[0] += e.len
		for f in view {
			use(f.split("/"))
		}
	}
}
',
		'mem-loop-invariant-alloc', [6, 12])
}

fn test_mem_loop_invariant_alloc_does_not_assume_unresolved_projected_writes_are_disjoint() {
	assert_scoped_findings('module demo
fn work(entries []string, view []string) {
	mut box := unresolved()
	stable := []string{len: 1, init: "stable/path"}
	for e in entries {
		box.paths[0] = e
		for f in view {
			use(f.split("/"))
		}
		for f in stable {
			use(f.split("/"))
		}
	}
}
',
		'mem-loop-invariant-alloc', [11])
}

fn test_mem_loop_invariant_alloc_does_not_treat_a_later_escape_as_a_write_to_this_loop() {
	assert_scoped_findings('module demo
fn work(entries []string, paths []string) {
	for _ in entries {
		for f in paths {
			use(f.split("/"))
		}
	}
	retain(paths)
}
',
		'mem-loop-invariant-alloc', [5])
}

fn test_mem_loop_invariant_alloc_recognizes_canonical_indexed_and_literal_string_loops() {
	assert_scoped_findings('module demo
fn work(roots []string, entries []int) {
	paths := ["a/b", "c/d"]
	for e in entries {
		for f in roots {
			use(f.split("/"))
		}
		for i := 0; i < roots.len; i++ {
			use(roots[i].split("/"))
		}
		for f in ["a/b", "c/d"] {
			use(f.split("/"))
		}
		for i := 0; i < paths.len; i++ {
			use(paths[i].split("/"))
		}
		for i := 0; i < e; i++ {
			use(roots[i].split("/"))
		}
		for i := 0; i < roots.len; i++ {
			use(roots[i].split("/"))
			i++
		}
		for i := 0; i < roots.len; i += 2 {
			use(roots[i].split("/"))
		}
	}
	for _ in entries {
		for f in [unresolved()] {
			use(f.split("/"))
		}
	}
}
',
		'mem-loop-invariant-alloc', [6, 9, 12, 15])
}

fn test_mem_sort_join_alloc_recognizes_untyped_string_array_literals_but_not_unknown_or_mixed() {
	assert_scoped_findings('module demo
fn work(mut xs []int, prefix string) {
	xs.sort_with_compare(fn [prefix] (a &int, b &int) int {
		keys := [prefix, "b"]
		use(keys.join(","))
		ints := [1, 2]
		use(ints.join(","))
		mixed := ["a", 2]
		use(mixed.join(","))
		unresolved_keys := ["a", unresolved()]
		use(unresolved_keys.join(","))
		return *a - *b
	})
}
',
		'mem-sort-join-alloc', [5])
}

fn test_mem_sort_join_alloc_flags_only_string_joins_inside_inline_comparators() {
	assert_scoped_findings('module demo
struct Candidate {
	labels []string
}
fn work(mut xs []Candidate) {
	xs.sort_with_compare(fn (a &Candidate, b &Candidate) int {
		labels := a.labels
		ak := labels.join(",")
		bk := b.labels.join(",")
		return compare(ak, bk)
	})
}
',
		'mem-sort-join-alloc', [8, 9])
}

fn test_mem_sort_join_alloc_ignores_named_callbacks_non_string_receivers_and_nested_functions() {
	assert_scoped_findings('module demo
struct Candidate {
	labels []string
	other []int
}
fn named(a &Candidate, b &Candidate) int {
	use(a.labels.join(","))
	return 0
}
fn work(mut xs []Candidate, labels []string) {
	use(labels.join(","))
	xs.sort_with_compare(named)
	xs.other_sort(fn (a &Candidate, b &Candidate) int {
		use(a.labels.join(","))
		return 0
	})
	xs.sort_with_compare(fn (a &Candidate, b &Candidate) int {
		use(a.other.join(","))
		use(unknown.join(","))
		use(fn [a] () string { return a.labels.join(",") })
		return 0
	})
}
',
		'mem-sort-join-alloc', [])
}

fn parse_alloc_fixture(path string, src string) &flat.FlatAst {
	mut p := parser.Parser.new(&pref.Preferences{
		is_fmt:                         true
		preserve_comptime_conditionals: true
	})
	return p.parse_text(path, src)
}

fn alloc_policy(gc_none bool) config.Policy {
	return config.Policy{
		version:                 2
		gc_none:                 gc_none
		non_owning_string_sinks: ['write_area_cache_atomic']
		include:                 ['**/*.v']
		rules:                   {
			'mem-loop-alloc':            config.Severity.error
			'mem-append-uncapped-alloc': config.Severity.error
			'mem-or-err-leak':           config.Severity.error
			'ffi-float-cast-unchecked':  config.Severity.error
			'mem-bytestr-buf-leak':      config.Severity.error
			'mem-map-keys-alloc':        config.Severity.error
			'mem-linear-slice-perf':     config.Severity.warn
			'mem-typed-array-uaf':       config.Severity.error
			'mem-builder-buf-leak':      config.Severity.error
			'mem-loop-concat-alloc':     config.Severity.warn
			'mem-map-values-alloc':      config.Severity.warn
			'mem-loop-defer-hazard':     config.Severity.error
			'mem-chained-array-alloc':   config.Severity.warn
			'mem-loop-case-alloc':       config.Severity.warn
			'mem-for-sorted-alloc':      config.Severity.warn
			'mem-builder-str-leak':      config.Severity.warn
			'mem-string-bytes-alloc':    config.Severity.warn
			'mem-split-index-alloc':     config.Severity.warn
		}
	}
}

fn has_rule(findings []config.Finding, rule_id string) bool {
	for f in findings {
		if f.rule_id == rule_id {
			return true
		}
	}
	return false
}

fn test_arena_leak_exemptions_follow_the_allocation_scope() {
	src := 'module demo
import arena
import strings
fn work(mut a arena.Arena, use_arena bool) {
	a.push()
	mut scoped := strings.new_builder(10)
	scoped.write_string("one")
	scoped_buf := []u8{len: 1}
	a.pop()
	println(scoped.str())
	println(scoped_buf.bytestr())
	mut plain := strings.new_builder(10)
	plain.write_string("two")
	println(plain.str())
	if use_arena { a.push() }
	maybe := []u8{len: 1}
	println(maybe.bytestr())
	if use_arena { a.pop() }
}
'
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	payload := flat.begin_payload_scope()
	defer { flat.end_payload_scope(payload) }
	policy := config.Policy{
		...alloc_policy(true)
		v_range: config.parse_v_version_range('0.5.3') or { panic(err) }
	}
	file := parse_alloc_fixture('scoped_leaks.v', src)
	findings := check_alloc_rules('scoped_leaks.v', src, file, policy)
	assert findings.map(it.rule_id).sorted() == ['mem-builder-buf-leak', 'mem-builder-str-leak',
		'mem-builder-str-leak', 'mem-bytestr-buf-leak']
	assert findings.filter(it.rule_id == 'mem-builder-str-leak').map(it.line).sorted() == [
		10,
		14,
	]
}

fn test_mem_bytestr_buf_leak_flags_unfreed_bytestr_buffer() {
	src := 'module demo\nfn build(n int) string {\n\tmut out := []u8{cap: n}\n\tout << `a`\n\treturn out.bytestr()\n}\n'
	f := parse_alloc_fixture('t.v', src)
	findings := check_alloc_rules('t.v', src, f, alloc_policy(true))
	assert findings.len == 1
	assert has_rule(findings, 'mem-bytestr-buf-leak')
}

fn test_mem_bytestr_buf_leak_allows_freed_or_deferred_bytestr_buffer() {
	src_free := 'module demo\nfn build(n int) string {\n\tmut out := []u8{cap: n}\n\tout << `a`\n\tres := out.bytestr()\n\tunsafe { out.free() }\n\treturn res\n}\n'
	f1 := parse_alloc_fixture('t1.v', src_free)
	assert check_alloc_rules('t1.v', src_free, f1, alloc_policy(true)).len == 0

	src_defer := 'module demo\nfn build(n int) string {\n\tmut out := []u8{len: n}\n\tdefer { unsafe { out.free() } }\n\treturn out.bytestr()\n}\n'
	f2 := parse_alloc_fixture('t2.v', src_defer)
	assert check_alloc_rules('t2.v', src_defer, f2, alloc_policy(true)).len == 0
}

fn test_mem_bytestr_buf_leak_allows_escaping_or_gc_false_or_different_depth() {
	src_escape := 'module demo\nfn sink(b []u8) {}\nfn build(n int) string {\n\tmut out := []u8{cap: n}\n\tsink(out)\n\treturn out.bytestr()\n}\n'
	f1 := parse_alloc_fixture('e1.v', src_escape)
	assert check_alloc_rules('e1.v', src_escape, f1, alloc_policy(true)).len == 0

	src_gc_false := 'module demo\nfn build(n int) string {\n\tmut out := []u8{cap: n}\n\treturn out.bytestr()\n}\n'
	f2 := parse_alloc_fixture('e2.v', src_gc_false)
	assert check_alloc_rules('e2.v', src_gc_false, f2, alloc_policy(false)).len == 0

	src_loop := 'module demo\nfn build(xs []int) string {\n\tmut out := []u8{cap: 16}\n\tmut last := ""\n\tfor _ in xs {\n\t\tlast = out.bytestr()\n\t}\n\treturn last\n}\n'
	f3 := parse_alloc_fixture('e3.v', src_loop)
	assert check_alloc_rules('e3.v', src_loop, f3, alloc_policy(true)).len == 0

	src_fixed := 'module demo\nfn build() string {\n\tmut out := [4]u8{}\n\treturn out.bytestr()\n}\n'
	f4 := parse_alloc_fixture('e4.v', src_fixed)
	assert check_alloc_rules('e4.v', src_fixed, f4, alloc_policy(true)).len == 0
}

fn test_mem_map_keys_alloc_flags_readonly_map_keys_for_in() {
	src := 'module demo\nfn count_vals(m map[string]int) int {\n\tmut total := 0\n\tfor k in m.keys() {\n\t\ttotal += m[k]\n\t}\n\treturn total\n}\n'
	f := parse_alloc_fixture('m1.v', src)
	findings := check_alloc_rules('m1.v', src, f, alloc_policy(true))
	assert findings.len == 1
	assert has_rule(findings, 'mem-map-keys-alloc')
	advice := 'without GC release each string key with `unsafe { k.free() }` unless an arena owns it'
	assert findings.filter(it.rule_id == 'mem-map-keys-alloc').map(it.message) == [
		'for-in iterates over map.keys() allocating a temporary slice; iterate map directly, and ${advice}',
	]
	meta := config.rule_meta('mem-map-keys-alloc') or { panic(err) }
	assert meta.fix_hint == 'Iterate over the map directly. Without GC, release each string key with `unsafe { k.free() }` unless an arena owns it.'
}

fn test_mem_map_keys_alloc_allows_mutated_indexed_passed_or_anonfn_loops() {
	src_mut := 'module demo\nfn prune(mut m map[string]int) {\n\tfor k in m.keys() {\n\t\tm.delete(k)\n\t}\n}\n'
	f1 := parse_alloc_fixture('m2.v', src_mut)
	assert check_alloc_rules('m2.v', src_mut, f1, alloc_policy(true)).len == 0

	src_assign := 'module demo\nfn bump(mut m map[string]int) {\n\tfor k in m.keys() {\n\t\tm[k] = m[k] + 1\n\t}\n}\n'
	f2 := parse_alloc_fixture('m3.v', src_assign)
	assert check_alloc_rules('m3.v', src_assign, f2, alloc_policy(true)).len == 0

	src_idx := 'module demo\nfn with_idx(m map[string]int) int {\n\tmut s := 0\n\tfor i, k in m.keys() {\n\t\ts += i + m[k]\n\t}\n\treturn s\n}\n'
	f3 := parse_alloc_fixture('m4.v', src_idx)
	assert check_alloc_rules('m4.v', src_idx, f3, alloc_policy(true)).len == 0

	src_pass := 'module demo\nfn touch(m map[string]int) {}\nfn run(m map[string]int) {\n\tfor _ in m.keys() {\n\t\ttouch(m)\n\t}\n}\n'
	f4 := parse_alloc_fixture('m5.v', src_pass)
	assert check_alloc_rules('m5.v', src_pass, f4, alloc_policy(true)).len == 0

	src_anon := 'module demo\nfn run(m map[string]int) {\n\tfor k in m.keys() {\n\t\t_ := fn [k] () int { return k.len }\n\t}\n}\n'
	f5 := parse_alloc_fixture('m6.v', src_anon)
	assert check_alloc_rules('m6.v', src_anon, f5, alloc_policy(true)).len == 0
}

fn test_mem_linear_slice_perf_flags_linear_in_growing_slice() {
	src := 'module demo\nfn dedup(items []string) []string {\n\tmut seen := []string{cap: items.len}\n\tfor item in items {\n\t\tif item !in seen {\n\t\t\tseen << item\n\t\t}\n\t}\n\treturn seen\n}\n'
	f := parse_alloc_fixture('s1.v', src)
	findings := check_alloc_rules('s1.v', src, f, alloc_policy(true))
	assert findings.len == 1
	assert has_rule(findings, 'mem-linear-slice-perf')
}

fn test_mem_linear_slice_perf_allows_small_fixed_cap_or_non_growing_slice() {
	src_small := 'module demo\nfn small(items []string) []string {\n\tmut seen := []string{cap: 8}\n\tfor item in items {\n\t\tif item !in seen {\n\t\t\tseen << item\n\t\t}\n\t}\n\treturn seen\n}\n'
	f1 := parse_alloc_fixture('s2.v', src_small)
	assert check_alloc_rules('s2.v', src_small, f1, alloc_policy(true)).len == 0

	src_nogrow := 'module demo\nfn check(items []string) int {\n\tmut ref_list := []string{}\n\tmut n := 0\n\tfor item in items {\n\t\tif item in ref_list {\n\t\t\tn++\n\t\t}\n\t}\n\treturn n\n}\n'
	f2 := parse_alloc_fixture('s3.v', src_nogrow)
	assert check_alloc_rules('s3.v', src_nogrow, f2, alloc_policy(true)).len == 0
}

fn test_mem_linear_slice_perf_does_not_treat_overflowing_int_capacity_as_small() {
	src := 'module demo
fn collect(items []string) []string {
	mut seen := []string{cap: 0x100000000}
	for item in items {
		if item !in seen { seen << item }
	}
	return seen
}
'
	file := parse_alloc_fixture('large_cap.v', src)
	assert has_rule(check_alloc_rules('large_cap.v', src, file, alloc_policy(true)), 'mem-linear-slice-perf')
}

fn test_ffi_float_cast_unchecked_cross_file_helper_and_per_var_tracking() {
	helper_src := 'module demo\nfn f64_in_safe_int(v f64) bool {\n\treturn v >= -9007199254740991.0 && v <= 9007199254740991.0\n}\n'
	caller_good := 'module demo\nfn round_ok(v f64) i64 {\n\tif !f64_in_safe_int(v) { return 0 }\n\treturn i64(v)\n}\n'
	caller_bad_other := 'module demo\nfn round_bad(x f64, y f64) i64 {\n\tif !f64_in_safe_int(x) { return 0 }\n\treturn i64(y)\n}\n'
	caller_bad_reassign := 'module demo\nfn round_reassign(x f64, y f64) i64 {\n\tmut v := x\n\tif !f64_in_safe_int(v) { return 0 }\n\tv = y\n\treturn i64(v)\n}\n'
	units := [
		ParsedUnit{
			path: 'helper.v'
			src:  helper_src
			ast:  parse_alloc_fixture('helper.v', helper_src)
		},
		ParsedUnit{
			path: 'caller_good.v'
			src:  caller_good
			ast:  parse_alloc_fixture('caller_good.v', caller_good)
		},
		ParsedUnit{
			path: 'caller_bad_other.v'
			src:  caller_bad_other
			ast:  parse_alloc_fixture('caller_bad_other.v', caller_bad_other)
		},
		ParsedUnit{
			path: 'caller_bad_reassign.v'
			src:  caller_bad_reassign
			ast:  parse_alloc_fixture('caller_bad_reassign.v', caller_bad_reassign)
		},
	]
	guards := collect_float_guard_helpers(units)
	assert 'demo.f64_in_safe_int' in guards
	pol := alloc_policy(true)
	assert check_ffi_rules_with_guards('caller_good.v', caller_good, units[1].ast, pol, guards).len == 0
	f_other := check_ffi_rules_with_guards('caller_bad_other.v', caller_bad_other,
		units[2].ast, pol, guards)
	assert f_other.len == 1 && has_rule(f_other, 'ffi-float-cast-unchecked')
	f_re := check_ffi_rules_with_guards('caller_bad_reassign.v', caller_bad_reassign,
		units[3].ast, pol, guards)
	assert f_re.len == 1 && has_rule(f_re, 'ffi-float-cast-unchecked')
}

fn test_mem_or_err_leak_tight_return_propagation_and_exit_sink() {
	src_leak_err := 'module demo\nfn f() !int { return error("x") }\nfn run() !int {\n\tv := f() or { return error("wrap: \${err.msg()}") }\n\treturn v\n}\n'
	f1 := parse_alloc_fixture('v6_1.v', src_leak_err)
	r1 := check_memory_rules('v6_1.v', src_leak_err, f1, alloc_policy(true))
	assert r1.len == 1 && has_rule(r1, 'mem-or-err-leak')

	src_leak_fail := 'module demo\nfn f() !int { return error("x") }\nfn fail(s string) int { return s.len }\nfn run() int {\n\tv := f() or { return fail(err.msg()) }\n\treturn v\n}\n'
	f2 := parse_alloc_fixture('v6_2.v', src_leak_fail)
	r2 := check_memory_rules('v6_2.v', src_leak_fail, f2, alloc_policy(true))
	assert r2.len == 1 && has_rule(r2, 'mem-or-err-leak')

	src_propagate := 'module demo\nfn f() !int { return error("x") }\nfn run() !int {\n\tv := f() or { return err }\n\treturn v\n}\n'
	f3 := parse_alloc_fixture('v6_3.v', src_propagate)
	assert check_memory_rules('v6_3.v', src_propagate, f3, alloc_policy(true)).len == 0

	src_exit := 'module demo\nfn f() !int { return error("x") }\nfn run() int {\n\tv := f() or { exit(1 + err.msg().len) }\n\treturn v\n}\n'
	f4 := parse_alloc_fixture('v6_4.v', src_exit)
	assert check_memory_rules('v6_4.v', src_exit, f4, alloc_policy(true)).len == 0

	src_method_exit := 'module demo\nstruct App {}\nfn (a App) exit(code int) {}\nfn f() !int { return error("x") }\nfn run(a App) int {\n\tv := f() or { a.exit(err.msg().len); return 1 }\n\treturn v\n}\n'
	f5 := parse_alloc_fixture('v6_5.v', src_method_exit)
	r5 := check_memory_rules('v6_5.v', src_method_exit, f5, alloc_policy(true))
	assert r5.len == 1 && has_rule(r5, 'mem-or-err-leak')

	src_panic := 'module demo\nfn f() !int { return error("x") }\nfn run() int {\n\tv := f() or { panic(err) }\n\treturn v\n}\n'
	f6 := parse_alloc_fixture('v6_6.v', src_panic)
	assert check_memory_rules('v6_6.v', src_panic, f6, alloc_policy(true)).len == 0

	src_method_panic := 'module demo\nstruct App {}\nfn (a App) panic(e IError) {}\nfn f() !int { return error("x") }\nfn run(a App) int {\n\tv := f() or { a.panic(err); return 1 }\n\treturn v\n}\n'
	f7 := parse_alloc_fixture('v6_7.v', src_method_panic)
	r7 := check_memory_rules('v6_7.v', src_method_panic, f7, alloc_policy(true))
	assert r7.len == 1 && has_rule(r7, 'mem-or-err-leak')

	// Direct transfer to an outer variable (e.g. failure = err) transfers ownership.
	src_outer_assign := 'module demo\nfn f() !int { return error("x") }\nfn run() int {\n\tmut failure := IError(none)\n\tv := f() or {\n\t\tfailure = err\n\t\t0\n\t}\n\t_ = failure\n\treturn v\n}\n'
	f8 := parse_alloc_fixture('v6_8.v', src_outer_assign)
	assert check_memory_rules('v6_8.v', src_outer_assign, f8, alloc_policy(true)).len == 0

	// Direct transfer to an outer struct field transfers ownership.
	src_field_assign := 'module demo\nstruct State { mut: last IError = none }\nfn f() !int { return error("x") }\nfn run(mut s State) int {\n\tv := f() or {\n\t\ts.last = err\n\t\treturn 0\n\t}\n\treturn v\n}\n'
	f9 := parse_alloc_fixture('v6_9.v', src_field_assign)
	assert check_memory_rules('v6_9.v', src_field_assign, f9, alloc_policy(true)).len == 0

	// Blank discard, local-variable assignment, and err.msg() assignment still flag leaks.
	src_blank_assign := 'module demo\nfn f() !int { return error("x") }\nfn run() int {\n\tv := f() or { _ = err; return 0 }\n\treturn v\n}\n'
	f10 := parse_alloc_fixture('v6_10.v', src_blank_assign)
	r10 := check_memory_rules('v6_10.v', src_blank_assign, f10, alloc_policy(true))
	assert r10.len == 1 && has_rule(r10, 'mem-or-err-leak')

	src_local_assign := 'module demo\nfn f() !int { return error("x") }\nfn run() int {\n\tv := f() or {\n\t\tmut local := IError(none)\n\t\tlocal = err\n\t\t_ = local\n\t\treturn 0\n\t}\n\treturn v\n}\n'
	f11 := parse_alloc_fixture('v6_11.v', src_local_assign)
	r11 := check_memory_rules('v6_11.v', src_local_assign, f11, alloc_policy(true))
	assert r11.len == 1 && has_rule(r11, 'mem-or-err-leak')

	src_msg_assign := 'module demo\nfn f() !int { return error("x") }\nfn run() int {\n\tmut msg := ""\n\tv := f() or {\n\t\tmsg = err.msg()\n\t\treturn msg.len\n\t}\n\treturn v\n}\n'
	f12 := parse_alloc_fixture('v6_12.v', src_msg_assign)
	r12 := check_memory_rules('v6_12.v', src_msg_assign, f12, alloc_policy(true))
	assert r12.len == 1 && has_rule(r12, 'mem-or-err-leak')
}

fn test_mem_loop_alloc_cold_exit_suppression_at_depth_one_only() {
	src_cold_ret := 'module demo\nfn check(xs []string) ! {\n\tfor x in xs {\n\t\tif x == "" {\n\t\t\treturn error("bad \${x}")\n\t\t}\n\t}\n}\n'
	f1 := parse_alloc_fixture('v2_1.v', src_cold_ret)
	assert check_memory_rules('v2_1.v', src_cold_ret, f1, alloc_policy(true)).len == 0

	src_cold_break := 'module demo\nfn check(xs []string) string {\n\tmut out := ""\n\tfor x in xs {\n\t\tif x.len > 0 {\n\t\t\tout = "hit:\${x}"\n\t\t\tbreak\n\t\t}\n\t}\n\treturn out\n}\n'
	f2 := parse_alloc_fixture('v2_2.v', src_cold_break)
	assert check_memory_rules('v2_2.v', src_cold_break, f2, alloc_policy(true)).len == 0

	src_continue := 'module demo\nfn check(xs []string) int {\n\tmut n := 0\n\tfor x in xs {\n\t\tif x.len > 0 {\n\t\t\tn += "hit:\${x}".len\n\t\t\tcontinue\n\t\t}\n\t}\n\treturn n\n}\n'
	f3 := parse_alloc_fixture('v2_3.v', src_continue)
	r3 := check_memory_rules('v2_3.v', src_continue, f3, alloc_policy(true))
	assert r3.len == 1 && has_rule(r3, 'mem-loop-alloc')

	src_nested := 'module demo\nfn check(xs []string, ys []string) ! {\n\tfor _ in xs {\n\t\tfor y in ys {\n\t\t\tif y == "" {\n\t\t\t\treturn error("bad \${y}")\n\t\t\t}\n\t\t}\n\t}\n}\n'
	f4 := parse_alloc_fixture('v2_4.v', src_nested)
	r4 := check_memory_rules('v2_4.v', src_nested, f4, alloc_policy(true))
	assert r4.len == 1 && has_rule(r4, 'mem-loop-alloc')
}

fn test_mem_typed_array_uaf_flags_free_and_double_free() {
	src_moved := 'module demo\nstruct Row { sym string }\nfn run(m map[string]int) []Row {\n\tmut out := []Row{cap: m.len}\n\tmut keys := m.keys()\n\tfor k in keys {\n\t\tout << Row{sym: k}\n\t}\n\tunsafe { keys.free() }\n\treturn out\n}\n'
	f1 := parse_alloc_fixture('v16_1.v', src_moved)
	r1 := check_alloc_rules('v16_1.v', src_moved, f1, alloc_policy(true))
	assert r1.len == 1 && has_rule(r1, 'mem-typed-array-uaf')

	src_double := 'module demo\nfn run(s string) {\n\tparts := s.split(",")\n\tfor p in parts {\n\t\tunsafe { p.free() }\n\t}\n\tunsafe { parts.free() }\n}\n'
	f2 := parse_alloc_fixture('v16_2.v', src_double)
	r2 := check_alloc_rules('v16_2.v', src_double, f2, alloc_policy(true))
	assert r2.len == 1 && has_rule(r2, 'mem-typed-array-uaf')

	src_branch_clear := 'module demo\nstruct Row { sym string }\nfn run(m map[string]int, flag bool) []Row {\n\tmut out := []Row{cap: m.len}\n\tmut keys := m.keys()\n\tfor k in keys {\n\t\tout << Row{sym: k}\n\t}\n\tif flag { keys.clear() }\n\tunsafe { keys.free() }\n\treturn out\n}\n'
	f3 := parse_alloc_fixture('v16_3.v', src_branch_clear)
	r3 := check_alloc_rules('v16_3.v', src_branch_clear, f3, alloc_policy(true))
	assert r3.len == 1 && has_rule(r3, 'mem-typed-array-uaf')

	src_call_arg := 'module demo\nfn consume(s string) {}\nfn run(m map[string]int) {\n\tmut keys := m.keys()\n\tfor k in keys {\n\t\tconsume(k)\n\t}\n\tunsafe { keys.free() }\n}\n'
	f5 := parse_alloc_fixture('v16_5.v', src_call_arg)
	r5 := check_alloc_rules('v16_5.v', src_call_arg, f5, alloc_policy(true))
	assert r5.len == 1 && has_rule(r5, 'mem-typed-array-uaf')

	src_alias_in := 'module demo\nfn run(src []string) {\n\tmut tmp := []string{cap: src.len}\n\tfor i in 0 .. src.len {\n\t\ttmp << src[i]\n\t}\n\tunsafe { tmp.free() }\n}\n'
	f4 := parse_alloc_fixture('v16_4.v', src_alias_in)
	r4 := check_alloc_rules('v16_4.v', src_alias_in, f4, alloc_policy(true))
	assert r4.len == 1 && has_rule(r4, 'mem-typed-array-uaf')
}

fn test_mem_typed_array_uaf_allows_same_block_clear_int_arrays_and_non_string_map_keys() {
	src_clear := 'module demo\nfn run(m map[string]int) []string {\n\tmut out := []string{cap: m.len}\n\tmut keys := m.keys()\n\tfor k in keys {\n\t\tout << k\n\t}\n\tkeys.clear()\n\tunsafe { keys.free() }\n\treturn out\n}\n'
	f1 := parse_alloc_fixture('v16_ok1.v', src_clear)
	assert check_alloc_rules('v16_ok1.v', src_clear, f1, alloc_policy(true)).len == 0

	src_ints := 'module demo\nfn run() []int {\n\tmut out := []int{cap: 4}\n\tmut xs := []int{cap: 4}\n\txs << 1\n\tfor x in xs {\n\t\tout << x\n\t}\n\tunsafe { xs.free() }\n\treturn out\n}\n'
	f2 := parse_alloc_fixture('v16_ok2.v', src_ints)
	assert check_alloc_rules('v16_ok2.v', src_ints, f2, alloc_policy(true)).len == 0

	src_int_map := 'module demo\nfn run(m map[int]string) []int {\n\tmut out := []int{cap: m.len}\n\tmut ks := m.keys()\n\tfor k in ks {\n\t\tout << k\n\t}\n\tunsafe { ks.free() }\n\treturn out\n}\n'
	f3 := parse_alloc_fixture('v16_ok3.v', src_int_map)
	assert check_alloc_rules('v16_ok3.v', src_int_map, f3, alloc_policy(true)).len == 0

	src_cloned := 'module demo\nfn run(m map[string]int) []string {\n\tmut out := []string{cap: m.len}\n\tmut keys := m.keys()\n\tfor k in keys {\n\t\tout << k.clone()\n\t}\n\tunsafe { keys.free() }\n\treturn out\n}\n'
	f4 := parse_alloc_fixture('v16_ok4.v', src_cloned)
	assert check_alloc_rules('v16_ok4.v', src_cloned, f4, alloc_policy(true)).len == 0

	src_temp_borrow := 'module demo\nfn run(text string) int {\n\tmut lines := text.split_into_lines()\n\tmut scratch := []string{cap: 4}\n\tfor i in 0 .. lines.len {\n\t\tscratch << lines[i]\n\t}\n\tn := scratch.len\n\tscratch.clear()\n\tunsafe {\n\t\tscratch.free()\n\t\tlines.free()\n\t}\n\treturn n\n}\n'
	f5 := parse_alloc_fixture('v16_ok5.v', src_temp_borrow)
	assert check_alloc_rules('v16_ok5.v', src_temp_borrow, f5, alloc_policy(true)).len == 0
}

fn test_mem_builder_buf_leak_flags_unfreed_builder_and_allows_freed_deferred_or_escaped() {
	src_leak := 'module demo\nimport strings\nfn render(xs []string) string {\n\tmut sb := strings.new_builder(64)\n\tfor x in xs {\n\t\tsb.write_string(x)\n\t}\n\treturn sb.str()\n}\n'
	f1 := parse_alloc_fixture('v17_1.v', src_leak)
	r1 := check_alloc_rules('v17_1.v', src_leak, f1, alloc_policy(true))
	assert r1.len == 1 && has_rule(r1, 'mem-builder-buf-leak')

	src_mut_helper := 'module demo\nimport strings\nfn append_all(mut sb strings.Builder, xs []string) {}\nfn render(xs []string) string {\n\tmut sb := strings.new_builder(64)\n\tappend_all(mut sb, xs)\n\treturn sb.str()\n}\n'
	f2 := parse_alloc_fixture('v17_2.v', src_mut_helper)
	r2 := check_alloc_rules('v17_2.v', src_mut_helper, f2, alloc_policy(true))
	assert r2.len == 1 && has_rule(r2, 'mem-builder-buf-leak')

	src_defer_before_loop := 'module demo\nimport strings\nfn render(xs []string) string {\n\tmut sb := strings.new_builder(64)\n\tdefer { unsafe { sb.free() } }\n\tfor x in xs {\n\t\tsb.write_string(x)\n\t}\n\treturn sb.str()\n}\n'
	f3 := parse_alloc_fixture('v17_3.v', src_defer_before_loop)
	assert check_alloc_rules('v17_3.v', src_defer_before_loop, f3, alloc_policy(true)).len == 0

	src_return_builder := 'module demo\nimport strings\nfn make() strings.Builder {\n\tmut sb := strings.new_builder(64)\n\treturn sb\n}\n'
	f4 := parse_alloc_fixture('v17_4.v', src_return_builder)
	assert check_alloc_rules('v17_4.v', src_return_builder, f4, alloc_policy(true)).len == 0
}

fn test_mem_loop_concat_alloc_flags_string_plus_assign_in_loop_and_rejects_fable_negatives() {
	src_bad := 'module demo\nfn join_all(xs []string) string {\n\tmut acc := ""\n\tfor x in xs {\n\t\tacc += x\n\t}\n\treturn acc\n}\n'
	f1 := parse_alloc_fixture('v18_1.v', src_bad)
	r1 := check_alloc_rules('v18_1.v', src_bad, f1, alloc_policy(true))
	assert r1.len == 1 && has_rule(r1, 'mem-loop-concat-alloc')

	src_nums := 'module demo\nfn sum(xs []int, ys []f64) f64 {\n\tmut i := 0\n\tmut f := 0.0\n\tfor x in xs {\n\t\ti += 1\n\t\ti += x\n\t}\n\tfor y in ys {\n\t\tf += 0.5\n\t\tf += y\n\t}\n\treturn f + f64(i)\n}\n'
	f2 := parse_alloc_fixture('v18_2.v', src_nums)
	assert check_alloc_rules('v18_2.v', src_nums, f2, alloc_policy(true)).len == 0

	src_or_err := 'module demo\nfn g(x int) !int { return x }\nfn sum_or(xs []int) !int {\n\tmut total := 0\n\tfor x in xs {\n\t\ttotal += g(x) or { return error("fail \${x}") }\n\t}\n\treturn total\n}\n'
	f3 := parse_alloc_fixture('v18_3.v', src_or_err)
	assert check_alloc_rules('v18_3.v', src_or_err, f3, alloc_policy(true)).len == 0

	src_sibling := 'module demo\nfn reuse(flag bool, xs []int) int {\n\tif flag {\n\t\tmut v := "hello"\n\t\t_ = v\n\t}\n\tmut v := 0\n\tfor x in xs {\n\t\tv += x\n\t}\n\treturn v\n}\n'
	f4 := parse_alloc_fixture('v18_4.v', src_sibling)
	assert check_alloc_rules('v18_4.v', src_sibling, f4, alloc_policy(true)).len == 0

	src_reset := 'module demo\nfn reset_each(xs []string) string {\n\tmut cur := ""\n\tfor x in xs {\n\t\tcur = ""\n\t\tcur += x\n\t}\n\treturn cur\n}\n'
	f5 := parse_alloc_fixture('v18_5.v', src_reset)
	assert check_alloc_rules('v18_5.v', src_reset, f5, alloc_policy(true)).len == 0
}

fn test_mem_map_values_alloc_flags_values_pred_and_for_in_and_allows_assigned_or_indexed() {
	src_any := 'module demo\nfn has_pos(m map[string]int) bool {\n\treturn m.values().any(it > 0)\n}\n'
	f1 := parse_alloc_fixture('v19_1.v', src_any)
	r1 := check_alloc_rules('v19_1.v', src_any, f1, alloc_policy(true))
	assert r1.len == 1 && has_rule(r1, 'mem-map-values-alloc')

	src_for := 'module demo\nfn sum_vals(m map[string]int) int {\n\tmut s := 0\n\tfor v in m.values() {\n\t\ts += v\n\t}\n\treturn s\n}\n'
	f2 := parse_alloc_fixture('v19_2.v', src_for)
	r2 := check_alloc_rules('v19_2.v', src_for, f2, alloc_policy(true))
	assert r2.len == 1 && has_rule(r2, 'mem-map-values-alloc')

	src_assign := 'module demo\nfn get_vals(m map[string]int) []int {\n\tvals := m.values()\n\treturn vals\n}\n'
	f3 := parse_alloc_fixture('v19_3.v', src_assign)
	assert check_alloc_rules('v19_3.v', src_assign, f3, alloc_policy(true)).len == 0

	src_idx := 'module demo\nfn sum_idx(m map[string]int) int {\n\tmut s := 0\n\tfor i, v in m.values() {\n\t\ts += i + v\n\t}\n\treturn s\n}\n'
	f4 := parse_alloc_fixture('v19_4.v', src_idx)
	assert check_alloc_rules('v19_4.v', src_idx, f4, alloc_policy(true)).len == 0

	src_arg := 'module demo\nfn consume(xs []int) {}\nfn run(m map[string]int) {\n\tconsume(m.values())\n}\n'
	f5 := parse_alloc_fixture('v19_5.v', src_arg)
	assert check_alloc_rules('v19_5.v', src_arg, f5, alloc_policy(true)).len == 0
}

fn test_mem_loop_defer_hazard_allows_safe_scoped_defer() {
	src_fn_mode := 'module demo\nfn work(xs []int) {\n\tfor x in xs {\n\t\tdefer(fn) { _ = x }\n\t}\n}\n'
	f1 := parse_alloc_fixture('v20_1.v', src_fn_mode)
	r1 := check_alloc_rules('v20_1.v', src_fn_mode, f1, alloc_policy(true))
	assert r1.len == 1 && has_rule(r1, 'mem-loop-defer-hazard')

	src_scoped_cont := 'module demo\nfn work(xs []int) {\n\tfor x in xs {\n\t\tdefer { _ = x }\n\t\tif x == 0 { continue }\n\t}\n}\n'
	f2 := parse_alloc_fixture('v20_2.v', src_scoped_cont)
	r2 := check_alloc_rules('v20_2.v', src_scoped_cont, f2, alloc_policy(true))
	assert !has_rule(r2, 'mem-loop-defer-hazard')

	src_scoped_break := 'module demo\nfn work(xs []int) {\n\tfor x in xs {\n\t\tdefer { _ = x }\n\t\tif x < 0 { break }\n\t}\n}\n'
	f3 := parse_alloc_fixture('v20_3.v', src_scoped_break)
	r3 := check_alloc_rules('v20_3.v', src_scoped_break, f3, alloc_policy(true))
	assert !has_rule(r3, 'mem-loop-defer-hazard')

	src_safe_scoped := 'module demo\nfn work(xs []int) int {\n\tfor x in xs {\n\t\tif x == 0 { continue }\n\t\tdefer { _ = x }\n\t\tif x == 5 { return x }\n\t}\n\treturn 0\n}\n'
	f4 := parse_alloc_fixture('v20_4.v', src_safe_scoped)
	assert check_alloc_rules('v20_4.v', src_safe_scoped, f4, alloc_policy(true)).len == 0

	src_nested_cont := 'module demo\nfn work(xs []int, ys []int) {\n\tfor x in xs {\n\t\tdefer { _ = x }\n\t\tfor y in ys {\n\t\t\tif y == 0 { continue }\n\t\t}\n\t}\n}\n'
	f5 := parse_alloc_fixture('v20_5.v', src_nested_cont)
	assert check_alloc_rules('v20_5.v', src_nested_cont, f5, alloc_policy(true)).len == 0

	src_labeled_cont := 'module demo\nfn work(xs []int, ys []int) {\n\touter: for x in xs {\n\t\tdefer { _ = x }\n\t\tfor y in ys {\n\t\t\tif y == 0 { continue outer }\n\t\t}\n\t}\n}\n'
	f6 := parse_alloc_fixture('v20_6.v', src_labeled_cont)
	r6 := check_alloc_rules('v20_6.v', src_labeled_cont, f6, alloc_policy(true))
	assert !has_rule(r6, 'mem-loop-defer-hazard')

	src_labeled_break := src_labeled_cont.replace('continue outer', 'break outer')
	defer { unsafe { src_labeled_break.free() } }
	f7 := parse_alloc_fixture('v20_7.v', src_labeled_break)
	assert !has_rule(check_alloc_rules('v20_7.v', src_labeled_break, f7, alloc_policy(true)), 'mem-loop-defer-hazard')
}

fn test_mem_map_keys_alloc_or_fallback_map_init_without_matching_return() {
	src_fallback := 'module demo\nfn get_map(x int) ?map[string]int { return none }\nfn run(x int) int {\n\ta := get_map(x) or { map[string]int{} }\n\tmut n := 0\n\tfor k in a.keys() {\n\t\tn += a[k]\n\t}\n\treturn n\n}\n'
	f1 := parse_alloc_fixture('v14_fb1.v', src_fallback)
	r1 := check_alloc_rules('v14_fb1.v', src_fallback, f1, alloc_policy(true))
	assert r1.len == 1 && has_rule(r1, 'mem-map-keys-alloc')

	src_return := 'module demo\nfn get_any(x int) ?int { return none }\nfn run(x int) map[string]int {\n\ta := get_any(x) or { return map[string]int{} }\n\t_ = a\n\treturn map[string]int{}\n}\n'
	f2 := parse_alloc_fixture('v14_fb2.v', src_return)
	assert check_alloc_rules('v14_fb2.v', src_return, f2, alloc_policy(true)).len == 0
}

fn test_mem_chained_array_alloc_flags_chain_and_filter_len() {
	src_len := 'module demo\nfn count_pos(xs []int) int {\n\treturn xs.filter(it > 0).len\n}\n'
	f1 := parse_alloc_fixture('v21_1.v', src_len)
	r1 := check_alloc_rules('v21_1.v', src_len, f1, alloc_policy(true))
	assert r1.len == 1 && has_rule(r1, 'mem-chained-array-alloc')

	src_chain := 'module demo\nfn render(rows [][]string) int {\n\tmut n := 0\n\tfor row in rows {\n\t\ts := row.filter(it.len > 0).map(it.trim_space()).join(",")\n\t\tn += s.len\n\t}\n\treturn n\n}\n'
	f2 := parse_alloc_fixture('v21_2.v', src_chain)
	r2 := check_alloc_rules('v21_2.v', src_chain, f2, alloc_policy(true))
	assert r2.len == 1 && has_rule(r2, 'mem-chained-array-alloc')

	src_outside := 'module demo\nfn render(row []string) string {\n\treturn row.filter(it.len > 0).join(",")\n}\n'
	f3 := parse_alloc_fixture('v21_3.v', src_outside)
	assert check_alloc_rules('v21_3.v', src_outside, f3, alloc_policy(true)).len == 0
}

fn test_mem_loop_case_alloc_tracks_conversions_and_exemptions() {
	src_map_key := 'module demo\nfn index(xs []string) map[string]int {\n\tmut m := map[string]int{}\n\tfor x in xs {\n\t\tm[x.to_lower()] = 1\n\t}\n\treturn m\n}\n'
	f1 := parse_alloc_fixture('v22_1.v', src_map_key)
	r1 := check_alloc_rules('v22_1.v', src_map_key, f1, alloc_policy(true))
	assert r1.len == 1 && has_rule(r1, 'mem-loop-case-alloc')

	src_in_set := 'module demo\nfn count(xs []string, set map[string]bool) int {\n\tmut n := 0\n\tfor x in xs {\n\t\tif x.to_lower() in set { n++ }\n\t}\n\treturn n\n}\n'
	f2 := parse_alloc_fixture('v22_2.v', src_in_set)
	r2 := check_alloc_rules('v22_2.v', src_in_set, f2, alloc_policy(true))
	assert r2.len == 1 && has_rule(r2, 'mem-loop-case-alloc')

	src_local_leak := 'module demo\nfn count(xs []string, set map[string]bool) int {\n\tmut n := 0\n\tfor x in xs {\n\t\tl := x.to_lower()\n\t\tif l in set { n++ }\n\t}\n\treturn n\n}\n'
	f3 := parse_alloc_fixture('v22_3.v', src_local_leak)
	r3 := check_alloc_rules('v22_3.v', src_local_leak, f3, alloc_policy(true))
	assert r3.len == 1 && has_rule(r3, 'mem-loop-case-alloc')

	src_exempts := 'module demo\nfn ok(xs []string, s string) []string {\n\tmut out := []string{cap: xs.len}\n\tmut m := map[string]string{}\n\tfor x in xs {\n\t\tout << x.to_lower()\n\t\tm[x] = x.to_upper()\n\t\tl := x.to_lower()\n\t\tunsafe { l.free() }\n\t\tif x == "stop" { return [x.to_lower()] }\n\t}\n\tfor r in s.runes() {\n\t\t_ = r.to_lower()\n\t}\n\tfor i := 0; i < s.len; i++ {\n\t\t_ = s[i].to_lower_ascii()\n\t}\n\treturn out\n}\n'
	f4 := parse_alloc_fixture('v22_4.v', src_exempts)
	assert check_alloc_rules('v22_4.v', src_exempts, f4, alloc_policy(true)).len == 0
}

fn test_mem_typed_array_uaf_exempts_bare_ident_string_append() {
	src_bare_push := 'module demo\nfn run(m map[string]int) []string {\n\tmut out := []string{cap: m.len}\n\tmut keys := m.keys()\n\tfor k in keys {\n\t\tout << k\n\t}\n\tunsafe { keys.free() }\n\treturn out\n}\n'
	f1 := parse_alloc_fixture('v16_bare.v', src_bare_push)
	assert check_alloc_rules('v16_bare.v', src_bare_push, f1, alloc_policy(true)).len == 0

	src_readonly_idx := 'module demo\nfn scan(s string) int { return s.len }\nfn run(text string) int {\n\tmut lines := text.split_into_lines()\n\tmut n := 0\n\tfor i := 0; i < lines.len; i++ {\n\t\tn += scan(lines[i])\n\t}\n\tunsafe { lines.free() }\n\treturn n\n}\n'
	f2 := parse_alloc_fixture('v16_idx_arg.v', src_readonly_idx)
	assert check_alloc_rules('v16_idx_arg.v', src_readonly_idx, f2, alloc_policy(true)).len == 0
}

fn test_mem_for_sorted_alloc_deduplicates_chained_array_alloc() {
	src_temp := 'module demo\nfn run(m map[string]int) int {\n\tmut n := 0\n\tfor k in m.keys().sorted() {\n\t\tn += m[k]\n\t}\n\treturn n\n}\n'
	f1 := parse_alloc_fixture('v23_1.v', src_temp)
	r1 := check_alloc_rules('v23_1.v', src_temp, f1, alloc_policy(true))
	assert r1.len == 1 && has_rule(r1, 'mem-for-sorted-alloc')
	assert r1[0].message.contains('leaks two arrays')

	src_lval := 'module demo\nfn run(xs []string) int {\n\tmut n := 0\n\tfor x in xs.sorted() {\n\t\tn += x.len\n\t}\n\treturn n\n}\n'
	f2 := parse_alloc_fixture('v23_2.v', src_lval)
	r2 := check_alloc_rules('v23_2.v', src_lval, f2, alloc_policy(true))
	assert r2.len == 1 && has_rule(r2, 'mem-for-sorted-alloc')
	assert r2[0].message.contains('deep-clones')

	src_nested_no_dup := 'module demo\nfn run(rows [][]string) int {\n\tmut n := 0\n\tfor row in rows {\n\t\tfor x in row.filter(it.len > 0).sorted() {\n\t\t\tn += x.len\n\t\t}\n\t}\n\treturn n\n}\n'
	f3 := parse_alloc_fixture('v23_3.v', src_nested_no_dup)
	r3 := check_alloc_rules('v23_3.v', src_nested_no_dup, f3, alloc_policy(true))
	assert r3.len == 1 && has_rule(r3, 'mem-for-sorted-alloc')
}

fn test_mem_builder_str_leak_distinguishes_non_owning_sinks_from_safe_transfers() {
	src_trim := 'module demo\nimport strings\nfn run() string {\n\tmut sb := strings.new_builder(16)\n\tdefer { unsafe { sb.free() } }\n\tsb.write_string(" hi ")\n\treturn sb.str().trim_space()\n}\n'
	f1 := parse_alloc_fixture('v24_1.v', src_trim)
	r1 := check_alloc_rules('v24_1.v', src_trim, f1, alloc_policy(true))
	assert r1.len == 1 && has_rule(r1, 'mem-builder-str-leak')

	src_interp := 'module demo\nimport strings\nfn run() string {\n\tmut sb := strings.new_builder(16)\n\tdefer { unsafe { sb.free() } }\n\tsb.write_string("ok")\n\treturn "<tag>\${sb.str()}</tag>"\n}\n'
	f2 := parse_alloc_fixture('v24_2.v', src_interp)
	r2 := check_alloc_rules('v24_2.v', src_interp, f2, alloc_policy(true))
	assert r2.len == 1 && has_rule(r2, 'mem-builder-str-leak')

	src_policy_sink := 'module demo\nimport strings\nfn write_area_cache_atomic(root string, payload string) {}\nfn run() {\n\tmut sb := strings.new_builder(16)\n\tdefer { unsafe { sb.free() } }\n\tsb.write_string("x")\n\twrite_area_cache_atomic(".", sb.str())\n}\n'
	f3 := parse_alloc_fixture('v24_3.v', src_policy_sink)
	r3 := check_alloc_rules('v24_3.v', src_policy_sink, f3, alloc_policy(true))
	assert r3.len == 1 && has_rule(r3, 'mem-builder-str-leak')

	src_safe := 'module demo\nimport strings\nfn run(fail bool) !string {\n\tmut sb := strings.new_builder(16)\n\tdefer { unsafe { sb.free() } }\n\tsb.write_string("ok")\n\tif fail { return error(sb.str()) }\n\ts := sb.str()\n\treturn s\n}\n'
	f4 := parse_alloc_fixture('v24_4.v', src_safe)
	assert check_alloc_rules('v24_4.v', src_safe, f4, alloc_policy(true)).len == 0
}

fn test_mem_append_uncapped_alloc_decl_depth_cold_exit_and_redeclare() {
	src_in_loop := 'module demo\nfn run(xs []int) int {\n\tmut total := 0\n\tfor x in xs {\n\t\tmut tmp := []int{}\n\t\ttmp << x\n\t\ttotal += tmp.len\n\t}\n\treturn total\n}\n'
	f1 := parse_alloc_fixture('v03_1.v', src_in_loop)
	assert check_memory_rules('v03_1.v', src_in_loop, f1, alloc_policy(true)).len == 0

	src_nested := 'module demo\nfn run(rows [][]int) int {\n\tmut total := 0\n\tfor row in rows {\n\t\tmut tmp := []int{}\n\t\tfor x in row {\n\t\t\ttmp << x\n\t\t}\n\t\ttotal += tmp.len\n\t}\n\treturn total\n}\n'
	f2 := parse_alloc_fixture('v03_2.v', src_nested)
	r2 := check_memory_rules('v03_2.v', src_nested, f2, alloc_policy(true))
	assert r2.len == 1 && has_rule(r2, 'mem-append-uncapped-alloc')

	src_cold := 'module demo\nfn run(xs []int) []int {\n\tmut errs := []int{}\n\tfor x in xs {\n\t\tif x < 0 {\n\t\t\terrs << x\n\t\t\treturn errs\n\t\t}\n\t}\n\treturn errs\n}\n'
	f3 := parse_alloc_fixture('v03_3.v', src_cold)
	assert check_memory_rules('v03_3.v', src_cold, f3, alloc_policy(true)).len == 0

	src_redecl := 'module demo\nfn run(xs []int) []int {\n\tmut out := []int{}\n\t_ = out\n\tmut out2 := []int{cap: xs.len}\n\tfor x in xs {\n\t\tout2 << x\n\t}\n\treturn out2\n}\n'
	f4 := parse_alloc_fixture('v03_4.v', src_redecl)
	assert check_memory_rules('v03_4.v', src_redecl, f4, alloc_policy(true)).len == 0

	src_anon := 'module demo\nfn run(xs []int) {\n\tfor _ in xs {\n\t\tcb := fn () {\n\t\t\tmut inner := []int{}\n\t\t\tinner << 1\n\t\t\t_ = inner\n\t\t}\n\t\tcb()\n\t}\n}\n'
	f5 := parse_alloc_fixture('v03_5.v', src_anon)
	assert check_memory_rules('v03_5.v', src_anon, f5, alloc_policy(true)).len == 0
}

fn test_mem_string_bytes_alloc_covers_predicates_and_exemptions() {
	src_all := 'module demo\nfn is_digits(s string) bool {\n\treturn s.bytes().all(it.is_digit())\n}\n'
	f1 := parse_alloc_fixture('v25_1.v', src_all)
	r1 := check_alloc_rules('v25_1.v', src_all, f1, alloc_policy(true))
	assert r1.len == 1 && has_rule(r1, 'mem-string-bytes-alloc')
	assert r1[0].message.contains('if receiver is a string')

	src_for := 'module demo\nfn sum_b(s string) int {\n\tmut n := 0\n\tfor b in s.bytes() {\n\t\tn += int(b)\n\t}\n\treturn n\n}\n'
	f2 := parse_alloc_fixture('v25_2.v', src_for)
	r2 := check_alloc_rules('v25_2.v', src_for, f2, alloc_policy(true))
	assert r2.len == 1 && has_rule(r2, 'mem-string-bytes-alloc')

	src_mut_for := 'module demo\nfn mutate(s string) {\n\tfor mut b in s.bytes() {\n\t\tb = 0\n\t}\n}\n'
	f3 := parse_alloc_fixture('v25_3.v', src_mut_for)
	assert check_alloc_rules('v25_3.v', src_mut_for, f3, alloc_policy(true)).len == 0

	src_filter_out := 'module demo\nfn nz(s string) []u8 {\n\treturn s.bytes().filter(it != 0)\n}\n'
	f4 := parse_alloc_fixture('v25_4.v', src_filter_out)
	r4 := check_alloc_rules('v25_4.v', src_filter_out, f4, alloc_policy(true))
	assert r4.len == 1 && has_rule(r4, 'mem-string-bytes-alloc')
	assert r4[0].message.contains('bytes().filter(...)')

	src_filter_loop := 'module demo\nfn nz_all(xs []string) int {\n\tmut n := 0\n\tfor s in xs {\n\t\tn += s.bytes().filter(it != 0).len\n\t}\n\treturn n\n}\n'
	f5 := parse_alloc_fixture('v25_5.v', src_filter_loop)
	pol := alloc_policy(true)
	m5 := check_memory_rules('v25_5.v', src_filter_loop, f5, pol)
	a5 := check_alloc_rules('v25_5.v', src_filter_loop, f5, pol)
	assert has_rule(m5, 'mem-loop-alloc') && !has_rule(a5, 'mem-string-bytes-alloc')

	src_char_and_bound := 'module demo\nfn ok(s string) []u8 {\n\t_ = `a`.bytes().all(it > 0)\n\tfor b in `a`.bytes() { _ = b }\n\tbs := s.bytes()\n\treturn bs\n}\n'
	f6 := parse_alloc_fixture('v25_6.v', src_char_and_bound)
	assert check_alloc_rules('v25_6.v', src_char_and_bound, f6, alloc_policy(true)).len == 0
}

fn test_mem_split_index_alloc_covers_split_fields_and_dedup() {
	src_fields := 'module demo\nfn head(s string) string {\n\treturn s.fields()[0] or { "" }\n}\n'
	f1 := parse_alloc_fixture('v26_1.v', src_fields)
	r1 := check_alloc_rules('v26_1.v', src_fields, f1, alloc_policy(true))
	assert r1.len == 1 && has_rule(r1, 'mem-split-index-alloc')
	assert !r1[0].message.contains('all_before')

	src_split0 := 'module demo\nfn head(s string) string {\n\treturn s.split(",")[0]\n}\n'
	f2 := parse_alloc_fixture('v26_2.v', src_split0)
	r2 := check_alloc_rules('v26_2.v', src_split0, f2, alloc_policy(true))
	assert r2.len == 1 && has_rule(r2, 'mem-split-index-alloc')
	assert r2[0].message.contains('all_before/all_after_last')

	src_split_last := 'module demo\nfn tail(s string) string {\n\treturn s.split(",").last()\n}\n'
	f3 := parse_alloc_fixture('v26_3.v', src_split_last)
	r3 := check_alloc_rules('v26_3.v', src_split_last, f3, alloc_policy(true))
	assert r3.len == 1 && has_rule(r3, 'mem-split-index-alloc')
	assert r3[0].message.contains('all_before/all_after_last')

	src_split1 := 'module demo\nfn second(s string) string {\n\treturn s.split(",")[1]\n}\n'
	f4 := parse_alloc_fixture('v26_4.v', src_split1)
	r4 := check_alloc_rules('v26_4.v', src_split1, f4, alloc_policy(true))
	assert r4.len == 1 && has_rule(r4, 'mem-split-index-alloc')
	assert !r4[0].message.contains('all_before')

	src_range := 'module demo\nfn rest(s string) []string {\n\treturn s.split(",")[1..]\n}\n'
	f5 := parse_alloc_fixture('v26_5.v', src_range)
	assert check_alloc_rules('v26_5.v', src_range, f5, alloc_policy(true)).len == 0

	src_loop_dedup := 'module demo\nfn run(xs []string) int {\n\tmut n := 0\n\tfor s in xs {\n\t\tn += s.split(",")[0].len\n\t}\n\treturn n\n}\n'
	f6 := parse_alloc_fixture('v26_6.v', src_loop_dedup)
	pol := alloc_policy(true)
	m6 := check_memory_rules('v26_6.v', src_loop_dedup, f6, pol)
	a6 := check_alloc_rules('v26_6.v', src_loop_dedup, f6, pol)
	assert has_rule(m6, 'mem-loop-alloc') && !has_rule(a6, 'mem-split-index-alloc')
}

fn assert_alloc_precision(src string, rule string, expected []int) {
	defer { unsafe { expected.free() } }
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	file := parse_alloc_fixture('precision.v', src)
	policy := alloc_policy(true)
	findings := check_alloc_rules('precision.v', src, file, policy)
	mut count := 0
	for finding in findings {
		if finding.rule_id == rule {
			assert finding.line in expected, '${rule} at ${finding.line}'
			assert count < expected.len
			assert finding.line == expected[count]
			count++
		}
	}
	assert count == expected.len
}

fn assert_hot_path_findings(src string, id string, gc_none bool, expected []int) {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	file := parse_alloc_fixture('hot_path.v', src)
	policy := config.Policy{
		version: 2
		gc_none: gc_none
		rules:   {
			id: config.Severity.error
		}
	}
	findings := check_alloc_rules('hot_path.v', src, file, policy)
	defer {
		unsafe {
			policy.rules.free()
			for finding in findings {
				finding.fingerprint.free()
			}
			findings.free()
			expected.free()
		}
	}
	assert findings.len == expected.len, '${id}: ${findings}'
	for i, finding in findings {
		assert finding.rule_id == id
		assert finding.line == expected[i]
	}
}

fn test_mem_double_map_perf_requires_a_pure_guard_and_read_only_lookup() {
	src := 'module demo
fn work(mut m map[int]int, mut buckets map[int][]int, mut k int, flag bool, xs []int) {
	if k in m && flag { _ = m[k] }
	if k in m { _ = m[k]; m[k] = 4 }
	if k in m { _ = m[k]; m[k]++ }
	if k in buckets { _ = buckets[k]; buckets[k] << k }
	if k in m { _ = unsafe { &m[k] } }
	if k in m { m.delete(k); _ = m[k] }
	if k in m { k++; _ = m[k] }
	if k in m { m.clear(); _ = m[k] }
	if k in m { take(mut m[k]); _ = m[k] }
	if k in buckets { buckets[k].clear(); _ = buckets[k] }
	if k in xs { _ = xs[k] }
	if k in m || flag { _ = m[k] }
	if key() in m { _ = m[key()] }
	if k in buckets { _ = buckets[k].len }
	if k in m { _ = m[k].str() }
	if 1 in m { _ = m[2] }
}
'
	assert_hot_path_findings(src, 'mem-double-map-perf', false, [3, 16, 17])
}

fn test_mem_slice_delete_zero_perf_proves_dynamic_array_receivers() {
	src := 'module demo
struct Db {}
fn (mut db Db) delete(n int) {}
fn work(mut by_id map[int]int, mut db Db) {
	mut q := [1, 2, 3]
	q.delete(0)
	for q.len > 0 {
		q.delete((0))
		q.delete_many(0, 1)
		by_id.delete(0)
		db.delete(0)
		if q.len == 1 {
			q.delete(0)
			break
		}
	}
}
'
	assert_hot_path_findings(src, 'mem-slice-delete-zero-perf', false, [8, 9])
}

fn test_mem_copy_zero_len_bug_uses_import_identity_and_destination_history() {
	src := 'module demo
import arrays as tools
struct Copier {}
fn (c Copier) copy(mut dst []int, src []int) {}
fn work(src []int, copier Copier) {
	mut empty := []int{cap: 3}
	tools.copy(mut empty, src)
	mut sized := []int{len: 3}
	tools.copy(mut sized, src)
	mut appended := []int{cap: 3}
	appended << 1
	tools.copy(mut appended, src)
	mut inserted := []int{cap: 3}
	inserted.prepend(1)
	tools.copy(mut inserted, src)
	mut changed := []int{cap: 3}
	change(mut changed)
	tools.copy(mut changed, src)
	mut replaced := []int{cap: 3}
	replaced = [1]
	tools.copy(mut replaced, src)
	mut other := []int{cap: 3}
	copier.copy(mut other, src)
}
'
	assert_hot_path_findings(src, 'mem-copy-zero-len-bug', false, [7])
}

fn test_mem_range_affix_alloc_open_ranges_only_on_strings() {
	src := "module demo
fn work(s string, a []string, i int, j int) {
	_ = s[i..].starts_with('a')
	_ = s[..j].ends_with('b')
	_ = a[i..j].starts_with('a')
	_ = s.starts_with('a')
}
"
	assert_hot_path_findings(src, 'mem-range-affix-alloc', false, [3, 4])
}

fn test_mem_range_clone_leak_flags_string_ranges_and_allows_array_ranges() {
	src := 'module demo
fn work(s string, a []u8, xs []string, i int, j int) {
	_ = s[i..].clone()
	_ = s[..j].clone()
	_ = s[i..j].clone()
	_ = a[i..j].clone()
	_ = xs[i..].clone()
	_ = s[i..j]
	_ = s.clone()
}
'
	assert_hot_path_findings(src, 'mem-range-clone-leak', false, [3, 4, 5])
	assert_hot_path_findings(src, 'mem-range-clone-leak', true, [3, 4, 5])
}

fn test_mem_map_key_clone_leak_flags_map_key_clones_and_allows_values() {
	src := 'module demo
fn work(mut m map[string]string, k string, v string, xs []string) {
	m[k.clone()] = v
	_ = m[k.clone()]
	_ = k.clone() in m
	_ = k.clone() !in m
	m[k] = v.clone()
	_ = m[k]
	_ = k in m
	_ = xs[0].clone()
}
'
	assert_hot_path_findings(src, 'mem-map-key-clone-leak', false, [3, 4, 5, 6])
	assert_hot_path_findings(src, 'mem-map-key-clone-leak', true, [3, 4, 5, 6])
}

fn test_mem_loop_runes_alloc_distinguishes_loop_temporaries_from_managed_runes() {
	src := 'module demo
struct Other {}
fn (o Other) runes() []rune { return []rune{} }
fn value() string { return "x" }
fn work(s string, o Other) {
	hoisted := s.runes()
	defer { unsafe { hoisted.free() } }
	for r in s.runes() { _ = r }
	for _ in 0 .. s.len {
		managed := s.runes()
		defer { unsafe { managed.free() } }
		for r in s.runes() { _ = r }
		_ = value().runes()[0]
		_ = o.runes().len
		lost := s.runes()
		_ = lost.len
	}
}
'
	assert_hot_path_findings(src, 'mem-loop-runes-alloc', false, []int{})
	assert_hot_path_findings(src, 'mem-loop-runes-alloc', true, [12, 13, 15])
}

fn assert_v053_memory_findings(src string, rule string, expected []int) {
	defer { unsafe { expected.free() } }
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	file := parse_alloc_fixture('v053.v', src)
	range := config.parse_v_version_range('0.5.3') or { panic(err) }
	policy := config.Policy{
		version:   2
		gc_none:   true
		v_version: '0.5.3'
		v_range:   range
		rules:     {
			rule: config.Severity.error
		}
	}
	defer { unsafe { policy.rules.free() } }
	findings := if rule == 'mem-loop-alloc' {
		check_memory_rules('v053.v', src, file, policy)
	} else {
		check_alloc_rules('v053.v', src, file, policy)
	}
	defer {
		unsafe {
			for finding in findings {
				finding.fingerprint.free()
			}
			findings.free()
		}
	}
	assert findings.len == expected.len, '${findings}'
	for i, finding in findings {
		assert finding.rule_id == rule
		assert finding.line == expected[i]
	}
}

fn test_mem_string_bytes_alloc_v053_exempts_only_fusible_byte_scans() {
	assert_v053_memory_findings('module demo
fn make_str() string { return "xy".clone() }
fn check(s string, limit u8) {
	_ = s.bytes().any(fn (b u8) bool { println(b); return b > 1 })
	_ = s.bytes().all(|b| b in [`a`, `b`])
	_ = s.bytes().all(it.is_digit())
	_ = s.bytes().any(it + 1 == 2)
	_ = s.bytes().any(it > limit)
	_ = make_str().bytes().any(it > 1)
	_ = s.bytes().filter(it > 1)
	for b in "lit".bytes() { println(b) }
	for b in s.bytes() { println(b) }
}
', 'mem-string-bytes-alloc', [4, 7, 8, 9, 10, 12])
}

fn test_mem_loop_case_alloc_v053_exempts_only_lower_ascii_literal_comparisons() {
	assert_v053_memory_findings('module demo
fn check(s string, lines []string, other string) {
	for _ in 0 .. 3 {
		_ = s.to_lower() == "lit"
		_ = s.to_upper_ascii() == "lit"
		_ = "lit" == (s.to_lower_ascii())
		_ = lines[0].to_lower_ascii() == "lit"
		_ = s.to_lower_ascii() == other
		_ = s.to_lower_ascii()
	}
}
', 'mem-loop-case-alloc', [4, 5, 8, 9])
}

fn test_mem_loop_alloc_v053_exempts_only_addressable_trim_literal_comparisons() {
	assert_v053_memory_findings('module demo
fn make_str() string { return "one".clone() }
fn check(s string, other string) {
	for _ in 0 .. 3 {
		_ = "lit" != s.trim_space()
		_ = s.trim_space() == other
		_ = make_str().trim_space() == "lit"
		_ = s.trim_space()
	}
}
', 'mem-loop-alloc', [6, 7, 8])
}

fn test_mem_loop_defer_hazard_v053_distinguishes_loop_headers_from_defer_locals() {
	assert_v053_memory_findings('module demo
fn check(xs []int) {
	for i in 0 .. 3 {
		defer(fn) { println(i) }
	}
	for i := 0; i < 3; i++ {
		defer(fn) { println(i) }
	}
	for key, val in xs {
		defer(fn) { println(key); println(val) }
	}
	for _ in 0 .. 3 {
		defer(fn) { mut local := 1; local++ }
	}
}
', 'mem-loop-defer-hazard', [4, 7, 10])
}

fn test_mem_typed_array_uaf_allows_deferred_backing_only_free_of_local_borrower() {
	assert_alloc_precision("module demo
fn work(s string) {
	parts := s.split('/')
	defer { unsafe { parts.free() } }
	mut prefix := []string{cap: parts.len}
	defer { unsafe { (&array(&prefix)).free() } }
	for p in parts { prefix << p }
}
fn indexed(s string) {
	parts := s.split('/')
	defer { unsafe { parts.free() } }
	mut prefix := []string{cap: parts.len}
	defer { unsafe { (&array(&prefix)).free() } }
	for i in 0 .. parts.len { prefix << parts[i] }
}
fn escaping(s string) []string {
	parts := s.split('/')
	defer { unsafe { parts.free() } }
	mut prefix := []string{cap: parts.len}
	for i in 0 .. parts.len { prefix << parts[i] }
	return prefix
}
", 'mem-typed-array-uaf', [18])
}

fn test_mem_map_values_alloc_only_checks_values_on_maps() {
	assert_alloc_precision('module demo
struct Style {
	existing []int
	items map[string]int
}
fn (s Style) values() []int { return s.existing }
fn check(s &Style) bool {
	if s.values().any(it > 1) { return true }
	for value in s.values() { if value == 1 { return true } }
	for value in s.items.values() { if value == 1 { return true } }
	local := {"a": 2}
	return local.values().any(it > 1)
}
', 'mem-map-values-alloc', [10, 12])
}

fn test_mem_split_index_alloc_distinguishes_string_helpers_from_struct_methods() {
	assert_alloc_precision('module demo
struct Sequence {
	items []string
	text string
}
fn (seq Sequence) fields() []string { return seq.items }
fn (seq Sequence) split(_ string) []string { return seq.items }
fn (seq Sequence) split_any(_ string) []string { return seq.items }
fn (seq Sequence) split_into_lines() []string { return seq.items }
fn (seq Sequence) as_text() string { return seq.text }
fn check(seq &Sequence) string {
	_ = seq.fields()[0]
	_ = seq.fields().last()
	_ = seq.split(",").first()
	_ = seq.split_any(",")[0]
	_ = seq.split_into_lines()[0]
	_ = seq.text.fields()[0]
	_ = seq.as_text().trim_space().fields().last()
	return "x,y".split(",")[0]
}
', 'mem-split-index-alloc', [17, 18, 19])
}

fn test_mem_into_direct_alloc_flags_allocs_and_allows_clean_writes() {
	src := 'module demo
struct Box {
	data []u8
}
struct Counter {
	n int
}
fn (c Counter) clone() Counter {
	return Counter{ n: c.n }
}
fn format_into(mut dst []u8, src []u8, label string, c Counter) {
	tmp := []u8{len: src.len}
	_ = tmp
	zero := []u8{len: 0}
	_ = zero
	lit := [1, 2]
	_ = lit
	b := Box{ data: src.clone() }
	_ = b
	cc := c.clone()
	_ = cc
	msg := "tag:\${label}"
	_ = msg
	joined := label + "_end"
	_ = joined
	trimmed := label.trim_space()
	_ = trimmed
}
fn copy_into(mut dst []u8, src []u8) {
	for i := 0; i < src.len && i < dst.len; i++ {
		dst[i] = src[i]
	}
}
fn normal_fn(src []u8) []u8 {
	return src.clone()
}
'
	prefs := &pref.Preferences{
		is_fmt:                         true
		preserve_comptime_conditionals: true
	}
	mut p := parser.Parser.new(prefs)
	ast := p.parse_text('demo/into.v', src)
	assert p.diagnostics.len == 0, '${p.diagnostics}'
	pol := config.Policy{
		version: 2
		gc_none: false
		rules:   {
			'mem-into-direct-alloc': config.Severity.warn
		}
	}
	defer { unsafe { pol.rules.free() } }
	findings := check_alloc_rules('demo/into.v', src, ast, pol)
	defer {
		unsafe {
			for f in findings {
				f.fingerprint.free()
			}
			findings.free()
		}
	}
	// tmp, lit, Box{data: src.clone()}, msg, joined, trimmed (6)
	// zero ([]u8{len: 0}) and cc (Counter.clone()) must NOT be flagged.
	assert findings.len == 6, 'expected 6 mem-into-direct-alloc findings, got ${findings.len}'
	for f in findings {
		assert f.rule_id == 'mem-into-direct-alloc'
	}
}

fn test_mem_interp_sink_leak_exempts_into_fns_and_test_files_and_anchors_at_interp() {
	src := "module main
fn load() !int { return 1 }
fn format_into(mut dst []u8, x int) {
	println('owned by mem-into-direct-alloc: \${x}')
}
fn work(x int, y int, bad bool) int {
	eprint('a=\${x}, b=\${y}')
	val := load() or {
		eprintln('err: \${err}')
		return -1
	}
	if bad {
		println('fatal: \${x}')
		if x > 0 {
			panic('pos')
		} else {
			exit(1)
		}
	}
	return val
}
"
	prefs := &pref.Preferences{
		is_fmt:                         true
		preserve_comptime_conditionals: true
	}
	mut p := parser.Parser.new(prefs)
	ast := p.parse_text('demo/app.v', src)
	assert p.diagnostics.len == 0, '${p.diagnostics}'
	pol := config.Policy{
		version: 2
		gc_none: true
		rules:   {
			'mem-interp-sink-leak': config.Severity.warn
		}
	}
	defer { unsafe { pol.rules.free() } }
	findings := check_alloc_rules('demo/app.v', src, ast, pol)
	defer {
		unsafe {
			for f in findings {
				f.fingerprint.free()
			}
			findings.free()
		}
	}
	assert findings.len == 2, 'expected 2 mem-interp-sink-leak findings, got ${findings.len}: ${findings}'
	assert findings[0].rule_id == 'mem-interp-sink-leak'
	assert findings[0].line == 7
	assert findings[0].col > 2 // anchored at the interpolation, not at eprint
	assert findings[1].rule_id == 'mem-interp-sink-leak'
	assert findings[1].line == 9

	// *_test.v files are always exempt.
	test_findings := check_alloc_rules('demo/app_test.v', src, ast, pol)
	defer { unsafe { test_findings.free() } }
	assert test_findings.len == 0, 'expected 0 findings on *_test.v, got ${test_findings.len}'
}
