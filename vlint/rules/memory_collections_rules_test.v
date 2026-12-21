module rules

import arena
import drift_v
import v.flat
import v.parser
import v.pref
import vlint.config
import x.json2

fn collections_fixture_src(name string) !string {
	return match name {
		'mem-narrow-result-leak_prefix_not_bad.v' {
			narrow_result_negated_propagate_src
		}
		'mem-generic-fixed-array-leak_bad.v' {
			'module demo
struct SmallBox[T] {
mut:
	buf   [8]T
	count int
}
fn (mut s SmallBox[T]) push(v T) {
	s.buf[0] = v
	s.count++
}
'
		}
		'mem-generic-fixed-array-leak_good.v' {
			'module demo
struct SmallBox[T] {
mut:
	e0    T
	e1    T
	count int
}
fn (mut s SmallBox[T]) push(v T) {
	s.e0 = v
	s.count++
}
struct PlainBox {
mut:
	buf [8]int
}
fn (mut p PlainBox) set(v int) {
	p.buf[0] = v
}
'
		}
		'mem-iterator-receiver-leak_bad.v' {
			'module demo
struct Box[T] {
	ptr &T = unsafe { nil }
}
struct BoxIter[T] {
	src &Box[T]
}
fn (b &Box[T]) iter() BoxIter[T] {
	return BoxIter[T]{ src: b }
}
'
		}
		'mem-iterator-receiver-leak_good.v' {
			'module demo
struct Box[T] {
	ptr   &T = unsafe { nil }
	count int
}
struct BoxIter[T] {
	ptr   &T = unsafe { nil }
	count int
}
fn (b &Box[T]) iter() BoxIter[T] {
	return BoxIter[T]{ ptr: b.ptr, count: b.count }
}
'
		}
		'mem-narrow-result-leak_bad.v' {
			'module demo
struct Owner {
mut:
	raw &u8 = unsafe { nil }
}
fn (mut o Owner) destroy() {}
fn try_push_flag(v int) !bool {
	return v > 0
}
fn run() ! {
	mut o := Owner{}
	defer { o.destroy() }
	ok := try_push_flag(1)!
	assert ok
}
'
		}
		'mem-narrow-result-leak_good.v' {
			'module demo
struct Owner {
mut:
	raw &u8 = unsafe { nil }
}
fn (mut o Owner) destroy() {}
fn try_push_flag(v int) !bool {
	return v > 0
}
fn check_push(v int) ! {
	ok := try_push_flag(v)!
	assert ok
}
fn run() ! {
	mut o := Owner{}
	defer { o.destroy() }
	check_push(1)!
}
'
		}
		'mem-or-discard-codegen-bug_bad.v' {
			'module demo
fn step() !bool { return true }
fn destroy_error(err IError) { unsafe { err.free() } }
fn probe() {
	_ = step() or {
		destroy_error(err)
		false
	}
}
'
		}
		'mem-or-discard-codegen-bug_good.v' {
			'module demo
fn step() !bool { return true }
fn destroy_error(err IError) { unsafe { err.free() } }
fn probe() {
	if _ := step() {
	} else {
		destroy_error(err)
	}
}
'
		}
		'mem-vcalloc-unchecked_bad.v' {
			'module demo
fn alloc_mul(n int) &u8 {
	p := unsafe { vcalloc(n * int(sizeof(u64))) }
	if p == unsafe { nil } { return unsafe { nil } }
	return p
}
fn alloc_no_nil(bytes int) &u8 {
	p := unsafe { vcalloc(bytes) }
	return p
}
'
		}
		'mem-vcalloc-unchecked_good.v' {
			'module demo
fn alloc_safe(bytes int) !&u8 {
	p := unsafe { vcalloc(bytes) }
	if p == unsafe { nil } {
		return error("oom")
	}
	return p
}
'
		}
		'mem-unsigned-add-overflow_bad.v' {
			'module demo
fn fits(cur u64, delta u64, max u64) bool {
	if cur + delta > max {
		return false
	}
	if max < cur + delta {
		return false
	}
	return true
}
'
		}
		'mem-narrow-result-leak_direct_destroy_bad.v' {
			'module demo
struct Owner {
mut:
	raw &u8 = unsafe { nil }
}
fn (mut o Owner) destroy() {}
fn try_push_flag(v int) !bool {
	return v > 0
}
fn run() ! {
	mut h := Owner{}
	ok := try_push_flag(1)!
	assert ok
	h.destroy()
}
'
		}
		'mem-narrow-result-leak_if_guard_good.v' {
			'module demo
struct Owner {
mut:
	raw &u8 = unsafe { nil }
}
fn (mut o Owner) destroy() {}
fn try_push_flag(v int) !bool {
	return v > 0
}
fn run() ! {
	mut h := Owner{}
	defer { h.destroy() }
	if ok := try_push_flag(1) {
		assert ok
	} else {
		return err
	}
}
'
		}
		'mem-unsigned-add-overflow_good.v' {
			'module demo
fn fits(cur u64, delta u64, max u64) bool {
	if delta > max || cur > max - delta {
		return false
	}
	if cur + u64(1) > max {
		return false
	}
	return true
}
'
		}
		'mem-unsigned-mul-overflow_bad.v' {
			'module demo
fn fits_mul(w u64, n u64, max u64) bool {
	if w * n > max {
		return false
	}
	if u64(max_int) < w * n {
		return false
	}
	return true
}
'
		}
		'mem-unsigned-mul-overflow_good.v' {
			'module demo
fn fits_mul(w u64, n u64, max u64) bool {
	if n != 0 && w > max / n {
		return false
	}
	if w * u64(8) > max {
		return false
	}
	return true
}
'
		}
		'mem-struct-reset-map-leak_bad.v' {
			'module demo
struct Inner {
mut:
	items map[string]int
}
fn (mut inner Inner) destroy() {
	unsafe { inner.items.free() }
	inner = Inner{}
}
struct Outer {
mut:
	sub Inner
}
fn (mut o Outer) close() {
	o.sub.destroy()
	o = Outer{}
}
struct PtrReset {
mut:
	entries map[u64]int
}
fn (mut p &PtrReset) free() {
	unsafe { p.entries.free() }
	*p = PtrReset{}
}
'
		}
		'mem-struct-reset-map-leak_good.v' {
			'module demo
struct Plain {
mut:
	xs []int
}
fn (mut p Plain) destroy() {
	unsafe { p.xs.free() }
	p = Plain{}
}
struct OptHolder {
mut:
	m   ?map[string]int
	ptr &Plain = unsafe { nil }
	xs  []Plain
}
fn (mut h OptHolder) destroy() {
	h = OptHolder{}
}
struct Resettable {
mut:
	entries map[string]int
	count   int
}
fn (mut r Resettable) reset() {
	unsafe { r.entries.free() }
	r = Resettable{}
}
fn (mut r Resettable) destroy() {
	unsafe { r.entries.free() }
	r.count = 0
}
'
		}
		'mem-conditional-map-destroy-leak_bad.v' {
			'module demo
struct Packer {
mut:
	entries map[u64]int
}
fn (mut p Packer) destroy() {
	unsafe { p.entries.free() }
}
struct Engine {
mut:
	has_font bool
	packer   Packer
	metrics  map[u64]int
}
fn (mut e Engine) destroy() {
	if e.has_font {
		e.packer.destroy()
		unsafe { e.metrics.free() }
	}
}
struct Doc {
mut:
	configured bool
	values     map[string]int
}
fn (mut d Doc) destroy() {
	if !d.configured {
		return
	}
	unsafe { d.values.free() }
	d.configured = false
}
struct LenGuarded {
mut:
	items map[string]int
}
fn (mut l LenGuarded) close() {
	if l.items.len > 0 {
		unsafe { l.items.free() }
	}
}
'
		}
		'mem-conditional-map-destroy-leak_good.v' {
			'module demo
struct InnerBox {
mut:
	metrics map[u64]int
}
struct BoxedEngine {
mut:
	inner &InnerBox = unsafe { nil }
}
fn (mut e BoxedEngine) destroy() {
	if e.inner != unsafe { nil } {
		unsafe {
			e.inner.metrics.free()
			free(e.inner)
		}
		e.inner = unsafe { nil }
	}
}
struct IdempotentPipe {
mut:
	destroyed bool
	cache     map[string]int
}
fn (mut p IdempotentPipe) destroy() {
	if p.destroyed {
		return
	}
	p.destroyed = true
	unsafe { p.cache.free() }
}
struct NegIdempotent {
mut:
	freed bool
	cache map[string]int
}
fn (mut n NegIdempotent) free() {
	if !n.freed {
		unsafe { n.cache.free() }
		n.freed = true
	}
}
struct AlwaysActive {
mut:
	active bool = true
	cache  map[string]int
}
fn (mut a AlwaysActive) destroy() {
	if a.active {
		unsafe { a.cache.free() }
		a.active = false
	}
}
struct BranchBoth {
mut:
	has_data bool
	cache    map[string]int
}
fn (mut b BranchBoth) destroy() {
	if b.has_data {
		unsafe { b.cache.free() }
	} else {
		unsafe { b.cache.free() }
	}
}
'
		}
		'mem-nonowning-container-leak_bad.v' {
			'module demo
struct WithString {
	label string
}
struct WithSlice {
	data []u8
}
struct WithMap {
	items map[string]int
}
struct Transitive {
	inner WithSlice
}
struct WithDestroy {
	handle voidptr = unsafe { nil }
}
fn (mut w WithDestroy) destroy() {}
struct WithFree {
	handle voidptr = unsafe { nil }
}
fn (w &WithFree) free() {}
struct Cache[K, V] {}
struct SlotMap[T] {}
fn new_cache[K, V]() Cache[K, V] { return Cache[K, V]{} }
fn new_slot_map[T]() SlotMap[T] { return SlotMap[T]{} }
fn bad() {
	_ = Cache[string, u32]{}
	_ = Cache[u32, []u8]{}
	_ = Cache[u32, map[string]int]{}
	_ = SlotMap[WithString]{}
	_ = SlotMap[Transitive]{}
	_ = SlotMap[WithDestroy]{}
	_ = SlotMap[WithFree]{}
	_ = new_cache[u32, WithMap]()
	_ = new_slot_map[WithString]()
}
'
		}
		'mem-nonowning-container-leak_good.v' {
			'module demo
import ext.pkg
struct Pod {
	x u32
	y f64
}
struct WithString {
	label string
}
struct Cache[K, V] {}
struct SlotMap[T] {}
fn new_cache[K, V]() Cache[K, V] { return Cache[K, V]{} }
fn new_slot_map[T]() SlotMap[T] { return SlotMap[T]{} }
struct OtherBox[T] {}
fn good() {
	_ = Cache[u32, Pod]{}
	_ = SlotMap[u32]{}
	_ = SlotMap[Pod]{}
	_ = new_cache[u32, u64]()
	_ = new_slot_map[Pod]()
	_ = SlotMap[pkg.ExternalOpaque]{}
	_ = OtherBox[string]{}
	_ = SlotMap[&WithString]{}
}
'
		}
		else {
			error('unknown memory collections fixture: ${name}')
		}
	}
}

fn run_memory_collections_case(case_id string, test_name string, check_contains bool) {
	// Captured callbacks outlive the fixture arena.
	check := fn [case_id, check_contains] (mut ctx drift_v.DriftContext) ! {
		src_name := ctx.when_str(case_id, 'source')!
		gc_none := ctx.when_any(case_id, 'gc_none')!
		src := collections_fixture_src(src_name)!
		mut p := parser.Parser.new(&pref.Preferences{
			is_fmt:                         true
			preserve_comptime_conditionals: true
		})
		file := p.parse_text(src_name, src)
		assert p.diagnostics.len == 0, '${p.diagnostics}'
		version := ctx.when_str(case_id, 'v_version') or {
			msg := err.msg()
			unsafe {
				err.free()
				msg.free()
			}
			''
		}
		range := if version == '' {
			config.VersionRange{}
		} else {
			config.parse_v_version_range(version)!
		}
		policy := config.Policy{
			version:              2
			gc_none:              gc_none.bool()
			nonowning_containers: ['Cache', 'SlotMap', 'new_cache', 'new_slot_map']
			rules:                {
				'mem-generic-fixed-array-leak':     config.Severity.error
				'mem-iterator-receiver-leak':       config.Severity.error
				'mem-narrow-result-leak':           config.Severity.warn
				'mem-or-discard-codegen-bug':       config.Severity.error
				'mem-vcalloc-unchecked':            config.Severity.error
				'mem-unsigned-add-overflow':        config.Severity.error
				'mem-unsigned-mul-overflow':        config.Severity.error
				'mem-struct-reset-map-leak':        config.Severity.error
				'mem-conditional-map-destroy-leak': config.Severity.error
				'mem-nonowning-container-leak':     config.Severity.error
			}
			v_version:            version
			v_range:              range
		}
		findings := check_memory_rules(src_name, src, file, policy)
		defer {
			unsafe {
				policy.rules.free()
				(&array(&policy.nonowning_containers)).free()
				for finding in findings {
					finding.fingerprint.free()
				}
				findings.free()
			}
		}
		obs := collections_observation(findings)
		defer { unsafe { obs.free() } }
		ctx.check_projection(case_id, obs)!
		ctx.record_observation(case_id, json2.decode[json2.Any](obs)!)
		if check_contains {
			raw := ctx.then_any(case_id, 'rule_ids')!
			m := raw.as_map()
			c := m['contains'] or { return error('rule_ids must have a contains predicate') }
			if c.as_array().len != 1 {
				return error('rule_ids contains predicate must cover one rule')
			}
		}
	}
	mut scratch := arena.new(chunk_size: 4 * 1024 * 1024)
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	payload := flat.begin_payload_scope()
	defer { flat.end_payload_scope(payload) }
	res := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'vlint-rules-memory-collections'
		test:     'vlint.rules.memory_collections_rules_test#${test_name}'
		cases:    [case_id]
		level:    'unit'
	}, check) or { panic(err) }
	assert res == 'passed'
}

fn collections_observation(findings []config.Finding) string {
	mut ids := []u8{cap: findings.len * 51 + 2}
	ids << `[`
	mut has_err := false
	for i, f in findings {
		if i > 0 {
			ids << `,`
		}
		if f.severity == .error {
			has_err = true
		}
		ids << `"`
		for b in f.rule_id {
			ids << b
		}
		ids << `"`
	}
	ids << `]`
	ids_str := ids.bytestr()
	unsafe { ids.free() }
	defer { unsafe { ids_str.free() } }
	exit_code := if has_err { 1 } else { 0 }
	ok_str := if has_err { 'false' } else { 'true' }
	return '{"exit_code":${exit_code},"ok":${ok_str},"rule_ids":${ids_str},"diagnostic_count":${findings.len}}'
}

fn test_generic_fixed_array_leak_flags_memdup_on_v053() {
	run_memory_collections_case('mem-generic-fixed-array-leak-flags-generic-fixed-array-memdup-on-v053',
		'test_generic_fixed_array_leak_flags_memdup_on_v053', true)
}

fn test_generic_fixed_array_leak_allows_scalar_or_non_generic_fixed_arrays() {
	run_memory_collections_case('mem-generic-fixed-array-leak-allows-scalar-or-non-generic-fixed-arrays',
		'test_generic_fixed_array_leak_allows_scalar_or_non_generic_fixed_arrays', false)
}

fn test_generic_fixed_array_leak_excludes_v054() {
	run_memory_collections_case('mem-generic-fixed-array-leak-excludes-v054',
		'test_generic_fixed_array_leak_excludes_v054', false)
}

fn test_iterator_receiver_leak_flags_iterator_capturing_receiver_ref_on_v053() {
	run_memory_collections_case('mem-iterator-receiver-leak-flags-iterator-capturing-receiver-ref-on-v053',
		'test_iterator_receiver_leak_flags_iterator_capturing_receiver_ref_on_v053', true)
}

fn test_iterator_receiver_leak_allows_internal_pointer_capture() {
	run_memory_collections_case('mem-iterator-receiver-leak-allows-internal-pointer-capture',
		'test_iterator_receiver_leak_allows_internal_pointer_capture', false)
}

fn test_narrow_result_leak_flags_narrow_result_unwrap_with_owned_locals() {
	run_memory_collections_case('mem-narrow-result-leak-flags-narrow-result-unwrap-with-owned-locals',
		'test_narrow_result_leak_flags_narrow_result_unwrap_with_owned_locals', true)
}

fn test_narrow_result_leak_allows_isolated_helper_unwrap() {
	run_memory_collections_case('mem-narrow-result-leak-allows-isolated-helper-unwrap',
		'test_narrow_result_leak_allows_isolated_helper_unwrap', false)
}

fn test_or_discard_codegen_bug_flags_blank_discard_non_diverging_or_block() {
	run_memory_collections_case('mem-or-discard-codegen-bug-flags-blank-discard-non-diverging-or-block',
		'test_or_discard_codegen_bug_flags_blank_discard_non_diverging_or_block', true)
}

fn test_or_discard_codegen_bug_allows_if_guard_else_pattern() {
	run_memory_collections_case('mem-or-discard-codegen-bug-allows-if-guard-else-pattern',
		'test_or_discard_codegen_bug_allows_if_guard_else_pattern', false)
}

fn test_vcalloc_unchecked_flags_unchecked_vcalloc_mul_and_missing_nil() {
	run_memory_collections_case('mem-vcalloc-unchecked-flags-unchecked-vcalloc-mul-and-missing-nil',
		'test_vcalloc_unchecked_flags_unchecked_vcalloc_mul_and_missing_nil', true)
}

fn test_vcalloc_unchecked_allows_checked_vcalloc() {
	run_memory_collections_case('mem-vcalloc-unchecked-allows-checked-vcalloc',
		'test_vcalloc_unchecked_allows_checked_vcalloc', false)
}

fn test_unsigned_add_overflow_flags_unsigned_ceiling_add_overflow() {
	run_memory_collections_case('mem-unsigned-add-overflow-flags-unsigned-ceiling-add-overflow',
		'test_unsigned_add_overflow_flags_unsigned_ceiling_add_overflow', true)
}

fn test_unsigned_add_overflow_allows_remaining_headroom_comparison() {
	run_memory_collections_case('mem-unsigned-add-overflow-allows-remaining-headroom-comparison',
		'test_unsigned_add_overflow_allows_remaining_headroom_comparison', false)
}

fn test_narrow_result_leak_flags_direct_destroy_without_defer() {
	run_memory_collections_case('mem-narrow-result-leak-flags-direct-destroy-without-defer',
		'test_narrow_result_leak_flags_direct_destroy_without_defer', true)
}

fn test_narrow_result_leak_allows_if_guard_unwrap() {
	run_memory_collections_case('mem-narrow-result-leak-allows-if-guard-unwrap',
		'test_narrow_result_leak_allows_if_guard_unwrap', false)
}

fn test_unsigned_mul_overflow_flags_unsigned_ceiling_mul_overflow() {
	run_memory_collections_case('mem-unsigned-mul-overflow-flags-unsigned-ceiling-mul-overflow',
		'test_unsigned_mul_overflow_flags_unsigned_ceiling_mul_overflow', true)
}

fn collections_multifile_fixtures(name string) !map[string]string {
	return match name {
		'mem-generic-fixed-array-leak_transitive_bad_module' {
			{
				'tensor/shape.v':  'module tensor
pub struct Shape {
pub mut:
	dims [16]i64
	ndim int
}
'
				'tensor/layout.v': 'module tensor
pub struct TensorLayout {
pub mut:
	shp Shape
	off i64
}
'
				'tensor/tensor.v': 'module tensor
pub struct Tensor[T] {
pub mut:
	layout TensorLayout
	val    T
}
'
				'tensor/ops.v':    'module tensor
pub fn (mut t Tensor[T]) reset() {
	t.layout.off = 0
}
'
			}
		}
		'mem-generic-fixed-array-leak_transitive_good_module' {
			{
				'tensor/shape.v':  'module tensor
pub struct Shape {
pub mut:
	dims [16]i64
	ndim int
}
'
				'other/shape.v':   'module other
pub struct Shape {
pub mut:
	dims [16]i64
}
'
				'tensor/layout.v': 'module tensor
pub struct PtrLayout {
pub mut:
	shp &Shape = unsafe { nil }
}
pub struct SliceLayout {
pub mut:
	shps []Shape
}
pub struct CycleA {
pub mut:
	b CycleB
}
pub struct CycleB {
pub mut:
	a CycleA
}
pub struct ForeignWrap {
pub mut:
	ext other.Shape
}
'
				'tensor/tensor.v': 'module tensor
pub struct PtrTensor[T] {
pub mut:
	direct &Shape = unsafe { nil }
	inner  PtrLayout
	val    T
}
pub fn (mut t PtrTensor[T]) set(v T) { t.val = v }

pub struct SliceTensor[T] {
pub mut:
	direct []Shape
	inner  SliceLayout
	val    T
}
pub fn (mut t SliceTensor[T]) set(v T) { t.val = v }

pub struct CycleTensor[T] {
pub mut:
	a   CycleA
	val T
}
pub fn (mut t CycleTensor[T]) set(v T) { t.val = v }

pub struct UnknownTensor[T] {
pub mut:
	ext ForeignWrap
	raw UnknownExternal
	val T
}
pub fn (mut t UnknownTensor[T]) set(v T) { t.val = v }

pub struct ReadOnlyTensor[T] {
pub:
	shp Shape
	val T
}

pub struct NonGenericOwner {
pub mut:
	shp Shape
}
pub fn (mut n NonGenericOwner) clear() { n.shp.ndim = 0 }
'
			}
		}
		else {
			error('unknown memory collections multifile fixture: ${name}')
		}
	}
}

fn run_memory_collections_multifile_case(case_id string, test_name string, check_contains bool) {
	check := fn [case_id, check_contains] (mut ctx drift_v.DriftContext) ! {
		src_name := ctx.when_str(case_id, 'source')!
		gc_none := ctx.when_any(case_id, 'gc_none')!
		files := collections_multifile_fixtures(src_name)!
		defer { unsafe { files.free() } }
		version := ctx.when_str(case_id, 'v_version') or {
			msg := err.msg()
			unsafe {
				err.free()
				msg.free()
			}
			''
		}
		range := if version == '' {
			config.VersionRange{}
		} else {
			config.parse_v_version_range(version)!
		}
		policy := config.Policy{
			version:   2
			gc_none:   gc_none.bool()
			rules:     {
				'mem-generic-fixed-array-leak': config.Severity.error
			}
			v_version: version
			v_range:   range
		}
		defer { unsafe { policy.rules.free() } }
		mut paths := []string{cap: files.len}
		defer { unsafe { (&array(&paths)).free() } }
		for path, _ in files {
			paths << path
		}
		paths.sort()
		mut parsed := []&flat.FlatAst{cap: paths.len}
		defer { unsafe { (&array(&parsed)).free() } }
		mut layouts := StructLayouts{}
		defer { layouts.free() }
		prefs := &pref.Preferences{
			is_fmt:                         true
			preserve_comptime_conditionals: true
		}
		for path in paths {
			mut p := parser.Parser.new(prefs)
			ast := p.parse_text(path, files[path])
			assert p.diagnostics.len == 0, '${path}: ${p.diagnostics}'
			parsed << ast
			layouts.collect(path, ast)
		}
		mut all_findings := []config.Finding{cap: 8}
		unsafe { all_findings.flags.set(.noslices) }
		defer {
			unsafe {
				for finding in all_findings {
					finding.fingerprint.free()
				}
				all_findings.free()
			}
		}
		for i, path in paths {
			found := check_memory_rules_with_layouts(path, files[path], parsed[i], policy, &layouts)
			for f in found {
				all_findings << f
			}
			unsafe { found.free() }
		}
		obs := collections_observation(all_findings)
		defer { unsafe { obs.free() } }
		ctx.check_projection(case_id, obs)!
		ctx.record_observation(case_id, json2.decode[json2.Any](obs)!)
		if check_contains {
			raw := ctx.then_any(case_id, 'rule_ids')!
			m := raw.as_map()
			c := m['contains'] or { return error('rule_ids must have a contains predicate') }
			if c.as_array().len != 1 {
				return error('rule_ids contains predicate must cover one rule')
			}
		}
	}
	mut scratch := arena.new(chunk_size: 8 * 1024 * 1024)
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	payload := flat.begin_payload_scope()
	defer { flat.end_payload_scope(payload) }
	res := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'vlint-rules-memory-collections'
		test:     'vlint.rules.memory_collections_rules_test#${test_name}'
		cases:    [case_id]
		level:    'unit'
	}, check) or { panic(err) }
	assert res == 'passed'
}

fn test_unsigned_mul_overflow_allows_div_ceiling_and_constant_factor() {
	run_memory_collections_case('mem-unsigned-mul-overflow-allows-div-ceiling-and-constant-factor',
		'test_unsigned_mul_overflow_allows_div_ceiling_and_constant_factor', false)
}

fn test_generic_fixed_array_leak_flags_transitive_value_fields_across_module_files() {
	run_memory_collections_multifile_case('mem-generic-fixed-array-leak-flags-transitive-value-fields-across-module-files',
		'test_generic_fixed_array_leak_flags_transitive_value_fields_across_module_files', true)
}

fn test_generic_fixed_array_leak_stops_on_ptr_slice_cycle_and_unknown_types() {
	run_memory_collections_multifile_case('mem-generic-fixed-array-leak-stops-on-ptr-slice-cycle-and-unknown-types',
		'test_generic_fixed_array_leak_stops_on_ptr_slice_cycle_and_unknown_types', false)
}

fn test_generic_fixed_array_leak_transitive_respects_gc_default() {
	run_memory_collections_multifile_case('mem-generic-fixed-array-leak-transitive-respects-gc-default',
		'test_generic_fixed_array_leak_transitive_respects_gc_default', false)
}

fn test_generic_fixed_array_leak_transitive_excludes_v054() {
	run_memory_collections_multifile_case('mem-generic-fixed-array-leak-transitive-excludes-v054',
		'test_generic_fixed_array_leak_transitive_excludes_v054', false)
}

fn test_generic_fixed_array_leak_embedded_option_and_cross_dir_isolation() {
	mut scratch := arena.new(chunk_size: 4 * 1024 * 1024)
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	payload := flat.begin_payload_scope()
	defer { flat.end_payload_scope(payload) }
	policy := config.Policy{
		version:   2
		gc_none:   true
		v_version: '0.5.3'
		v_range:   config.parse_v_version_range('0.5.3') or { panic(err) }
		rules:     {
			'mem-generic-fixed-array-leak': config.Severity.error
		}
	}
	defer { unsafe { policy.rules.free() } }
	files := {
		'dir_a/shape.v':  'module tensor
pub struct Shape {
	dims [16]i64
}
pub struct EmbeddedLayout {
	Shape
}
pub struct Inner[U] {
	dims [8]i64
	u    U
}
pub struct EmbeddedTensor[T] {
	EmbeddedLayout
	opt_val   ?Shape
	opt_ptr   ?&Shape
	opt_slice ?[]Shape
	mid       Inner[T]
	val       T
}
pub fn (mut t EmbeddedTensor[T]) touch(v T) { t.val = v }
'
		'dir_b/tensor.v': 'module tensor
pub struct IsolatedTensor[T] {
	shp Shape
	val T
}
pub fn (mut t IsolatedTensor[T]) touch(v T) { t.val = v }
'
	}
	defer { unsafe { files.free() } }
	mut layouts := StructLayouts{}
	defer { layouts.free() }
	mut parsed := []&flat.FlatAst{cap: 2}
	defer { unsafe { (&array(&parsed)).free() } }
	prefs := &pref.Preferences{
		is_fmt:                         true
		preserve_comptime_conditionals: true
	}
	pair := ['dir_a/shape.v', 'dir_b/tensor.v']!
	for path in pair {
		mut p := parser.Parser.new(prefs)
		ast := p.parse_text(path, files[path])
		assert p.diagnostics.len == 0
		parsed << ast
		layouts.collect(path, ast)
	}
	a_findings := check_memory_rules_with_layouts('dir_a/shape.v', files['dir_a/shape.v'],
		parsed[0], policy, &layouts)
	defer {
		unsafe {
			for f in a_findings {
				f.fingerprint.free()
			}
			a_findings.free()
		}
	}
	// EmbeddedLayout, opt_val (?Shape), and mid (Inner[T]) trigger; opt_ptr and opt_slice do not.
	assert a_findings.len == 3
	assert a_findings[0].message.contains('EmbeddedLayout -> Shape')
	assert a_findings[1].message.contains('via Shape')
	assert a_findings[2].message.contains('via Inner')

	// dir_b/tensor.v shares the module name but lives in a separate directory: Shape is unknown there.
	b_findings := check_memory_rules_with_layouts('dir_b/tensor.v', files['dir_b/tensor.v'],
		parsed[1], policy, &layouts)
	defer { unsafe { b_findings.free() } }
	assert b_findings.len == 0
}

fn test_struct_reset_map_leak_flags_reset_with_direct_and_transitive_map() {
	run_memory_collections_case('mem-struct-reset-map-leak-flags-reset-with-direct-and-transitive-map',
		'test_struct_reset_map_leak_flags_reset_with_direct_and_transitive_map', true)
}

fn test_struct_reset_map_leak_allows_non_map_optional_and_pointer_structs() {
	run_memory_collections_case('mem-struct-reset-map-leak-allows-non-map-optional-and-pointer-structs',
		'test_struct_reset_map_leak_allows_non_map_optional_and_pointer_structs', false)
}

fn test_struct_reset_map_leak_respects_gc_default() {
	run_memory_collections_case('mem-struct-reset-map-leak-respects-gc-default',
		'test_struct_reset_map_leak_respects_gc_default', false)
}

fn test_conditional_map_destroy_leak_flags_default_skipped_map_teardown() {
	run_memory_collections_case('mem-conditional-map-destroy-leak-flags-default-skipped-map-teardown',
		'test_conditional_map_destroy_leak_flags_default_skipped_map_teardown', true)
}

fn test_conditional_map_destroy_leak_allows_idempotent_pointer_and_unconditional_teardown() {
	run_memory_collections_case('mem-conditional-map-destroy-leak-allows-idempotent-pointer-and-unconditional-teardown',
		'test_conditional_map_destroy_leak_allows_idempotent_pointer_and_unconditional_teardown',
		false)
}

fn test_conditional_map_destroy_leak_respects_gc_default() {
	run_memory_collections_case('mem-conditional-map-destroy-leak-respects-gc-default',
		'test_conditional_map_destroy_leak_respects_gc_default', false)
}

fn test_map_default_init_rules_cross_module_and_edge_cases() {
	mut scratch := arena.new(chunk_size: 4 * 1024 * 1024)
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	payload := flat.begin_payload_scope()
	defer { flat.end_payload_scope(payload) }
	policy := config.Policy{
		version:   2
		gc_none:   true
		v_version: '0.5.3'
		v_range:   config.parse_v_version_range('0.5.3') or { panic(err) }
		rules:     {
			'mem-struct-reset-map-leak':        config.Severity.error
			'mem-conditional-map-destroy-leak': config.Severity.error
		}
	}
	defer { unsafe { policy.rules.free() } }
	files := {
		'core/text/atlas.v':                'module text
pub struct GlyphAtlasPacker {
mut:
	entries map[u64]int
}
pub fn (mut p GlyphAtlasPacker) destroy() {
	unsafe { p.entries.free() }
}
'
		'runtime/compositor/text_engine.v': 'module compositor
import core.text
pub struct TextEngine {
pub mut:
	has_font bool
mut:
	packer  text.GlyphAtlasPacker
	metrics map[u64]int
}
pub fn (mut te TextEngine) destroy() {
	if te.has_font {
		te.packer.destroy()
		unsafe { te.metrics.free() }
	}
	te = TextEngine{}
}
pub struct SafeFixedArray {
mut:
	buckets [2]map[string]int
}
pub fn (mut sf SafeFixedArray) destroy() {
	for i in 0 .. 2 {
		unsafe { sf.buckets[i].free() }
	}
}
pub struct BadFixedArray {
mut:
	ready   bool
	buckets [2]map[string]int
}
pub fn (mut bf BadFixedArray) destroy() {
	if bf.ready {
		for i in 0 .. 2 {
			unsafe { bf.buckets[i].free() }
		}
	}
	bf = BadFixedArray{}
}
pub struct EarlyCleanupOk {
mut:
	ready bool
	items map[string]int
}
pub fn (mut ec EarlyCleanupOk) destroy() {
	if !ec.ready {
		unsafe { ec.items.free() }
		return
	}
	unsafe { ec.items.free() }
}
pub struct PointerNilGuardBad {
mut:
	handle  voidptr = unsafe { nil }
	entries map[string]int
}
pub fn (mut pg PointerNilGuardBad) destroy() {
	if pg.handle != unsafe { nil } {
		unsafe { pg.entries.free() }
	}
}
'
	}
	defer { unsafe { files.free() } }
	mut layouts := StructLayouts{}
	defer { layouts.free() }
	mut parsed := []&flat.FlatAst{cap: 2}
	defer { unsafe { (&array(&parsed)).free() } }
	prefs := &pref.Preferences{
		is_fmt:                         true
		preserve_comptime_conditionals: true
	}
	pair := ['core/text/atlas.v', 'runtime/compositor/text_engine.v']!
	for path in pair {
		mut p := parser.Parser.new(prefs)
		ast := p.parse_text(path, files[path])
		assert p.diagnostics.len == 0
		parsed << ast
		layouts.collect(path, ast)
	}
	atlas_findings := check_memory_rules_with_layouts('core/text/atlas.v', files['core/text/atlas.v'],
		parsed[0], policy, &layouts)
	defer { unsafe { atlas_findings.free() } }
	assert atlas_findings.len == 0

	te_findings := check_memory_rules_with_layouts('runtime/compositor/text_engine.v',
		files['runtime/compositor/text_engine.v'], parsed[1], policy, &layouts)
	defer {
		unsafe {
			for f in te_findings {
				f.fingerprint.free()
			}
			te_findings.free()
		}
	}
	// TextEngine: 2 conditional (packer, metrics) + 1 reset
	// SafeFixedArray: 0
	// BadFixedArray: 1 conditional (buckets) + 1 reset
	// EarlyCleanupOk: 0
	// PointerNilGuardBad: 1 conditional (entries)
	assert te_findings.len == 6
	mut reset_count := 0
	mut cond_count := 0
	for f in te_findings {
		if f.rule_id == 'mem-struct-reset-map-leak' {
			reset_count++
		} else if f.rule_id == 'mem-conditional-map-destroy-leak' {
			cond_count++
		}
	}
	assert reset_count == 2
	assert cond_count == 4
}

fn test_nonowning_container_leak_flags_heap_owning_type_args() {
	run_memory_collections_case('mem-nonowning-container-leak-flags-heap-owning-type-args',
		'test_nonowning_container_leak_flags_heap_owning_type_args', true)
}

fn test_nonowning_container_leak_allows_pod_external_and_unconfigured() {
	run_memory_collections_case('mem-nonowning-container-leak-allows-pod-external-and-unconfigured',
		'test_nonowning_container_leak_allows_pod_external_and_unconfigured', false)
}

fn test_nonowning_container_leak_respects_gc_default() {
	run_memory_collections_case('mem-nonowning-container-leak-respects-gc-default',
		'test_nonowning_container_leak_respects_gc_default', false)
}

fn test_nonowning_container_leak_positive_and_negative_cases() {
	mut scratch := arena.new(chunk_size: 8 * 1024 * 1024)
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	payload := flat.begin_payload_scope()
	defer { flat.end_payload_scope(payload) }
	src_owned := 'module demo
import ext.pkg
struct Pod {
	x u32
	y f64
}
struct WithString {
	label string
}
struct WithSlice {
	data []u8
}
struct WithMap {
	items map[string]int
}
struct Transitive {
	inner WithSlice
}
struct WithDestroy {
	handle voidptr = unsafe { nil }
}
fn (mut w WithDestroy) destroy() {}
struct WithFree {
	handle voidptr = unsafe { nil }
}
fn (w &WithFree) free() {}
struct Cache[K, V] {}
struct SlotMap[T] {}
fn new_cache[K, V]() Cache[K, V] { return Cache[K, V]{} }
fn new_slot_map[T]() SlotMap[T] { return SlotMap[T]{} }
struct OtherBox[T] {}
fn bad() {
	_ = Cache[string, u32]{}
	_ = Cache[u32, []u8]{}
	_ = Cache[u32, map[string]int]{}
	_ = SlotMap[WithString]{}
	_ = SlotMap[Transitive]{}
	_ = SlotMap[WithDestroy]{}
	_ = SlotMap[WithFree]{}
	_ = new_cache[u32, WithMap]()
	_ = new_slot_map[WithString]()
}
fn good() {
	_ = Cache[u32, Pod]{}
	_ = SlotMap[u32]{}
	_ = SlotMap[Pod]{}
	_ = new_cache[u32, u64]()
	_ = new_slot_map[Pod]()
	_ = SlotMap[pkg.ExternalOpaque]{}
	_ = OtherBox[string]{}
	_ = SlotMap[&WithString]{}
}
'
	mut p := parser.Parser.new(&pref.Preferences{
		is_fmt:                         true
		preserve_comptime_conditionals: true
	})
	ast := p.parse_text('containers.v', src_owned)
	assert p.diagnostics.len == 0, '${p.diagnostics}'
	policy := config.Policy{
		version:              2
		gc_none:              true
		nonowning_containers: ['Cache', 'SlotMap', 'new_cache', 'new_slot_map']
		rules:                {
			'mem-nonowning-container-leak': config.Severity.error
		}
	}
	defer {
		unsafe {
			policy.rules.free()
			(&array(&policy.nonowning_containers)).free()
		}
	}
	findings := check_memory_rules('containers.v', src_owned, ast, policy)
	defer {
		unsafe {
			for f in findings {
				f.fingerprint.free()
			}
			findings.free()
		}
	}
	assert findings.len == 9, 'expected 9 findings, got ${findings.len}: ${findings}'
	for f in findings {
		assert f.rule_id == 'mem-nonowning-container-leak'
	}

	// Empty policy list produces zero findings (mechanism/policy separation).
	empty_pol := config.Policy{
		version: 2
		gc_none: true
		rules:   {
			'mem-nonowning-container-leak': config.Severity.error
		}
	}
	defer { unsafe { empty_pol.rules.free() } }
	empty_findings := check_memory_rules('containers.v', src_owned, ast, empty_pol)
	defer { unsafe { empty_findings.free() } }
	assert empty_findings.len == 0

	// gc_none = false produces zero findings.
	gc_pol := config.Policy{
		version:              2
		gc_none:              false
		nonowning_containers: ['Cache', 'SlotMap', 'new_cache', 'new_slot_map']
		rules:                {
			'mem-nonowning-container-leak': config.Severity.error
		}
	}
	defer {
		unsafe {
			gc_pol.rules.free()
			(&array(&gc_pol.nonowning_containers)).free()
		}
	}
	gc_findings := check_memory_rules('containers.v', src_owned, ast, gc_pol)
	defer { unsafe { gc_findings.free() } }
	assert gc_findings.len == 0
}

fn test_nonowning_container_leak_cross_module_and_qualified_match() {
	mut scratch := arena.new(chunk_size: 8 * 1024 * 1024)
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	payload := flat.begin_payload_scope()
	defer { flat.end_payload_scope(payload) }
	files := {
		'pkg/types/types.v': 'module types
pub struct Owned {
	name string
}
pub struct Pod {
	id u32
}
'
		'pkg/slot/slot.v':   'module slot
pub struct SlotMap[T] {}
pub fn new_slot_map[T]() SlotMap[T] { return SlotMap[T]{} }
'
		'pkg/app/app.v':     'module app
import pkg.types as ty
import pkg.slot as sm
fn run() {
	_ = sm.SlotMap[ty.Owned]{}
	_ = sm.new_slot_map[ty.Owned]()
	_ = sm.SlotMap[ty.Pod]{}
}
'
	}
	defer { unsafe { files.free() } }
	paths := ['pkg/types/types.v', 'pkg/slot/slot.v', 'pkg/app/app.v']!
	mut layouts := StructLayouts{}
	defer { layouts.free() }
	mut parsed := []&flat.FlatAst{cap: paths.len}
	defer { unsafe { (&array(&parsed)).free() } }
	prefs := &pref.Preferences{
		is_fmt:                         true
		preserve_comptime_conditionals: true
	}
	for path in paths {
		mut p := parser.Parser.new(prefs)
		ast := p.parse_text(path, files[path])
		assert p.diagnostics.len == 0, '${path}: ${p.diagnostics}'
		parsed << ast
		layouts.collect(path, ast)
	}
	pol := config.Policy{
		version:              2
		gc_none:              true
		nonowning_containers: ['pkg.slot.SlotMap', 'pkg.slot.new_slot_map']
		rules:                {
			'mem-nonowning-container-leak': config.Severity.error
		}
	}
	defer {
		unsafe {
			pol.rules.free()
			(&array(&pol.nonowning_containers)).free()
		}
	}
	findings := check_memory_rules_with_layouts('pkg/app/app.v', files['pkg/app/app.v'], parsed[2],
		pol, &layouts)
	defer {
		unsafe {
			for f in findings {
				f.fingerprint.free()
			}
			findings.free()
		}
	}
	assert findings.len == 2, 'expected 2 cross-module findings, got ${findings.len}'
	for f in findings {
		assert f.rule_id == 'mem-nonowning-container-leak'
	}
}

const narrow_result_negated_propagate_src = 'module demo
struct Owner {
mut:
	raw &u8 = unsafe { nil }
}
fn (mut o Owner) destroy() {}
fn same_text(a string, b string) !bool {
	return a == b
}
fn run(a string, b string) ! {
	mut o := Owner{}
	defer { o.destroy() }
	if !same_text(a, b)! {
		return error("mismatch")
	}
}
'

fn test_narrow_result_leak_prefix_expr_negated_propagate() {
	src := narrow_result_negated_propagate_src
	prefs := &pref.Preferences{
		is_fmt:                         true
		preserve_comptime_conditionals: true
	}
	mut p := parser.Parser.new(prefs)
	ast := p.parse_text('demo/compile.v', src)
	assert p.diagnostics.len == 0, '${p.diagnostics}'
	pol := config.Policy{
		version:   2
		gc_none:   true
		v_version: '0.5.3'
		v_range:   config.parse_v_version_range('0.5.3') or { panic(err) }
		rules:     {
			'mem-narrow-result-leak': config.Severity.warn
		}
	}
	defer { unsafe { pol.rules.free() } }
	findings := check_memory_rules('demo/compile.v', src, ast, pol)
	defer {
		unsafe {
			for f in findings {
				f.fingerprint.free()
			}
			findings.free()
		}
	}
	assert findings.len == 1, 'expected 1 finding for !same_text(a, b)!, got ${findings.len}'
	assert findings[0].rule_id == 'mem-narrow-result-leak'
	assert findings[0].line == 13
	run_memory_collections_case('mem-narrow-result-leak-flags-negated-prefix-propagate-unwrap',
		'test_narrow_result_leak_prefix_expr_negated_propagate', true)
}
