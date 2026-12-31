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
		'mem-probe-loop-hazard_bad.v' {
			'module demo
fn lookup(t []int, keys []int, key int, hash int, mask int) int {
	mut idx := hash & mask
	for {
		slot := t[idx]
		if slot < 0 {
			return -1
		}
		if keys[slot] == key {
			return slot
		}
		idx = (idx + 1) & mask
	}
	return -1
}
fn insert(mut t []int, v int, n int) {
	mut i := v % n
	for {
		if t[i] == 0 {
			t[i] = v
			return
		}
		i = (i + 1) % n
	}
}
fn skip(t []int, hash int, mask int) int {
	mut i := hash & mask
	for t[i] != 0 {
		i = (i + 1) & mask
	}
	return i
}
'
		}
		'mem-probe-loop-hazard_good.v' {
			'module demo
struct Table {
mut:
	slots []int
	mask  int
}
fn ranged(t []int, key int, mask int) int {
	mut i := key & mask
	for _ in 0 .. t.len {
		if t[i] == key {
			return i
		}
		i = (i + 1) & mask
	}
	return -1
}
fn c_style(t []int, key int, mask int) int {
	mut i := key & mask
	for n := 0; n <= mask; n++ {
		if t[i] == key {
			return i
		}
		i = (i + 1) & mask
	}
	return -1
}
fn counted_exit(t []int, key int, mask int) int {
	mut i := key & mask
	mut probes := 0
	for {
		if t[i] == key {
			return i
		}
		probes++
		if probes > mask {
			break
		}
		i = (i + 1) & mask
	}
	return -1
}
fn counted_cond(t []int, mask int) int {
	mut i := 0
	mut probes := 0
	for probes < t.len && t[i] != 0 {
		probes += 1
		i = (i + 1) % t.len
	}
	return i
}
fn counted_down(t []int, key int, mask int) int {
	mut i := key & mask
	mut budget := t.len
	for {
		if t[i] == key {
			return i
		}
		budget--
		if budget == 0 {
			return -1
		}
		i = (i + 1) & mask
	}
	return -1
}
fn (tb &Table) from_start(key int) int {
	start := key & tb.mask
	mut i := start
	for {
		if tb.slots[i] == key {
			return i
		}
		i = (i + 1) & tb.mask
		if i == start {
			break
		}
	}
	return -1
}
fn (tb &Table) until_start(key int) int {
	mut i := key & tb.mask
	for tb.slots[i] != key && i != ((key - 1) & tb.mask) {
		i = (i + 1) & tb.mask
	}
	return i
}
'
		}
		'mem-probe-loop-hazard_ring.v' {
			'module demo
struct Ring {
mut:
	buf   []int
	head  int
	tail  int
	count int
	mask  int
}
fn (mut r Ring) drain() int {
	mut sum := 0
	for r.count > 0 {
		sum += r.buf[r.head]
		r.head = (r.head + 1) & r.mask
		r.count--
	}
	return sum
}
fn (mut r Ring) drain_to_tail() int {
	mut sum := 0
	for r.head != r.tail {
		sum += r.buf[r.head]
		r.head = (r.head + 1) & r.mask
	}
	return sum
}
fn (mut r Ring) take(want int) []int {
	mut out := []int{cap: want}
	for out.len < want {
		out << r.buf[r.head]
		r.head = (r.head + 1) % r.buf.len
	}
	return out
}
fn (mut r Ring) pop_until_empty() {
	for {
		if r.count == 0 {
			break
		}
		println(r.buf[r.head])
		r.head = (r.head + 1) & r.mask
		r.count -= 1
	}
}
fn (mut r Ring) pop() int {
	return 0
}
fn consume(mut q Ring, mut jobs []int) {
	mut i := 0
	for !q.is_empty() {
		println(jobs[i])
		i = (i + 1) % jobs.len
		q.pop()
	}
	for jobs.len > 0 {
		println(jobs[i])
		i = (i + 1) % jobs.len
		jobs.delete(i)
	}
}
fn bfs(mut queue []int, start int, n int) {
	mut head := 0
	mut tail := 1
	queue[0] = start
	for head != tail {
		node := queue[head]
		head = (head + 1) % n
		if node > 0 {
			queue[tail] = node - 1
			tail = (tail + 1) % n
		}
	}
}
fn event_loop(mut r Ring, fd int) {
	for {
		C.read(fd, &r.buf[r.head], 1)
		r.head = (r.head + 1) & r.mask
		println(r.buf[r.head])
	}
}
fn receive_loop(events chan int, mut log []int) {
	mut i := 0
	for {
		log[i] += <-events
		i = (i + 1) & 63
	}
}
fn wait_loop(mut r Ring) {
	mut i := 0
	for {
		r.wait_for_event()
		println(r.buf[i])
		i = (i + 1) & r.mask
	}
}
'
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
		'mem-map-delete-exit-leak_bad.v' {
			'module demo
fn step() ! {}
fn return_after_delete(mut m map[int]int) bool {
	for k, _ in m {
		m.delete(k)
		if k > 0 {
			return true
		}
	}
	return false
}
fn return_before_delete(mut m map[int]int) bool {
	for k, v in m {
		if v == 0 {
			return true
		}
		m.delete(k)
	}
	return false
}
fn propagate(mut m map[int]int) ! {
	for k, _ in m {
		step()!
		m.delete(k)
	}
}
fn continue_outer(mut m map[int]int, rounds int) {
	outer: for _ in 0 .. rounds {
		for k, v in m {
			if v > 0 {
				m.delete(k)
				continue outer
			}
		}
	}
}
'
		}
		'mem-map-delete-exit-leak_good.v' {
			'module demo
fn break_after_delete(mut m map[int]int) {
	for k, _ in m {
		m.delete(k)
		break
	}
}
fn full_pass(mut m map[int]int) {
	for k, v in m {
		if v == 0 {
			m.delete(k)
			continue
		}
	}
}
fn delete_on_other_map(m map[int]int, mut seen map[int]int) bool {
	for k, _ in m {
		seen.delete(k)
		if k > 0 {
			return true
		}
	}
	return false
}
fn return_after_loop(mut m map[int]int) bool {
	mut found := false
	for k, _ in m {
		m.delete(k)
		found = true
		break
	}
	return found
}
fn return_without_delete(m map[int]int) int {
	for k, _ in m {
		return k
	}
	return 0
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
				'mem-map-delete-exit-leak':         config.Severity.error
				'mem-probe-loop-hazard':            config.Severity.warn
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

fn test_map_delete_exit_leak_flags_every_early_exit_from_snapshot_loop() {
	run_memory_collections_case('mem-map-delete-exit-leak-flags-every-early-exit-from-snapshot-loop',
		'test_map_delete_exit_leak_flags_every_early_exit_from_snapshot_loop', true)
}

fn test_map_delete_exit_leak_allows_break_full_pass_and_other_map() {
	run_memory_collections_case('mem-map-delete-exit-leak-allows-break-full-pass-and-other-map',
		'test_map_delete_exit_leak_allows_break_full_pass_and_other_map', false)
}

fn test_map_delete_exit_leak_respects_gc_default() {
	run_memory_collections_case('mem-map-delete-exit-leak-respects-gc-default',
		'test_map_delete_exit_leak_respects_gc_default', false)
}

fn test_map_delete_exit_leak_excludes_v054() {
	run_memory_collections_case('mem-map-delete-exit-leak-excludes-v054',
		'test_map_delete_exit_leak_excludes_v054', false)
}

// assert_map_delete_exits lints src and compares the lines marked `// exit` with the findings.
fn assert_map_delete_exits(src string) {
	mut scratch := arena.new(chunk_size: 4 * 1024 * 1024)
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	payload := flat.begin_payload_scope()
	defer { flat.end_payload_scope(payload) }
	mut p := parser.Parser.new(&pref.Preferences{
		is_fmt:                         true
		preserve_comptime_conditionals: true
	})
	file := p.parse_text('demo.v', src)
	assert p.diagnostics.len == 0, '${p.diagnostics}'
	policy := config.Policy{
		version:   2
		gc_none:   true
		v_version: '0.5.3'
		v_range:   config.parse_v_version_range('0.5.3') or { panic(err) }
		rules:     {
			'mem-map-delete-exit-leak': config.Severity.error
		}
	}
	findings := check_memory_rules('demo.v', src, file, policy)
	mut want := []int{cap: 64}
	for i, line in src.split_into_lines() {
		if line.ends_with('// exit') {
			want << i + 1
		}
	}
	mut got := []int{cap: 64}
	for f in findings {
		assert f.rule_id == 'mem-map-delete-exit-leak'
		got << f.line
	}
	got.sort()
	assert got == want, 'got ${got} want ${want}\n${src}'
	lines := src.split_into_lines()
	for f in findings {
		assert f.fingerprint == config.make_fingerprint('demo.v', f.rule_id, lines[f.line - 1])
	}
}

// Exits on one line share its fingerprint, each owning its own copy.
fn test_map_delete_exit_leak_fingerprints_every_exit_on_a_line() {
	mut scratch := arena.new(chunk_size: 4 * 1024 * 1024)
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	payload := flat.begin_payload_scope()
	defer { flat.end_payload_scope(payload) }
	src := 'module demo\r\nfn run(mut m map[int]int) int {\r\n\tfor k, _ in m {\r\n\t\tm.delete(k)\r\n\t\tif k == 0 { return 1 } else { return 2 }\r\n\t}\r\n\treturn 0\r\n}'
	mut p := parser.Parser.new(&pref.Preferences{
		is_fmt:                         true
		preserve_comptime_conditionals: true
	})
	file := p.parse_text('demo.v', src)
	assert p.diagnostics.len == 0, '${p.diagnostics}'
	policy := config.Policy{
		version:   2
		gc_none:   true
		v_version: '0.5.3'
		v_range:   config.parse_v_version_range('0.5.3') or { panic(err) }
		rules:     {
			'mem-map-delete-exit-leak': config.Severity.error
		}
	}
	findings := check_memory_rules('demo.v', src, file, policy)
	assert findings.len == 2
	want := config.make_fingerprint('demo.v', 'mem-map-delete-exit-leak',
		'if k == 0 { return 1 } else { return 2 }')
	for f in findings {
		assert f.line == 5
		assert f.fingerprint == want
	}
	assert findings[0].col < findings[1].col
	assert findings[0].fingerprint.str != findings[1].fingerprint.str
}

fn test_map_delete_exit_leak_flags_option_propagation() {
	assert_map_delete_exits('module demo
fn find(k int) ?int { return k }
fn run(mut m map[int]int, last ?int) ? {
	for k, _ in m {
		m.delete(k)
		x := find(k)? // exit
		y := last? // exit
		_ = x + y
	}
}
')
}

fn test_map_delete_exit_leak_reports_one_finding_per_statement() {
	assert_map_delete_exits('module demo
fn find(k int) !int { return k }
fn run(mut m map[int]int) !int {
	for k, _ in m {
		m.delete(k)
		x := find(k)! + find(find(k)!)! // exit
		return find(x)! // exit
	}
	return 0
}
')
}

fn test_map_delete_exit_leak_flags_return_inside_or_block() {
	assert_map_delete_exits('module demo
fn find(k int) !int { return k }
fn run(mut m map[int]int) int {
	for k, _ in m {
		m.delete(k)
		x := find(k) or { 0 }
		y := find(x) or { continue }
		z := find(y) or { break }
		_ := find(z) or {
			return -1 // exit
		}
	}
	return find(0) or { 0 }
}
')
}

// Without a result type a propagation panics, so nothing outlives the loop.
fn test_map_delete_exit_leak_allows_panicking_propagation() {
	assert_map_delete_exits('module main
fn find(k int) !int { return k }
fn main() {
	mut m := map[int]int{}
	for k, _ in m {
		m.delete(k)
		_ := find(k)!
	}
}
')
}

fn test_map_delete_exit_leak_flags_exits_inside_nested_array_loop() {
	assert_map_delete_exits('module demo
fn run(mut m map[int]int, xs []int) !bool {
	for k, _ in m {
		for x in xs {
			if x == 0 {
				break
			}
			if x == 1 {
				continue
			}
			if x == 2 {
				return true // exit
			}
		}
		inner: for x in xs {
			for y in xs {
				if x == y {
					continue inner
				}
				break inner
			}
		}
		m.delete(k)
	}
	return false
}
')
}

// V puts the target of a labelled break after the release, even for the loop itself.
fn test_map_delete_exit_leak_follows_labelled_jump_targets() {
	assert_map_delete_exits('module demo
fn run(mut m map[int]int, xs []int) {
	top: for _ in xs {
		mid: for k, _ in m {
			m.delete(k)
			for x in xs {
				if x == 0 {
					continue mid
				}
				if x == 1 {
					break mid // exit
				}
				if x == 2 {
					continue top // exit
				}
				break top // exit
			}
		}
	}
	other: for x in xs {
		if x == 0 {
			break other
		}
	}
}
')
}

fn test_map_delete_exit_leak_reports_nested_map_loops_once() {
	assert_map_delete_exits('module demo
fn run(mut a map[int]int, mut b map[int]int) int {
	for k, _ in a {
		for j, _ in b {
			a.delete(k)
			b.delete(j)
			return j // exit
		}
	}
	for k, _ in a {
		for j, _ in b {
			if j == k {
				return j // exit
			}
		}
		a.delete(k)
	}
	for k, _ in a {
		for j, _ in a {
			a.delete(j)
		}
		if k == 0 {
			return k // exit
		}
	}
	outer: for k, _ in a {
		for j, _ in b {
			b.delete(j)
			if j == k {
				continue outer // exit
			}
		}
	}
	for k, _ in a {
		for j, _ in b {
			a.delete(k)
			if j == 0 {
				break
			}
		}
	}
	return 0
}
')
}

fn test_map_delete_exit_leak_keeps_function_literals_apart() {
	assert_map_delete_exits('module demo
fn run(mut m map[int]int) int {
	for k, _ in m {
		drop := fn [mut m] (key int) {
			m.delete(key)
		}
		drop(k)
		return k
	}
	for k, _ in m {
		m.delete(k)
		same := fn (x int) bool {
			return x == 0
		}
		_ = same(k)
	}
	walk := fn (mut inner map[int]int) int {
		for k, _ in inner {
			inner.delete(k)
			return k // exit
		}
		return 0
	}
	return walk(mut m)
}
')
}

// A `mut` capture of a value holds the map itself, which V then iterates in place.
fn test_map_delete_exit_leak_follows_how_a_literal_captures_the_map() {
	assert_map_delete_exits('module demo
struct Store {
mut:
	items map[int]int
}
fn by_value_context(mut extra []map[int]int) {
	mut m := {
		1: 2
	}
	walk := fn [mut m] () int {
		for k, v in m {
			m.delete(k)
			return v
		}
		nested := fn [mut m] () int {
			for k, v in m {
				m.delete(k)
				return v
			}
			return 0
		}
		return nested()
	}
	for mut each in extra {
		drain := fn [mut each] () int {
			for k, _ in each {
				each.delete(k)
				return k
			}
			return 0
		}
		copied := fn [each] () int {
			for k, _ in each {
				unsafe { each.delete(k) }
				return k // exit
			}
			return 0
		}
	}
	for k, v in m {
		m.delete(k)
		return // exit
	}
}
fn by_pointer_context(mut m map[int]int, mut p &map[int]int, mut s Store, mut list []&map[int]int, q &map[int]int) {
	param := fn [mut m] () int {
		for k, _ in m {
			m.delete(k)
			return k // exit
		}
		return 0
	}
	mut local := q
	pointer := fn [mut local] () int {
		for k, _ in local {
			local.delete(k)
			return k // exit
		}
		return 0
	}
	through := fn [mut p] () int {
		for k, _ in p {
			p.delete(k)
			return k
		}
		return 0
	}
	copied := fn [p] () int {
		for k, _ in p {
			unsafe { p.delete(k) }
			return k // exit
		}
		return 0
	}
	field := fn [mut s] () int {
		for k, _ in s.items {
			s.items.delete(k)
			return k // exit
		}
		return 0
	}
	for mut each in list {
		looped := fn [mut each] () int {
			for k, _ in each {
				each.delete(k)
				return k // exit
			}
			return 0
		}
	}
}
')
}

fn test_map_delete_exit_leak_reads_field_parameter_and_local_map_types() {
	assert_map_delete_exits('module demo
type Names = map[string]int
struct Store {
mut:
	items map[int]int
	list  []int
}
struct Box[T] {
mut:
	items map[int]T
}
fn (mut s Store) drain() int {
	for k, _ in s.items {
		s.items.delete(k)
		return k // exit
	}
	for i, _ in s.list {
		s.list.delete(i)
		return i
	}
	return 0
}
fn (mut b Box[T]) drain() int {
	for k, _ in b.items {
		b.items.delete(k)
		return k // exit
	}
	return 0
}
fn by_pointer(m &map[int]int, mut names Names) int {
	for k, _ in *m {
		m.delete(k)
		return k // exit
	}
	for k, _ in names {
		(names).delete(k)
		return k.len // exit
	}
	return 0
}
fn locals() int {
	mut typed := map[int]int{}
	for k, _ in typed {
		typed.delete(k)
		return k // exit
	}
	mut literal := {
		1: 2
	}
	alias := literal
	for k, _ in literal {
		literal.delete(k)
		return k // exit
	}
	for k, _ in alias {
		return k
	}
	mut many := []map[int]int{}
	for _, mut each in many {
		for k, _ in each {
			each.delete(k)
			return k
		}
	}
	for k, _ in many[0] {
		many[0].delete(k)
		return k
	}
	return 0
}
')
}

fn test_map_delete_exit_leak_stays_silent_on_other_delete_methods() {
	assert_map_delete_exits('module demo
struct Bag {
mut:
	list []int
}
fn (mut b Bag) delete(i int) {
	b.list.delete(i)
}
fn run(mut bag Bag, mut list []int, mut unknown Elsewhere) int {
	for i, x in list {
		list.delete(i)
		return x
	}
	for i, x in bag.list {
		bag.delete(i)
		return x
	}
	for k, _ in unknown.items {
		unknown.items.delete(k)
		return k
	}
	for i in 0 .. 3 {
		bag.delete(i)
		return i
	}
	return 0
}
')
}

// V reaches a `mut` pointer through a temporary and then iterates the map itself.
fn test_map_delete_exit_leak_allows_maps_iterated_without_a_copy() {
	assert_map_delete_exits('module demo
struct Store {
mut:
	items map[int]int
}
fn by_mut_pointer(mut m &map[int]int, mut s &Store) int {
	for k, _ in m {
		m.delete(k)
		return k
	}
	for k, _ in s.items {
		s.items.delete(k)
		return k
	}
	return 0
}
fn by_mut_loop_variable(mut list []&Store) int {
	for _, mut st in list {
		for k, _ in st.items {
			st.items.delete(k)
			return k
		}
	}
	for mut st in list {
		for k, _ in st.items {
			st.items.delete(k)
			return k
		}
	}
	return 0
}
fn by_mut_loop_value(mut list []map[int]int, mut table map[int]map[int]int) int {
	for _, mut each in list {
		for key, _ in each {
			each.delete(key)
			return key
		}
	}
	for mut each in list {
		for key, _ in (each) {
			(each).delete(key)
			return key
		}
	}
	for _, mut each in table {
		for key, _ in each {
			each.delete(key)
			return key
		}
	}
	return 0
}
fn parenthesised_chain(mut s Store) int {
	for k, _ in (s).items {
		s.items.delete(k)
		return k
	}
	return 0
}
')
}

fn test_map_delete_exit_leak_flags_copies_behind_pointers_and_loop_values() {
	assert_map_delete_exits('module demo
struct Store {
mut:
	items map[int]int
}
struct Holder {
mut:
	st &Store = unsafe { nil }
}
fn run(mut s Store, mut list []Store, mut h Holder, mut maps []map[int]int) int {
	for k, _ in s.items {
		s.items.delete(k)
		for _, mut each in maps {
			for key, _ in each {
				each.delete(key)
				return key // exit
			}
		}
	}
	for _, each in maps {
		for key, _ in each {
			unsafe { each.delete(key) }
			return key // exit
		}
	}
	for k, _ in s.items {
		s.items.delete(k)
		return k // exit
	}
	for _, mut st in list {
		for k, _ in st.items {
			st.items.delete(k)
			return k // exit
		}
	}
	for k, _ in h.st.items {
		h.st.items.delete(k)
		return k // exit
	}
	mut p := h.st
	for k, mut v in p.items {
		v++
		p.items.delete(k)
		return k // exit
	}
	for _, v in s.items {
		unsafe { s.items.delete(v) }
		defer {
			println(v)
		}
		match v {
			0 { return 1 } // exit
			else {}
		}
	}
	return 0
}
')
}

fn test_map_delete_exit_leak_reads_map_fields_declared_in_another_file() {
	mut scratch := arena.new(chunk_size: 4 * 1024 * 1024)
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	payload := flat.begin_payload_scope()
	defer { flat.end_payload_scope(payload) }
	types := 'module demo
struct Store {
mut:
	items map[int]int
	list  []int
}
struct Box[T] {
mut:
	items map[int]T
}
struct Outer {
mut:
	inner Store
}
'
	use := 'module demo
fn (mut s Store) drain() int {
	for k, _ in s.items {
		s.items.delete(k)
		return k // exit
	}
	for i, _ in s.list {
		s.list.delete(i)
		return i
	}
	return 0
}
fn (mut b Box[T]) drain() int {
	for k, _ in b.items {
		b.items.delete(k)
		return k // exit
	}
	return 0
}
fn drain_nested(mut o Outer, mut other Elsewhere) int {
	for k, _ in o.inner.items {
		o.inner.items.delete(k)
		return k // exit
	}
	for k, _ in other.items {
		other.items.delete(k)
		return k
	}
	return 0
}
'
	prefs := &pref.Preferences{
		is_fmt:                         true
		preserve_comptime_conditionals: true
	}
	mut types_parser := parser.Parser.new(prefs)
	types_ast := types_parser.parse_text('types.v', types)
	mut use_parser := parser.Parser.new(prefs)
	use_ast := use_parser.parse_text('use.v', use)
	assert types_parser.diagnostics.len == 0 && use_parser.diagnostics.len == 0
	mut layouts := StructLayouts{}
	defer { layouts.free() }
	layouts.collect('types.v', types_ast)
	layouts.collect('use.v', use_ast)
	policy := config.Policy{
		version:   2
		gc_none:   true
		v_version: '0.5.3'
		v_range:   config.parse_v_version_range('0.5.3') or { panic(err) }
		rules:     {
			'mem-map-delete-exit-leak': config.Severity.error
		}
	}
	findings := check_memory_rules_with_layouts('use.v', use, use_ast, policy, &layouts)
	mut want := []int{cap: 64}
	for i, line in use.split_into_lines() {
		if line.ends_with('// exit') {
			want << i + 1
		}
	}
	mut got := []int{cap: 64}
	for f in findings {
		got << f.line
	}
	got.sort()
	assert got == want, 'got ${got} want ${want}'
}

fn test_probe_loop_hazard_flags_unbounded_wrapping_probe() {
	run_memory_collections_case('mem-probe-loop-hazard-flags-unbounded-wrapping-probe',
		'test_probe_loop_hazard_flags_unbounded_wrapping_probe', true)
}

fn test_probe_loop_hazard_allows_counted_or_start_index_bounded_probe() {
	run_memory_collections_case('mem-probe-loop-hazard-allows-counted-or-start-index-bounded-probe',
		'test_probe_loop_hazard_allows_counted_or_start_index_bounded_probe', false)
}

fn test_probe_loop_hazard_ignores_ring_buffer_and_event_loops() {
	run_memory_collections_case('mem-probe-loop-hazard-ignores-ring-buffer-and-event-loops',
		'test_probe_loop_hazard_ignores_ring_buffer_and_event_loops', false)
}

fn test_probe_loop_hazard_applies_with_gc_enabled() {
	run_memory_collections_case('mem-probe-loop-hazard-applies-with-gc-enabled',
		'test_probe_loop_hazard_applies_with_gc_enabled', true)
}

// assert_probe_loops lints src and compares the lines marked `// probe` with the findings.
fn assert_probe_loops(src string) {
	mut scratch := arena.new(chunk_size: 4 * 1024 * 1024)
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	payload := flat.begin_payload_scope()
	defer { flat.end_payload_scope(payload) }
	mut p := parser.Parser.new(&pref.Preferences{
		is_fmt:                         true
		preserve_comptime_conditionals: true
	})
	file := p.parse_text('demo.v', src)
	assert p.diagnostics.len == 0, '${p.diagnostics}'
	policy := config.Policy{
		version: 2
		rules:   {
			'mem-probe-loop-hazard': config.Severity.warn
		}
	}
	findings := check_memory_rules('demo.v', src, file, policy)
	mut want := []int{cap: 64}
	for i, line in src.split_into_lines() {
		if line.ends_with('// probe') {
			want << i + 1
		}
	}
	mut got := []int{cap: 64}
	for f in findings {
		assert f.rule_id == 'mem-probe-loop-hazard'
		got << f.line
	}
	got.sort()
	assert got == want, 'got ${got} want ${want}\n${src}'
}

fn test_probe_loop_hazard_keeps_exits_on_slot_or_key() {
	assert_probe_loops('module demo
struct Map {
mut:
	slots []int
	keys  []string
	mask  u32
	count int
}
fn (m &Map) eq(slot int, key string) bool {
	return m.keys[slot] == key
}
fn (m &Map) find(key string, hash u32) int {
	mut i := hash & m.mask
	mut slot := -1
	for { // probe
		slot = m.slots[int(i)]
		if slot < 0 {
			break
		}
		if m.eq(slot, key) && m.keys[slot].len == key.len {
			return slot
		}
		i = u32((i + u32(1)) & m.mask)
	}
	return -1
}
fn (mut m Map) put(v int) {
	mut i := v % m.slots.len
	for m.slots[i] != 0 && m.slots[i] != v { // probe
		unsafe {
			i = (1 + i) % m.slots.len
		}
	}
	m.slots[i] = v
	m.count++
}
fn quadratic(t []int, mask int) int {
	mut i := 0
	mut step := 0
	for { // probe
		if t[i] == 0 {
			return i
		}
		step++
		i = (i + step) & mask
	}
	return 0
}
')
}

fn test_probe_loop_hazard_reports_the_innermost_loop_once() {
	assert_probe_loops('module demo
fn fill(mut t []int, mut u []int, items []int, mask int) {
	for item in items {
		mut i := item & mask
		for { // probe
			if t[i] == 0 || u[i] == 0 {
				break
			}
			i = (i + 1) & mask
			i = (i + 1) & mask
		}
		t[i] = item
	}
	mut j := 0
	for j < 8 {
		mut k := j & mask
		outer: for { // probe
			for x in items {
				if x == t[k] {
					break
				}
				if x == 0 {
					continue outer
				}
			}
			k = (k + 1) & mask
		}
		j++
	}
	f := fn [t, mask] () {
		mut i := 0
		for t[i] != 0 { // probe
			i = (i + 1) & mask
		}
	}
	f()
}
')
}

fn test_probe_loop_hazard_needs_a_wrapping_read_and_a_real_bound() {
	assert_probe_loops('module demo
fn run(mut t []int, mask int, key int) {
	mut i := 0
	for {
		t[i] = key
		i = (i + 1) & mask
	}
	for {
		if t[key] == 0 {
			return
		}
		i = (i + 1) & mask
	}
	for {
		if t[i] == 0 {
			return
		}
		i = (i + 1) & 7 + 1
	}
	mut hits := 0
	for { // probe
		if t[i] == key {
			hits++
		}
		i = (i + 1) & mask
	}
	start := i
	for { // probe
		if t[i] == start {
			return
		}
		i = (i + 1) & mask
	}
	for { // probe
		slot := t[i]
		if slot == i {
			return
		}
		i = (i + 1) & mask
	}
	for i < t.len { // probe
		if t[i] == 0 {
			return
		}
		i = (i + 1) % t.len
	}
}
')
}

fn test_probe_loop_hazard_follows_field_indexes_match_and_flags() {
	assert_probe_loops('module demo
fn run(mut it Iter, t []int, mask int, args []int) {
	for it.t[it.pos] != 0 { // probe
		it.pos = (it.pos + 1) & mask
	}
	mut i := 0
	mut probes := 0
	for { // probe
		log(...args)
		x := find(t[i]) or { continue }
		y := (find(x) or { 0 }) + 1
		match t[i] {
			0 { return }
			else {}
		}
		i = int((u32(i) + 1) & u32(mask))
	}
	for {
		probes++
		match probes {
			8 { break }
			else {}
		}
		if t[i] == 0 {
			return
		}
		i = (i + 1) & mask
	}
	mut done := false
	for !done {
		probes++
		if probes > mask || t[i] == 0 {
			done = true
		}
		i = (i + 1) & mask
	}
	mut searching := true
	for searching { // probe
		if t[i] == 0 {
			searching = false
		}
		i = (i + 1) & mask
	}
}
')
}

fn test_probe_loop_hazard_tells_a_shrinking_slice_from_a_loaded_slot() {
	assert_probe_loops('module demo
fn run(t []Entry, mut queue []int, mask int, key string) {
	mut i := 0
	mut e := Entry{}
	mut n := 0
	for { // probe
		e = t[i]
		n = t[i].key.len
		if e.len == 0 || n == 0 || e.is_empty() {
			return
		}
		i = (i + 1) & mask
	}
	for queue.len > 0 {
		println(queue[i])
		i = (i + 1) & mask
		queue = queue[1..]
	}
	mut pending := 1
	for pending > 0 {
		println(queue[i])
		i = (i + 1) & mask
		pending = backlog()
	}
}
')
}

fn test_probe_loop_hazard_tracks_the_exit_of_each_branch() {
	assert_probe_loops('module demo
fn run(t []int, key int) int {
	mut i := key % t.len
	mut probes := 0
	for { // probe
		probes++
		if t[i] == key {
			return i
		} else if probes == t.len {
			println(probes)
		}
		i = (i + 1) % t.len
	}
	for { // probe
		probes++
		match true {
			t[i] == key { return i }
			probes == t.len { println(probes) }
			else {}
		}
		i = (i + 1) % t.len
	}
	for { // probe
		probes++
		match t[i] {
			key {
				return i
			}
			else {
				if probes == t.len {
					println(probes)
				}
			}
		}
		i = (i + 1) % t.len
	}
	for {
		probes++
		if t[i] == key {
			return i
		} else if probes == t.len {
			break
		}
		i = (i + 1) % t.len
	}
	for {
		probes++
		match true {
			t[i] == key { return i }
			probes == t.len { break }
			else {}
		}
		i = (i + 1) % t.len
	}
	for { // probe
		match t[i] == key {
			true { return i }
			else {}
		}
		i = (i + 1) % t.len
	}
	return -1
}
')
}

fn test_probe_loop_hazard_requires_a_bound_that_leaves_alone() {
	assert_probe_loops('module demo
fn run(t []int, key int) int {
	mut i := key % t.len
	mut probes := 0
	for { // probe
		slot := t[i]
		probes++
		if slot < 0 {
			return -1
		}
		if probes > 1 && slot == key {
			return i
		}
		i = (i + 1) % t.len
	}
	for probes < t.len || t[i] != 0 { // probe
		probes++
		i = (i + 1) % t.len
	}
	for { // probe
		probes++
		if !(probes < t.len || t[i] != key) {
			break
		}
		i = (i + 1) % t.len
	}
	for {
		probes++
		if !(probes < t.len && t[i] != key) {
			break
		}
		i = (i + 1) % t.len
	}
	for probes < t.len && t[i] != 0 {
		probes++
		i = (i + 1) % t.len
	}
	for {
		probes++
		if probes >= t.len || t[i] == 0 {
			break
		}
		i = (i + 1) % t.len
	}
	return -1
}
')
}

fn test_probe_loop_hazard_reads_the_or_block_of_an_identifier() {
	assert_probe_loops('module demo
pub fn alt(x ?int, t []int, key int) int {
	mut i := key % t.len
	return x or {
		for t[i] != key { // probe
			i = (i + 1) % t.len
		}
		i
	}
}
')
}

fn test_probe_loop_hazard_ignores_stores_into_an_element_field() {
	assert_probe_loops('module demo
struct Entry {
mut:
	key  int
	uses int
}
fn run(mut t []Entry, key int, mask int) {
	mut i := 0
	for {
		t[i].key = key
		(t[i]).uses = 0
		i = (i + 1) & mask
		if i == 0 {
			break
		}
	}
	for { // probe
		t[i].uses += 1
		i = (i + 1) & mask
	}
}
')
}

fn test_probe_loop_hazard_follows_a_comparison_held_in_a_boolean() {
	assert_probe_loops('module demo
fn run(t []int, key int) int {
	mut i := key % t.len
	mut probes := 0
	mut done := false
	for !done {
		if t[i] == key {
			return i
		}
		probes++
		done = probes >= t.len
		i = (i + 1) % t.len
	}
	start := i
	for {
		if t[i] == key {
			return i
		}
		i = (i + 1) % t.len
		full := i == start
		if full {
			return -1
		}
	}
	for { // probe
		if t[i] == key {
			return i
		}
		i = (i + 1) % t.len
		full := i == start
		println(full)
	}
	mut more := true
	for more {
		probes++
		more = probes < t.len
		i = (i + 1) % t.len
		println(t[i])
	}
	mut stop := false
	for !stop { // probe
		stop = t[i] == key
		i = (i + 1) % t.len
	}
	return -1
}
')
}

fn test_probe_loop_hazard_sees_counts_changed_by_wraps_and_refreshes() {
	assert_probe_loops('module demo
struct Ring {
mut:
	slots []int
	head  int
	tail  int
}
fn (q &Ring) len() int {
	return (q.tail + q.slots.len - q.head) % q.slots.len
}
fn (q &Ring) is_empty(at int) bool {
	return q.slots[at] == 0
}
fn drain(mut q Ring) {
	for q.len() > 0 {
		println(q.slots[q.head])
		q.head = (q.head + 1) % q.slots.len
	}
	for !q.is_empty(q.head) { // probe
		println(q.slots[q.head])
		q.head = (q.head + 1) % q.slots.len
	}
	for q.slots.len > 0 { // probe
		println(q.slots[q.head])
		q.head = (q.head + 1) % q.slots.len
	}
}
fn run(t []int, mut jobs []int) {
	mut i := 0
	mut remaining := jobs.len
	for remaining > 0 {
		println(t[i] + jobs.pop())
		i = (i + 1) % t.len
		remaining = jobs.len
	}
	mut queue := jobs.clone()
	for queue.len > 0 {
		println(t[i] + queue[0])
		i = (i + 1) % t.len
		queue = queue[1..].clone()
	}
	mut width := t[0]
	for width > 0 { // probe
		println(t[i])
		i = (i + 1) % t.len
		width = jobs.len
	}
}
')
}

fn test_probe_loop_hazard_treats_fread_as_an_event_loop() {
	assert_probe_loops('module demo
fn C.fread(voidptr, uint, uint, &C.FILE) uint
fn C.read(int, voidptr, usize) int
fn run(fp &C.FILE, log []int) {
	mut i := 0
	mut ch := u8(0)
	for {
		if C.fread(&ch, 1, 1, fp) == 0 {
			break
		}
		println(log[i] + ch)
		i = (i + 1) % log.len
	}
	for {
		if C.read(0, &ch, 1) == 0 {
			break
		}
		println(log[i] + ch)
		i = (i + 1) % log.len
	}
}
')
}

fn test_probe_loop_hazard_looks_a_bounded_number_of_loops_down() {
	depth := 40
	heads := 'for t[i] != 0 { // probe\n'.repeat(depth)
	tails := 'i = (i + 1) % t.len\n}\n'.repeat(depth)
	assert_probe_loops('module demo
fn run(mut t []int) {
	mut i := 0
\${heads}\${tails}}
'.replace('\${heads}', heads).replace('\${tails}', tails))
}

fn test_probe_loop_hazard_follows_a_long_field_chain() {
	path := 'q' + '.next'.repeat(200) + '.head'
	assert_probe_loops('module demo
fn run(mut q Node, t []int) {
	for t[\${path}] != 0 { // probe
		\${path} = (\${path} + 1) % t.len
	}
}
'.replace('\${path}', path))
}

fn test_probe_loop_hazard_does_not_treat_trailing_return_after_continue_as_exit() {
	assert_probe_loops('module demo
fn run(t []int, key int) int {
	mut i := key % t.len
	for { // probe
		slot := t[i]
		if slot < 0 {
			return -1
		}
		if slot != key {
			i = (i + 1) % t.len
			continue
		}
		return i
	}
	mut probes := 0
	for {
		probes++
		if probes < t.len {
			i = (i + 1) % t.len
			continue
		}
		return -1
	}
	for { // probe
		if t[i] == key {
			return i
		} else {
			if t[i] != 0 {
				i = (i + 1) % t.len
				continue
			}
			return -1
		}
	}
	return -1
}
')
}

fn test_probe_loop_hazard_normalizes_explicit_boolean_literal_comparisons() {
	assert_probe_loops('module demo
fn run(t []int, key int) int {
	mut i := key % t.len
	mut probes := 0
	for { // probe
		probes++
		if (probes > 1 && t[i] == key) == true {
			return i
		}
		i = (i + 1) % t.len
	}
	for { // probe
		probes++
		if true == (probes > 1 && t[i] == key) {
			return i
		}
		i = (i + 1) % t.len
	}
	start := i
	for {
		if t[i] == key {
			return i
		}
		i = (i + 1) % t.len
		more := i != start
		if more == false {
			break
		}
	}
	for {
		if t[i] == key {
			return i
		}
		i = (i + 1) % t.len
		more := i != start
		if false == more {
			break
		}
	}
	return -1
}
')
}

fn test_probe_loop_hazard_handles_wide_match_on_long_non_advanced_subject() {
	subject := 'q' + '.next'.repeat(120) + '.code'
	mut values := []string{cap: 120}
	for k in 0 .. 120 {
		values << k.str()
	}
	arms := values.join(', ')
	assert_probe_loops('module demo
struct Node {
	next &Node = unsafe { nil }
	code int
}
fn run(q &Node, t []int, key int) int {
	mut i := key % t.len
	for { // probe
		match \${subject} {
			\${arms} { println(t[i]) }
			else {}
		}
		i = (i + 1) % t.len
	}
	return -1
}
'.replace('\${subject}', subject).replace('\${arms}', arms))
}

fn test_probe_loop_hazard_documents_nesting_depth_boundary() {
	assert_probe_loops('module demo
fn run(t []int, groups [][][][]int) int {
	mut i := 0
	for {
		for a in groups {
			for b in a {
				for c in b {
					for k in c {
						if t[i] == k {
							return i
						}
					}
				}
			}
		}
		i = (i + 1) % t.len
	}
	return -1
}
')
}

fn test_narrow_result_leak_cross_file_and_free_cleanup() {
	mut scratch := arena.new(chunk_size: 4 * 1024 * 1024)
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	payload := flat.begin_payload_scope()
	defer { flat.end_payload_scope(payload) }

	decl_src := 'module cfg
pub struct Snap {}
pub fn (s &Snap) get_bool(k string) !bool { return k.len > 0 }
pub fn (s &Snap) get_score(k string) !f32 { return f32(k.len) }
pub fn check_flag() !bool { return true }
'
	other_src := 'module other
pub struct Box {}
pub fn (b &Box) get_val() !int { return 1 }
pub fn (b &Box) get_flag() !bool { return true }
'
	homonym_src := 'module third
pub struct Other {}
pub fn (o &Other) get_val() !bool { return true }
'
	caller_src := 'module cfg
fn run(s &Snap, b &Box) !int {
	mut buf := []u8{len: 8}
	defer { unsafe { buf.free() } }
	ok := s.get_bool("a")!
	score := s.get_score("b")!
	f := check_flag()!
	// Homonym method get_val exists as both !int and !bool across modules -> must NOT false-positive.
	v := b.get_val()!
	if ok && f && score > 0.0 {
		return v
	}
	return 0
}
'
	prefs := &pref.Preferences{
		is_fmt:                         true
		preserve_comptime_conditionals: true
	}
	mut p1 := parser.Parser.new(prefs)
	decl_ast := p1.parse_text('pkg/cfg/snap.v', decl_src)
	mut p2 := parser.Parser.new(prefs)
	other_ast := p2.parse_text('pkg/other/box.v', other_src)
	mut p3 := parser.Parser.new(prefs)
	homonym_ast := p3.parse_text('pkg/third/other.v', homonym_src)
	mut p4 := parser.Parser.new(prefs)
	caller_ast := p4.parse_text('pkg/cfg/snap_test.v', caller_src)
	mut layouts := StructLayouts{}
	defer { layouts.free() }
	layouts.collect('pkg/cfg/snap.v', decl_ast)
	layouts.collect('pkg/other/box.v', other_ast)
	layouts.collect('pkg/third/other.v', homonym_ast)
	layouts.collect('pkg/cfg/snap_test.v', caller_ast)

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
	mut storage := StorageProgram{}
	defer { storage.free() }
	findings := check_file_memory_traced('pkg/cfg/snap_test.v', caller_src, caller_ast,
		&MemFlatTree(unsafe { nil }), pol, mut storage, &layouts, false)
	defer {
		unsafe {
			for f in findings {
				f.fingerprint.free()
			}
			findings.free()
		}
	}
	assert findings.len == 3, 'expected 3 cross-file narrow-result findings (get_bool, get_score !f32, check_flag), got ${findings.len}'
	for f in findings {
		assert f.rule_id == 'mem-narrow-result-leak'
	}
}
