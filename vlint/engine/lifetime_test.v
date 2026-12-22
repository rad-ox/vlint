module engine

import vlint.config

fn test_tasks_rules_state_is_reclaimed_between_runs() {
	policy := config.Policy{
		version:   2
		gc_none:   true
		v_version: '0.5.3'
		v_range:   config.parse_v_version_range('0.5.3') or { panic(err) }
		rules:     {
			'mem-struct-ptr-eq-hazard': config.Severity.error
			'mem-interface-box-leak':   config.Severity.error
			'mem-io-break-hazard':      config.Severity.warn
			'mem-vlib-log-leak':        config.Severity.error
			'ffi-win-macro-conflict':   config.Severity.error
			'ffi-win-proto-conflict':   config.Severity.error
			'build-os-suffix-hazard':   config.Severity.error
		}
	}
	sources := {
		'reactor/reactor_other.c.v': 'module demo
import io
import log
fn C.FlushFileBuffers(hFile voidptr) bool
interface ReaderLike {
mut:
	read(mut buf []u8) !int
}
struct Node {
mut:
	next &Node = unsafe { nil }
}
fn (mut n Node) read(mut buf []u8) !int { return 0 }
fn take_reader(mut r ReaderLike) !int {
	mut buf := []u8{len: 8}
	return r.read(mut buf)
}
fn probe(a &Node, b &Node) ! {
	s_imp := 1
	_ = s_imp
	if a.next == b {
		return
	}
	mut n := Node{}
	_ := take_reader(mut &n)!
	mut buf := []u8{len: 8}
	for {
		got := n.read(mut buf) or { break }
		if got == 0 { break }
	}
}
'
	}
	build := map[string]string{}
	defer {
		unsafe {
			policy.rules.free()
			sources.free()
			build.free()
		}
	}
	for _ in 0 .. 6 {
		report := run_on_memory(policy, sources, build, '')
		defer { release_lifetime_findings(report.findings) }
		assert report.findings.len == 7
	}
}

fn test_collections_rule_state_is_reclaimed_between_runs() {
	policy := config.Policy{
		gc_none:   true
		v_version: '0.5.3'
		v_range:   config.parse_v_version_range('0.5.3') or { panic(err) }
		rules:     {
			'mem-generic-fixed-array-leak': config.Severity.error
			'mem-iterator-receiver-leak':   config.Severity.error
			'mem-narrow-result-leak':       config.Severity.warn
			'mem-or-discard-codegen-bug':   config.Severity.error
			'mem-vcalloc-unchecked':        config.Severity.error
			'mem-unsigned-add-overflow':    config.Severity.error
			'mem-map-delete-exit-leak':     config.Severity.error
		}
	}
	sources := {
		'collections_types.v': 'module demo
struct Jobs[T] {
mut:
	items map[int]T
}
struct Queue {
mut:
	jobs Jobs[int]
}
'
		'collections_probe.v': 'module demo
struct SmallBox[T] {
mut:
	buf [8]T
}
struct BoxIter[T] {
	src &SmallBox[T]
}
fn (mut s SmallBox[T]) destroy() {}
fn (b &SmallBox[T]) iter() BoxIter[T] {
	return BoxIter[T]{ src: b }
}
fn try_flag() !bool { return true }
fn destroy_error(err IError) { unsafe { err.free() } }
fn probe(cur u64, delta u64, max u64, n int) !&u8 {
	mut b := SmallBox[int]{}
	defer { b.destroy() }
	ok := try_flag()!
	assert ok
	_ = try_flag() or {
		destroy_error(err)
		false
	}
	if cur + delta > max { return error("full") }
	p := unsafe { vcalloc(n * 8) }
	return p
}
fn (mut j Jobs[T]) drain(mut extra []map[int]int) !int {
	outer: for _ in 0 .. 2 {
		for k, _ in j.items {
			j.items.delete(k)
			for _, mut each in extra {
				for key, _ in each {
					each.delete(key)
					continue outer
				}
			}
			try_flag()!
		}
	}
	mut literal := {
		1: 2
	}
	for k, _ in literal {
		literal.delete(k)
		if k == 0 { return k } else { return 1 }
	}
	walk := fn [mut literal] () int {
		nested := fn [literal] () int {
			for k, _ in literal {
				unsafe { literal.delete(k) }
				return k
			}
			return 0
		}
		for k, _ in literal {
			literal.delete(k)
			return k
		}
		return nested()
	}
	return walk()
}
fn (mut q Queue) flush() int {
	for k, _ in q.jobs.items {
		q.jobs.items.delete(k)
		return k
	}
	return 0
}
'
	}
	build := map[string]string{}
	defer {
		unsafe {
			policy.rules.free()
			sources.free()
			build.free()
		}
	}
	for _ in 0 .. 6 {
		report := run_on_memory(policy, sources, build, '')
		defer { release_lifetime_findings(report.findings) }
		assert report.findings.len == 12
	}
}

fn test_transitive_generic_fixed_array_state_is_reclaimed_between_runs() {
	policy := config.Policy{
		version:   2
		gc_none:   true
		v_version: '0.5.3'
		v_range:   config.parse_v_version_range('0.5.3') or { panic(err) }
		rules:     {
			'mem-generic-fixed-array-leak': config.Severity.error
		}
	}
	sources := {
		'tensor/shape.v':  'module tensor\npub struct Shape {\n\tdims [16]i64\n\tndim int\n}\n'
		'tensor/layout.v': 'module tensor\npub struct TensorLayout {\n\tshp Shape\n\toff i64\n}\n'
		'tensor/tensor.v': 'module tensor\npub struct Tensor[T] {\n\tlayout TensorLayout\n\tval    T\n}\n'
		'tensor/ops.v':    'module tensor\npub fn (mut t Tensor[T]) set(v T) {\n\tt.val = v\n}\n'
	}
	build := map[string]string{}
	defer {
		unsafe {
			policy.rules.free()
			sources.free()
			build.free()
		}
	}
	for _ in 0 .. 6 {
		report := run_on_memory(policy, sources, build, '')
		defer { release_lifetime_findings(report.findings) }
		assert report.findings.len == 1
		assert report.findings[0].file == 'tensor/tensor.v'
		assert report.findings[0].rule_id == 'mem-generic-fixed-array-leak'
	}
}

fn test_kernel_and_numeric_rule_state_is_reclaimed_between_runs() {
	policy := config.Policy{
		gc_none: true
		rules:   {
			'mem-anon-slice-arg-leak':    config.Severity.error
			'mem-error-return-leak':      config.Severity.error
			'mem-signed-add-overflow':    config.Severity.error
			'ffi-float-product-sign-bug': config.Severity.warn
			'ffi-div64-hi-unchecked':     config.Severity.error
		}
	}
	sources := {
		'kernels_probe.v': 'module demo
import math.bits as mbits
fn sink(xs []u8) int { return xs.len }
fn step() !int { return 1 }
fn probe(a f64, b f64, hi u64, lo u64, d u64, buf []u8) ![]f64 {
	_ = sink([u8(1), 2])
	mut out := []f64{len: 2}
	_ = step()!
	for i := 0; i + 8 <= buf.len; i += 8 {}
	if a * b > 0.0 {}
	_, _ = mbits.div_64(hi, lo, d)
	return out
}
'
	}
	build := map[string]string{}
	defer {
		unsafe {
			policy.rules.free()
			sources.free()
			build.free()
		}
	}
	for _ in 0 .. 6 {
		report := run_on_memory(policy, sources, build, '')
		defer { release_lifetime_findings(report.findings) }
		assert report.findings.len == 5
	}
}

fn test_pointer_rule_state_is_reclaimed_between_runs() {
	policy := config.Policy{
		gc_none: true
		rules:   {
			'mem-to-wide-buf-leak':     config.Severity.error
			'ffi-aligned-alloc-hazard': config.Severity.error
		}
	}
	sources := {
		'pointer.v': 'module demo
fn probe(path string, retry bool) {
	wide := path.to_wide()
	if retry { return }
	unsafe { free(wide) }
	win := C._aligned_malloc(100, 64)
	unsafe { free(win) }
}
'
	}
	build := map[string]string{}
	defer {
		unsafe {
			policy.rules.free()
			sources.free()
			build.free()
		}
	}
	for _ in 0 .. 6 {
		report := run_on_memory(policy, sources, build, '')
		defer { release_lifetime_findings(report.findings) }
		assert report.findings.len == 2
		assert report.findings[0].rule_id == 'mem-to-wide-buf-leak'
		assert report.findings[1].rule_id == 'ffi-aligned-alloc-hazard'
	}
}

fn test_file_arenas_do_not_reclaim_an_earlier_report() {
	policy := config.Policy{
		gc_none: true
		rules:   {
			'build-comptime-guard-mismatch': config.Severity.warn
		}
	}
	sources := {
		'a/caller.v':   'module demo\nfn caller() { guarded() }\n'
		'z/provider.v': 'module demo\n\$if feature ? {\n\tfn guarded() {}\n}\n'
		'a/broken.v':   'module demo\nfn broken( { return }\n'
		'a/blank.v':    'module demo\n'
		'a/empty.v':    'module demo\n'
		'b/a.v':        'module demo\n'
		'b/b.v':        'module demo\n'
		'b/c.v':        'module demo\n'
		'c/a.v':        'module demo\n'
		'c/b.v':        'module demo\n'
		'c/c.v':        'module demo\n'
		'z/blank.v':    'module demo\n'
	}
	build := map[string]string{}
	defer {
		unsafe {
			policy.rules.free()
			sources.free()
			build.free()
		}
	}
	first := run_on_memory(policy, sources, build, '')
	defer { release_lifetime_findings(first.findings) }
	for _ in 0 .. 5 {
		report := run_on_memory(policy, sources, build, '')
		assert report.findings.len == 2
		assert report.findings[0] == first.findings[0]
		assert report.findings[1] == first.findings[1]
		release_lifetime_findings(report.findings)
	}
	assert first.findings[0].rule_id == 'VL000'
	assert first.findings[1].rule_id == 'build-comptime-guard-mismatch'
}

fn test_lifetime_rule_state_is_reclaimed_between_runs() {
	policy := config.Policy{
		gc_none: true
		rules:   {
			'mem-push-free-uaf':      config.Severity.error
			'mem-borrowed-slice-uaf': config.Severity.error
			'mem-elem-deep-free-uaf': config.Severity.error
		}
	}
	sources := {
		'ownership.v': 'module demo
fn work(s string, borrowed []string, flag bool, mut out []string) {
	x := s.clone()
	defer { unsafe { x.free() } }
	if flag {
		out << x
	} else {
		unsafe { borrowed.free() }
	}
	xs := s.split(",")
	for x in xs {
		unsafe { x.free() }
	}
	unsafe { xs.free() }
}
'
	}
	build := map[string]string{}
	defer {
		unsafe {
			policy.rules.free()
			sources.free()
			build.free()
		}
	}
	first := run_on_memory(policy, sources, build, '')
	defer { release_lifetime_findings(first.findings) }
	for _ in 0 .. 5 {
		report := run_on_memory(policy, sources, build, '')
		assert report.findings.len == 3
		assert report.findings == first.findings
		release_lifetime_findings(report.findings)
	}
	assert first.findings[0].rule_id == 'mem-push-free-uaf'
	assert first.findings[1].rule_id == 'mem-borrowed-slice-uaf'
	assert first.findings[2].rule_id == 'mem-elem-deep-free-uaf'
}

fn test_split_siblings_keep_target_ast_and_resolve_storage_until_ambiguous() {
	policy := config.Policy{
		overrides: [
			config.PathOverride{
				glob:  'target.v'
				rules: {
					'mem-loop-invariant-alloc': config.Severity.warn
				}
			},
		]
	}
	mut sources := {
		'target.v':  'module demo
struct Holder {
mut:
	paths []string
}
fn work(entries []string) {
	paths := []string{len: 1, init: "stable/path"}
	mut ctx := Holder{}
	forward(paths, mut ctx)
	for e in entries {
		ctx.paths[0] = e
		for f in paths {
			use(f.split("/"))
		}
	}
}
'
		'forward.v': 'module demo\nfn forward(paths []string, mut ctx Holder) { copy_first(paths, mut ctx) }\n'
		'copy.v':    'module demo\nfn copy_first(paths []string, mut ctx Holder) { ctx.paths = [paths[0]] }\n'
		'broken.v':  'module demo\nfn broken( { return }\n'
		'allow.v':   'module demo\n// vlint:allow(mem-loop-invariant-alloc)\n'
		'a.v':       'module demo\n'
		'b.v':       'module demo\n'
		'c.v':       'module demo\n'
		'd.v':       'module demo\n'
		'e.v':       'module demo\n'
		'f.v':       'module demo\n'
		'g.v':       'module demo\n'
	}
	build := map[string]string{}
	targets := {
		'target.v': true
	}
	defer {
		unsafe {
			policy.rules.free()
			policy.overrides[0].rules.free()
			policy.overrides.free()
			sources.free()
			build.free()
			targets.free()
		}
	}
	first := run_on_memory_filtered(policy, sources, build, '', true, targets)
	defer { release_lifetime_findings(first.findings) }
	assert first.findings.len == 1
	assert first.findings[0].file == 'target.v'
	assert first.findings[0].rule_id == 'mem-loop-invariant-alloc'
	sources['duplicate.v'] = sources['copy.v']
	second := run_on_memory_filtered(policy, sources, build, '', true, targets)
	defer { release_lifetime_findings(second.findings) }
	assert second.ok
	assert second.findings.len == 0
}

fn test_map_default_init_rules_state_is_reclaimed_between_runs() {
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
	sources := {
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
'
	}
	build := map[string]string{}
	defer {
		unsafe {
			policy.rules.free()
			sources.free()
			build.free()
		}
	}
	for _ in 0 .. 6 {
		report := run_on_memory(policy, sources, build, '')
		defer { release_lifetime_findings(report.findings) }
		assert report.findings.len == 3
	}
}

fn release_lifetime_findings(findings []config.Finding) {
	unsafe {
		for f in findings {
			f.file.free()
			f.message.free()
			f.fingerprint.free()
		}
		findings.free()
	}
}

fn test_formatters_baseline_and_strict_config_reclaim_under_lsan() {
	policy := config.Policy{
		version:   2
		gc_none:   true
		v_version: '0.5.3'
		v_range:   config.parse_v_version_range('0.5.3') or { panic(err) }
		rules:     {
			'mem-loop-alloc': config.Severity.error
		}
	}
	sources := {
		'loop.v': 'module demo\nfn work(xs []string) int {\n\tmut n := 0\n\tfor s in xs {\n\t\tn += s.split(",").len\n\t}\n\treturn n\n}\n'
	}
	build := map[string]string{}
	defer {
		unsafe {
			policy.rules.free()
			sources.free()
			build.free()
		}
	}
	for _ in 0 .. 4 {
		report := run_on_memory(policy, sources, build, '')
		defer { release_lifetime_findings(report.findings) }
		assert report.findings.len == 1
		txt := format_text(report)
		jsn := format_json(report)
		gh := format_github(report)
		sarif := format_sarif(report)
		stxt := format_summary_text(report)
		sjsn := format_summary_json(report)
		base := format_baseline_jsonl(report.findings)
		chk := check_baseline_report(report, base)
		pruned, kept, removed := prune_baseline_jsonl(report, base) or { panic(err) }
		assert txt.len > 0 && jsn.len > 0 && gh.len > 0 && sarif.len > 0
		assert stxt.len > 0 && sjsn.len > 0 && chk.exit_code == 0 && kept == 1 && removed == 0
		unsafe {
			txt.free()
			jsn.free()
			gh.free()
			sarif.free()
			stxt.free()
			sjsn.free()
			base.free()
			pruned.free()
			release_lifetime_findings(chk.findings)
		}
		if _ := config.parse_policy_strict('version = 2\n[profile]\ngc_none = true\nunknown = 1\n') {
			assert false
		} else {
			msg := err.msg()
			unsafe {
				err.free()
				msg.free()
			}
		}
	}
}

fn run_on_memory_filtered(pol config.Policy, v_sources map[string]string, build_sources map[string]string, baseline_jsonl string, filter_targets bool, target_set map[string]bool) RunReport {
	return run_on_root_filtered('', pol, v_sources, build_sources, baseline_jsonl, filter_targets,
		target_set, RunOptions{})
}
