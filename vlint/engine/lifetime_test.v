module engine

import arena
import vlint.config

fn test_interface_close_leak_declarations_and_profile() {
	rules := {
		'mem-interface-close-leak': config.Severity.error
	}
	sources := {
		'closers.v': 'module demo
interface MutableCloser {
mut:
	close()
}
pub interface ReadOnlyCloser {
	close() bool
}
$if linux {
	interface FallibleCloser {
	mut:
		close() !
	}
}
interface OtherMethods {
mut:
	shutdown()
	dispose()
	release()
	close_all()
}
interface NotAMethod {
	close bool
}
interface Clo[T] {
	close() T
}
interface EmbeddedCloser {
	ReadOnlyCloser
}
struct Concrete {}
pub fn (mut c Concrete) close() {}
'
	}
	build := map[string]string{}
	defer {
		unsafe {
			rules.free()
			sources.free()
			build.free()
		}
	}
	for gc_none in [true, false]! {
		for target in ['0.5.3', '0.5.2', '0.5.4', '0.6.0', '>=0.5.4', '0.5.3..0.5.4', '']! {
			policy := config.Policy{
				version:   2
				gc_none:   gc_none
				v_version: target
				v_range:   if target == '' {
					config.VersionRange{}
				} else {
					config.parse_v_version_range(target) or { panic(err) }
				}
				rules:     rules
			}
			report := run_on_memory(policy, sources, build, '')
			defer { release_lifetime_findings(report.findings) }
			if gc_none && target == '0.5.3' {
				assert report.findings.len == 3, 'expected three interface close findings for V ${target}'
				for i, line in [4, 7, 12]! {
					finding := report.findings[i]
					assert finding.rule_id == 'mem-interface-close-leak'
					assert finding.severity == .error
					assert finding.line == line
					assert finding.col == if line == 12 { 3 } else { 2 }
					assert finding.message.contains('memdup')
					assert finding.message.contains('shutdown()') && finding.message.contains('dispose()')
				}
			} else {
				assert report.findings.len == 0
			}
		}
	}
}

fn test_interface_close_leak_callsites_and_profile() {
	rules := {
		'mem-interface-close-leak': config.Severity.warn
	}
	sources := {
		'closers.v': 'module demo
import net as n
import pool { ConnectionPoolable }
import os
import db

interface Closer {
	close()
}
struct Item {}
fn (_ Item) close() {}

fn local(c Closer) {
	c.close()
}
fn cast() {
	(Closer(Item{})).close()
}
fn net_local(mut tcp n.TcpConn) ! {
	mut conn := n.Connection(tcp)
	conn.close()!
	tcp.close()!
}
fn pool_local(mut item PoolItem) ! {
	mut conn := ConnectionPoolable(item)
	conn.close()!
}
struct PoolItem {}
fn (mut _ PoolItem) close() ! {}
fn (mut _ PoolItem) validate() !bool { return true }
fn (mut _ PoolItem) reset() ! {}

fn concrete(mut file os.File, mut handle db.DB) ! {
	file.close()
	handle.close()!
}
fn borrowed(mut conn n.Connection, ptr &Closer) ! {
	conn.close()!
	ptr.close()
}
interface Clo[T] {
	close() T
}
fn generic[T](c Clo[T]) T {
	return c.close()
}
fn projected(c Closer) {
	if c is Item {
		c.close()
	}
}
fn matched(c Closer) {
	match c {
		Item { c.close() }
		else {}
	}
}
fn concrete_locals() ! {
	mut f := os.File{}
	f.close()
	mut tcp := n.TcpConn{}
	tcp.close()!
}
fn captured(mut tcp n.TcpConn) ! {
	mut conn := n.Connection(tcp)
	cleanup := fn [mut conn] () ! {
		conn.close()!
	}
	cleanup()!
}
fn captured_value(c Closer) {
	cleanup := fn [c] () {
		c.close()
	}
	cleanup()
}
'
		'other.v':   'module demo
import custom.net
fn custom_close(c net.Connection) {
	c.close()
}
'
	}
	build := map[string]string{}
	defer {
		unsafe {
			rules.free()
			sources.free()
			build.free()
		}
	}
	for gc_none in [false, true]! {
		for target in ['0.5.4', '0.5.3']! {
			policy := config.Policy{
				version:   2
				gc_none:   gc_none
				v_version: target
				v_range:   config.parse_v_version_range(target) or { panic(err) }
				rules:     rules
			}
			report := run_on_memory(policy, sources, build, '')
			defer { release_lifetime_findings(report.findings) }
			if gc_none && target == '0.5.3' {
				assert report.findings.len == 6, '${report.findings.map(it.line)}'
				for i, line in [8, 14, 17, 21, 26, 73]! {
					finding := report.findings[i]
					assert finding.file == 'closers.v'
					assert finding.line == line
					assert finding.rule_id == 'mem-interface-close-leak'
					assert finding.severity == .warn
					assert finding.message.contains('memdup')
				}
				// Buffer mode supplies local modules shadowing both qualified and selective imports.
				shadowed := run_on_memory_with_options(policy, sources, build, '', RunOptions{
					unsaved_vlib: ['net', 'pool']
				})
				defer { release_lifetime_findings(shadowed.findings) }
				assert shadowed.findings.len == 4
				for i, line in [8, 14, 17, 73]! {
					assert shadowed.findings[i].line == line
				}
			} else {
				assert report.findings.len == 0
			}
		}
	}
}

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
			'mem-vlib-os-list-leak':    config.Severity.error
			'ffi-win-macro-conflict':   config.Severity.error
			'ffi-win-proto-conflict':   config.Severity.error
			'build-os-suffix-hazard':   config.Severity.error
		}
	}
	sources := {
		'reactor/reactor_other.c.v': 'module demo
import io
import log
import os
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
	_ := os.read_lines("x")!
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
		assert report.findings.len == 8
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
		// Full 94-rule template + empty and malformed inline tables must not leak or UAF.
		tmpl := config.policy_template('gc-none-v053') or { panic(err) }
		strict_ok := config.parse_policy_strict(tmpl) or { panic(err) }
		assert strict_ok.policy.rules.len == config.rule_count()
		unsafe {
			tmpl.free()
			strict_ok.policy.v_version.free()
			strict_ok.policy.rules.free()
			strict_ok.policy.include.free()
			strict_ok.policy.exclude.free()
			strict_ok.policy.build_files.free()
			strict_ok.policy.non_owning_string_sinks.free()
			strict_ok.policy.owned_string_slice_ctors.free()
			strict_ok.policy.nonowning_containers.free()
			strict_ok.policy.banned_io_globs.free()
			strict_ok.policy.vlib_c_symbols.free()
			strict_ok.policy.baseline_path.free()
			for ov in strict_ok.policy.overrides {
				ov.glob.free()
				ov.rules.free()
			}
			strict_ok.policy.overrides.free()
			for m in strict_ok.policy.matrix {
				m.name.free()
				m.v_version.free()
			}
			strict_ok.policy.matrix.free()
			(&array(&strict_ok.enabled_rules)).free()
			(&array(&strict_ok.disabled_rules)).free()
			(&array(&strict_ok.version_gated_rules)).free()
		}
		empty_inline := config.parse_policy_strict('version = 2\n[profile]\ngc_none = true\n[paths]\ninclude = ["**/*.v"]\n[rules.memory]\nmem-loop-alloc = "error"\n[[override]]\nglob = "**/*_test.v"\nrules = {}\n') or {
			panic(err)
		}
		unsafe {
			empty_inline.policy.v_version.free()
			empty_inline.policy.rules.free()
			empty_inline.policy.include.free()
			empty_inline.policy.exclude.free()
			empty_inline.policy.build_files.free()
			empty_inline.policy.non_owning_string_sinks.free()
			empty_inline.policy.owned_string_slice_ctors.free()
			empty_inline.policy.nonowning_containers.free()
			empty_inline.policy.banned_io_globs.free()
			empty_inline.policy.vlib_c_symbols.free()
			empty_inline.policy.baseline_path.free()
			for ov in empty_inline.policy.overrides {
				ov.glob.free()
				ov.rules.free()
			}
			empty_inline.policy.overrides.free()
			empty_inline.policy.matrix.free()
			(&array(&empty_inline.enabled_rules)).free()
			(&array(&empty_inline.disabled_rules)).free()
			(&array(&empty_inline.version_gated_rules)).free()
		}
		if _ := config.parse_policy_strict('version = 2\n[profile]\ngc_none = true\n[paths]\ninclude = ["**/*.v"]\n[rules.memory]\nmem-loop-alloc = "error"\n[[override]]\nglob = "**/*_test.v"\nrules = { mem-loop-alloc = "off" bogus }\n') {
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

fn release_full_report(rep RunReport) {
	rep.free_trace()
	unsafe {
		for f in rep.findings {
			f.file.free()
			f.message.free()
			f.fingerprint.free()
			f.profiles.free()
			f.not_checked.free()
		}
		rep.findings.free()
		for row in rep.matrix {
			row.name.free()
			row.v_version.free()
		}
		rep.matrix.free()
	}
}

fn test_parallel_all_rules_reclaim_and_race_free() {
	ids := config.known_rule_ids()
	mut rule_map := map[string]config.Severity{}
	for id in ids {
		rule_map[id] = .warn
	}
	policy := config.Policy{
		version:   2
		gc_none:   true
		prod:      true
		v_version: '0.5.3'
		v_range:   config.parse_v_version_range('0.5.3') or { panic(err) }
		rules:     rule_map
	}
	sources := {
		'pkg0/probe.v':  "module pkg0
fn find_slot(t []int, key int) int {
	mut i := key % t.len
	for {
		slot := t[i]
		if slot < 0 { return -1 }
		if slot != key {
			i = (i + 1) % t.len
			continue
		}
		return i
	}
	return -1
}
fn greet(name string) {
	println('hello \${name}')
}
fn grow_const(xs []int) []int {
	mut out := []int{cap: 4}
	for x in xs {
		out << x
	}
	return out
}
"
		'pkg0/types.v':  'module pkg0
pub struct Shape {
	dims [8]i64
}
pub struct Tensor[T] {
	s   Shape
	val T
}
type AliasA = int
type SumBad = AliasA | int
'
		'pkg0/into.v':   "module pkg0
fn format_into(mut dst []u8, x int) {
	println('skip \${x}')
	_ = 'alloc \${x}'
}
"
		'pkg0/a.v':      'module pkg0\nfn helper0(x int) int { assert x > 0; return x }\n'
		'pkg1/maps.v':   'module pkg1
fn drain(mut m map[int]int) int {
	for k, _ in m {
		m.delete(k)
		return k
	}
	return 0
}
fn push_uaf(s string, mut out []string) {
	item := s.clone()
	out << item
	unsafe { item.free() }
}
'
		'pkg1/ffi.v':    'module pkg1
fn c_len(buf &u8, n int) usize {
	view := unsafe { tos(buf, n) }
	return C.strlen(&char(view.str))
}
'
		'pkg1/b.v':      'module pkg1\nfn helper1(xs []string) int { mut n := 0; for s in xs { n += s.split(",").len }; return n }\n'
		'pkg1/c.v':      'module pkg1\nfn helper2(x int) int { return x + 1 }\n'
		'pkg2/guard.v':  'module pkg2\n\$if feat ? {\n\tfn guarded_fn() {}\n}\n'
		'pkg2/caller.v': 'module pkg2\nfn call_guarded() { guarded_fn() }\n'
		'pkg2/d.v':      'module pkg2\nfn helper3(a int) int { return a }\n'
		'pkg2/e.v':      'module pkg2\nfn helper4(a int) int { return a }\n'
		'pkg3/inv.v':    'module pkg3
fn scan(entries []string) {
	paths := []string{len: 1, init: "a/b"}
	for _ in entries {
		for p in paths {
			_ = p.split("/")
		}
	}
}
'
		'pkg3/copy.v':   'module pkg3
import arrays
fn cp(src []int) {
	mut dst := []int{cap: src.len}
	arrays.copy(mut dst, src)
}
'
		'pkg3/f.v':      'module pkg3\nfn helper5(a int) int { return a }\n'
		'pkg3/g.v':      'module pkg3\nfn helper6(a int) int { return a }\n'
	}
	build := {
		'Makefile': 'build:\n\tv -prod -o app .\n'
	}
	empty_targets := map[string]bool{}
	defer {
		unsafe {
			ids.free()
			policy.rules.free()
			sources.free()
			build.free()
			empty_targets.free()
		}
	}
	opts := RunOptions{
		max_jobs: 4
		trace:    true
	}
	first := run_on_root_filtered('', policy, sources, build, '', false, empty_targets, opts)
	defer { release_full_report(first) }
	assert first.findings.len > 0
	mut saw_probe := false
	mut saw_interp := false
	mut saw_const_cap := false
	for f in first.findings {
		if f.rule_id == 'mem-probe-loop-hazard' {
			saw_probe = true
		}
		if f.rule_id == 'mem-interp-sink-leak' {
			saw_interp = true
		}
		if f.rule_id == 'mem-const-cap-grow-leak' {
			saw_const_cap = true
		}
	}
	assert saw_probe && saw_interp && saw_const_cap
	for _ in 0 .. 3 {
		rep := run_on_root_filtered('', policy, sources, build, '', false, empty_targets, opts)
		assert rep.findings.len == first.findings.len
		for i, f in rep.findings {
			assert f.file == first.findings[i].file
			assert f.line == first.findings[i].line
			assert f.rule_id == first.findings[i].rule_id
		}
		release_full_report(rep)
	}
}

fn fix_on_memory(pol config.Policy, path string, content string) FixReport {
	mut scope := arena.new()
	defer { scope.free() }
	scope.push()
	report := fix_inputs(pol, FixInputs{
		v_sources: {
			path: content
		}
	}, FixOptions{
		apply:    false
		max_jobs: 1
	})
	scope.pop()
	return retain_fix_report(report)
}

fn test_matrix_and_fix_reclaim_under_lsan() {
	policy := config.Policy{
		version:   2
		gc_none:   true
		v_version: '0.5.3'
		v_range:   config.parse_v_version_range('0.5.3') or { panic(err) }
		rules:     {
			'mem-interp-sink-leak':  config.Severity.warn
			'mem-copy-zero-len-bug': config.Severity.error
		}
		matrix:    [
			config.MatrixEntry{
				name:      'gc-none-053'
				gc_none:   true
				v_version: '0.5.3'
				v_range:   config.parse_v_version_range('0.5.3') or { panic(err) }
			},
			config.MatrixEntry{
				name:      'gc-default-053'
				gc_none:   false
				v_version: '0.5.3'
				v_range:   config.parse_v_version_range('0.5.3') or { panic(err) }
			},
		]
	}
	sources := {
		'app.v': "module main
import arrays
fn main() {
	x := 7
	println('v=\${x}')
	mut dst := []int{cap: 4}
	arrays.copy(mut dst, [1, 2])
}
"
	}
	build := map[string]string{}
	defer {
		unsafe {
			policy.rules.free()
			policy.matrix.free()
			sources.free()
			build.free()
		}
	}
	for _ in 0 .. 3 {
		rep := run_matrix_on_memory(policy, sources, build, '', RunOptions{
			max_jobs: 2
		})
		assert rep.findings.len == 2
		txt := format_text(rep)
		jsn := format_json(rep)
		sarif := format_sarif(rep)
		assert txt.len > 0 && jsn.len > 0 && sarif.len > 0
		unsafe {
			txt.free()
			jsn.free()
			sarif.free()
		}
		release_full_report(rep)
	}

	// Exercise fix preview + formatters in memory with a stale directive and a suggestion.
	fix_pol := config.Policy{
		version:   2
		gc_none:   true
		v_version: '0.5.3'
		v_range:   config.parse_v_version_range('0.5.3') or { panic(err) }
		rules:     {
			'mem-loop-alloc':        config.Severity.error
			'mem-copy-zero-len-bug': config.Severity.error
		}
	}
	defer { unsafe { fix_pol.rules.free() } }
	buf := 'module demo\nimport arrays\nfn work(src []int) {\n\t// vlint:allow(mem-loop-alloc): stale\n\tmut dst := []int{cap: src.len}\n\tarrays.copy(mut dst, src)\n}\n'
	for _ in 0 .. 3 {
		fix_rep := fix_on_memory(fix_pol, 'demo.v', buf)
		assert fix_rep.ok, '${fix_rep.error_code}: ${fix_rep.error_message}'
		assert fix_rep.fix_count == 1
		assert fix_rep.suggestion_count == 1
		ftxt := format_fix_text(fix_rep)
		fjsn := format_fix_json(fix_rep)
		assert ftxt.len > 0 && fjsn.len > 0
		unsafe {
			ftxt.free()
			fjsn.free()
		}
		fix_rep.free()
	}
}
