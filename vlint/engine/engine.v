module engine

import arena
import encoding.utf8
import os
import runtime
import strings
import v.flat
import v.parser
import v.pref
import vlint.config
import vlint.rules

#include <errno.h>

$if !windows && !freestanding && !syscalls {
	// vlint:allow(ffi-c-fn-vlib-conflict): pinned V 0.5.3 C.stat/C.lstat bindings match libc signature for input_file_type
	fn C.stat(&char, &C.stat) i32
	// vlint:allow(ffi-c-fn-vlib-conflict): pinned V 0.5.3 C.stat/C.lstat bindings match libc signature for input_file_type
	fn C.lstat(&char, &C.stat) i32
}

pub struct RunReport {
pub:
	exit_code                 int
	ok                        bool
	error_code                string
	error_message             string
	findings                  []config.Finding
	suppressed_count          int
	baseline_suppressed_count int
}

pub struct RunOptions {
pub:
	max_jobs           int  // Positive values cap the automatic shard count.
	check_suppressions bool // Report motivated inline directives that match no finding.
	fail_on_warn       bool // Exit 1 when residual warnings remain after baseline and suppressions.
}

struct InlineAllow {
	line    int
	rule_id string
}

struct RuleSummaryRow {
	rule_id  string
	severity config.Severity
	count    int
}

fn fail_report(code string, message string) RunReport {
	return RunReport{
		exit_code:     2
		ok:            false
		error_code:    code
		error_message: message
	}
}

fn fail_report_with_detail(code string, prefix string, detail string) RunReport {
	mut sb := strings.new_builder(prefix.len + detail.len)
	defer {
		unsafe { sb.free() }
	}
	sb.write_string(prefix)
	sb.write_string(detail)
	return RunReport{
		exit_code:     2
		ok:            false
		error_code:    code
		error_message: sb.str()
	}
}

fn unreadable_input(path string, reason string) RunReport {
	detail := '${path}: ${reason}'
	defer { unsafe { detail.free() } }
	return fail_report_with_detail('VL-E004', 'VL-E004: cannot read input: ', detail)
}

fn unreadable_os_input(path string, err IError) RunReport {
	defer { unsafe { err.free() } }
	$if !windows {
		if err.code() > 0 {
			reason := os.posix_get_error_msg(err.code())
			if reason != '' {
				return unreadable_input(path, reason)
			}
		}
	}
	return unreadable_input(path, err.msg())
}

fn input_exists(path string) !bool {
	input_file_type(path, false) or {
		if err.code() == C.ENOENT {
			unsafe { err.free() }
			return false
		}
		return err
	}
	return true
}

fn input_file_type(path string, follow_symlinks bool) !os.FileType {
	$if windows || freestanding || syscalls {
		info := if follow_symlinks { os.stat(path)! } else { os.lstat(path)! }
		return info.get_filetype()
	} $else {
		// Own the libc scratch buffer explicitly with the pinned V 0.5.3 compiler.
		info := &C.stat{}
		defer { unsafe { free(info) } }
		rc := if follow_symlinks {
			C.stat(&char(path.str), info)
		} else {
			C.lstat(&char(path.str), info)
		}
		if rc != 0 {
			return os.error_posix()
		}
		return os.Stat{ mode: u32(info.st_mode) }.get_filetype()
	}
}

fn read_lint_input(path string) !string {
	if input_file_type(path, true)! != .regular {
		return error('not a regular file')
	}
	return os.read_file(path)
}

fn load_baseline_text(root string, pol config.Policy, baseline_override string) string {
	resolved_base := resolve_baseline_path(root, pol, baseline_override)
	if resolved_base != '' && config.path_is_file(resolved_base) {
		return os.read_file(resolved_base) or { '' }
	}
	return ''
}

fn normalize_slashes(p string) string {
	mut has_backslash := false
	for b in p {
		if b == `\\` {
			has_backslash = true
			break
		}
	}
	if !has_backslash {
		return p
	}
	mut sb := strings.new_builder(p.len)
	defer {
		unsafe { sb.free() }
	}
	for b in p {
		sb.write_u8(if b == `\\` { `/` } else { b })
	}
	return sb.str()
}

fn rel_from_root(root_abs string, full_abs string) ?string {
	mut r := normalize_slashes(root_abs)
	for r.len > 1 && r[r.len - 1] == `/` {
		r = r[..r.len - 1]
	}
	f := normalize_slashes(full_abs)
	if !f.starts_with(r) || f.len <= r.len {
		return none
	}
	if r == '/' {
		return f[1..]
	}
	if f[r.len] != `/` {
		return none
	}
	return f[r.len + 1..]
}

fn dirname_posix(rel string) string {
	mut last_slash := -1
	for i := 0; i < rel.len; i++ {
		if rel[i] == `/` {
			last_slash = i
		}
	}
	if last_slash < 0 {
		return ''
	}
	return rel[..last_slash]
}

fn join_rel_posix(dir string, name string) string {
	if dir == '' {
		return name
	}
	mut sb := strings.new_builder(dir.len + 1 + name.len)
	defer {
		unsafe { sb.free() }
	}
	sb.write_string(dir)
	sb.write_u8(`/`)
	sb.write_string(name)
	return sb.str()
}

fn is_policy_build_file(pol config.Policy, rel string) bool {
	for bf in pol.build_files {
		if bf == rel {
			return true
		}
	}
	return false
}

// run_on_dir loads policy fail-closed, discovers V and build files under root, and runs all enabled rules.
pub fn run_on_dir(root string, policy_path string, baseline_override string) RunReport {
	return run_on_dir_with_options(root, policy_path, baseline_override, RunOptions{})
}

// run_on_dir_with_options runs full-tree linting with an explicit worker ceiling or suppression audit.
pub fn run_on_dir_with_options(root string, policy_path string, baseline_override string, opts RunOptions) RunReport {
	return run_on_dir_opts(root, policy_path, baseline_override, false, opts)
}

// run_on_dir_unbaselined runs full-tree linting ignoring any configured baseline (used by --write-baseline).
pub fn run_on_dir_unbaselined(root string, policy_path string) RunReport {
	return run_on_dir_unbaselined_with_options(root, policy_path, RunOptions{})
}

// run_on_dir_unbaselined_with_options runs full-tree linting without applying a baseline.
pub fn run_on_dir_unbaselined_with_options(root string, policy_path string, opts RunOptions) RunReport {
	return run_on_dir_opts(root, policy_path, '', true, opts)
}

fn run_on_dir_opts(root string, policy_path string, baseline_override string, ignore_baseline bool, opts RunOptions) RunReport {
	mut inputs := arena.new()
	defer { inputs.free() }
	inputs.push()
	report := run_dir_inputs(root, policy_path, baseline_override, ignore_baseline, opts)
	inputs.pop()
	return retain_report(inputs, report)
}

fn run_dir_inputs(root string, policy_path string, baseline_override string, ignore_baseline bool, opts RunOptions) RunReport {
	pol := config.load_policy(policy_path) or { return policy_failure(err) }
	return run_dir_policy(root, pol, baseline_override, ignore_baseline, opts)
}

fn policy_failure(err IError) RunReport {
	msg := err.msg().clone()
	unsafe { err.free() }
	return fail_report(config.extract_error_code(msg), msg)
}

fn run_dir_policy(root string, pol config.Policy, baseline_override string, ignore_baseline bool, opts RunOptions) RunReport {
	mut v_sources := map[string]string{}
	mut rel_files := []string{cap: 64}
	if report := collect_rel_files(root, '', pol, mut rel_files) {
		return report
	}
	rel_files.sort()
	for rel in rel_files {
		full := os.join_path(root, rel)
		txt := read_lint_input(full) or { return unreadable_os_input(full, err) }
		v_sources[rel] = txt
	}

	mut build_sources := map[string]string{}
	for bf in pol.build_files {
		full := os.join_path(root, bf)
		exists := input_exists(full) or { return unreadable_os_input(full, err) }
		if exists {
			txt := read_lint_input(full) or { return unreadable_os_input(full, err) }
			build_sources[bf] = txt
		}
	}

	baseline_jsonl := if ignore_baseline {
		''
	} else {
		load_baseline_text(root, pol, baseline_override)
	}
	return run_on_root_filtered(root, pol, v_sources, build_sources, baseline_jsonl, false,
		map[string]bool{}, opts)
}

// run_on_files lints selected target files using same-directory policy-eligible sibling context.
pub fn run_on_files(root string, policy_path string, baseline_override string, target_files []string) RunReport {
	return run_on_files_with_options(root, policy_path, baseline_override, target_files, RunOptions{})
}

// run_on_files_with_options lints the selected targets with explicit run options.
pub fn run_on_files_with_options(root string, policy_path string, baseline_override string, target_files []string, opts RunOptions) RunReport {
	mut inputs := arena.new()
	defer { inputs.free() }
	inputs.push()
	report := run_file_inputs(root, policy_path, baseline_override, target_files, opts)
	inputs.pop()
	return retain_report(inputs, report)
}

fn run_file_inputs(root string, policy_path string, baseline_override string, target_files []string, opts RunOptions) RunReport {
	if target_files.len == 0 {
		return fail_report('VL-E003', 'VL-E003: --files requires at least one file path')
	}
	for raw_tf in target_files {
		if trim_spaces(raw_tf).len == 0 {
			return fail_report('VL-E003', 'VL-E003: --files contains an empty file path')
		}
	}

	pol := config.load_policy(policy_path) or { return policy_failure(err) }

	root_type := input_file_type(root, true) or {
		if err.code() == C.ENOENT {
			unsafe { err.free() }
			return fail_report_with_detail('VL-E003', 'VL-E003: root directory not found: ', root)
		}
		return unreadable_os_input(root, err)
	}
	if root_type != .directory {
		return fail_report_with_detail('VL-E003', 'VL-E003: root directory not found: ', root)
	}
	root_abs := os.real_path(root)

	mut v_sources := map[string]string{}
	mut build_sources := map[string]string{}
	mut target_set := map[string]bool{}
	mut target_dirs := map[string]bool{}

	for raw_tf in target_files {
		tf := trim_spaces(raw_tf)
		mut full_path := if os.is_abs_path(tf) { tf } else { os.join_path(root, tf) }
		mut exists := input_exists(full_path) or { return unreadable_os_input(full_path, err) }
		if !exists && !os.is_abs_path(tf) {
			exists = input_exists(tf) or { return unreadable_os_input(tf, err) }
			if exists {
				full_path = tf
			}
		}
		if !exists {
			return fail_report_with_detail('VL-E003', 'VL-E003: target file not found: ', tf)
		}
		typ := input_file_type(full_path, true) or { return unreadable_os_input(full_path, err) }
		if typ != .regular {
			return unreadable_input(full_path, 'not a regular file')
		}
		full_abs := os.real_path(full_path)
		rel := rel_from_root(root_abs, full_abs) or {
			return fail_report_with_detail('VL-E003', 'VL-E003: target file is outside root: ', tf)
		}
		if is_policy_build_file(pol, rel) {
			txt := os.read_file(full_path) or { return unreadable_os_input(full_path, err) }
			build_sources[rel] = txt
			target_set[rel] = true
			continue
		}
		if rel.ends_with('.v') && pol.should_lint_path(rel) {
			txt := os.read_file(full_path) or { return unreadable_os_input(full_path, err) }
			v_sources[rel] = txt
			target_set[rel] = true
			target_dirs[dirname_posix(rel)] = true
		}
	}

	for rel_dir, _ in target_dirs {
		dir_disk := if rel_dir == '' { root } else { os.join_path(root, rel_dir) }
		entries := os.ls(dir_disk) or { return unreadable_os_input(dir_disk, err) }
		for entry in entries {
			if !entry.ends_with('.v') {
				continue
			}
			sib_rel := join_rel_posix(rel_dir, entry)
			if sib_rel in v_sources || !pol.should_lint_path(sib_rel) {
				continue
			}
			sib_full := os.join_path(dir_disk, entry)
			if config.path_is_dir(sib_full) {
				continue
			}
			txt := read_lint_input(sib_full) or { return unreadable_os_input(sib_full, err) }
			v_sources[sib_rel] = txt
		}
	}

	for bf in pol.build_files {
		if bf in build_sources {
			continue
		}
		full := os.join_path(root_abs, bf)
		exists := input_exists(full) or { return unreadable_os_input(full, err) }
		if exists {
			txt := read_lint_input(full) or { return unreadable_os_input(full, err) }
			build_sources[bf] = txt
		}
	}

	baseline_jsonl := load_baseline_text(root, pol, baseline_override)
	return run_on_root_filtered(root_abs, pol, v_sources, build_sources, baseline_jsonl, true,
		target_set, opts)
}

// run_on_memory executes all configured rules against in-memory V and build sources with suppression and baseline ratchet support.
pub fn run_on_memory(pol config.Policy, v_sources map[string]string, build_sources map[string]string, baseline_jsonl string) RunReport {
	return run_on_memory_with_options(pol, v_sources, build_sources, baseline_jsonl, RunOptions{})
}

// run_on_memory_with_options lints the supplied sources with explicit run options.
pub fn run_on_memory_with_options(pol config.Policy, v_sources map[string]string, build_sources map[string]string, baseline_jsonl string, opts RunOptions) RunReport {
	targets := map[string]bool{}
	defer { unsafe { targets.free() } }
	return run_on_root_filtered('', pol, v_sources, build_sources, baseline_jsonl, false,
		targets, opts)
}

fn run_on_memory_filtered(pol config.Policy, v_sources map[string]string, build_sources map[string]string, baseline_jsonl string, filter_targets bool, target_set map[string]bool) RunReport {
	return run_on_root_filtered('', pol, v_sources, build_sources, baseline_jsonl, filter_targets,
		target_set, RunOptions{})
}

fn run_on_root_filtered(root string, pol config.Policy, v_sources map[string]string, build_sources map[string]string, baseline_jsonl string, filter_targets bool, target_set map[string]bool, opts RunOptions) RunReport {
	mut batch := arena.new()
	defer { batch.free() }
	batch.push()
	report := run_lint_batch(root, pol, v_sources, build_sources, baseline_jsonl, filter_targets,
		target_set, opts)
	batch.pop()
	return retain_report(batch, report)
}

fn retain_report(scope &arena.Arena, report RunReport) RunReport {
	mut findings := []config.Finding{cap: report.findings.len}
	for f in report.findings {
		findings << retain_finding(scope, f)
	}
	return RunReport{
		...report
		error_message: retain_lint_string(scope, report.error_message)
		findings:      findings
	}
}

fn retain_lint_string(scope &arena.Arena, text string) string {
	if scope.owns(text.str) {
		return text.clone()
	}
	return text
}

fn retain_finding(scope &arena.Arena, f config.Finding) config.Finding {
	return config.Finding{
		...f
		file:        retain_lint_string(scope, f.file)
		rule_id:     retain_lint_string(scope, f.rule_id)
		message:     retain_lint_string(scope, f.message)
		fingerprint: retain_lint_string(scope, f.fingerprint)
	}
}

fn run_lint_batch(root string, pol config.Policy, v_sources map[string]string, build_sources map[string]string, baseline_jsonl string, filter_targets bool, target_set map[string]bool, opts RunOptions) RunReport {
	mut v_paths := []string{cap: v_sources.len}
	defer { unsafe { (&array(&v_paths)).free() } }
	for k, _ in v_sources {
		v_paths << k
	}
	v_paths.sort()

	mut raw_findings := []config.Finding{cap: 16}
	unsafe { raw_findings.flags.set(.noslices) }
	defer { unsafe { raw_findings.free() } }
	mut allows_by_file := map[string][]InlineAllow{}
	defer {
		unsafe {
			for _, allows in allows_by_file {
				allows.free()
			}
			allows_by_file.free()
		}
	}
	mut prefs := pref.new_preferences()
	prefs.is_fmt = true
	prefs.preserve_comptime_conditionals = true

	for path in v_paths {
		if filter_targets && path !in target_set {
			continue
		}
		src := v_sources[path]
		allows, bad_allows := scan_inline_suppressions(path, src)
		allows_by_file[path] = allows
		for bf in bad_allows {
			raw_findings << bf
		}
		unsafe { bad_allows.free() }
	}
	prod_mode := pol.prod || rules.build_sources_use_prod(build_sources)
	parse_start := raw_findings.len
	lint_v_files(root, v_paths, v_sources, prefs, pol, prod_mode, filter_targets, target_set,
		opts.max_jobs, mut raw_findings)
	mut parse_failed_files := map[string]bool{}
	if opts.check_suppressions {
		for i := parse_start; i < raw_findings.len; i++ {
			f := raw_findings[i]
			if f.rule_id == 'VL000' {
				parse_failed_files[f.file] = true
			}
		}
	}

	mut b_paths := []string{cap: build_sources.len}
	defer { unsafe { (&array(&b_paths)).free() } }
	for k, _ in build_sources {
		b_paths << k
	}
	b_paths.sort()
	for bpath in b_paths {
		bf := rules.check_build_file(bpath, build_sources[bpath], pol)
		for f in bf {
			raw_findings << f
		}
		unsafe { bf.free() }
	}

	return finalize_findings(raw_findings, allows_by_file, baseline_jsonl, filter_targets,
		target_set, pol, opts.check_suppressions, opts.fail_on_warn, parse_failed_files)
}

struct CachedParse {
	ast     &flat.FlatAst = unsafe { nil }
	payload voidptr
	scope   &arena.Arena = unsafe { nil }
}

struct LintShard {
mut:
	paths          []string
	valid_paths    []string
	parse_errors   []config.Finding
	float_guards   map[string]bool
	guarded        rules.ComptimeDecls
	struct_layouts rules.StructLayouts
	type_aliases   rules.TypeAliases
	storage        rules.StorageProgram
	scope          arena.Arena
	summaries      arena.Arena
	cache          arena.Arena
	parsed         map[string]CachedParse
}

struct LintWeight {
	key   string
	bytes i64
}

fn new_lint_shard(capacity int) &LintShard {
	mut paths := []string{cap: capacity}
	unsafe { paths.flags.set(.noslices) }
	return &LintShard{
		paths:     paths
		scope:     arena.new()
		summaries: arena.new()
		cache:     arena.new()
	}
}

fn lint_shards(paths []string, sources map[string]string, split_siblings bool, max_jobs int) ([]&LintShard, bool) {
	mut sizes := map[string]i64{}
	for path in paths {
		sizes[dirname_posix(path)] += i64(sources[path].len)
	}
	split := split_siblings && sizes.len == 1
	groups := if split { paths.len } else { sizes.len }
	mut workers := 1
	if paths.len >= 12 {
		jobs := runtime.nr_jobs()
		cap := if split { 2 } else { 4 }
		for workers < cap && workers < jobs && workers < groups {
			workers++
		}
		if max_jobs > 0 && workers > max_jobs {
			workers = max_jobs
		}
	}
	if workers == 1 {
		mut shard := new_lint_shard(0)
		shard.paths = paths
		return [shard], false
	}
	mut shards := []&LintShard{cap: workers}
	mut weights := []i64{len: workers}
	for _ in 0 .. workers {
		shards << new_lint_shard(paths.len / workers + 1)
	}
	mut ordered := []LintWeight{cap: groups}
	if split {
		for path in paths {
			ordered << LintWeight{path, i64(sources[path].len)}
		}
	} else {
		for dir, bytes in sizes {
			ordered << LintWeight{dir, bytes}
		}
	}
	ordered.sort_with_compare(compare_lint_weight)
	mut assignments := map[string]int{}
	for entry in ordered {
		mut pick := 0
		for i in 1 .. workers {
			if weights[i] < weights[pick] {
				pick = i
			}
		}
		assignments[entry.key] = pick
		weights[pick] += entry.bytes
	}
	for path in paths {
		worker := assignments[if split { path } else { dirname_posix(path) }]
		shards[worker].paths << path
	}
	return shards, split
}

fn compare_lint_weight(a &LintWeight, b &LintWeight) int {
	if a.bytes != b.bytes {
		return if a.bytes > b.bytes { -1 } else { 1 }
	}
	return compare_strings(a.key, b.key)
}

fn lint_v_files(root string, paths []string, sources map[string]string, prefs &pref.Preferences, pol config.Policy, prod_mode bool, filter_targets bool, target_set map[string]bool, max_jobs int, mut out []config.Finding) {
	prepared := rules.needs_cross_file_prepare(pol)
	mut lint_paths := []string{cap: paths.len}
	mut prove_storage := false
	mut prove_comptime := false
	mut prove_struct_layouts := false
	mut prove_type_aliases := false
	check_comptime := rules.needs_comptime_prepare(pol)
	check_struct_layouts := rules.needs_struct_layouts_prepare(pol)
	check_type_aliases := rules.needs_type_aliases_prepare(pol)
	mut cache_bytes := i64(0)
	for path in paths {
		if filter_targets && path !in target_set {
			continue
		}
		lint_paths << path
		if !prove_storage && rules.needs_storage_prepare(pol, path) {
			prove_storage = true
		}
		if check_comptime && !prove_comptime && pol.any_rule_needs_comptime_for(path) {
			prove_comptime = true
		}
		if check_struct_layouts && !prove_struct_layouts
			&& rules.needs_struct_layouts_prepare_for(pol, path) {
			prove_struct_layouts = true
		}
		if check_type_aliases && !prove_type_aliases
			&& rules.needs_type_aliases_prepare_for(pol, path) {
			prove_type_aliases = true
		}
		cache_bytes += sources[path].len
	}
	if lint_paths.len == 0 {
		return
	}
	cache_targets := filter_targets && target_set.len <= 16 && cache_bytes <= 256 * 1024
	mut shards, split := lint_shards(if prepared { paths } else { lint_paths }, sources,
		prepared && filter_targets, max_jobs)
	defer {
		for mut shard in shards {
			shard.free()
		}
	}
	if prepared {
		prepare_shards(mut shards, root, sources, prefs, prove_storage, prove_comptime,
			prove_struct_layouts, prove_type_aliases, filter_targets, target_set, cache_targets)
	}

	mut float_guards := map[string]bool{}
	mut guarded := rules.ComptimeDecls{}
	mut struct_layouts := rules.StructLayouts{}
	mut type_aliases := rules.TypeAliases{}
	shadowed_vlib := if pol.any_rule_needs_vlib_shadowing() {
		rules.collect_shadowed_vlib_dirs(root)
	} else {
		map[string]bool{}
	}
	defer {
		guarded.free()
		struct_layouts.free()
		type_aliases.free()
		unsafe { shadowed_vlib.free() }
	}
	for shard in shards {
		for name, _ in shard.float_guards {
			float_guards[name] = true
		}
		guarded.merge(shard.guarded)
		if prove_struct_layouts {
			struct_layouts.merge(shard.struct_layouts)
		}
		if prove_type_aliases {
			type_aliases.merge(shard.type_aliases)
		}
		for f in shard.parse_errors {
			out << retain_finding(shard.scope, f)
		}
	}
	if prove_type_aliases {
		type_aliases.finalize()
	}
	layouts_ptr := if prove_struct_layouts {
		&struct_layouts
	} else {
		&rules.StructLayouts(unsafe { nil })
	}
	aliases_ptr := if prove_type_aliases {
		&type_aliases
	} else {
		&rules.TypeAliases(unsafe { nil })
	}
	if split {
		// Replay storage proofs in their original path order, with exactly one
		// mutable proof cache for all declarations in the directory.
		mut merged := new_lint_shard(0)
		defer { merged.free() }
		merged.valid_paths = []string{cap: lint_paths.len}
		for shard in shards {
			merged.valid_paths << shard.valid_paths
			merged.storage.merge_prepared(shard.storage)
			for path, parsed in shard.parsed {
				merged.parsed[path] = parsed
			}
		}
		merged.valid_paths.sort()
		merged.storage.order_prepared()
		lint_shard(mut merged, root, sources, prefs, pol, prod_mode, true, float_guards, guarded,
			layouts_ptr, aliases_ptr, shadowed_vlib, mut out)
		return
	}
	if shards.len == 1 {
		mut shard := shards[0]
		lint_shard(mut shard, root, sources, prefs, pol, prod_mode, prepared, float_guards,
			guarded, layouts_ptr, aliases_ptr, shadowed_vlib, mut out)
	} else {
		mut threads := []thread []config.Finding{cap: shards.len}
		for mut shard in shards {
			threads << spawn shard.lint(root, sources, prefs, pol, prod_mode, prepared,
				float_guards, guarded, layouts_ptr, aliases_ptr, shadowed_vlib)
		}
		for i, t in threads {
			for f in t.wait() {
				out << retain_finding(shards[i].scope, f)
			}
		}
	}
}

fn lint_shard(mut shard LintShard, root string, sources map[string]string, prefs &pref.Preferences, pol config.Policy, prod_mode bool, prepared bool, float_guards map[string]bool, guarded rules.ComptimeDecls, layouts &rules.StructLayouts, aliases &rules.TypeAliases, shadowed_vlib map[string]bool, mut out []config.Finding) {
	for f in shard.lint(root, sources, prefs, pol, prod_mode, prepared, float_guards, guarded,
		layouts, aliases, shadowed_vlib) {
		out << retain_finding(shard.scope, f)
	}
}

fn prepare_shards(mut shards []&LintShard, root string, sources map[string]string, prefs &pref.Preferences, prove_storage bool, prove_comptime bool, prove_struct_layouts bool, prove_type_aliases bool, filter_targets bool, target_set map[string]bool, cache_targets bool) {
	if shards.len == 1 {
		mut shard := shards[0]
		shard.prepare(root, sources, prefs, prove_storage, prove_comptime, prove_struct_layouts,
			prove_type_aliases, filter_targets, target_set, cache_targets)
		return
	}
	mut threads := []thread{cap: shards.len}
	for mut shard in shards {
		threads << spawn shard.prepare(root, sources, prefs, prove_storage, prove_comptime,
			prove_struct_layouts, prove_type_aliases, filter_targets, target_set, cache_targets)
	}
	threads.wait()
}

fn (mut shard LintShard) free() {
	shard.cache.free()
	shard.scope.free()
	shard.summaries.free()
}

fn parse_error(p &parser.Parser, path string, src string) config.Finding {
	// parse_text only records diagnostics; it does not print them.
	for diagnostic in p.diagnostics {
		if diagnostic.severity in ['warning:', 'notice:'] {
			continue
		}
		line := diagnostic.line
		return config.Finding{
			file:        path
			line:        line
			col:         diagnostic.column
			rule_id:     'VL000'
			severity:    .error
			message:     diagnostic.message
			fingerprint: config.make_fingerprint(path, 'VL000', config.line_at(src, line))
		}
	}
	return config.Finding{}
}

fn new_file_parser(prefs &pref.Preferences, src string) &parser.Parser {
	mut p := parser.Parser.new(prefs)
	// Use the pinned parser's byte-based estimates to avoid retaining old
	// backing arrays in the arena as the AST grows.
	bytes := if src.len < 256 * 1024 { src.len } else { 256 * 1024 }
	if bytes > 0 {
		p.a.nodes.ensure_cap(bytes / 6 + 64)
		p.a.children.ensure_cap(bytes / 10 + 64)
	}
	return p
}

fn parse_lint_source(mut p parser.Parser, root string, path string, src string) &flat.FlatAst {
	// The parser retains the path in the active parse arena.
	return p.parse_text(if root == '' { path } else { os.join_path(root, path) }, src)
}

fn (mut shard LintShard) prepare(root string, v_sources map[string]string, prefs &pref.Preferences, prove_storage bool, prove_comptime bool, prove_struct_layouts bool, prove_type_aliases bool, filter_targets bool, target_set map[string]bool, cache_targets bool) {
	shard.scope.push()
	defer { shard.scope.pop() }
	mut scratch := arena.new(chunk_size: 16 * 1024 * 1024)
	defer { scratch.free() }
	shard.valid_paths = []string{cap: shard.paths.len}
	unsafe { shard.parse_errors.flags.set(.noslices) }
	for path in shard.paths {
		src := v_sources[path]
		is_target := !filter_targets || path in target_set
		keep := cache_targets && is_target
		parse_scope := if keep { &shard.cache } else { &scratch }
		parse_scope.push()
		payload := flat.begin_payload_scope()
		mut p := new_file_parser(prefs, src)
		a := parse_lint_source(mut p, root, path, src)
		invalid := parse_error(p, path, src)
		if invalid.rule_id != '' {
			flat.end_payload_scope(payload)
			parse_scope.pop()
			if is_target {
				shard.parse_errors << retain_finding(parse_scope, invalid)
			}
			scratch.reset()
			continue
		}

		if keep {
			parse_scope.pop()
			scratch.push()
		}
		helpers := rules.file_float_guard_helpers(a)
		decls := if prove_storage { rules.storage_declarations(a) } else { []rules.StorageDecl{} }
		scratch.pop()
		for helper, _ in helpers {
			shard.float_guards[helper] = true
		}
		if prove_comptime {
			shard.guarded.collect(path, a)
		}
		if prove_struct_layouts {
			shard.struct_layouts.collect(path, a)
		}
		if prove_type_aliases {
			shard.type_aliases.collect(path, src, a)
		}
		if prove_storage {
			shard.storage.index_declarations(path, shard.summaries, decls)
			scratch.push()
			shard.storage.summarize_storage(path, a, decls)
			scratch.pop()
		}
		if keep {
			shard.parsed[path] = CachedParse{a, flat.swap_payload_scope(payload), parse_scope}
		} else {
			flat.end_payload_scope(payload)
		}
		if is_target {
			shard.valid_paths << path
		}
		scratch.reset()
	}
}

fn (mut shard LintShard) lint(root string, v_sources map[string]string, prefs &pref.Preferences, pol config.Policy, prod_mode bool, prepared bool, float_guards map[string]bool, guarded rules.ComptimeDecls, layouts &rules.StructLayouts, aliases &rules.TypeAliases, shadowed_vlib map[string]bool) []config.Finding {
	shard.scope.push()
	defer { shard.scope.pop() }
	mut scratch := arena.new(chunk_size: 16 * 1024 * 1024)
	defer { scratch.free() }
	mut out := []config.Finding{cap: 16}
	unsafe { out.flags.set(.noslices) }
	paths := if prepared { shard.valid_paths } else { shard.paths }
	for path in paths {
		src := v_sources[path]
		scratch.push()
		cached := shard.parsed[path] or { CachedParse{} }
		mut payload := voidptr(0)
		mut a := cached.ast
		if isnil(a) {
			payload = flat.begin_payload_scope()
			mut p := new_file_parser(prefs, src)
			a = parse_lint_source(mut p, root, path, src)
			if !prepared {
				invalid := parse_error(p, path, src)
				if invalid.rule_id != '' {
					flat.end_payload_scope(payload)
					scratch.pop()
					out << retain_finding(scratch, invalid)
					scratch.reset()
					continue
				}
			}
		} else {
			payload = flat.swap_payload_scope(cached.payload)
		}
		memory := if pol.any_rule_requires_lowering(path) {
			rules.check_file_memory(path, src, a, pol, mut shard.storage, layouts)
		} else {
			[]config.Finding{}
		}
		ffi := rules.check_ffi_rules_with_guards(path, src, a, pol, float_guards)
		hdr := rules.check_local_c_headers(root, path, src, a, pol)
		sym := rules.check_file_comptime(rules.ParsedUnit{path, src, a}, pol, guarded)
		shd := rules.check_vlib_shadowing_with_dirs(path, src, a, pol, shadowed_vlib)
		plt := rules.check_os_suffix_with_sources(path, src, v_sources, pol)
		pas := rules.check_prod_asserts(path, src, a, pol, prod_mode)
		sal := rules.check_sum_type_aliases(path, src, a, pol, aliases)
		flat.end_payload_scope(payload)
		scratch.pop()
		for findings in [memory, ffi, hdr, sym, shd, plt, pas, sal] {
			for f in findings {
				owned := retain_finding(scratch, f)
				out << if isnil(cached.scope) { owned } else { retain_finding(cached.scope, owned) }
			}
		}
		scratch.reset()
	}

	return out
}

fn finalize_findings(raw_findings []config.Finding, allows_by_file map[string][]InlineAllow, baseline_jsonl string, filter_targets bool, target_set map[string]bool, pol config.Policy, check_suppressions bool, fail_on_warn bool, parse_failed_files map[string]bool) RunReport {
	mut baseline_counts := parse_baseline_jsonl(baseline_jsonl)
	defer { unsafe { baseline_counts.free() } }
	mut active := []config.Finding{cap: raw_findings.len}
	unsafe { active.flags.set(.noslices) }
	mut matched := map[string][]bool{}
	mut suppressed_count := 0
	mut baseline_suppressed_count := 0

	// A finding that reaches active transfers its fingerprint to the report.
	// Dropped findings have no later owner.
	for f in raw_findings {
		if filter_targets && f.file !in target_set {
			unsafe { f.fingerprint.free() }
			continue
		}
		if f.rule_id != 'VL000'
			&& match_inline_suppressions(allows_by_file[f.file], f, check_suppressions, mut matched) {
			unsafe { f.fingerprint.free() }
			suppressed_count++
			continue
		}
		if f.rule_id != 'VL000' && baseline_counts.len > 0 {
			key := baseline_key(f.file, f.rule_id, f.fingerprint)
			remaining := baseline_counts[key]
			if remaining > 0 {
				baseline_counts[key] = remaining - 1
			}
			unsafe { key.free() }
			if remaining > 0 {
				unsafe { f.fingerprint.free() }
				baseline_suppressed_count++
				continue
			}
		}
		active << f
	}
	if check_suppressions {
		for path, allows in allows_by_file {
			if path in parse_failed_files || (filter_targets && path !in target_set) {
				continue
			}
			used := matched[path]
			for idx, a in allows {
				if (idx < used.len && used[idx]) || !config.is_known_rule(a.rule_id)
					|| pol.effective_severity(a.rule_id, path) == .off {
					continue
				}
				active << stale_suppression_finding(path, a)
			}
		}
	}

	active.sort_with_compare(compare_findings)

	mut has_failure := false
	for f in active {
		if f.severity == .error || (fail_on_warn && f.severity == .warn) {
			has_failure = true
			break
		}
	}
	return RunReport{
		exit_code:                 if has_failure { 1 } else { 0 }
		ok:                        !has_failure
		error_code:                ''
		findings:                  active
		suppressed_count:          suppressed_count
		baseline_suppressed_count: baseline_suppressed_count
	}
}

fn stale_suppression_finding(path string, allow InlineAllow) config.Finding {
	return config.Finding{
		rule_id:  'VL000'
		severity: .error
		file:     path
		line:     allow.line
		col:      1
		message:  'stale inline suppression vlint:allow(${allow.rule_id}) matched no finding'
	}
}

// format_text renders a RunReport in compact compiler-style file:line:col lines.
pub fn format_text(rep RunReport) string {
	if rep.error_code.len > 0 {
		return '${rep.error_message}\n'
	}
	mut out := []u8{cap: rep.findings.len * 80 + 64}
	for f in rep.findings {
		append_str(mut out, f.file)
		out << `:`
		append_str(mut out, f.line.str())
		out << `:`
		append_str(mut out, f.col.str())
		append_str(mut out, ': ')
		append_str(mut out, f.severity.str())
		append_str(mut out, ' [')
		append_str(mut out, f.rule_id)
		append_str(mut out, '] ')
		append_str(mut out, f.message)
		out << `\n`
	}
	res := out.bytestr()
	unsafe { out.free() }
	return res
}

// format_json renders a deterministic JSON report matching the vlint-cli@1 observation schema.
pub fn format_json(rep RunReport) string {
	mut buf := strings.new_builder(rep.findings.len * 128 + 256)
	defer { unsafe { buf.free() } }
	buf.write_string('{"exit_code":')
	buf.write_decimal(i64(rep.exit_code))
	buf.write_string(',"ok":')
	buf.write_string(if rep.ok { 'true' } else { 'false' })
	buf.write_string(',"error_code":')
	write_json_str(mut buf, rep.error_code)
	buf.write_string(',"diagnostic_count":')
	buf.write_decimal(i64(rep.findings.len))
	buf.write_string(',"suppressed_count":')
	buf.write_decimal(i64(rep.suppressed_count))
	buf.write_string(',"baseline_suppressed_count":')
	buf.write_decimal(i64(rep.baseline_suppressed_count))
	buf.write_string(',"rule_ids":[')
	for i, f in rep.findings {
		if i > 0 {
			buf.write_u8(`,`)
		}
		write_json_str(mut buf, f.rule_id)
	}
	buf.write_string('],"severities":[')
	for i, f in rep.findings {
		if i > 0 {
			buf.write_u8(`,`)
		}
		write_json_str(mut buf, f.severity.str())
	}
	buf.write_string('],"diagnostics":[')
	for i, f in rep.findings {
		if i > 0 {
			buf.write_u8(`,`)
		}
		buf.write_string('{"file":')
		write_json_str(mut buf, f.file)
		buf.write_string(',"line":')
		buf.write_decimal(i64(f.line))
		buf.write_string(',"col":')
		buf.write_decimal(i64(f.col))
		buf.write_string(',"rule_id":')
		write_json_str(mut buf, f.rule_id)
		buf.write_string(',"severity":')
		write_json_str(mut buf, f.severity.str())
		buf.write_string(',"message":')
		write_json_str(mut buf, f.message)
		buf.write_string(',"fingerprint":')
		write_json_str(mut buf, f.fingerprint)
		buf.write_string(',"end_line":')
		buf.write_decimal(i64(f.effective_end_line()))
		buf.write_string(',"end_col":')
		buf.write_decimal(i64(f.effective_end_col()))
		buf.write_u8(`}`)
	}
	buf.write_string('],"schema_version":1}')
	return buf.str()
}

fn severity_rank(s config.Severity) int {
	return match s {
		.error { 0 }
		.warn { 1 }
		.off { 2 }
	}
}

fn compare_summary_rows(a &RuleSummaryRow, b &RuleSummaryRow) int {
	if a.count != b.count {
		return if a.count > b.count { -1 } else { 1 }
	}
	if a.rule_id != b.rule_id {
		return if a.rule_id < b.rule_id { -1 } else { 1 }
	}
	ra := severity_rank(a.severity)
	rb := severity_rank(b.severity)
	if ra != rb {
		return if ra < rb { -1 } else { 1 }
	}
	return 0
}

fn build_summary_rows(findings []config.Finding) ([]RuleSummaryRow, int, int) {
	mut error_counts := map[string]int{}
	mut warn_counts := map[string]int{}
	mut off_counts := map[string]int{}
	mut error_total := 0
	mut warn_total := 0
	for f in findings {
		match f.severity {
			.error {
				error_counts[f.rule_id] = (error_counts[f.rule_id] or { 0 }) + 1
				error_total++
			}
			.warn {
				warn_counts[f.rule_id] = (warn_counts[f.rule_id] or { 0 }) + 1
				warn_total++
			}
			.off {
				off_counts[f.rule_id] = (off_counts[f.rule_id] or { 0 }) + 1
			}
		}
	}
	mut rows := []RuleSummaryRow{cap: error_counts.len + warn_counts.len + off_counts.len}
	for rule_id, count in error_counts {
		rows << RuleSummaryRow{
			rule_id:  rule_id
			severity: .error
			count:    count
		}
	}
	for rule_id, count in warn_counts {
		rows << RuleSummaryRow{
			rule_id:  rule_id
			severity: .warn
			count:    count
		}
	}
	for rule_id, count in off_counts {
		rows << RuleSummaryRow{
			rule_id:  rule_id
			severity: .off
			count:    count
		}
	}
	rows.sort_with_compare(compare_summary_rows)
	return rows, error_total, warn_total
}

fn write_json_str(mut sb strings.Builder, s string) {
	sb.write_u8(`"`)
	for b in s {
		match b {
			`"` {
				sb.write_u8(`\\`)
				sb.write_u8(`"`)
			}
			`\\` {
				sb.write_u8(`\\`)
				sb.write_u8(`\\`)
			}
			`\n` {
				sb.write_u8(`\\`)
				sb.write_u8(`n`)
			}
			`\r` {
				sb.write_u8(`\\`)
				sb.write_u8(`r`)
			}
			`\t` {
				sb.write_u8(`\\`)
				sb.write_u8(`t`)
			}
			else {
				if b < 32 {
					sb.write_string(r'\u00')
					sb.write_u8(hex_digits[b >> 4])
					sb.write_u8(hex_digits[b & 15])
				} else {
					sb.write_u8(b)
				}
			}
		}
	}
	sb.write_u8(`"`)
}

// format_summary_text renders per-(rule_id, severity) counts sorted by count desc, rule_id asc, severity_rank asc.
pub fn format_summary_text(rep RunReport) string {
	if rep.error_code.len > 0 {
		mut sb := strings.new_builder(rep.error_message.len + 1)
		defer {
			unsafe { sb.free() }
		}
		sb.write_string(rep.error_message)
		sb.write_u8(`\n`)
		return sb.str()
	}
	mut rows, error_total, warn_total := build_summary_rows(rep.findings)
	defer {
		rows.clear()
		unsafe { rows.free() }
	}
	mut sb := strings.new_builder(rows.len * 32 + 96)
	defer {
		unsafe { sb.free() }
	}
	sb.write_decimal(i64(rep.findings.len))
	sb.write_string(' diagnostics (')
	sb.write_decimal(i64(error_total))
	sb.write_string(' errors, ')
	sb.write_decimal(i64(warn_total))
	sb.write_string(' warnings)')
	if rep.suppressed_count > 0 || rep.baseline_suppressed_count > 0 {
		sb.write_string(' [suppressed: ')
		sb.write_decimal(i64(rep.suppressed_count))
		sb.write_string(', baseline: ')
		sb.write_decimal(i64(rep.baseline_suppressed_count))
		sb.write_u8(`]`)
	}
	sb.write_u8(`\n`)
	for row in rows {
		sb.write_string(row.rule_id)
		sb.write_string('  ')
		sev_str := row.severity.str()
		sb.write_string(sev_str)
		if sev_str.len == 4 {
			sb.write_string('   ')
		} else if sev_str.len == 3 {
			sb.write_string('    ')
		} else {
			sb.write_string('  ')
		}
		sb.write_decimal(i64(row.count))
		sb.write_u8(`\n`)
	}
	return sb.str()
}

// format_summary_json renders deterministic JSON summary counts keyed by (rule_id, severity).
pub fn format_summary_json(rep RunReport) string {
	mut rows, error_total, warn_total := build_summary_rows(rep.findings)
	defer {
		rows.clear()
		unsafe { rows.free() }
	}
	mut sb := strings.new_builder(rows.len * 64 + 224)
	defer {
		unsafe { sb.free() }
	}
	sb.write_string('{"exit_code":')
	sb.write_decimal(i64(rep.exit_code))
	sb.write_string(',"ok":')
	sb.write_string(if rep.ok { 'true' } else { 'false' })
	sb.write_string(',"error_code":')
	write_json_str(mut sb, rep.error_code)
	sb.write_string(',"diagnostic_count":')
	sb.write_decimal(i64(rep.findings.len))
	sb.write_string(',"error_count":')
	sb.write_decimal(i64(error_total))
	sb.write_string(',"warn_count":')
	sb.write_decimal(i64(warn_total))
	sb.write_string(',"suppressed_count":')
	sb.write_decimal(i64(rep.suppressed_count))
	sb.write_string(',"baseline_suppressed_count":')
	sb.write_decimal(i64(rep.baseline_suppressed_count))
	sb.write_string(',"rules":[')
	for i, row in rows {
		if i > 0 {
			sb.write_u8(`,`)
		}
		sb.write_string('{"rule_id":')
		write_json_str(mut sb, row.rule_id)
		sb.write_string(',"severity":')
		write_json_str(mut sb, row.severity.str())
		sb.write_string(',"count":')
		sb.write_decimal(i64(row.count))
		sb.write_u8(`}`)
	}
	sb.write_string(']}')
	return sb.str()
}

// format_baseline_jsonl encodes findings as one sorted JSON object per line for baseline ratcheting.
pub fn format_baseline_jsonl(findings []config.Finding) string {
	mut sorted := findings.clone()
	defer { unsafe { sorted.free() } }
	sorted.sort_with_compare(compare_findings)
	mut buf := strings.new_builder(sorted.len * 110 + 16)
	defer { unsafe { buf.free() } }
	for f in sorted {
		if f.rule_id == 'VL000' {
			continue
		}
		buf.write_string('{"file":')
		write_json_str(mut buf, f.file)
		buf.write_string(',"rule_id":')
		write_json_str(mut buf, f.rule_id)
		buf.write_string(',"fingerprint":')
		write_json_str(mut buf, f.fingerprint)
		buf.writeln('}')
	}
	return buf.str()
}

fn parse_baseline_jsonl(text string) map[string]int {
	mut out := map[string]int{}
	if text == '' {
		return out
	}
	mut pos := 0
	for pos < text.len {
		mut end := pos
		for end < text.len && text[end] != `\n` {
			end++
		}
		mut line_end := end
		if line_end > pos && text[line_end - 1] == `\r` {
			line_end--
		}
		if line_end > pos {
			count_baseline_entry(unsafe { text.substr_unsafe(pos, line_end) }, mut out)
		}
		pos = if end < text.len { end + 1 } else { text.len }
	}
	return out
}

fn count_baseline_entry(line string, mut counts map[string]int) {
	row := decode_baseline_row(line) or { return }
	defer {
		unsafe {
			row.file.free()
			row.rule_id.free()
			row.fingerprint.free()
		}
	}
	key := baseline_key(row.file, row.rule_id, row.fingerprint)
	defer { unsafe { key.free() } }
	counts[key]++
}

fn decode_baseline_row(line string) ?BaselineRow {
	if !utf8.validate_str(line) {
		return none
	}
	mut j := BaselineJson{
		line: line
	}
	if !j.take(`{`) || j.take(`}`) {
		return none
	}
	mut required := ['', '', '']!
	mut valid := false
	defer {
		if !valid {
			for value in required {
				unsafe { value.free() }
			}
		}
	}
	for {
		name := j.read_string(true) or { return none }
		slot := match name {
			'file' { 0 }
			'rule_id' { 1 }
			'fingerprint' { 2 }
			else { -1 }
		}
		unsafe { name.free() }
		if !j.take(`:`) {
			return none
		}
		if slot >= 0 {
			// Duplicate keys use the last case-sensitive decoded member.
			unsafe { required[slot].free() }
			required[slot] = ''
			j.skip_space()
			if j.pos < line.len && line[j.pos] == `"` {
				required[slot] = j.read_string(true) or { return none }
			} else if !j.skip_value(0) {
				return none
			}
		} else if !j.skip_value(0) {
			return none
		}
		if j.take(`}`) {
			break
		}
		if !j.take(`,`) {
			return none
		}
	}
	j.skip_space()
	if j.pos != line.len || required[0] == '' || required[1] == '' || required[2] == '' {
		return none
	}
	valid = true
	return BaselineRow{
		file:        required[0]
		rule_id:     required[1]
		fingerprint: required[2]
		raw:         line
	}
}

struct BaselineJson {
	line string
mut:
	pos int
}

fn (mut j BaselineJson) skip_space() {
	for j.pos < j.line.len && j.line[j.pos] in [` `, `\t`, `\r`, `\n`] {
		j.pos++
	}
}

fn (mut j BaselineJson) take(ch u8) bool {
	j.skip_space()
	if j.pos < j.line.len && j.line[j.pos] == ch {
		j.pos++
		return true
	}
	return false
}

fn (mut j BaselineJson) skip_value(depth int) bool {
	// Match the old parser's nesting ceiling without unbounded recursion.
	if depth >= 1000 {
		return false
	}
	j.skip_space()
	if j.pos >= j.line.len {
		return false
	}
	start := j.pos
	ch := j.line[start]
	match ch {
		`{`, `[` {
			j.pos++
			end := if ch == `{` { `}` } else { `]` }
			if j.take(end) {
				return true
			}
			for {
				if ch == `{` {
					j.read_string(false) or { return false }
					if !j.take(`:`) {
						return false
					}
				}
				if !j.skip_value(depth + 1) {
					return false
				}
				if j.take(end) {
					return true
				}
				if !j.take(`,`) {
					return false
				}
			}
		}
		`"` {
			j.read_string(false) or { return false }
			return true
		}
		else {}
	}
	end := match ch {
		`t` { baseline_json_literal_end(j.line, start, 'true') }
		`f` { baseline_json_literal_end(j.line, start, 'false') }
		`n` { baseline_json_literal_end(j.line, start, 'null') }
		else { baseline_json_number_end(j.line, start) }
	}
	if end < 0 {
		return false
	}
	j.pos = end
	return true
}

fn (mut j BaselineJson) read_string(decode bool) ?string {
	if !j.take(`"`) {
		return none
	}
	start := j.pos
	mut end := start
	mut escaped := false
	for end < j.line.len && j.line[end] != `"` {
		if j.line[end] < 32 {
			return none
		}
		if j.line[end] == `\\` {
			escaped = true
			end++
		}
		end++
	}
	if end >= j.line.len {
		return none
	}
	j.pos = end + 1
	if !escaped {
		return if decode { unsafe { j.line.substr_unsafe(start, end) }.clone() } else { '' }
	}
	mut out := []u8{cap: if decode { end - start } else { 0 }}
	defer { unsafe { out.free() } }
	mut i := start
	for i < end {
		mut ch := j.line[i]
		i++
		if ch != `\\` {
			if decode {
				out << ch
			}
			continue
		}
		ch = j.line[i]
		i++
		if ch == `u` {
			mut point := baseline_hex_quad(j.line, i, end) or { return none }
			i += 4
			if point >= 0xd800 && point <= 0xdbff {
				if i + 2 > end || j.line[i] != `\\` || j.line[i + 1] != `u` {
					return none
				}
				lo := baseline_hex_quad(j.line, i + 2, end) or { return none }
				if lo < 0xdc00 || lo > 0xdfff {
					return none
				}
				point = 0x10000 + ((point - 0xd800) << 10) + lo - 0xdc00
				i += 6
			} else if point == 0 || (point >= 0xdc00 && point <= 0xdfff) {
				return none
			}
			if decode {
				append_json_codepoint(mut out, point)
			}
			continue
		}
		b := match ch {
			`"`, `\\`, `/` { ch }
			`b` { u8(8) }
			`f` { u8(12) }
			`n` { `\n` }
			`r` { `\r` }
			`t` { `\t` }
			else { return none }
		}
		if decode {
			out << b
		}
	}
	return if decode { out.bytestr() } else { '' }
}

fn baseline_hex_quad(line string, start int, end int) ?u32 {
	if start + 4 > end {
		return none
	}
	mut value := u32(0)
	for i in start .. start + 4 {
		ch := line[i]
		digit := match ch {
			`0`...`9` { ch - `0` }
			`a`...`f` { ch - `a` + 10 }
			`A`...`F` { ch - `A` + 10 }
			else { return none }
		}
		value = (value << 4) + digit
	}
	return value
}

fn append_json_codepoint(mut out []u8, n u32) {
	if n <= 0x7f {
		out << u8(n)
		return
	}
	if n <= 0x7ff {
		out << u8(0xc0 | (n >> 6))
	} else {
		if n <= 0xffff {
			out << u8(0xe0 | (n >> 12))
		} else {
			out << u8(0xf0 | (n >> 18))
			out << u8(0x80 | ((n >> 12) & 0x3f))
		}
		out << u8(0x80 | ((n >> 6) & 0x3f))
	}
	out << u8(0x80 | (n & 0x3f))
}

fn baseline_json_literal_end(line string, start int, literal string) int {
	end := start + literal.len
	if end > line.len || unsafe { line.substr_unsafe(start, end) } != literal {
		return -1
	}
	return baseline_json_scalar_end(line, end)
}

fn baseline_json_scalar_end(line string, end int) int {
	if end == line.len {
		return end
	}
	return match line[end] {
		` `, `\t`, `\r`, `\n`, `,`, `]`, `}` { end }
		else { -1 }
	}
}

fn baseline_json_number_end(line string, start int) int {
	mut i := start
	if line[i] == `-` {
		i++
	}
	if i == line.len || !line[i].is_digit() {
		return -1
	}
	if line[i] == `0` {
		i++
	} else {
		i = baseline_skip_digits(line, i)
	}
	if i < line.len && line[i] == `.` {
		fraction := i + 1
		i = baseline_skip_digits(line, fraction)
		if i == fraction {
			return -1
		}
	}
	if i < line.len && (line[i] == `e` || line[i] == `E`) {
		i++
		if i < line.len && (line[i] == `+` || line[i] == `-`) {
			i++
		}
		exponent := i
		i = baseline_skip_digits(line, i)
		if i == exponent {
			return -1
		}
	}
	return baseline_json_scalar_end(line, i)
}

fn baseline_skip_digits(line string, start int) int {
	mut i := start
	for i < line.len && line[i].is_digit() {
		i++
	}
	return i
}

fn baseline_key(file string, rule_id string, fingerprint string) string {
	mut buf := []u8{cap: file.len + rule_id.len + fingerprint.len + 2}
	append_str(mut buf, file)
	buf << 0
	append_str(mut buf, rule_id)
	buf << 0
	append_str(mut buf, fingerprint)
	res := buf.bytestr()
	unsafe { buf.free() }
	return res
}

fn scan_inline_suppressions(file_path string, src string) ([]InlineAllow, []config.Finding) {
	mut allows := []InlineAllow{cap: 4}
	mut bad := []config.Finding{cap: 2}
	unsafe {
		allows.flags.set(.noslices)
		bad.flags.set(.noslices)
	}
	marker := 'vlint:allow('
	mut pos := 0
	mut line_nr := 1
	for pos < src.len {
		mut end := pos
		for end < src.len && src[end] != `\n` {
			end++
		}
		mut line_end := end
		if line_end > pos && src[line_end - 1] == `\r` {
			line_end--
		}
		line := unsafe { src.substr_unsafe(pos, line_end) }
		if cmt_idx := find_line_comment(line) {
			comment := unsafe { line.substr_unsafe(cmt_idx + 2, line.len) }
			if m_idx := comment.index(marker) {
				after := unsafe { comment.substr_unsafe(m_idx + marker.len, comment.len) }
				if close_idx := after.index(')') {
					rule_id := trim_spaces_view(unsafe { after.substr_unsafe(0, close_idx) })
					rest := trim_spaces_view(unsafe { after.substr_unsafe(close_idx + 1, after.len) })
					if rest.len > 1 && rest[0] == `:`
						&& trim_spaces_view(unsafe { rest.substr_unsafe(1, rest.len) }).len > 0 {
						allows << InlineAllow{
							line:    line_nr
							rule_id: rule_id
						}
					} else {
						bad << config.Finding{
							file:        file_path
							line:        line_nr
							col:         cmt_idx + 1
							rule_id:     'VL000'
							severity:    .error
							message:     'inline suppression vlint:allow(' + rule_id +
								') requires ": <reason>"'
							fingerprint: config.make_fingerprint(file_path, 'VL000', line)
						}
					}
				}
			}
		}
		pos = if end < src.len { end + 1 } else { src.len }
		line_nr++
	}
	return allows, bad
}

fn find_line_comment(line string) ?int {
	mut in_single := false
	mut in_double := false
	mut i := 0
	for i < line.len {
		c := line[i]
		if in_single {
			if c == `\\` && i + 1 < line.len {
				i += 2
				continue
			}
			if c == `'` {
				in_single = false
			}
			i++
			continue
		}
		if in_double {
			if c == `\\` && i + 1 < line.len {
				i += 2
				continue
			}
			if c == `"` {
				in_double = false
			}
			i++
			continue
		}
		if c == `'` {
			in_single = true
		} else if c == `"` {
			in_double = true
		} else if c == `/` && i + 1 < line.len && line[i + 1] == `/` {
			return i
		}
		i++
	}
	return none
}

fn match_inline_suppressions(allows []InlineAllow, f config.Finding, audit bool, mut matched map[string][]bool) bool {
	mut suppressed := false
	for idx, a in allows {
		if a.rule_id == f.rule_id && (a.line == f.line || a.line + 1 == f.line) {
			if !audit {
				return true
			}
			if f.file !in matched {
				matched[f.file] = []bool{len: allows.len}
			}
			matched[f.file][idx] = true
			suppressed = true
		}
	}
	return suppressed
}

fn compare_findings(a &config.Finding, b &config.Finding) int {
	if a.file != b.file {
		return if a.file < b.file { -1 } else { 1 }
	}
	if a.line != b.line {
		return if a.line < b.line { -1 } else { 1 }
	}
	if a.col != b.col {
		return if a.col < b.col { -1 } else { 1 }
	}
	if a.rule_id != b.rule_id {
		return if a.rule_id < b.rule_id { -1 } else { 1 }
	}
	return 0
}

fn collect_rel_files(root string, rel_dir string, pol config.Policy, mut out []string) ?RunReport {
	cur_dir := if rel_dir == '' { root } else { os.join_path(root, rel_dir) }
	entries := os.ls(cur_dir) or { return unreadable_os_input(cur_dir, err) }
	for entry in entries {
		if entry == '.git' || entry == '.build' || entry == '.toolchain' || entry == '.drift-work' {
			continue
		}
		rel := join_rel_posix(rel_dir, entry)
		full := os.join_path(cur_dir, entry)
		eligible := entry.ends_with('.v') && pol.should_lint_path(rel)
		typ := input_file_type(full, true) or {
			if eligible || err.code() != C.ENOENT {
				return unreadable_os_input(full, err)
			}
			unsafe { err.free() }
			continue
		}
		if typ == .directory {
			if report := collect_rel_files(root, rel, pol, mut out) {
				return report
			}
		} else if eligible {
			out << rel
		}
	}
	return none
}

// count_matched_files counts discovered V sources and existing configured build files.
pub fn count_matched_files(root string, pol config.Policy) !int {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	count, report := count_policy_inputs(root, pol)
	scratch.pop()
	if report.error_code != '' {
		return error(retain_lint_string(scratch, report.error_message))
	}
	return count
}

fn count_policy_inputs(root string, pol config.Policy) (int, RunReport) {
	mut sources := []string{cap: 64}
	if report := collect_rel_files(root, '', pol, mut sources) {
		return 0, report
	}
	mut matched := map[string]bool{}
	for path in sources {
		matched[path] = true
	}
	for path in pol.build_files {
		full := os.join_path(root, path)
		exists := input_exists(full) or {
			return 0, unreadable_os_input(full, err)
		}
		if exists {
			typ := input_file_type(full, true) or { return 0, unreadable_os_input(full, err) }
			if typ != .regular {
				return 0, unreadable_input(full, 'not a regular file')
			}
			matched[path] = true
		}
	}
	return matched.len, RunReport{}
}

fn trim_spaces(s string) string {
	return trim_spaces_view(s).clone()
}

fn trim_spaces_view(s string) string {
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

fn append_str(mut buf []u8, s string) {
	for b in s {
		buf << b
	}
}
