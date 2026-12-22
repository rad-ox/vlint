module engine

import arena
import os
import runtime
import strings
import v.flat
import v.parser
import v.pref
import vlint.config
import vlint.rules

#include <errno.h>

pub struct RunReport {
pub:
	exit_code                 int
	ok                        bool
	error_code                string
	error_message             string
	findings                  []config.Finding
	suppressed_count          int
	baseline_suppressed_count int
	traced                    bool                // JSON reports carry the trace members.
	trace_limits              []config.TraceLimit // Build inputs the trace could not resolve.
	compared                  bool                // Reports of run_compare carry statuses and counts.
	compare                   CompareCounts
	matrix                    []MatrixRow // Entries of a run_matrix report; empty otherwise.
mut:
	silenced []config.Finding // Suppressed and baselined findings, kept for comparison.
}

pub struct RunOptions {
pub:
	max_jobs           int  // Positive values cap the automatic shard count.
	check_suppressions bool // Report motivated inline directives that match no finding.
	fail_on_warn       bool // Exit 1 when residual warnings remain after baseline and suppressions.
	trace              bool // Explain findings without changing which are reported.
mut:
	keep_silenced bool     // Return suppressed and baselined findings to the comparison.
	unsaved_vlib  []string // Vlib names of the directory that holds an unsaved buffer.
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
	return retain_report(inputs, RunReport{
		...report
		traced: opts.trace
	})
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
	if report := load_v_sources(root, pol, mut v_sources) {
		return report
	}
	mut build_sources := map[string]string{}
	if report := load_build_sources(root, pol, mut build_sources) {
		return report
	}

	baseline_jsonl := if ignore_baseline {
		''
	} else {
		load_baseline_text(root, pol, baseline_override)
	}
	return run_on_root_filtered(root, pol, v_sources, build_sources, baseline_jsonl, false,
		map[string]bool{}, opts)
}

// load_v_sources reads every V file under root that the policy selects.
fn load_v_sources(root string, pol config.Policy, mut v_sources map[string]string) ?RunReport {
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
	return none
}

// load_build_sources reads the policy build files that exist under root and are not yet loaded.
fn load_build_sources(root string, pol config.Policy, mut build_sources map[string]string) ?RunReport {
	for bf in pol.build_files {
		if bf in build_sources {
			continue
		}
		full := os.join_path(root, bf)
		exists := input_exists(full) or { return unreadable_os_input(full, err) }
		if exists {
			txt := read_lint_input(full) or { return unreadable_os_input(full, err) }
			build_sources[bf] = txt
		}
	}
	return none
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
	return retain_report(inputs, RunReport{
		...report
		traced: opts.trace
	})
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
	if report := check_root(root) {
		return report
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

	return lint_targets(root, root_abs, pol, baseline_override, target_dirs, target_set, mut
		v_sources, mut build_sources, opts)
}

// check_root fails closed unless root is a directory.
fn check_root(root string) ?RunReport {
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
	return none
}

// lint_targets completes the selected targets with same-directory sources, configured build
// files and the baseline from disk, then reports the targets only.
fn lint_targets(root string, root_abs string, pol config.Policy, baseline_override string, target_dirs map[string]bool, target_set map[string]bool, mut v_sources map[string]string, mut build_sources map[string]string, opts RunOptions) RunReport {
	if report := load_target_context(root, root_abs, pol, target_dirs, mut v_sources, mut
		build_sources)
	{
		return report
	}

	baseline_jsonl := load_baseline_text(root, pol, baseline_override)
	return run_on_root_filtered(root_abs, pol, v_sources, build_sources, baseline_jsonl, true,
		target_set, opts)
}

// load_target_context adds the same-directory sources and the configured build files to the targets.
fn load_target_context(root string, root_abs string, pol config.Policy, target_dirs map[string]bool, mut v_sources map[string]string, mut build_sources map[string]string) ?RunReport {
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

	if report := load_build_sources(root_abs, pol, mut build_sources) {
		return report
	}
	return none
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
	mut silenced := []config.Finding{cap: report.silenced.len}
	for f in report.silenced {
		silenced << retain_finding(scope, f)
	}
	return RunReport{
		...report
		error_code:    retain_lint_string(scope, report.error_code)
		error_message: retain_lint_string(scope, report.error_message)
		findings:      findings
		silenced:      silenced
		trace_limits:  retain_trace_limits(report.trace_limits)
		matrix:        retain_matrix_rows(report.matrix)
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
		reason:      retain_lint_string(scope, f.reason)
		// Always copied: the result never refers to the source arena.
		related:     config.clone_related(f.related)
		profiles:    retain_names(f.profiles)
		not_checked: retain_names(f.not_checked)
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

	trace := matrix_trace_context(pol, build_sources, opts.trace)
	mut parse_failed_files := map[string]bool{}
	lint_v_files(root, v_paths, v_sources, prefs, pol, trace, filter_targets, target_set,
		opts.max_jobs, opts.check_suppressions, opts.unsaved_vlib, mut raw_findings, mut
		allows_by_file, mut parse_failed_files)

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

	report := finalize_findings(raw_findings, allows_by_file, baseline_jsonl, filter_targets,
		target_set, pol, opts, parse_failed_files)
	return RunReport{
		...report
		traced:       opts.trace
		trace_limits: trace.limits
	}
}

struct CachedParse {
	ast     &flat.FlatAst = unsafe { nil }
	payload voidptr
	scope   &arena.Arena       = unsafe { nil }
	tree    &rules.MemFlatTree = unsafe { nil }
}

struct LintShard {
mut:
	paths          []string
	valid_paths    []string
	parse_errors   []config.Finding
	allows         map[string][]InlineAllow
	bad_allows     []config.Finding
	float_guards   map[string]bool
	guarded        rules.ComptimeDecls
	struct_layouts rules.StructLayouts
	type_aliases   rules.TypeAliases
	main_modules   rules.MainModuleIndex
	storage        rules.StorageProgram
	scope          arena.Arena
	summaries      arena.Arena
	cache          arena.Arena
	scratch        arena.Arena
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
		scratch:   arena.new(chunk_size: 2 * 1024 * 1024)
	}
}

fn lint_shards(paths []string, sources map[string]string, split_siblings bool, max_jobs int) ([]&LintShard, bool) {
	mut sizes := map[string]i64{}
	mut total_bytes := i64(0)
	mut largest_dir := i64(0)
	for path in paths {
		dir := dirname_posix(path)
		bytes := i64(sources[path].len)
		updated := sizes[dir] + bytes
		sizes[dir] = updated
		total_bytes += bytes
		if updated > largest_dir {
			largest_dir = updated
		}
	}
	split := (split_siblings && sizes.len == 1) || (total_bytes > 0 && largest_dir * 2 > total_bytes)
	groups := if split { paths.len } else { sizes.len }
	mut workers := 1
	if paths.len >= 12 {
		jobs := runtime.nr_jobs()
		cap := if split && sizes.len == 1 && split_siblings { 4 } else { 8 }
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

struct PrepareFlags {
	prove_storage        bool
	prove_comptime       bool
	prove_struct_layouts bool
	prove_type_aliases   bool
	prove_main_modules   bool
	cache_trees          bool
	filter_targets       bool
	cache_budget         i64
	tree_cache_budget    i64
}

fn retain_inline_allows(scope &arena.Arena, allows []InlineAllow) []InlineAllow {
	mut out := []InlineAllow{cap: allows.len}
	for a in allows {
		out << InlineAllow{
			line:    a.line
			rule_id: retain_lint_string(scope, a.rule_id)
		}
	}
	return out
}

fn lint_v_files(root string, paths []string, sources map[string]string, prefs &pref.Preferences, pol config.Policy, trace TraceContext, filter_targets bool, target_set map[string]bool, max_jobs int, track_parse_failures bool, unsaved_vlib []string, mut out []config.Finding, mut allows_by_file map[string][]InlineAllow, mut parse_failed_files map[string]bool) {
	prepared := rules.needs_cross_file_prepare(pol)
	mut lint_paths := []string{cap: paths.len}
	mut prove_storage := false
	mut prove_comptime := false
	mut prove_struct_layouts := false
	mut prove_type_aliases := false
	mut prove_main_modules := false
	mut needs_lowering := false
	check_comptime := rules.needs_comptime_prepare(pol)
	check_struct_layouts := rules.needs_struct_layouts_prepare(pol)
	check_type_aliases := rules.needs_type_aliases_prepare(pol)
	check_main_modules := rules.needs_main_modules_prepare(pol)
	for path in paths {
		if filter_targets && path !in target_set {
			continue
		}
		lint_paths << path
		if !needs_lowering && pol.any_rule_requires_lowering(path) {
			needs_lowering = true
		}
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
		if check_main_modules && !prove_main_modules {
			prove_main_modules = true
		}
	}
	if lint_paths.len == 0 {
		return
	}
	mut shards, split := lint_shards(if prepared { paths } else { lint_paths }, sources,
		prepared && filter_targets, max_jobs)
	defer {
		for mut shard in shards {
			shard.free()
		}
	}
	// Bound per-shard AST and MemFlatTree cache memory so full-tree runs avoid
	// redundant work without letting peak RSS grow unbounded on large corpora.
	shard_divisor := i64(if shards.len > 1 { shards.len } else { 1 })
	per_shard_budget := i64(2 * 1024 * 1024) / shard_divisor
	per_shard_tree_budget := i64(512 * 1024) / shard_divisor
	prep_flags := PrepareFlags{
		prove_storage:        prove_storage
		prove_comptime:       prove_comptime
		prove_struct_layouts: prove_struct_layouts
		prove_type_aliases:   prove_type_aliases
		prove_main_modules:   prove_main_modules
		cache_trees:          needs_lowering && prove_storage
		filter_targets:       filter_targets
		cache_budget:         per_shard_budget
		tree_cache_budget:    per_shard_tree_budget
	}
	if prepared {
		prepare_shards(mut shards, root, sources, prefs, prep_flags, target_set)
	}

	mut float_guards := map[string]bool{}
	mut guarded := rules.ComptimeDecls{}
	mut struct_layouts := &rules.StructLayouts{}
	mut type_aliases := &rules.TypeAliases{}
	mut main_modules := &rules.MainModuleIndex{}
	mut shadowed_vlib := if pol.any_rule_needs_vlib_shadowing() {
		rules.collect_shadowed_vlib_dirs(root)
	} else {
		map[string]bool{}
	}
	for name in unsaved_vlib {
		shadowed_vlib[name] = true
	}
	defer {
		guarded.free()
		struct_layouts.free()
		type_aliases.free()
		main_modules.free()
		unsafe {
			free(struct_layouts)
			free(type_aliases)
			free(main_modules)
			shadowed_vlib.free()
		}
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
		if prove_main_modules {
			main_modules.merge(shard.main_modules)
		}
		for f in shard.parse_errors {
			retained := retain_finding(shard.scope, f)
			if track_parse_failures {
				parse_failed_files[retained.file] = true
			}
			out << retained
		}
	}
	if prove_type_aliases {
		type_aliases.finalize()
	}
	if prove_main_modules {
		monolith := rules.check_monolith_main_modules(main_modules, sources, pol)
		for f in monolith {
			out << f
		}
		unsafe { monolith.free() }
	}
	ctx := rules.FileLintContext{
		prod_mode:     trace.prod_mode
		trace:         trace.enabled
		prod_reason:   trace.prod_reason
		prod_origins:  trace.prod_origins
		float_guards:  float_guards
		guarded:       guarded
		layouts:       if prove_struct_layouts {
			struct_layouts
		} else {
			&rules.StructLayouts(unsafe { nil })
		}
		aliases:       if prove_type_aliases {
			type_aliases
		} else {
			&rules.TypeAliases(unsafe { nil })
		}
		shadowed_vlib: shadowed_vlib
	}
	mut shared_storage := &rules.StorageProgram(unsafe { nil })
	if split && prove_storage {
		mut merged := &rules.StorageProgram{}
		for shard in shards {
			merged.merge_prepared(shard.storage)
		}
		merged.order_prepared()
		shared_storage = merged
	}
	if shards.len == 1 {
		mut shard := shards[0]
		lint_shard(mut shard, root, sources, prefs, pol, prepared, ctx, shared_storage, mut out)
	} else {
		mut threads := []thread []config.Finding{cap: shards.len}
		for mut shard in shards {
			threads << spawn shard.lint(root, sources, prefs, pol, prepared, ctx, shared_storage)
		}
		for i, t in threads {
			for f in t.wait() {
				out << retain_finding(shards[i].scope, f)
			}
		}
	}
	for shard in shards {
		for path, allows in shard.allows {
			allows_by_file[path] = retain_inline_allows(shard.scope, allows)
		}
		for bf in shard.bad_allows {
			out << retain_finding(shard.scope, bf)
		}
		if !prepared && track_parse_failures {
			for f in shard.parse_errors {
				parse_failed_files[retain_lint_string(shard.scope, f.file)] = true
			}
		}
	}
}

fn lint_shard(mut shard LintShard, root string, sources map[string]string, prefs &pref.Preferences, pol config.Policy, prepared bool, ctx rules.FileLintContext, shared_storage &rules.StorageProgram, mut out []config.Finding) {
	for f in shard.lint(root, sources, prefs, pol, prepared, ctx, shared_storage) {
		out << retain_finding(shard.scope, f)
	}
}

fn prepare_shards(mut shards []&LintShard, root string, sources map[string]string, prefs &pref.Preferences, flags PrepareFlags, target_set map[string]bool) {
	if shards.len == 1 {
		mut shard := shards[0]
		shard.prepare(root, sources, prefs, flags, target_set)
		return
	}
	mut threads := []thread{cap: shards.len}
	for mut shard in shards {
		threads << spawn shard.prepare(root, sources, prefs, flags, target_set)
	}
	threads.wait()
}

fn (mut shard LintShard) free() {
	shard.scratch.free()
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

fn (mut shard LintShard) prepare(root string, v_sources map[string]string, prefs &pref.Preferences, flags PrepareFlags, target_set map[string]bool) {
	shard.scope.push()
	defer { shard.scope.pop() }
	defer { shard.scratch.reset() }
	shard.valid_paths = []string{cap: shard.paths.len}
	unsafe { shard.parse_errors.flags.set(.noslices) }
	mut cached_bytes := i64(0)
	mut cached_tree_bytes := i64(0)
	for path in shard.paths {
		src := v_sources[path]
		is_target := !flags.filter_targets || path in target_set
		if is_target {
			allows, bad_allows := scan_inline_suppressions(path, src)
			shard.allows[path] = allows
			for bf in bad_allows {
				shard.bad_allows << bf
			}
		}
		keep := is_target && cached_bytes + i64(src.len) <= flags.cache_budget
		parse_scope := if keep { &shard.cache } else { &shard.scratch }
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
			shard.scratch.reset()
			continue
		}

		if keep {
			cached_bytes += i64(src.len)
			parse_scope.pop()
			shard.scratch.push()
		}
		helpers := rules.file_float_guard_helpers(a)
		decls := if flags.prove_storage {
			rules.storage_declarations(a)
		} else {
			[]rules.StorageDecl{}
		}
		shard.scratch.pop()
		for helper, _ in helpers {
			shard.float_guards[helper] = true
		}
		if flags.prove_comptime {
			shard.guarded.collect(path, a)
		}
		if flags.prove_struct_layouts {
			shard.struct_layouts.collect(path, a)
		}
		if flags.prove_type_aliases {
			shard.type_aliases.collect(path, src, a)
		}
		if flags.prove_main_modules {
			shard.main_modules.collect(path, src, a)
		}
		mut cached_tree := &rules.MemFlatTree(unsafe { nil })
		if flags.prove_storage {
			shard.storage.index_declarations(path, shard.summaries, decls)
			if keep && flags.cache_trees && rules.storage_decls_have_slots(decls)
				&& cached_tree_bytes + i64(src.len) <= flags.tree_cache_budget {
				cached_tree_bytes += i64(src.len)
				shard.cache.push()
				cached_tree = rules.build_mem_flat_tree(a)
				shard.cache.pop()
				shard.scratch.push()
				shard.storage.summarize_storage_with_tree(path, cached_tree, decls)
				shard.scratch.pop()
			} else {
				shard.scratch.push()
				shard.storage.summarize_storage(path, a, decls)
				shard.scratch.pop()
			}
		}
		if keep {
			shard.parsed[path] = CachedParse{a, flat.swap_payload_scope(payload), parse_scope, cached_tree}
		} else {
			flat.end_payload_scope(payload)
		}
		if is_target {
			shard.valid_paths << path
		}
		shard.scratch.reset()
	}
}

fn (mut shard LintShard) lint(root string, v_sources map[string]string, prefs &pref.Preferences, pol config.Policy, prepared bool, ctx rules.FileLintContext, shared_storage &rules.StorageProgram) []config.Finding {
	shard.scope.push()
	defer { shard.scope.pop() }
	defer { shard.scratch.reset() }
	if !isnil(shared_storage) {
		shard.storage = shared_storage.clone_for_lint()
	}
	mut out := []config.Finding{cap: 16}
	unsafe { out.flags.set(.noslices) }
	paths := if prepared { shard.valid_paths } else { shard.paths }
	for path in paths {
		src := v_sources[path]
		if !prepared {
			allows, bad_allows := scan_inline_suppressions(path, src)
			shard.allows[path] = allows
			for bf in bad_allows {
				shard.bad_allows << bf
			}
		}
		shard.scratch.push()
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
					shard.scratch.pop()
					retained := retain_finding(shard.scratch, invalid)
					shard.parse_errors << retained
					out << retained
					shard.scratch.reset()
					continue
				}
			}
		} else {
			payload = flat.swap_payload_scope(cached.payload)
		}
		file_pol := pol.bind_file(path)
		file_findings := rules.check_parsed_file(root, path, src, a, cached.tree, v_sources,
			file_pol, mut shard.storage, ctx)
		flat.end_payload_scope(payload)
		shard.scratch.pop()
		for f in file_findings {
			owned := retain_finding(shard.scratch, f)
			out << if isnil(cached.scope) { owned } else { retain_finding(cached.scope, owned) }
		}
		shard.scratch.reset()
	}

	return out
}

fn finalize_findings(raw_findings []config.Finding, allows_by_file map[string][]InlineAllow, baseline_jsonl string, filter_targets bool, target_set map[string]bool, pol config.Policy, opts RunOptions, parse_failed_files map[string]bool) RunReport {
	check_suppressions := opts.check_suppressions
	mut silenced := []config.Finding{cap: if opts.keep_silenced { raw_findings.len } else { 0 }}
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
			f.free_trace()
			continue
		}
		if f.rule_id != 'VL000'
			&& match_inline_suppressions(allows_by_file[f.file], f, check_suppressions, mut matched) {
			if opts.keep_silenced {
				silenced << f
			} else {
				unsafe { f.fingerprint.free() }
				f.free_trace()
			}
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
				if opts.keep_silenced {
					silenced << config.Finding{
						...f
						baselined: true
					}
				} else {
					unsafe { f.fingerprint.free() }
					f.free_trace()
				}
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
		if f.severity == .error || (opts.fail_on_warn && f.severity == .warn) {
			has_failure = true
			break
		}
	}
	return RunReport{
		exit_code:                 if has_failure { 1 } else { 0 }
		ok:                        !has_failure
		error_code:                ''
		findings:                  active
		silenced:                  silenced
		suppressed_count:          suppressed_count
		baseline_suppressed_count: baseline_suppressed_count
	}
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
