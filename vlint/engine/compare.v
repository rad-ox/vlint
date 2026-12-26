module engine

// Directory comparison: both trees are linted by this binary, their findings are paired,
// and only what the head tree introduces is reported.
import arena
import os
import strings
import v.flat
import v.pref
import vlint.config
import vlint.rules

#include <errno.h>

const compare_parse_code = 'VL-E006'
const prod_flag_role = 'flag'
const prod_recipe_role = 'recipe'
const fast_math_rule = 'build-fast-math-fp-conflict'
const prod_assert_rule = 'build-prod-assert-hazard' // The V-source rule that -prod turns on.
const fast_recipe_message = 'this recipe takes fast-math from a variable'
const prod_variable_message = 'this v recipe takes -prod from a variable' // As rules words it.
const affected_role = 'affected'
const affected_message = 'affected by this build flag'
const build_reason = 'build-file'
// max_flag_batches bounds the whole-file runs spent per build file and flag kind. A flag
// line past it is not mapped. At most 64: batch_flags keeps one bit per batch.
const max_flag_batches = 8

// CompareCounts totals the comparison states. added counts one per build group.
pub struct CompareCounts {
pub mut:
	added     int // Printed as "new".
	policy    int
	uncertain int
	existing  int
	resolved  int
	hidden    int
}

// CompareInput is what one lint run of the comparison reads.
struct CompareInput {
mut:
	root          string // Tree holding the V sources.
	policy        config.Policy
	policy_text   string
	v_sources     map[string]string
	build_sources map[string]string
	baseline      string // Set for the two sides only: replays apply none.
}

fn (a CompareInput) same_inputs(b CompareInput) bool {
	return a.root == b.root && a.policy_text == b.policy_text && a.v_sources == b.v_sources
		&& a.build_sources == b.build_sources
}

struct CompareItem {
	f        config.Finding
	func     string // Enclosing function, empty outside any function.
	text     string // Trimmed source line.
	silenced bool   // Removed by an inline suppression or the baseline.
}

struct FnSpan {
	name  string
	first int
	last  int
}

// SpanCache holds the enclosing function of every line of each file that has a finding.
struct SpanCache {
mut:
	prefs &pref.Preferences = unsafe { nil }
	files map[string][]string
}

enum PairKey {
	exact      // Same place in the same code.
	full_state // full, with the same active or silenced state.
	full       // File, rule, fingerprint and function.
	text_state
	text // Rule, line text and function, between files present on one side only.
}

// PairMode selects the keys of one pairing, strongest first.
enum PairMode {
	code  // Two runs over the same code.
	moved // Two runs over different code.
	sides // The head and base sides, where the same state pairs first.
}

fn (mode PairMode) keys() []PairKey {
	return match mode {
		.code { [PairKey.exact, .full] }
		.moved { [PairKey.full, .text] }
		.sides { [PairKey.full_state, .full, .text_state, .text] }
	}
}

struct Pairing {
mut:
	match_of []int  // Right index paired with each left item, or -1.
	by_text  []bool // The pair was made by rule and line text only.
	used     []bool // Right items that are paired or unavailable.
}

// run_compare lints base_dir and root and reports what root introduces. An empty
// config_path means each side reads its own vlint.toml.
pub fn run_compare(base_dir string, root string, config_path string, opts RunOptions) RunReport {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	report := compare_trees(base_dir, root, config_path, opts)
	scratch.pop()
	return retain_report(scratch, RunReport{
		...report
		traced: opts.trace
	})
}

fn compare_trees(base_dir string, root string, config_path string, opts RunOptions) RunReport {
	if opts.check_suppressions {
		return fail_report('VL-E003', 'VL-E003: --compare-to cannot be combined with --check-suppressions')
	}
	base_type := input_file_type(base_dir, true) or {
		if err.code() != C.ENOENT {
			return unreadable_os_input(base_dir, err)
		}
		unsafe { err.free() }
		return fail_report_with_detail('VL-E003', 'VL-E003: --compare-to directory not found: ',
			base_dir)
	}
	if base_type != .directory {
		return fail_report_with_detail('VL-E003', 'VL-E003: --compare-to is not a directory: ',
			base_dir)
	}

	mut head := CompareInput{}
	if report := load_compare_side(root, config_path, mut head) {
		return report
	}
	mut base := CompareInput{}
	if report := load_compare_side(base_dir, config_path, mut base) {
		return report
	}
	head_run := lint_compare_side(head, opts.trace, opts)
	if report := compare_parse_failure('head', head_run) {
		return report
	}
	base_run := lint_compare_side(base, false, opts)
	if report := compare_parse_failure('base', base_run) {
		return report
	}

	mut spans := SpanCache{
		prefs: pref.new_preferences()
	}
	spans.prefs.is_fmt = true
	spans.prefs.preserve_comptime_conditionals = true
	head_items := compare_items(head_run, head, mut spans)
	base_items := compare_items(base_run, base, mut spans)

	// Replays change one input at a time; identical inputs reuse an earlier result.
	// head_old_build: head code, base build files, head policy.
	mut head_old_build := CompareInput{
		root:        head.root
		policy:      head.policy
		policy_text: head.policy_text
		v_sources:   head.v_sources
	}
	if report := load_build_sources(base_dir, head.policy, mut head_old_build.build_sources) {
		return report
	}
	mut head_old_build_items := []CompareItem{}
	build_replayed := !head_old_build.same_inputs(head)
	if build_replayed {
		if report := replay_items('head', head_old_build, opts, mut spans, mut head_old_build_items) {
			return report
		}
	}

	// base_head_policy: base code, base build files, head policy.
	mut base_head_policy := base
	mut base_head_policy_items := base_items.clone()
	if head.policy_text != base.policy_text {
		base_head_policy = CompareInput{
			root:        base.root
			policy:      head.policy
			policy_text: head.policy_text
		}
		if report := load_sources(mut base_head_policy) {
			return report
		}
		if report := replay_items('base', base_head_policy, opts, mut spans, mut
			base_head_policy_items)
		{
			return report
		}
	}

	// base_new_build: base code, head build files, head policy.
	base_new_build := CompareInput{
		root:          base.root
		policy:        head.policy
		policy_text:   head.policy_text
		v_sources:     base_head_policy.v_sources
		build_sources: head.build_sources
	}
	mut base_new_build_items := base_head_policy_items.clone()
	if !base_new_build.same_inputs(base_head_policy) {
		if report := replay_items('base', base_new_build, opts, mut spans, mut base_new_build_items) {
			return report
		}
	}

	// head_old_policy: head code, head build files, base policy.
	mut head_old_policy_items := head_items.clone()
	if head.policy_text != base.policy_text {
		mut head_old_policy := CompareInput{
			root:        head.root
			policy:      base.policy
			policy_text: base.policy_text
		}
		if report := load_sources(mut head_old_policy) {
			return report
		}
		if report := replay_items('head', head_old_policy, opts, mut spans, mut
			head_old_policy_items)
		{
			return report
		}
	}

	// Files that exist in one tree only, whether or not a policy selects them.
	mut head_only := map[string]bool{}
	mut base_only := map[string]bool{}
	add_one_sided(head_items, base_dir, mut head_only)
	add_one_sided(head_old_policy_items, base_dir, mut head_only)
	add_one_sided(base_items, root, mut base_only)
	add_one_sided(base_head_policy_items, root, mut base_only)
	add_one_sided(base_new_build_items, root, mut base_only)

	head_order := []int{len: head_items.len, init: index}
	base_free := []bool{len: base_items.len}
	sides := pair_items(head_items, head_order, base_items, base_free, .sides, head_only, base_only)

	mut counts := CompareCounts{}
	mut statuses := []config.CompareStatus{len: head_items.len}
	mut unpaired := []int{cap: head_items.len}
	mut unpaired_silenced := []int{cap: head_items.len}
	for i, item in head_items {
		j := sides.match_of[i]
		if j < 0 {
			if item.silenced {
				counts.hidden++
				unpaired_silenced << i
			} else {
				unpaired << i
			}
			continue
		}
		other := base_items[j]
		if item.silenced {
			if !other.silenced {
				counts.hidden++
			}
		} else if sides.by_text[i] && item.func == '' {
			statuses[i] = .uncertain
		} else if other.silenced {
			statuses[i] = .policy
		} else {
			counts.existing++
		}
	}

	// Which head and base findings are already taken by a pair between the sides.
	mut head_paired := []int{cap: head_items.len}
	mut base_paired := []int{cap: base_items.len}
	for i, j in sides.match_of {
		if j >= 0 {
			head_paired << i
			base_paired << j
		}
	}

	// Base active findings without a head partner are hidden or resolved.
	old_policy_free := unclaimed(head_items, head_paired, head_old_policy_items)
	mut gone := []int{cap: base_items.len}
	for j, item in base_items {
		if !sides.used[j] && !item.silenced {
			gone << j
		}
	}
	still := pair_items(base_items, gone, head_old_policy_items, old_policy_free, .moved,
		base_only, head_only)
	for j in gone {
		if still.match_of[j] >= 0 {
			counts.hidden++
		} else {
			counts.resolved++
		}
	}

	// Unpaired head findings that base code has under the head policy are policy effects.
	// Silenced ones reserve their occurrence, so an active twin cannot claim it.
	head_policy_free := unclaimed(base_items, base_paired, base_head_policy_items)
	mut reserving := unpaired_silenced.clone()
	reserving << unpaired
	old_code := pair_items(replay_states(head_items), reserving, replay_states(base_head_policy_items),
		head_policy_free, .sides, head_only, base_only)
	mut policy_found := []int{cap: unpaired.len}
	mut added := []int{cap: unpaired.len}
	for i in unpaired {
		if old_code.match_of[i] < 0 {
			statuses[i] = .added
			added << i
			continue
		}
		statuses[i] = if old_code.by_text[i] && head_items[i].func == '' {
			config.CompareStatus.uncertain
		} else {
			config.CompareStatus.policy
		}
		policy_found << i
	}

	// Causes of the new findings.
	mut cause_build := []bool{len: head_items.len}
	mut cause_code := []bool{len: head_items.len}
	if build_replayed {
		mut order := []int{cap: head_items.len}
		for i in 0 .. head_items.len {
			if statuses[i] != .added {
				order << i
			}
		}
		order << added
		replay_free := []bool{len: head_old_build_items.len}
		replay := pair_items(head_items, order, head_old_build_items, replay_free, .code,
			head_only, head_only)
		for i in added {
			cause_build[i] = replay.match_of[i] < 0
		}
	}
	new_build_free := unclaimed(base_items, base_paired, base_new_build_items)
	mut claimants := unpaired_silenced.clone()
	claimants << policy_found
	claimants << added
	in_base := pair_items(replay_states(head_items), claimants, replay_states(base_new_build_items),
		new_build_free, .sides, head_only, base_only)
	for i in added {
		cause_code[i] = in_base.match_of[i] < 0
	}

	mut reported := []config.Finding{cap: unpaired.len}
	mut grouped := []config.Finding{cap: added.len}
	build_files := index_build_files(head.build_sources)
	mut flag_maps := map[string]&FlagMap{}
	for i, item in head_items {
		status := statuses[i]
		if status == .unset {
			continue
		}
		f := config.Finding{
			...item.f
			status:      status
			cause_build: cause_build[i]
			cause_code:  cause_code[i]
		}
		if f.cause_build {
			anchors := build_anchors(f, build_files, head.policy, mut flag_maps)
			if anchors.len > 0 {
				grouped << config.Finding{
					...f
					related: anchors
				}
				continue
			}
		}
		reported << f
	}
	reported << build_groups(grouped, build_files, head.policy, mut flag_maps)
	reported.sort_with_compare(compare_findings)

	mut failed := false
	for f in reported {
		match f.status {
			.added { counts.added++ }
			.policy { counts.policy++ }
			.uncertain { counts.uncertain++ }
			.unset {}
		}

		if f.status != .policy
			&& (f.severity == .error || (opts.fail_on_warn && f.severity == .warn)) {
			failed = true
		}
	}
	return RunReport{
		exit_code:                 if failed { 1 } else { 0 }
		ok:                        !failed
		findings:                  reported
		suppressed_count:          head_run.suppressed_count
		baseline_suppressed_count: head_run.baseline_suppressed_count
		trace_limits:              head_run.trace_limits
		compared:                  true
		compare:                   counts
	}
}

// load_compare_side reads one tree with its own policy, or with the shared config_path.
fn load_compare_side(root string, config_path string, mut input CompareInput) ?RunReport {
	cfg := if config_path == '' { os.join_path(root, 'vlint.toml') } else { config_path }
	input.root = root
	input.policy = config.load_policy(cfg) or { return policy_failure(err) }
	input.policy_text = os.read_file(cfg) or { return unreadable_os_input(cfg, err) }
	if report := load_sources(mut input) {
		return report
	}
	baseline := resolve_baseline_path(root, input.policy, '')
	if baseline != '' {
		input.baseline = read_compare_baseline(baseline) or {
			return unreadable_os_input(baseline, err)
		}
	}
	return none
}

// load_sources reads what the policy of an input selects below its root.
fn load_sources(mut input CompareInput) ?RunReport {
	if report := load_v_sources(input.root, input.policy, mut input.v_sources) {
		return report
	}
	return load_build_sources(input.root, input.policy, mut input.build_sources)
}

// read_compare_baseline fails where ordinary lint reads an unreadable baseline as
// empty: the comparison must not report success without a required input.
fn read_compare_baseline(path string) !string {
	input_file_type(path, true) or {
		if err.code() == C.ENOENT || err.code() == C.ENOTDIR {
			unsafe { err.free() }
			return ''
		}
		return err
	}
	return read_lint_input(path)
}

// lint_compare_side lints one input, applying its baseline if it has one.
fn lint_compare_side(input CompareInput, trace bool, opts RunOptions) RunReport {
	return run_on_root_filtered(input.root, input.policy, input.v_sources, input.build_sources,
		input.baseline, false, map[string]bool{}, RunOptions{
			max_jobs:      opts.max_jobs
			trace:         trace
			keep_silenced: true
		})
}

// replay_items lints one replayed input, without baseline or trace, and lists its findings.
fn replay_items(side string, input CompareInput, opts RunOptions, mut spans SpanCache, mut items []CompareItem) ?RunReport {
	run := lint_compare_side(input, false, opts)
	if report := compare_parse_failure(side, run) {
		return report
	}
	items = compare_items(run, input, mut spans)
	return none
}

// compare_parse_failure fails closed: an unparsed file would hide all its findings.
fn compare_parse_failure(side string, rep RunReport) ?RunReport {
	for f in rep.findings {
		if f.rule_id == 'VL000' {
			return fail_report(compare_parse_code, '${compare_parse_code}: cannot compare, the ${side} side has a parse or directive error at ${f.file}:${f.line}: ${f.message}')
		}
	}
	return none
}

// compare_items lists the active and silenced findings of one run in a fixed order.
fn compare_items(rep RunReport, input CompareInput, mut spans SpanCache) []CompareItem {
	mut items := []CompareItem{cap: rep.findings.len + rep.silenced.len}
	mut lines := map[string][]string{}
	for f in rep.findings {
		items << compare_item(f, false, input, mut spans, mut lines)
	}
	for f in rep.silenced {
		items << compare_item(f, true, input, mut spans, mut lines)
	}
	items.sort_with_compare(compare_item_order)
	return items
}

fn compare_item_order(a &CompareItem, b &CompareItem) int {
	order := compare_findings(&a.f, &b.f)
	if order != 0 {
		return order
	}
	if a.f.message != b.f.message {
		return compare_strings(a.f.message, b.f.message)
	}
	return int(a.silenced) - int(b.silenced)
}

// compare_item splits each source into lines once: a file can hold many findings.
fn compare_item(f config.Finding, silenced bool, input CompareInput, mut spans SpanCache, mut lines map[string][]string) CompareItem {
	mut source := ''
	mut func := ''
	if text := input.v_sources[f.file] {
		source = text
		key := '${input.root}\x00${f.file}'
		if key !in spans.files {
			spans.files[key] = function_names(function_spans(spans.prefs, input.root, f.file, source))
		}
		names := spans.files[key]
		if f.line > 0 && f.line < names.len {
			func = names[f.line]
		}
	} else {
		source = input.build_sources[f.file] or { '' }
	}
	if f.file !in lines {
		lines[f.file] = source.split('\n')
	}
	return CompareItem{
		f:        f
		func:     func
		text:     line_of_file(lines[f.file], f.line).trim_space()
		silenced: silenced
	}
}

// line_of_file returns a 1-based line, or nothing outside the file.
fn line_of_file(lines []string, line int) string {
	return if line > 0 && line <= lines.len { lines[line - 1] } else { '' }
}

// function_spans returns the lines of every function with a body; methods carry
// their receiver type in the name, and closures belong to the enclosing function.
fn function_spans(prefs &pref.Preferences, root string, path string, src string) []FnSpan {
	mut newlines := []int{cap: 64}
	for i, c in src {
		if c == `\n` {
			newlines << i
		}
	}
	mut parse := arena.new()
	defer { parse.free() }
	parse.push()
	payload := flat.begin_payload_scope()
	mut p := new_file_parser(prefs, src)
	a := parse_lint_source(mut p, root, path, src)
	mut found := []FnSpan{cap: 16}
	for id, node in a.nodes {
		if node.kind != .fn_decl {
			continue
		}
		end := a.formatter_node_ends[id] or { continue }
		found << FnSpan{
			name:  node.value
			first: line_of_offset(newlines, node.pos.offset)
			last:  line_of_offset(newlines, end - 1)
		}
	}
	flat.end_payload_scope(payload)
	parse.pop()
	mut spans := []FnSpan{cap: found.len}
	for span in found {
		spans << FnSpan{
			...span
			// vlint:allow(mem-loop-clone-alloc): the name must leave the parse arena
			name: span.name.clone()
		}
	}
	return spans
}

// function_names indexes the spans by line, so that a finding does not search them all.
// The first span that covers a line names it.
fn function_names(spans []FnSpan) []string {
	mut last := 0
	for span in spans {
		if span.last > last {
			last = span.last
		}
	}
	mut names := []string{len: last + 1}
	for span in spans {
		for line in span.first .. span.last + 1 {
			if names[line] == '' {
				names[line] = span.name
			}
		}
	}
	return names
}

// line_of_offset returns the 1-based line of a byte offset, given the newline offsets.
fn line_of_offset(newlines []int, offset int) int {
	mut low := 0
	mut high := newlines.len
	for low < high {
		middle := (low + high) / 2
		if newlines[middle] < offset {
			low = middle + 1
		} else {
			high = middle
		}
	}
	return low + 1
}

// add_one_sided records for the file of every item whether other_root lacks it.
fn add_one_sided(items []CompareItem, other_root string, mut one_sided map[string]bool) {
	for item in items {
		if item.f.file !in one_sided {
			one_sided[item.f.file] = !has_counterpart(os.join_path(other_root, item.f.file))
		}
	}
}

// has_counterpart reports whether a file may be at path. A path that cannot be
// probed counts as present, so it never pairs by text.
fn has_counterpart(path string) bool {
	kind := input_file_type(path, true) or {
		// ENOTDIR: a parent of the path is a file, so nothing can be below it.
		absent := err.code() == C.ENOENT || err.code() == C.ENOTDIR
		unsafe { err.free() }
		return !absent
	}
	return kind == .regular
}

// replay_states gives the state each finding has in a replay. Replays apply no
// baseline, so a baselined finding stands for an active occurrence there.
fn replay_states(items []CompareItem) []CompareItem {
	mut out := []CompareItem{cap: items.len}
	for item in items {
		out << CompareItem{
			...item
			silenced: item.silenced && !item.f.baselined
		}
	}
	return out
}

// unclaimed marks the replay findings that stand for an already paired finding of
// the side with the same code, so that no other finding can claim them again.
fn unclaimed(side []CompareItem, paired []int, replay []CompareItem) []bool {
	none_only := map[string]bool{}
	free := []bool{len: replay.len}
	return pair_items(side, paired, replay, free, .code, none_only, none_only).used
}

// pair_items pairs left items, in the given order, one to one with right items,
// trying the strongest key first. Items marked in used are not available.
fn pair_items(left []CompareItem, order []int, right []CompareItem, used []bool, mode PairMode, left_only map[string]bool, right_only map[string]bool) Pairing {
	mut out := Pairing{
		match_of: []int{len: left.len, init: -1}
		by_text:  []bool{len: left.len}
		used:     used.clone()
	}
	for kind in mode.keys() {
		by_text := kind in [.text_state, .text]
		mut queues := map[string][]int{}
		for j, item in right {
			if !out.used[j] && (!by_text || (right_only[item.f.file] && item.text != '')) {
				queues[pair_key(item, kind)] << j
			}
		}
		mut next := map[string]int{}
		for i in order {
			item := left[i]
			if out.match_of[i] >= 0 || (by_text && (!left_only[item.f.file] || item.text == '')) {
				continue
			}
			key := pair_key(item, kind)
			queue := queues[key] or { continue }
			mut at := next[key]
			for at < queue.len && out.used[queue[at]] {
				at++
			}
			if at < queue.len {
				out.match_of[i] = queue[at]
				out.by_text[i] = by_text
				out.used[queue[at]] = true
				at++
			}
			next[key] = at
		}
	}
	return out
}

fn pair_key(item CompareItem, kind PairKey) string {
	f := item.f
	return match kind {
		.exact { '${f.file}\x00${f.rule_id}\x00${f.fingerprint}\x00${f.line}\x00${f.col}' }
		.full_state {
			'${f.file}\x00${f.rule_id}\x00${f.fingerprint}\x00${item.func}\x00${item.silenced}'
		}
		.full { '${f.file}\x00${f.rule_id}\x00${f.fingerprint}\x00${item.func}' }
		.text_state { '${f.rule_id}\x00${item.text}\x00${item.func}\x00${item.silenced}' }
		.text { '${f.rule_id}\x00${item.text}\x00${item.func}' }
	}
}

// flag_tokens are the flags without which a build-file rule does not fire.
fn flag_tokens(rule_id string) []string {
	return match rule_id {
		'build-prod-lto-perf', 'build-prod-fp-contract-hazard' {
			['-prod']
		}
		fast_math_rule {
			['-ffast-math', '-Ofast', '-fast-math', '-ffinite-math-only', '/fp:fast']
		}
		else {
			[]string{}
		}
	}
}

// flag_at returns the length of the token that stands as a whole flag at i, or 0.
fn flag_at(content string, i int, tokens []string) int {
	if i > 0 && is_flag_char(content[i - 1]) {
		return 0
	}
	for token in tokens {
		end := i + token.len
		if end <= content.len && unsafe { content.substr_unsafe(i, end) } == token
			&& (end == content.len || !is_flag_char(content[end])) {
			return token.len
		}
	}
	return 0
}

fn is_flag_char(c u8) bool {
	return c.is_alnum() || c in [`-`, `_`]
}

// FlagWord is one flag that the build parser reads.
struct FlagWord {
	offset int
	len    int
	line   int
	col    int
}

// flag_words lists the flags of one kind in a build file without its comments.
fn flag_words(code string, tokens []string) []FlagWord {
	mut out := []FlagWord{cap: code.count('\n') + 1}
	mut line := 1
	mut start := 0
	for i, c in code {
		if c == `\n` {
			line++
			start = i + 1
			continue
		}
		len := flag_at(code, i, tokens)
		if len > 0 {
			out << FlagWord{i, len, line, i - start + 1}
		}
	}
	return out
}

// flag_lines locates the first flag of every line that has one.
fn flag_lines(path string, words []FlagWord) []config.RelatedLocation {
	mut out := []config.RelatedLocation{cap: words.len}
	for word in words {
		if out.len == 0 || out.last().line != word.line {
			out << config.RelatedLocation{
				role:     prod_flag_role
				file:     path
				line:     word.line
				col:      word.col
				end_line: word.line
				end_col:  word.col + word.len
			}
		}
	}
	return out
}

// mask_flags disables the flags on every line but the given ones, or with keep false
// only on those lines. Offsets, line numbers and comments do not change.
fn mask_flags(content string, words []FlagWord, lines map[int]bool, keep bool) string {
	mut bytes := content.bytes()
	for word in words {
		if (word.line in lines) != keep {
			bytes[word.offset] = `_`
		}
	}
	return bytes.bytestr()
}

// BuildCommand is one logical line of a build file, continuations included.
struct BuildCommand {
	code   string // What the build parser reads: the text up to its comment.
	line   int    // First physical line.
	header int    // Last rule line up to this one, or -1.
	target string // Target that rule line names, or empty.
}

// BuildFile indexes one build file the way rules reads it, so that the flags each
// command can expand are known without reading the whole file for every command.
struct BuildFile {
	lines []string
mut:
	code     string // The file with the text of every comment blanked, so that no rule reads it.
	commands []BuildCommand
	line_of  []int            // Command of every physical line.
	assigns  map[string][]int // Commands assigning a variable, per variable and target.
}

// BuildVariable is what the assignments of one variable for one target add up to.
struct BuildVariable {
mut:
	refs  []string
	ids   []int // Set by the variable index in place of refs.
	flags []int // Flag lines they write.
}

// FlagMap maps the flags of one build file to what the rules of one flag kind report.
struct FlagMap {
mut:
	// Per rule and diagnostic line; empty when its flag line was not mapped.
	flags   map[string][]config.RelatedLocation
	recipes map[int][]config.RelatedLocation // Per flag line.
	prod    []config.RelatedLocation         // Lines whose -prod a v command takes.
}

struct BuildDiagnostic {
	key     string
	command int
}

fn index_build_files(build_sources map[string]string) map[string]BuildFile {
	mut files := map[string]BuildFile{}
	for path, content in build_sources {
		files[path] = index_build_file(content)
	}
	return files
}

fn index_build_file(content string) BuildFile {
	line_count := content.count('\n') + 1
	mut file := BuildFile{
		lines:    content.split('\n')
		commands: []BuildCommand{cap: line_count}
		line_of:  []int{cap: line_count}
	}
	mut code := content.bytes()
	mut header := -1
	mut target := ''
	mut pos := 0
	for pos < content.len {
		end := logical_end(content, pos)
		text := content[pos..end]
		index := file.commands.len
		mut variable := ''
		mut assigned_target := ''
		comment := text.trim_left(' \t').starts_with('#')
		if !comment && text != '' && text[0] != `\t` {
			line := text.trim(' \t')
			if name := assigned_variable(line) {
				variable = name
			} else {
				head := line.all_before(':').trim(' \t')
				if line.contains(':') && head != '' && !head.contains('=') && !head.contains('#') {
					if name := assigned_variable(line.all_after_first(':').trim(' \t')) {
						variable = name
						assigned_target = head
					} else {
						target = head
						header = index
					}
				}
			}
		}
		if variable != '' {
			// vlint:allow(mem-loop-alloc): released with the comparison arena
			file.assigns['${variable}\x00${assigned_target}'] << index
		}
		// The comment boundaries of the build parser: values end at the first `#`.
		part := if comment {
			''
		} else if variable != '' {
			text.all_before('#')
		} else {
			text[..shell_code_len(text)]
		}
		mut in_comment := false
		for i in pos + part.len .. end {
			if !in_comment {
				in_comment = code[i] == `#`
			} else if code[i] !in [`\n`, `\r`, `\\`] {
				// The offsets and the line breaks stay, as does the `#`.
				code[i] = ` `
			}
		}
		file.commands << BuildCommand{
			code:   part
			line:   file.line_of.len + 1
			header: header
			target: target
		}
		for _ in 0 .. text.count('\n') + 1 {
			file.line_of << index
		}
		pos = end + 1
	}
	file.code = code.bytestr()
	return file
}

// logical_end returns the end of the line at start, continuations included.
fn logical_end(content string, start int) int {
	mut end := start
	for end < content.len {
		if content[end] == `\n` {
			last := if end > start && content[end - 1] == `\r` { end - 1 } else { end }
			if last == start || content[last - 1] != `\\` {
				break
			}
		}
		end++
	}
	return end
}

// shell_code_len returns the length of a rule or recipe line up to its comment, a `#`
// that opens a word outside quotes, as rules splits shell commands.
fn shell_code_len(text string) int {
	mut quote := u8(0)
	for i := 0; i < text.len; i++ {
		c := text[i]
		if c == `\\` && quote != `'` {
			i++
		} else if quote != 0 {
			if c == quote {
				quote = 0
			}
		} else if c in [`'`, `"`] {
			quote = c
		} else if c == `#` && (i == 0
			|| text[i - 1] in [` `, `\t`, `\n`, `\r`, `'`, `"`, `\\`, `;`, `&`, `|`, `<`, `>`]) {
			return i
		}
	}
	return text.len
}

// assigned_variable returns the name that a build-file line assigns.
fn assigned_variable(line string) ?string {
	mut text := line
	if text.starts_with('export ') || text.starts_with('override ') {
		text = text.all_after_first(' ').trim(' \t')
	}
	mut end := 0
	for end < text.len && (text[end].is_alnum() || text[end] in [`_`, `-`, `.`]) {
		end++
	}
	rest := text[end..].trim_left(' \t')
	if end == 0 || !['=', ':=', '::=', '+=', '?='].any(rest.starts_with(it)) {
		return none
	}
	return text[..end]
}

// reference_end returns the closing bracket of a `$(NAME)` or `${NAME}` at i, or -1.
fn reference_end(text string, i int) int {
	if text.len - i <= 2 || text[i] != `$` || text[i + 1] !in [`(`, `{`] {
		return -1
	}
	return text.index_after_(if text[i + 1] == `(` { ')' } else { '}' }, i + 2)
}

// add_references appends every name written as `$(NAME)` or `${NAME}` in text.
fn add_references(text string, mut names []string) {
	for i in 0 .. text.len {
		end := reference_end(text, i)
		if end >= 0 {
			names << text[i + 2..end]
		}
	}
}

// variables sums up every assigned variable once, given the flag lines of each command.
fn (file BuildFile) variables(own map[int][]int) map[string]BuildVariable {
	mut out := map[string]BuildVariable{}
	for key, commands in file.assigns {
		mut variable := BuildVariable{}
		mut names := []string{}
		for i in commands {
			add_references(file.commands[i].code, mut names)
			variable.flags << own[i]
		}
		mut seen := map[string]bool{}
		for name in names {
			if name !in seen {
				seen[name] = true
				variable.refs << name
			}
		}
		out[key] = variable
	}
	return out
}

// VariableIndex holds the variables that can lead to a flag line. The others are left
// out, so that a long shared variable without flags is never walked again.
struct VariableIndex {
mut:
	ids      map[string]int
	defaults []BuildVariable // Global assignments per variable; ids name other variables.
	targets  map[string]&TargetVariables
	sets     [][]int // Distinct sorted flag line sets.
	known    map[string]int
	walks    []Closure
	walk_of  []int            // Walk of a variable's global assignments, or -1.
	reached  map[string][]int // Sets per target and list of variables.
}

// TargetVariables are the assignments made for one target.
struct TargetVariables {
mut:
	named map[int]BuildVariable
}

// Closure is what the global assignments reach from one variable.
struct Closure {
	members map[int]bool
	names   []int
	set     int // Its flag lines, or -1.
}

fn (file BuildFile) variable_index(own map[int][]int) VariableIndex {
	variables := file.variables(own)
	mut index := VariableIndex{}
	for key, _ in variables {
		name := key.all_before('\x00')
		if name !in index.ids {
			index.ids[name] = index.ids.len
		}
	}
	// A variable leads to a flag line when any assignment writes one or names such one.
	count := index.ids.len
	mut leads := []bool{len: count}
	mut users := [][]int{len: count}
	mut queue := []int{cap: count}
	for key, variable in variables {
		id := index.ids[key.all_before('\x00')]
		for name in variable.refs {
			if ref := index.ids[name] {
				users[ref] << id
			}
		}
		if variable.flags.len > 0 && !leads[id] {
			leads[id] = true
			queue << id
		}
	}
	for i := 0; i < queue.len; i++ {
		for user in users[queue[i]] {
			if !leads[user] {
				leads[user] = true
				queue << user
			}
		}
	}
	index.defaults = []BuildVariable{len: count}
	index.walk_of = []int{len: count, init: -1}
	for key, variable in variables {
		id := index.ids[key.all_before('\x00')]
		mut ids := []int{cap: variable.refs.len}
		for name in variable.refs {
			if ref := index.ids[name] {
				if leads[ref] {
					ids << ref
				}
			}
		}
		node := BuildVariable{
			ids:   ids
			flags: variable.flags
		}
		target := key.all_after('\x00')
		if target == '' {
			index.defaults[id] = node
		} else if node.flags.len > 0 || ids.len > 0 {
			if target !in index.targets {
				index.targets[target] = &TargetVariables{}
			}
			mut scoped := index.targets[target] or { continue }
			scoped.named[id] = node
		}
	}
	mut roots := map[string]int{}
	for name, id in index.ids {
		if leads[id] {
			roots[name] = id
		}
	}
	index.ids = roots.move()
	return index
}

// add_set returns the number of a set of flag lines, or -1 for none.
fn (mut index VariableIndex) add_set(flags []int) int {
	if flags.len == 0 {
		return -1
	}
	// vlint:allow(mem-loop-clone-alloc): sorts its own copy
	mut sorted := flags.clone()
	sorted.sort()
	mut unique := []int{cap: sorted.len}
	for flag in sorted {
		if unique.len == 0 || unique.last() != flag {
			unique << flag
		}
	}
	key := int_key(unique)
	if known := index.known[key] {
		return known
	}
	index.known[key] = index.sets.len
	index.sets << unique
	return index.sets.len - 1
}

fn int_key(values []int) string {
	mut key := strings.new_builder(values.len * 4)
	defer { unsafe { key.free() } }
	for value in values {
		key.write_decimal(value)
		key.write_u8(`,`)
	}
	return key.str()
}

// walk returns the number of the closure of one variable, made on first use.
fn (mut index VariableIndex) walk(root int) int {
	if index.walk_of[root] >= 0 {
		return index.walk_of[root]
	}
	mut members := {
		root: true
	}
	mut names := [root]
	mut flags := []int{}
	for i := 0; i < names.len; i++ {
		variable := index.defaults[names[i]]
		// vlint:allow(mem-append-uncapped-alloc): released with the comparison arena
		flags << variable.flags
		for ref in variable.ids {
			if ref !in members {
				members[ref] = true
				names << ref
			}
		}
	}
	index.walk_of[root] = index.walks.len
	index.walks << Closure{
		members: members
		names:   names
		set:     index.add_set(flags)
	}
	return index.walks.len - 1
}

// reached_sets returns the sets of flag lines that the named variables hold, for one
// target too. The global part of each variable is collected once for all commands.
fn (mut index VariableIndex) reached_sets(names []string, target string) []int {
	mut roots := []int{cap: names.len}
	mut seen := map[int]bool{}
	for name in names {
		if id := index.ids[name] {
			if id !in seen {
				seen[id] = true
				roots << id
			}
		}
	}
	// A target without assignments of its own expands like any other.
	scope := if target in index.targets { target } else { '' }
	key := '${int_key(roots)};${scope}'
	if known := index.reached[key] {
		return known
	}
	scoped := index.targets[scope] or { &TargetVariables{} }
	mut held := map[int]bool{} // Sets found.
	mut flags := []int{} // Lines written by the assignments of the target.
	mut applied := map[int]bool{}
	for i := 0; i < roots.len; i++ {
		closure := index.walks[index.walk(roots[i])]
		if closure.set >= 0 {
			held[closure.set] = true
		}
		if scoped.named.len == 0 {
			continue
		}
		mut found := []int{}
		if closure.names.len <= scoped.named.len {
			for name in closure.names {
				if name in scoped.named {
					// vlint:allow(mem-append-uncapped-alloc): released with the comparison arena
					found << name
				}
			}
		} else {
			for name, _ in scoped.named {
				if name in closure.members {
					// vlint:allow(mem-append-uncapped-alloc): released with the comparison arena
					found << name
				}
			}
		}
		for name in found {
			if name in applied {
				continue
			}
			applied[name] = true
			variable := scoped.named[name]
			// vlint:allow(mem-append-uncapped-alloc): released with the comparison arena
			flags << variable.flags
			for ref in variable.ids {
				if ref !in seen {
					seen[ref] = true
					roots << ref
				}
			}
		}
	}
	added := index.add_set(flags)
	if added >= 0 {
		held[added] = true
	}
	mut sets := held.keys()
	sets.sort()
	index.reached[key] = sets
	return sets
}

// FlagReader is what commands reach: flag lines they write and shared sets.
struct FlagReader {
	own  []int
	sets []int
}

// Reach lists, per command, the flag lines that can change what it does. They are kept
// as shared sets, so that a long shared variable is not copied for every command.
struct Reach {
mut:
	sets    [][]int
	readers []FlagReader
	of      []int // Reader of every command.
}

// reach collects what each command reaches: its own flag lines, those of its rule line
// and those of the variables it can expand.
fn (file BuildFile) reach(own map[int][]int, mut index VariableIndex) Reach {
	mut out := Reach{
		readers: []FlagReader{cap: file.commands.len + 1}
		of:      []int{len: file.commands.len}
	}
	out.readers << FlagReader{} // Commands without code.
	mut known := map[string]int{}
	for i, command in file.commands {
		// vlint:allow(mem-loop-alloc): released with the comparison arena
		if command.code.trim_space() == '' {
			continue
		}
		// These three apply without being referenced.
		mut names := ['VFLAGS', 'CFLAGS', 'MODE_FLAGS']
		add_references(command.code, mut names)
		// vlint:allow(mem-loop-clone-alloc): the reader extends its own copy
		mut sets := index.reached_sets(names, command.target).clone()
		if command.header >= 0 && command.header != i {
			header := index.add_set(own[command.header])
			if header >= 0 && header !in sets {
				sets << header
				sets.sort()
			}
		}
		flags := own[i]
		// Commands that write a flag line are alone in doing so.
		// vlint:allow(mem-loop-alloc): released with the comparison arena
		key := if flags.len > 0 { ':${i}' } else { int_key(sets) }
		if reader := known[key] {
			out.of[i] = reader
			continue
		}
		known[key] = out.readers.len
		out.of[i] = out.readers.len
		out.readers << FlagReader{flags, sets}
	}
	out.sets = index.sets
	return out
}

// batch_flags puts the flag lines into batches such that no command reaches two lines of
// one batch: one run then tells the effect of every line of a batch. A line that fits
// none of the max_flag_batches gets -1.
fn batch_flags(reach Reach, count int) []int {
	mut holding := [][]int{len: count} // Sets per flag line.
	mut writing := [][]int{len: count} // Readers that write it.
	for set, flags in reach.sets {
		for flag in flags {
			holding[flag] << set
		}
	}
	// Readers with the same sets share one list: its first reader stands for it.
	mut known := map[string]int{}
	mut lists := []int{cap: reach.readers.len}
	mut list_of := []int{len: reach.readers.len}
	mut listing := [][]int{len: reach.sets.len} // Lists that have a set.
	for r, reader in reach.readers {
		for flag in reader.own {
			writing[flag] << r
		}
		// vlint:allow(mem-loop-alloc): released with the comparison arena
		key := int_key(reader.sets)
		if list := known[key] {
			list_of[r] = list
			continue
		}
		known[key] = lists.len
		list_of[r] = lists.len
		for set in reader.sets {
			listing[set] << lists.len
		}
		lists << r
	}
	mut batch := []int{len: count, init: -1}
	mut in_list := []u64{len: lists.len} // Lanes of the flag lines in the sets of a list.
	mut in_reader := []u64{len: reach.readers.len} // Own flag lines only.
	mut near := []u64{len: reach.sets.len} // Lanes that the readers of a set reach.
	for flag in 0 .. count {
		mut taken := u64(0)
		for set in holding[flag] {
			taken |= near[set]
		}
		for r in writing[flag] {
			taken |= in_reader[r] | in_list[list_of[r]]
		}
		for lane in 0 .. max_flag_batches {
			bit := u64(1) << lane
			if taken & bit == 0 {
				batch[flag] = lane
				// The flag lines of a set that a list has take distinct lanes, and so do
				// those of a reader, so neither loop runs more than once per lane for one.
				for set in holding[flag] {
					for list in listing[set] {
						// A lane reaches the sets of a list once.
						if in_list[list] & bit == 0 {
							in_list[list] |= bit
							for other in reach.readers[lists[list]].sets {
								near[other] |= bit
							}
						}
					}
				}
				for r in writing[flag] {
					in_reader[r] |= bit
					for set in reach.readers[r].sets {
						near[set] |= bit
					}
				}
				break
			}
		}
	}
	return batch
}

// Batches answers, per command, which flag line of a batch it reaches.
struct Batches {
	reach    Reach
	of       []int  // Batch of every flag line.
	members  []int  // Flag line of every set and batch, or -1.
	unmapped []bool // Sets with a flag line in no batch.
}

fn flag_batches(reach Reach, count int) Batches {
	of := batch_flags(reach, count)
	mut members := []int{len: reach.sets.len * max_flag_batches, init: -1}
	mut unmapped := []bool{len: reach.sets.len}
	for set, flags in reach.sets {
		for flag in flags {
			if of[flag] < 0 {
				unmapped[set] = true
			} else {
				members[set * max_flag_batches + of[flag]] = flag
			}
		}
	}
	return Batches{reach, of, members, unmapped}
}

// member returns the flag line of one batch among those a command reaches, or -1.
fn (batches Batches) member(command int, batch int) int {
	reader := batches.reach.readers[batches.reach.of[command]]
	for flag in reader.own {
		if batches.of[flag] == batch {
			return flag
		}
	}
	for set in reader.sets {
		flag := batches.members[set * max_flag_batches + batch]
		if flag >= 0 {
			return flag
		}
	}
	return -1
}

fn (batches Batches) any_unmapped(command int) bool {
	reader := batches.reach.readers[batches.reach.of[command]]
	return reader.own.any(batches.of[it] < 0) || reader.sets.any(batches.unmapped[it])
}

// flag_diagnostics returns what the rules of one flag kind report, by rule and line.
fn flag_diagnostics(path string, content string, pol config.Policy, tokens []string) []string {
	findings := rules.check_build_file(path, content, pol)
	mut out := []string{cap: findings.len}
	for f in findings {
		if flag_tokens(f.rule_id) == tokens {
			// vlint:allow(mem-loop-alloc): released with the comparison arena
			out << '${f.rule_id}\x00${f.line}'
		}
	}
	return out
}

// kind_policy is pol for one build file with only the rules of one flag kind on, so that
// the mapping runs do not repeat the work of the others.
fn kind_policy(path string, pol config.Policy, tokens []string) config.Policy {
	mut enabled := map[string]config.Severity{}
	for id in config.known_rule_ids() {
		if flag_tokens(id) == tokens {
			enabled[id] = pol.effective_severity(id, path)
		}
	}
	return config.Policy{
		...pol
		rules:     enabled
		overrides: []config.PathOverride{}
		resolved:  unsafe { nil }
	}
}

// map_flags finds, for one build file and one kind of flag, the flag lines that
// control each diagnostic and the recipes that use each flag line. A flag line
// controls a diagnostic when it makes the rule fire by itself, else when the rule
// cannot do without it.
fn map_flags(path string, file BuildFile, tokens []string, pol config.Policy) &FlagMap {
	mut out := &FlagMap{}
	words := flag_words(file.code, tokens)
	locs := flag_lines(path, words)
	if locs.len == 0 {
		return out
	}
	mut own := map[int][]int{}
	for i, loc in locs {
		own[file.line_of[loc.line - 1]] << i
	}
	mut index := file.variable_index(own)
	reach := file.reach(own, mut index)
	by_command := flag_batches(reach, locs.len)
	batch_of := by_command.of
	mut batches := []map[int]bool{cap: max_flag_batches}
	for i, batch in batch_of {
		if batch < 0 {
			continue
		}
		for batches.len <= batch {
			batches << map[int]bool{}
		}
		batches[batch][locs[i].line] = true
	}

	only_kind := kind_policy(path, pol, tokens)
	keys := flag_diagnostics(path, file.code, only_kind, tokens)
	mut diagnostics := []BuildDiagnostic{cap: keys.len}
	for key in keys {
		diagnostics << BuildDiagnostic{
			key:     key
			command: file.line_of[key.all_after('\x00').int() - 1]
		}
	}
	// One batch holding every flag leaves the file as it is: that run is already done.
	unmasked := batches.len == 1 && batch_of.all(it == 0)
	// Each run has its own arena: only what is copied out of it stays.
	mut run := arena.new()
	defer { run.free() }
	mut open := diagnostics.clone()
	for keep in [true, false]! {
		if open.len == 0 {
			break
		}
		for batch, lines in batches {
			// The flag line of this batch that each open diagnostic reaches.
			// vlint:allow(mem-loop-alloc): released with the comparison arena
			members := open.map(by_command.member(it.command, batch))
			// A run that no open diagnostic can read is not made.
			if members.all(it < 0) {
				continue
			}
			run.push()
			mut fired := map[string]bool{}
			found := if keep && unmasked {
				keys
			} else {
				flag_diagnostics(path, mask_flags(file.code, words, lines, keep), only_kind,
					tokens)
			}
			for key in found {
				fired[key] = true
			}
			run.pop()
			for i, d in open {
				if members[i] >= 0 && (d.key in fired) == keep {
					out.flags[d.key] << locs[members[i]]
				}
			}
			run.reset()
		}
		// vlint:allow(mem-loop-alloc): released with the comparison arena
		open = open.filter(it.key !in out.flags)
	}
	for _, mut found in out.flags {
		found.sort(a.line < b.line)
	}
	for d in open {
		if by_command.any_unmapped(d.command) {
			out.flags[d.key] = []config.RelatedLocation{}
		}
	}

	if tokens == flag_tokens(fast_math_rule) {
		for d in diagnostics {
			mapped := out.flags[d.key]
			for loc in mapped {
				// A flag written in the recipe is not taken from a variable.
				if file.line_of[loc.line - 1] != d.command {
					out.recipes[loc.line] << file.fast_recipe(path, d.command, locs, loc.line, mut
						index)
				}
			}
		}
		return out
	}
	// With one batch enabled, the -prod that v commands take and the recipes that take
	// it from a variable are unambiguous.
	mut taken := map[int]bool{}
	mut newlines := []int{cap: file.line_of.len}
	for i, c in file.code {
		if c == `\n` {
			newlines << i
		}
	}
	for batch, lines in batches {
		run.push()
		origins := prod_origins(mask_flags(file.code, words, lines, true))
		run.pop()
		for offset, _ in origins.flags {
			taken[line_of_offset(newlines, offset)] = true
		}
		for recipe in origins.recipes {
			line := line_of_offset(newlines, recipe.offset)
			flag := by_command.member(file.line_of[line - 1], batch)
			if flag >= 0 {
				col := recipe.offset - if line > 1 { newlines[line - 2] } else { -1 }
				out.recipes[locs[flag].line] << config.RelatedLocation{
					role:     prod_recipe_role
					file:     path
					line:     line
					col:      col
					end_line: line
					end_col:  col + recipe.len
					message:  prod_variable_message
				}
			}
		}
		run.reset()
	}
	out.prod = locs.filter(it.line in taken)
	return out
}

// has_flag searches a set of flag lines, which add_set keeps sorted.
fn has_flag(set []int, flag int) bool {
	mut low := 0
	mut high := set.len
	for low < high {
		middle := (low + high) / 2
		if set[middle] < flag {
			low = middle + 1
		} else {
			high = middle
		}
	}
	return low < set.len && set[low] == flag
}

// fast_recipe locates the reference through which a command takes the flag line, or
// its first word when the variable applies without being referenced.
fn (file BuildFile) fast_recipe(path string, index int, locs []config.RelatedLocation, line int, mut variables VariableIndex) config.RelatedLocation {
	// Flag locations are one per line, in line order.
	mut wanted := 0
	mut high := locs.len
	for wanted < high {
		middle := (wanted + high) / 2
		if locs[middle].line < line {
			wanted = middle + 1
		} else {
			high = middle
		}
	}
	command := file.commands[index]
	text := command.code
	mut start := 0
	for start < text.len && text[start] in [` `, `\t`, `@`, `-`, `+`] {
		start++
	}
	mut end := start
	for end < text.len && text[end] !in [` `, `\t`, `\r`, `\n`] {
		end++
	}
	for i in 0 .. text.len {
		close := reference_end(text, i)
		if close < 0 {
			continue
		}
		// vlint:allow(mem-loop-alloc): released with the comparison arena
		named := [text[i + 2..close]]
		sets := variables.reached_sets(named, command.target)
		if sets.any(has_flag(variables.sets[it], wanted)) {
			start = i
			end = close + 1
			break
		}
	}
	before := text[..start]
	first := command.line + before.count('\n')
	col := start - (before.last_index('\n') or { -1 })
	return config.RelatedLocation{
		role:     prod_recipe_role
		file:     path
		line:     first
		col:      col
		end_line: first
		end_col:  col + end - start
		message:  fast_recipe_message
	}
}

// The -prod origin pass of the comparison reads a build file as
// rules.analyze_build_prod does, and must stay in step with it. That one rescans the
// file for every -prod it places, which a large build change cannot afford.

// ProdOrigins holds the offsets of the -prod words that v commands take, and of the
// words that take one from a variable: the first of each line, in file order.
struct ProdOrigins {
mut:
	flags   map[int]bool
	recipes []ProdWord
	last    int = -1 // Offset of the line end after the last recipe.
}

struct ProdWord {
	offset int
	len    int
}

struct ProdAssignment {
	name  string
	op    string
	value string // A view of the file.
}

// ProdValue is the text of a variable and where each of its parts stands in the file.
struct ProdValue {
	text   string
	parts  []string // Views of the file, joined by one blank in text.
	starts []int
mut:
	cuts  []int // Ends of the units: pieces of text that read the same on their own.
	node  int   // First cache node of the units.
	open  bool  // A quoted word runs past the end.
	after bool  // A target value that follows the global value of its variable.
}

// ProdRead is what reading some units of a value did, so that it is not done again.
struct ProdRead {
	budget  int // Expansions left before.
	left    int // Expansions left after.
	expect  bool
	prod    bool
	stopped bool // `run` or `test` ended the value.
	tainted bool // It resolved a name that the target of the read assigns itself.
	// Else the names it resolved that some target assigns.
	names map[string]bool
}

struct ProdScan {
	content string
	global  map[string]ProdValue
	scoped  map[string]bool // Names that some target assigns.
mut:
	local         map[string]ProdValue
	context       int // Number of the target of local, or 0 without one.
	out           ProdOrigins
	recipe        int = -1 // Word using the variable being scanned; -1 in recipe text.
	recipe_len    int
	prod          bool
	expect_cflags bool
	expansions    int
	nodes         int
	tainted       bool // The read in progress depends on the current target.
	names         map[string]bool
	reads         map[u64]ProdRead
}

fn prod_value(parts []string) ProdValue {
	mut starts := []int{cap: parts.len}
	mut at := 0
	for part in parts {
		starts << at
		at += part.len + 1
	}
	return ProdValue{
		text:   parts.join(' ')
		parts:  parts
		starts: starts
	}
}

// prod_variable is the value of a variable, cut into units between parts that no
// quoted word spans.
fn prod_variable(parts []string, node int) ProdValue {
	mut value := prod_value(parts)
	text := value.text
	mut cuts := []int{cap: parts.len + 1}
	cuts << 0
	mut part := 1
	mut at := 0
	for at < text.len {
		// Every quote that closes no word opens one.
		if text[at] !in [`'`, `"`] {
			at++
			continue
		}
		mut end := at + 1
		for end < text.len && text[end] != text[at] {
			end++
		}
		for part < value.starts.len && value.starts[part] <= end {
			if value.starts[part] <= at {
				cuts << value.starts[part]
			}
			part++
		}
		if end == text.len {
			value.open = true
		}
		at = end + 1
	}
	for part < value.starts.len && value.starts[part] < text.len {
		cuts << value.starts[part]
		part++
	}
	cuts << text.len
	value.cuts = cuts
	value.node = node
	return value
}

// prod_nodes is how many cache nodes the tree over the units of a value can need.
fn prod_nodes(value ProdValue) int {
	return 4 * value.cuts.len
}

fn prod_trim(s string) string {
	mut left := 0
	mut right := s.len
	for left < right && s[left] in [` `, `\t`] {
		left++
	}
	for right > left && s[right - 1] in [` `, `\t`] {
		right--
	}
	return unsafe { s.substr_unsafe(left, right) }
}

fn prod_assignment(raw string) ?ProdAssignment {
	mut line := raw
	if line.starts_with('export ') || line.starts_with('override ') {
		start := if line.starts_with('export ') { 7 } else { 9 }
		line = prod_trim(unsafe { line.substr_unsafe(start, line.len) })
	}
	mut name_end := 0
	for name_end < line.len && (line[name_end].is_alnum() || line[name_end] in [`_`, `-`, `.`]) {
		name_end++
	}
	if name_end == 0 {
		return none
	}
	rest := prod_trim(unsafe { line.substr_unsafe(name_end, line.len) })
	for op in ['=', ':=', '::=', '+=', '?=']! {
		if rest.starts_with(op) {
			end := rest.index_u8(`#`)
			return ProdAssignment{
				name:  unsafe { line.substr_unsafe(0, name_end) }
				op:    op
				value: unsafe { rest.substr_unsafe(op.len, if end < 0 { rest.len } else { end }) }
			}
		}
	}
	return none
}

// prod_target_head splits a rule line into its target and what follows the colon.
fn prod_target_head(line string) ?(string, string) {
	colon := line.index_u8(`:`)
	if colon < 0 {
		return none
	}
	name := prod_trim(unsafe { line.substr_unsafe(0, colon) })
	if name == '' || name.contains('=') || name.contains('#') {
		return none
	}
	return name, prod_trim(unsafe { line.substr_unsafe(colon + 1, line.len) })
}

fn apply_prod_part(a ProdAssignment, mut parts []string) {
	if parts.len > 0 && a.op == '?=' {
		return
	}
	if a.op != '+=' {
		parts.clear()
	}
	parts << a.value
}

// target_values are the variables that one target assigns, as its recipes see them.
// A value that only adds to the global one does not copy it: every target shares it.
fn (mut scan ProdScan) target_values(items []ProdAssignment) map[string]ProdValue {
	mut parts := map[string][]string{}
	mut after := map[string]bool{}
	for a in items {
		if a.name !in parts {
			mut first := []string{}
			if a.op == '+=' {
				if value := scan.global[a.name] {
					// An open quoted word takes in what follows: read them as one.
					if value.open {
						first << value.parts
					} else {
						after[a.name] = true
					}
				} else {
					first << ''
				}
			}
			parts[a.name] = first
		}
		if a.op == '?=' {
			if after[a.name] {
				continue
			}
		} else if a.op != '+=' {
			after[a.name] = false
		}
		apply_prod_part(a, mut parts[a.name])
	}
	mut out := map[string]ProdValue{}
	for name, list in parts {
		mut value := prod_variable(list, scan.nodes)
		value.after = after[name]
		scan.nodes += prod_nodes(value)
		out[name] = value
	}
	return out
}

fn prod_word_break(c u8) bool {
	return c in [` `, `\t`, `\n`, `\r`, `'`, `"`, `\\`, `;`, `&`, `|`, `<`, `>`]
}

fn prod_shell_break(command string, start int) int {
	mut quote := u8(0)
	mut i := start
	for i < command.len {
		c := command[i]
		if c == `\\` && quote != `'` {
			i += 2
			continue
		}
		if quote != 0 {
			if c == quote {
				quote = 0
			}
		} else if c in [`'`, `"`] {
			quote = c
		} else if c in [`;`, `|`] || (c == `&` && (i == start || command[i - 1] !in [
			`<`,
			`>`,
		]))
			|| (c == `#` && (i == start || prod_word_break(command[i - 1]))) {
			return i
		}
		i++
	}
	return command.len
}

// prod_compiler returns where the V executable of a shell command starts and ends, and
// where its arguments start, unless the command builds nothing.
fn prod_compiler(command string) ?(int, int, int) {
	mut start := 0
	for start < command.len {
		if prod_word_break(command[start]) || command[start] in [`@`, `-`, `+`] {
			start++
			continue
		}
		mut end := start
		for end < command.len && !prod_word_break(command[end]) {
			end++
		}
		word := unsafe { command.substr_unsafe(start, end) }
		slash := word.last_index_u8(`/`)
		name := unsafe { word.substr_unsafe(slash + 1, word.len) }
		if name in ['v', 'v.exe', '$(V)', '\${V}'] {
			mut args := end
			for args < command.len && prod_word_break(command[args]) {
				args++
			}
			mut sub_end := args
			for sub_end < command.len && !prod_word_break(command[sub_end]) {
				sub_end++
			}
			sub := unsafe { command.substr_unsafe(args, sub_end) }
			if sub == '' || sub in ['version', 'vet', 'fmt', 'doctor', 'help', 'doc', 'repl', '-version',
				'--version', '-h', '--help'] {
				return none
			}
			return start, end, args
		}
		if word.contains('=') {
			for end < command.len {
				c := command[end]
				if c in [`'`, `"`] {
					end++
					for end < command.len && command[end] != c {
						if c == `"` && command[end] == `\\` && end + 1 < command.len {
							end += 2
							continue
						}
						end++
					}
					if end < command.len {
						end++
					}
					continue
				}
				if prod_word_break(c) {
					break
				}
				end++
			}
			start = end
			continue
		}
		if name !in ['env', 'ccache', 'sccache', 'exec'] {
			return none
		}
		start = end
	}
	return none
}

// offset returns where a byte of a value stands in the file, or -1.
fn (scan &ProdScan) offset(value ProdValue, at int) int {
	mut low := 0
	mut high := value.starts.len
	for low < high {
		middle := (low + high) / 2
		if value.starts[middle] <= at {
			low = middle + 1
		} else {
			high = middle
		}
	}
	if low == 0 || at >= value.starts[low - 1] + value.parts[low - 1].len {
		return -1
	}
	return int(u64(value.parts[low - 1].str) - u64(scan.content.str)) + at - value.starts[low - 1]
}

// add_recipe keeps the first recipe word of each line. Words come in file order.
fn (mut scan ProdScan) add_recipe(offset int, len int) {
	if offset <= scan.out.last {
		return
	}
	scan.out.recipes << ProdWord{offset, len}
	mut end := offset
	for end < scan.content.len && scan.content[end] != `\n` {
		end++
	}
	scan.out.last = end
}

// scan_variable reads the value that a reference, or VFLAGS, stands for.
fn (mut scan ProdScan) scan_variable(name string, value ProdValue, depth int) {
	// An empty value, as of a variable never assigned, has nothing to read.
	if depth > 16 || (!value.after && value.text == '') {
		return
	}
	if value.after {
		shared := scan.global[name] or { ProdValue{} }
		if scan.scan_units(shared, 0, shared.cuts.len - 1, 1, depth) {
			return
		}
	}
	scan.scan_units(value, 0, value.cuts.len - 1, 1, depth)
}

// scan_units reads the units low..high of a value and reports whether `run` or `test`
// ended it. A read is made once for the targets that resolve its names alike, and read
// again only along the units where a target or the expansion limit makes a difference.
fn (mut scan ProdScan) scan_units(value ProdValue, low int, high int, node int, depth int) bool {
	key := u64(value.node + node) << 6 | u64(depth) << 1 | u64(scan.expect_cflags)
	if read := scan.reads[key] {
		if scan.fits(read) && !scan.overrides(read.names) {
			return scan.repeat(read)
		}
	}
	// Reads that depend on the assignments of a target are kept for that target.
	own := u64(scan.context) << 40 | key
	if scan.context > 0 {
		if read := scan.reads[own] {
			if scan.fits(read) {
				return scan.repeat(read)
			}
		}
	}
	budget := scan.expansions
	prod := scan.prod
	tainted := scan.tainted
	mut outer := scan.names.move()
	scan.names = map[string]bool{}
	scan.prod = false
	scan.tainted = false
	stopped := if high - low == 1 {
		scan.scan_words(value, value.cuts[low], value.cuts[high], depth)
	} else {
		middle := (low + high) / 2
		scan.scan_units(value, low, middle, 2 * node, depth)
			|| scan.scan_units(value, middle, high, 2 * node + 1, depth)
	}
	// A read around a dependent one depends too: its names are never asked for.
	if !scan.tainted {
		for name, _ in scan.names {
			outer[name] = true
		}
	}
	scan.reads[if scan.tainted { own } else { key }] = ProdRead{
		budget:  budget
		left:    scan.expansions
		expect:  scan.expect_cflags
		prod:    scan.prod
		stopped: stopped
		tainted: scan.tainted
		names:   scan.names.move()
	}
	scan.names = outer.move()
	scan.prod = scan.prod || prod
	scan.tainted = scan.tainted || tainted
	return stopped
}

// fits reports whether the expansion limit cuts a read at the same place again.
fn (scan &ProdScan) fits(read ProdRead) bool {
	return scan.expansions == read.budget
		|| (read.left > 0 && scan.expansions > read.budget - read.left)
}

// overrides reports whether the current target assigns one of the names.
fn (scan &ProdScan) overrides(names map[string]bool) bool {
	if names.len <= scan.local.len {
		for name, _ in names {
			if name in scan.local {
				return true
			}
		}
	} else {
		for name, _ in scan.local {
			if name in names {
				return true
			}
		}
	}
	return false
}

// repeat applies an earlier read. Its -prod words are already recorded; only the recipe
// word that uses them can be new.
fn (mut scan ProdScan) repeat(read ProdRead) bool {
	scan.expansions -= read.budget - read.left
	scan.expect_cflags = read.expect
	if read.prod {
		scan.prod = true
		scan.add_recipe(scan.recipe, scan.recipe_len)
	}
	if read.tainted {
		scan.tainted = true
	} else if !scan.tainted {
		for name, _ in read.names {
			scan.names[name] = true
		}
	}
	return read.stopped
}

// scan_words reads V arguments, expanding the variables written as whole words, and
// reports whether `run` or `test` ended them.
fn (mut scan ProdScan) scan_words(value ProdValue, from int, to int, depth int) bool {
	text := value.text
	mut start := from
	for start < to {
		if text[start] in [` `, `\t`, `\n`, `\r`, `\\`] {
			start++
			continue
		}
		quote := text[start]
		quoted := quote in [`'`, `"`]
		word_start := if quoted { start + 1 } else { start }
		mut end := word_start
		for end < to && (if quoted {
			text[end] != quote
		} else {
			!prod_word_break(text[end])
		}) {
			end++
		}
		word := unsafe { text.substr_unsafe(word_start, end) }
		start = if quoted || end == start { end + 1 } else { end }
		if scan.expansions > 0 && reference_end(word, 0) == word.len - 1 && word.len > 2 {
			name := unsafe { word.substr_unsafe(2, word.len - 1) }
			if name in scan.scoped {
				if name in scan.local {
					scan.tainted = true
				} else {
					scan.names[name] = true
				}
			}
			variable := scan.local[name] or { scan.global[name] }
			if variable.after || variable.text != '' {
				scan.expansions--
				if quoted && scan.expect_cflags {
					scan.expect_cflags = false
				} else {
					outer := scan.recipe < 0
					if outer {
						scan.recipe = scan.offset(value, word_start)
						scan.recipe_len = word.len
					}
					scan.scan_variable(name, variable, depth + 1)
					if outer {
						scan.recipe = -1
					}
				}
			}
		} else if scan.expect_cflags {
			scan.expect_cflags = false
		} else if word in ['-cflags', '-ldflags', '-o', '-path'] {
			scan.expect_cflags = true
		} else if word == '-prod' {
			scan.prod = true
			flag := scan.offset(value, word_start)
			if flag >= 0 {
				scan.out.flags[flag] = true
			}
			if scan.recipe >= 0 {
				scan.add_recipe(scan.recipe, scan.recipe_len)
			}
		} else if word in ['run', 'test'] {
			return true
		}
	}
	return false
}

// scan_command reads every v command of one logical line.
fn (mut scan ProdScan) scan_command(command string) {
	mut start := 0
	for start < command.len {
		end := prod_shell_break(command, start)
		part := unsafe { command.substr_unsafe(start, end) }
		if first, last, args := prod_compiler(part) {
			scan.prod = false
			scan.expect_cflags = false
			scan.expansions = 512
			// VFLAGS applies without a reference: the command itself uses it.
			mut word := first
			for word < last && part[word] in [`@`, `-`, `+`] {
				word++
			}
			scan.recipe = int(u64(part.str) - u64(scan.content.str)) + word
			scan.recipe_len = last - word
			vflags := scan.local['VFLAGS'] or { scan.global['VFLAGS'] }
			scan.scan_variable('VFLAGS', vflags, 0)
			scan.recipe = -1
			rest := [unsafe { part.substr_unsafe(args, part.len) }]
			text := prod_value(rest)
			scan.scan_words(text, 0, text.text.len, 0)
		}
		if end < command.len && command[end] == `#` {
			break
		}
		start = end + 1
	}
}

// prod_origins reads the assignments of a build file once, then each command once.
fn prod_origins(content string) ProdOrigins {
	mut assigned := map[string][]string{}
	mut scoped := map[string][]ProdAssignment{}
	mut pos := 0
	for pos < content.len {
		end := logical_end(content, pos)
		if content[pos] != `\t` {
			line := prod_trim(unsafe { content.substr_unsafe(pos, end) })
			if a := prod_assignment(line) {
				if a.name !in assigned {
					assigned[a.name] = []string{}
				}
				apply_prod_part(a, mut assigned[a.name])
			} else if target, body := prod_target_head(line) {
				if a := prod_assignment(body) {
					scoped[target] << a
				}
			}
		}
		pos = end + 1
	}
	mut global := map[string]ProdValue{}
	mut nodes := 0
	for name, parts in assigned {
		value := prod_variable(parts, nodes)
		nodes += prod_nodes(value)
		global[name] = value
	}
	mut targeted := map[string]bool{}
	for _, items in scoped {
		for a in items {
			targeted[a.name] = true
		}
	}
	mut scan := ProdScan{
		content: content
		global:  global
		scoped:  targeted
		nodes:   nodes
	}
	mut values := map[string]map[string]ProdValue{} // Per target, made on first use.
	mut contexts := map[string]int{}
	mut target := ''
	pos = 0
	for pos < content.len {
		end := logical_end(content, pos)
		command := prod_trim(unsafe { content.substr_unsafe(pos, end) })
		if command.len > 0 && command[0] != `#` {
			physical := content[pos] != `\n` && !(content[pos] == `\r`
				&& (pos + 1 == content.len || content[pos + 1] == `\n`))
			if physical && content[pos] != `\t` && scoped.len > 0
				&& prod_assignment(command) == none {
				if head, body := prod_target_head(command) {
					if prod_assignment(body) == none {
						target = head
					}
				}
			}
			if items := scoped[target] {
				if target !in values {
					values[target] = scan.target_values(items)
					contexts[target] = values.len
				}
				scan.local = unsafe { values[target] }
				scan.context = contexts[target]
			} else {
				scan.local = map[string]ProdValue{}
				scan.context = 0
			}
			scan.scan_command(command)
		}
		pos = end + 1
	}
	return scan.out
}

// flag_map returns the map of one build file for the flags of a rule, made on first use.
fn flag_map(path string, rule_id string, build_files map[string]BuildFile, pol config.Policy, mut maps map[string]&FlagMap) &FlagMap {
	// A V-source rule with a build flag fires because of -prod.
	mut tokens := flag_tokens(rule_id)
	if tokens.len == 0 {
		tokens = flag_tokens('build-prod-lto-perf')
	}
	key := '${path}\x00${tokens[0]}'
	if key !in maps {
		maps[key] = map_flags(path, build_files[path], tokens, pol)
	}
	return unsafe { maps[key] }
}

// build_anchors lists the build lines that group a finding with cause build. A
// diagnostic without a flag line is anchored on its own recipe. None means that the
// flag line was not mapped: the finding is then reported on its own.
fn build_anchors(f config.Finding, build_files map[string]BuildFile, pol config.Policy, mut maps map[string]&FlagMap) []config.RelatedLocation {
	// The assert rule reads V sources only, even one that is also a build file.
	if f.rule_id == prod_assert_rule || f.file !in build_files {
		mut out := []config.RelatedLocation{cap: build_files.len}
		if f.rule_id == prod_assert_rule {
			for path, _ in build_files {
				out << flag_map(path, f.rule_id, build_files, pol, mut maps).prod
			}
		}
		return out
	}
	if flag_tokens(f.rule_id).len > 0 {
		found := flag_map(f.file, f.rule_id, build_files, pol, mut maps)
		if locs := found.flags['${f.rule_id}\x00${f.line}'] {
			return locs
		}
	}
	return [finding_location(f, prod_recipe_role, '')]
}

// finding_location is the place of a finding as a related location.
fn finding_location(f config.Finding, role string, message string) config.RelatedLocation {
	return config.RelatedLocation{
		role:     role
		file:     f.file
		line:     f.line
		col:      f.col
		end_line: f.effective_end_line()
		end_col:  f.effective_end_col()
		message:  message
	}
}

struct BuildGroup {
	line    config.RelatedLocation
	rule_id string
mut:
	// Indices of the findings it lists: every finding can be in every group.
	members []int
}

// build_groups turns the findings of one build change into one result per build line
// and rule, listing the affected locations and then the recipes.
fn build_groups(findings []config.Finding, build_files map[string]BuildFile, pol config.Policy, mut maps map[string]&FlagMap) []config.Finding {
	mut groups := []BuildGroup{cap: findings.len}
	mut index := map[string]int{}
	for i, f in findings {
		for loc in f.related {
			// vlint:allow(mem-loop-alloc): released with the comparison arena
			key := '${loc.file}\x00${loc.line}\x00${f.rule_id}'
			if key !in index {
				index[key] = groups.len
				groups << BuildGroup{
					line:    loc
					rule_id: f.rule_id
				}
			}
			groups[index[key]].members << i
		}
	}
	mut out := []config.Finding{cap: groups.len}
	for group in groups {
		first := findings[group.members[0]]
		mut related := []config.RelatedLocation{cap: group.members.len * 2}
		mut severity := first.severity
		mut cause_code := false
		for i in group.members {
			f := findings[i]
			if f.severity == .error {
				severity = .error
			}
			cause_code = cause_code || f.cause_code
			related << finding_location(f, affected_role, affected_message)
		}
		anchor := group.line
		if anchor.role == prod_flag_role {
			// A recipe is listed even when it is also an affected line.
			found := flag_map(anchor.file, group.rule_id, build_files, pol, mut maps)
			related << found.recipes[anchor.line]
		}
		out << config.Finding{
			file:        anchor.file
			line:        anchor.line
			col:         anchor.col
			end_line:    anchor.end_line
			end_col:     anchor.end_col
			rule_id:     group.rule_id
			severity:    severity
			message:     first.message
			fingerprint: config.make_fingerprint(anchor.file, group.rule_id, line_of_file(build_files[anchor.file].lines,
				anchor.line))
			reason:      build_reason
			related:     related
			status:      .added
			cause_build: true
			cause_code:  cause_code
			grouped:     true
		}
	}
	return out
}
