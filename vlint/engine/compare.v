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
		mut end := pos
		for end < content.len {
			if content[end] == `\n` {
				last := if end > pos && content[end - 1] == `\r` { end - 1 } else { end }
				if last == pos || content[last - 1] != `\\` {
					break
				}
			}
			end++
		}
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

// expand appends the flag lines that the named variables hold, for one target too.
fn expand(mut names []string, target string, variables map[string]BuildVariable, mut flags []int) {
	mut seen := map[string]bool{}
	for i := 0; i < names.len; i++ {
		name := names[i]
		if name in seen {
			continue
		}
		seen[name] = true
		// Global assignments, then those of the command's own target.
		for scope in ['', target] {
			// vlint:allow(mem-loop-alloc): released with the comparison arena
			variable := variables['${name}\x00${scope}'] or { BuildVariable{} }
			names << variable.refs
			flags << variable.flags
			if target == '' {
				break
			}
		}
	}
}

// Reach lists, per command, the flag lines that can change what it does. Commands with
// the same inputs share one set, so a long shared variable is collected once.
struct Reach {
mut:
	sets [][]int
	of   []int // Set of every command.
}

fn (reach Reach) flags(command int) []int {
	return reach.sets[reach.of[command]]
}

// reach collects what each command reaches: its own flag lines, those of its rule line
// and those of the variables it can expand.
fn (file BuildFile) reach(own map[int][]int, variables map[string]BuildVariable) Reach {
	mut scoped := map[string]bool{}
	for key, _ in file.assigns {
		scoped[key.all_after('\x00')] = true
	}
	mut out := Reach{
		sets: [][]int{cap: file.commands.len + 1}
		of:   []int{len: file.commands.len}
	}
	out.sets << []int{} // Commands without code.
	mut known := map[string]int{}
	for i, command in file.commands {
		// vlint:allow(mem-loop-alloc): released with the comparison arena
		if command.code.trim_space() == '' {
			continue
		}
		header := if command.header >= 0 && command.header != i {
			own[command.header]
		} else {
			[]int{}
		}
		// These three apply without being referenced.
		mut names := ['VFLAGS', 'CFLAGS', 'MODE_FLAGS']
		add_references(command.code, mut names)
		// A target without assignments of its own expands like any other.
		target := if command.target in scoped { command.target } else { '' }
		key := reach_key(own[i], header, target, names)
		if index := known[key] {
			out.of[i] = index
			continue
		}
		// vlint:allow(mem-loop-clone-alloc): the walk extends its own copy
		mut flags := own[i].clone()
		flags << header
		expand(mut names, target, variables, mut flags)
		flags.sort()
		mut unique := []int{cap: flags.len}
		for flag in flags {
			if unique.len == 0 || unique.last() != flag {
				unique << flag
			}
		}
		known[key] = out.sets.len
		out.of[i] = out.sets.len
		out.sets << unique
	}
	return out
}

// reach_key encodes everything that decides a reach set. Every name and the target carry
// their length, so that no two inputs encode alike.
fn reach_key(own []int, header []int, target string, names []string) string {
	mut key := strings.new_builder(64)
	defer { unsafe { key.free() } }
	for flag in own {
		key.write_decimal(flag)
		key.write_u8(`,`)
	}
	key.write_u8(`;`)
	for flag in header {
		key.write_decimal(flag)
		key.write_u8(`,`)
	}
	key.write_u8(`;`)
	key.write_decimal(target.len)
	key.write_u8(`:`)
	key.write_string(target)
	for name in names {
		key.write_decimal(name.len)
		key.write_u8(`:`)
		key.write_string(name)
	}
	return key.str()
}

// batch_flags puts the flag lines into batches such that no command reaches two lines of
// one batch: one run then tells the effect of every line of a batch. A line that fits
// none of the max_flag_batches gets -1. Commands with one reach set stay alike, so the
// sets stand for them.
fn batch_flags(sets [][]int, count int) []int {
	mut readers := [][]int{len: count}
	for set, flags in sets {
		for flag in flags {
			readers[flag] << set
		}
	}
	full := (u64(1) << max_flag_batches) - 1
	mut batch := []int{len: count, init: -1}
	mut used := []u64{len: sets.len}
	for flag, reading in readers {
		mut taken := u64(0)
		for set in reading {
			taken |= used[set]
			if taken == full {
				break
			}
		}
		for free in 0 .. max_flag_batches {
			if taken & (u64(1) << free) == 0 {
				batch[flag] = free
				for set in reading {
					used[set] |= u64(1) << free
				}
				break
			}
		}
	}
	return batch
}

// batch_member returns the flag line of one batch among those a command reaches, or -1.
fn batch_member(flags []int, batch_of []int, batch int) int {
	for flag in flags {
		if batch_of[flag] == batch {
			return flag
		}
	}
	return -1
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
	variables := file.variables(own)
	reach := file.reach(own, variables)
	batch_of := batch_flags(reach.sets, locs.len)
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
			members := open.map(batch_member(reach.flags(it.command), batch_of, batch))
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
		if reach.flags(d.command).any(batch_of[it] < 0) {
			out.flags[d.key] = []config.RelatedLocation{}
		}
	}

	if tokens == flag_tokens(fast_math_rule) {
		mut expanded := map[string][]int{}
		for d in diagnostics {
			mapped := out.flags[d.key]
			for loc in mapped {
				// A flag written in the recipe is not taken from a variable.
				if file.line_of[loc.line - 1] != d.command {
					out.recipes[loc.line] << file.fast_recipe(path, d.command, locs, loc.line,
						variables, mut expanded)
				}
			}
		}
		return out
	}
	// With one batch enabled, rules names the -prod that v commands take and the
	// recipes that take it from a variable.
	mut taken := map[int]bool{}
	for batch, lines in batches {
		run.push()
		only := {
			path: mask_flags(file.code, words, lines, true)
		}
		origins := rules.analyze_build_prod(only).origins
		run.pop()
		for loc in origins {
			if loc.role == prod_flag_role {
				taken[loc.line] = true
				continue
			}
			flag := batch_member(reach.flags(file.line_of[loc.line - 1]), batch_of, batch)
			if flag >= 0 {
				out.recipes[locs[flag].line] << config.RelatedLocation{
					...loc
					file:    path
					message: loc.message.clone()
				}
			}
		}
		run.reset()
	}
	out.prod = locs.filter(it.line in taken)
	return out
}

// fast_recipe locates the reference through which a command takes the flag line, or
// its first word when the variable applies without being referenced. expanded keeps the
// flag lines of every name and target looked up so far.
fn (file BuildFile) fast_recipe(path string, index int, locs []config.RelatedLocation, line int, variables map[string]BuildVariable, mut expanded map[string][]int) config.RelatedLocation {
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
		name := text[i + 2..close]
		// vlint:allow(mem-loop-alloc): released with the comparison arena
		key := '${name.len}:${name}${command.target}'
		if key !in expanded {
			mut names := [name]
			mut flags := []int{}
			expand(mut names, command.target, variables, mut flags)
			expanded[key] = flags
		}
		flags := expanded[key]
		if flags.any(locs[it].line == line) {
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
