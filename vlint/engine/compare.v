module engine

// Directory comparison: both trees are linted by this binary, their findings are paired,
// and only what the head tree introduces is reported.
import arena
import os
import v.flat
import v.pref
import vlint.config

#include <errno.h>

const compare_parse_code = 'VL-E006'
const prod_flag_role = 'flag'
const prod_recipe_role = 'recipe'
const affected_role = 'affected'
const affected_message = 'affected by this build flag'
const build_reason = 'build-file'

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

// SpanCache holds the function spans of every file that has a finding.
struct SpanCache {
mut:
	prefs &pref.Preferences = unsafe { nil }
	files map[string][]FnSpan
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
	head_run := lint_compare_side(head, true, true, opts)
	if report := compare_parse_failure('head', head_run) {
		return report
	}
	base_run := lint_compare_side(base, true, false, opts)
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
		run := lint_compare_side(head_old_build, false, false, opts)
		if report := compare_parse_failure('head', run) {
			return report
		}
		head_old_build_items = compare_items(run, head_old_build, mut spans)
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
		if report := load_v_sources(base_dir, head.policy, mut base_head_policy.v_sources) {
			return report
		}
		if report := load_build_sources(base_dir, head.policy, mut base_head_policy.build_sources) {
			return report
		}
		run := lint_compare_side(base_head_policy, false, false, opts)
		if report := compare_parse_failure('base', run) {
			return report
		}
		base_head_policy_items = compare_items(run, base_head_policy, mut spans)
	}

	// base_new_build: base code, head build files, head policy.
	base_new_build := CompareInput{
		root:          base.root
		policy:        head.policy
		policy_text:   head.policy_text
		v_sources:     base_head_policy.v_sources
		build_sources: head.build_sources
	}
	mut base_new_build_items := base_items.clone()
	if base_new_build.same_inputs(base_head_policy) {
		base_new_build_items = base_head_policy_items.clone()
	} else if !base_new_build.same_inputs(base) {
		run := lint_compare_side(base_new_build, false, false, opts)
		if report := compare_parse_failure('base', run) {
			return report
		}
		base_new_build_items = compare_items(run, base_new_build, mut spans)
	}

	// head_old_policy: head code, head build files, base policy.
	mut head_old_policy_items := head_items.clone()
	if head.policy_text != base.policy_text {
		mut head_old_policy := CompareInput{
			root:        head.root
			policy:      base.policy
			policy_text: base.policy_text
		}
		if report := load_v_sources(root, base.policy, mut head_old_policy.v_sources) {
			return report
		}
		if report := load_build_sources(root, base.policy, mut head_old_policy.build_sources) {
			return report
		}
		run := lint_compare_side(head_old_policy, false, false, opts)
		if report := compare_parse_failure('head', run) {
			return report
		}
		head_old_policy_items = compare_items(run, head_old_policy, mut spans)
	}

	// Files that exist in one tree only, whether or not a policy selects them.
	mut head_only := map[string]bool{}
	mut base_only := map[string]bool{}
	add_one_sided(head_items, base_dir, mut head_only)
	add_one_sided(head_old_policy_items, base_dir, mut head_only)
	add_one_sided(base_items, root, mut base_only)
	add_one_sided(base_head_policy_items, root, mut base_only)
	add_one_sided(base_new_build_items, root, mut base_only)

	head_order := index_order(head_items.len)
	base_free := []bool{len: base_items.len}
	sides := pair_items(head_items, head_order, base_items, base_free, .sides, head_only, base_only)

	mut counts := CompareCounts{}
	mut statuses := []config.CompareStatus{len: head_items.len}
	mut unpaired := []int{cap: head_items.len}
	for i, item in head_items {
		j := sides.match_of[i]
		if j < 0 {
			if item.silenced {
				counts.hidden++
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
	mut base_taken := []bool{len: base_items.len}
	for i, j in sides.match_of {
		if j >= 0 {
			head_paired << i
			base_paired << j
			base_taken[j] = true
		}
	}

	// Base active findings without a head partner are hidden or resolved.
	old_policy_free := unclaimed(head_items, head_paired, head_old_policy_items)
	mut gone := []int{cap: base_items.len}
	for j, item in base_items {
		if !base_taken[j] && !item.silenced {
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
	head_policy_free := unclaimed(base_items, base_paired, base_head_policy_items)
	old_code := pair_items(head_items, unpaired, base_head_policy_items, head_policy_free,
		.moved, head_only, base_only)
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
	mut claimants := policy_found.clone()
	claimants << added
	in_base := pair_items(head_items, claimants, base_new_build_items, new_build_free, .moved,
		head_only, base_only)
	for i in added {
		cause_code[i] = in_base.match_of[i] < 0
	}

	mut reported := []config.Finding{cap: unpaired.len}
	mut grouped := []config.Finding{cap: added.len}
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
		if f.cause_build && has_build_line(f) {
			grouped << f
			continue
		}
		reported << if opts.trace {
			f
		} else {
			config.Finding{
				...f
				reason:          ''
				related:         []config.RelatedLocation{}
				related_ordered: false
			}
		}
	}
	reported << build_groups(grouped, head.build_sources)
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
		trace_limits:              if opts.trace {
			head_run.trace_limits
		} else {
			[]config.TraceLimit{}
		}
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
	if report := load_v_sources(root, input.policy, mut input.v_sources) {
		return report
	}
	if report := load_build_sources(root, input.policy, mut input.build_sources) {
		return report
	}
	return none
}

// lint_compare_side lints one input. Only the two sides apply their baseline.
fn lint_compare_side(input CompareInput, baselined bool, trace bool, opts RunOptions) RunReport {
	baseline := if baselined { load_baseline_text(input.root, input.policy, '') } else { '' }
	return run_on_root_filtered(input.root, input.policy, input.v_sources, input.build_sources,
		baseline, false, map[string]bool{}, RunOptions{
			max_jobs:      opts.max_jobs
			trace:         trace
			keep_silenced: true
		})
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
	for f in rep.findings {
		items << compare_item(f, false, input, mut spans)
	}
	for f in rep.silenced {
		items << compare_item(f, true, input, mut spans)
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

fn compare_item(f config.Finding, silenced bool, input CompareInput, mut spans SpanCache) CompareItem {
	mut source := ''
	mut func := ''
	if text := input.v_sources[f.file] {
		source = text
		key := '${input.root}\x00${f.file}'
		if key !in spans.files {
			spans.files[key] = function_spans(spans.prefs, input.root, f.file, source)
		}
		for span in spans.files[key] {
			if f.line >= span.first && f.line <= span.last {
				func = span.name
				break
			}
		}
	} else {
		source = input.build_sources[f.file] or { '' }
	}
	return CompareItem{
		f:        f
		func:     func
		text:     config.line_at(source, f.line).trim_space()
		silenced: silenced
	}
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

// add_one_sided marks the files of items that do not exist under other_root.
fn add_one_sided(items []CompareItem, other_root string, mut one_sided map[string]bool) {
	mut seen := map[string]bool{}
	for item in items {
		file := item.f.file
		if file in seen {
			continue
		}
		seen[file] = true
		// A path that cannot be probed counts as present, so it never pairs by text.
		exists := input_exists(os.join_path(other_root, file)) or {
			unsafe { err.free() }
			true
		}
		if !exists {
			one_sided[file] = true
		}
	}
}

fn index_order(len int) []int {
	mut order := []int{cap: len}
	for i in 0 .. len {
		order << i
	}
	return order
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
			if !out.used[j] && (!by_text || (item.f.file in right_only && item.text != '')) {
				queues[pair_key(item, kind)] << j
			}
		}
		mut next := map[string]int{}
		for i in order {
			item := left[i]
			if out.match_of[i] >= 0 || (by_text && (item.f.file !in left_only || item.text == '')) {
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

fn has_build_line(f config.Finding) bool {
	return f.related.any(it.role in [prod_flag_role, prod_recipe_role])
}

// build_line_role is the role that anchors a finding: the flag lines, or the recipe
// lines when no flag line could be located.
fn build_line_role(f config.Finding) string {
	return if f.related.any(it.role == prod_flag_role) { prod_flag_role } else { prod_recipe_role }
}

struct BuildGroup {
	line    config.RelatedLocation
	rule_id string
mut:
	members []config.Finding
}

// build_groups turns the findings of one build change into one result per build line
// and rule, listing the affected locations and then the recipes.
fn build_groups(findings []config.Finding, build_sources map[string]string) []config.Finding {
	mut groups := []BuildGroup{cap: findings.len}
	mut index := map[string]int{}
	for f in findings {
		role := build_line_role(f)
		for loc in f.related {
			if loc.role != role {
				continue
			}
			// vlint:allow(mem-loop-alloc): released with the comparison arena
			key := '${loc.file}\x00${loc.line}\x00${f.rule_id}'
			if key !in index {
				index[key] = groups.len
				groups << BuildGroup{
					line:    loc
					rule_id: f.rule_id
				}
			}
			groups[index[key]].members << f
		}
	}
	mut out := []config.Finding{cap: groups.len}
	for group in groups {
		first := group.members[0]
		mut related := []config.RelatedLocation{cap: group.members.len + first.related.len}
		mut severity := first.severity
		mut cause_code := false
		for f in group.members {
			if f.severity == .error {
				severity = .error
			}
			cause_code = cause_code || f.cause_code
			related << config.RelatedLocation{
				role:     affected_role
				file:     f.file
				line:     f.line
				col:      f.col
				end_line: f.effective_end_line()
				end_col:  f.effective_end_col()
				message:  affected_message
			}
		}
		anchor := group.line
		if anchor.role == prod_flag_role {
			for loc in first.related {
				if loc.role == prod_recipe_role && loc.file == anchor.file {
					related << loc
				}
			}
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
			fingerprint: config.make_fingerprint(anchor.file, group.rule_id, config.line_at(build_sources[anchor.file],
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
