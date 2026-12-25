module engine

// vlint fix: preview or apply source fixes. The only automatic fix deletes a line that
// holds nothing but a suppression directive that no lint variant uses. Edits that would
// change behaviour are suggestions and are never written.
import arena
import os
import strings
import time
import v.flat
import v.pref
import v.scanner
import v.token
import vlint.config

#include <errno.h>

$if !windows {
	#include <fcntl.h>
	#include <sys/stat.h>
	#include <unistd.h>

	fn C.fchmod(i32, u32) i32
	fn C.fchown(i32, u32, u32) i32
	fn C.fsync(i32) i32
}

const copy_zero_len_rule = 'mem-copy-zero-len-bug'

const range_clone_rule = 'mem-range-clone-leak'

const map_key_clone_rule = 'mem-map-key-clone-leak'

const allow_marker = 'vlint:allow('

// FixMode says whether a fix is written by --apply or only proposed.
pub enum FixMode {
	automatic
	suggestion
}

// Fix replaces the text expected between line:col and end_line:end_col by replacement.
// Columns count bytes from 1 and the end is exclusive.
pub struct Fix {
pub:
	mode        FixMode
	file        string
	line        int
	col         int
	end_line    int
	end_col     int
	rule_id     string
	expected    string
	replacement string
	reason      string
	profiles    []string // Matrix entries behind the fix.
}

// FixReport is the outcome of one fix run. It owns every string.
pub struct FixReport {
pub:
	exit_code        int
	ok               bool
	error_code       string
	error_message    string
	apply            bool
	fix_count        int // Automatic fixes.
	suggestion_count int
	applied_files    []string // Files replaced on disk.
	fixes            []Fix
	diff             string // Unified diff of the automatic fixes.
}

// FixOptions selects between preview and writing.
pub struct FixOptions {
pub:
	apply    bool
	max_jobs int
	// before_write runs between linting and writing of an apply run and gets the root.
	before_write fn (string) = unsafe { nil }
}

// FixInputs are the sources that every lint variant of one run sees.
struct FixInputs {
mut:
	root           string
	v_sources      map[string]string
	build_sources  map[string]string
	filter_targets bool
	target_set     map[string]bool
	unsaved_vlib   []string
}

// FixVariant is [profile], which has no name, or one [[matrix]] entry.
struct FixVariant {
	name string
	pol  config.Policy
}

// FixAnalysis collects what the variants report about the original sources.
struct FixAnalysis {
mut:
	stale       map[string]int      // file and line of a directive -> variants where it is stale
	active      map[string][]string // file and line -> rules with a finding in any variant
	counts      []map[string]int    // findings of each variant, to compare with the result
	suggestions map[string]int      // file and offset -> index in fixes
	profiles    map[int][]string    // index of a suggestion -> matrix entries
	fixes       []Fix
	line_starts map[string][]int
}

// FileChange is the new content of one file.
struct FileChange {
	file    string
	content string
	removed []int // Removed line numbers in ascending order.
}

// run_fix lints root with [profile] and every [[matrix]] entry and, with opts.apply,
// writes the automatic fixes.
pub fn run_fix(root string, policy_path string, opts FixOptions) FixReport {
	mut scope := arena.new()
	defer { scope.free() }
	scope.push()
	report := fix_tree(root, policy_path, opts)
	scope.pop()
	return retain_fix_report(report)
}

// run_fix_on_buffer previews the fixes of content in place of the file at path. It never writes.
pub fn run_fix_on_buffer(root string, policy_path string, path string, content string, opts FixOptions) FixReport {
	mut scope := arena.new()
	defer { scope.free() }
	scope.push()
	report := fix_buffer(root, policy_path, path, content, opts)
	scope.pop()
	return retain_fix_report(report)
}

// fix_input_failure reports an input that the caller could not read.
pub fn fix_input_failure(detail string) FixReport {
	return FixReport{
		exit_code:     2
		error_code:    'VL-E007'
		error_message: 'VL-E007: cannot read input: ${detail}'
	}
}

fn fix_fail(code string, message string) FixReport {
	return FixReport{
		exit_code:     2
		error_code:    code
		error_message: message
	}
}

// fix_load_failure keeps policy and usage codes; an unreadable input is VL-E007 for fix.
fn fix_load_failure(rep RunReport) FixReport {
	if rep.error_code == 'VL-E004' {
		return fix_fail('VL-E007', 'VL-E007' + rep.error_message.all_after('VL-E004'))
	}
	return fix_fail(rep.error_code, rep.error_message)
}

fn fix_tree(root string, policy_path string, opts FixOptions) FixReport {
	pol := config.load_policy(policy_path) or { return fix_load_failure(policy_failure(err)) }
	if report := check_root(root) {
		return fix_load_failure(report)
	}
	mut inputs := FixInputs{
		root: root
	}
	if report := load_v_sources(root, pol, mut inputs.v_sources) {
		return fix_load_failure(report)
	}
	if report := load_build_sources(root, pol, mut inputs.build_sources) {
		return fix_load_failure(report)
	}
	return fix_inputs(pol, inputs, opts)
}

fn fix_buffer(root string, policy_path string, path string, content string, opts FixOptions) FixReport {
	if opts.apply {
		return fix_fail('VL-E003', 'VL-E003: --stdin-path cannot be combined with --apply')
	}
	// libc would silently cut a path at a NUL byte.
	if trim_spaces_view(path).len == 0 || path.contains_u8(0) {
		return fix_fail('VL-E003', 'VL-E003: --stdin-path requires a file path')
	}
	pol := config.load_policy(policy_path) or { return fix_load_failure(policy_failure(err)) }
	if report := check_root(root) {
		return fix_load_failure(report)
	}
	mut buffer := BufferInput{}
	if report := load_buffer_input(root, pol, path, content, mut buffer) {
		return fix_load_failure(report)
	}
	if report := load_target_context(root, buffer.root_abs, pol, buffer.target_dirs, mut
		buffer.v_sources, mut buffer.build_sources)
	{
		return fix_load_failure(report)
	}
	return fix_inputs(pol, FixInputs{
		root:           buffer.root_abs
		v_sources:      buffer.v_sources
		build_sources:  buffer.build_sources
		filter_targets: true
		target_set:     buffer.target_set
		unsaved_vlib:   buffer.unsaved_vlib
	}, opts)
}

fn lint_variant(inputs FixInputs, pol config.Policy, v_sources map[string]string, max_jobs int) RunReport {
	// No baseline: a baselined finding neither hides a stale directive nor a suggestion.
	return run_on_root_filtered(inputs.root, pol, v_sources, inputs.build_sources, '',
		inputs.filter_targets, inputs.target_set, RunOptions{
			max_jobs:           max_jobs
			check_suppressions: true
			unsaved_vlib:       inputs.unsaved_vlib
		})
}

// fix_inputs computes every fix, checks the result in memory and then writes it.
fn fix_inputs(pol config.Policy, inputs FixInputs, opts FixOptions) FixReport {
	entries := pol.matrix_entries()
	mut variants := []FixVariant{cap: entries.len + 1}
	variants << FixVariant{
		pol: pol
	}
	for entry in entries {
		variants << FixVariant{
			name: entry.name
			pol:  pol.matrix_policy(entry)
		}
	}
	mut found := FixAnalysis{
		counts: []map[string]int{cap: variants.len}
		fixes:  []Fix{cap: 8}
	}
	for variant in variants {
		report := lint_variant(inputs, variant.pol, inputs.v_sources, opts.max_jobs)
		if failure := analyze_findings(variant.name, report.findings, inputs, mut found) {
			return failure
		}
	}

	if inputs.filter_targets {
		if failure := check_context(inputs) {
			return failure
		}
	}
	for index, names in found.profiles {
		found.fixes[index] = Fix{
			...found.fixes[index]
			profiles: names
		}
	}

	mut paths := []string{cap: inputs.v_sources.len}
	for path, _ in inputs.v_sources {
		if !inputs.filter_targets || path in inputs.target_set {
			paths << path
		}
	}
	paths.sort()
	mut changes := []FileChange{cap: 4}
	mut diff := strings.new_builder(256)
	defer { unsafe { diff.free() } }
	for path in paths {
		src := inputs.v_sources[path]
		if change := remove_stale_directives(path, src, variants, mut found) {
			write_unified_diff(mut diff, path, src, change.removed, change.content)
			changes << change
		}
	}
	mut fixes := unsafe { found.fixes }
	if changes.len > 0 {
		if failure := check_result(inputs, variants, changes, found.counts, opts.max_jobs) {
			return failure
		}
	}

	mut suggestion_count := 0
	for f in fixes {
		if f.mode == .suggestion {
			suggestion_count++
		}
	}
	mut applied := []string{cap: changes.len}
	mut failure := ''
	if opts.apply {
		if !isnil(opts.before_write) {
			opts.before_write(inputs.root)
		}
		failure = write_changes(inputs, changes, mut applied)
		// Files are replaced in the order of changes.
		shift_suggestions(mut fixes, changes[..applied.len])
	}
	// The order is that of the reported lines, so it follows the shift.
	fixes.sort_with_compare(compare_fixes)
	return FixReport{
		exit_code:        if failure == '' { 0 } else { 2 }
		ok:               failure == ''
		error_code:       if failure == '' { '' } else { 'VL-E007' }
		error_message:    failure
		apply:            opts.apply
		fix_count:        fixes.len - suggestion_count
		suggestion_count: suggestion_count
		applied_files:    applied
		fixes:            fixes
		diff:             copy_builder(mut diff)
	}
}

fn line_key(file string, line int) string {
	return '${file}\x00${line}'
}

fn count_key(f config.Finding, line int) string {
	return '${f.file}\x00${line}\x00${f.col}\x00${f.rule_id}\x00${f.severity}'
}

// analyze_findings fails on a parse or directive error. Only the stale findings of the
// audit have no fingerprint.
fn analyze_findings(variant string, findings []config.Finding, inputs FixInputs, mut found FixAnalysis) ?FixReport {
	mut counts := map[string]int{}
	for f in findings {
		counts[count_key(f, f.line)]++
		if f.rule_id == 'VL000' {
			if f.fingerprint != '' {
				return unresolved_result(f)
			}
			found.stale[line_key(f.file, f.line)]++
			continue
		}
		found.active[line_key(f.file, f.line)] << f.rule_id
		if f.fix_offset > 0 {
			if f.rule_id == copy_zero_len_rule {
				add_suggestion(variant, f, inputs.v_sources[f.file], 'cap', 'len', mut found)
			} else if f.rule_id == range_clone_rule || f.rule_id == map_key_clone_rule {
				add_suggestion(variant, f, inputs.v_sources[f.file], '.clone()', '', mut found)
			}
		}
	}
	found.counts << counts
	return none
}

fn unresolved_result(f config.Finding) FixReport {
	return fix_fail('VL-E007', 'VL-E007: nothing to fix until this is resolved: ${f.file}:${f.line}: ${f.message}')
}

// check_context fails on a parse or directive error in a sibling of the buffer: the lint of
// a buffer reads its siblings but reports the buffer only.
fn check_context(inputs FixInputs) ?FixReport {
	mut paths := []string{cap: inputs.v_sources.len}
	for path, _ in inputs.v_sources {
		if path !in inputs.target_set {
			paths << path
		}
	}
	paths.sort()
	mut prefs := pref.new_preferences()
	prefs.is_fmt = true
	prefs.preserve_comptime_conditionals = true
	for path in paths {
		src := inputs.v_sources[path]
		_, bad := scan_inline_suppressions(path, src)
		if bad.len > 0 {
			return unresolved_result(bad[0])
		}
		payload := flat.begin_payload_scope()
		mut p := new_file_parser(prefs, src)
		parse_lint_source(mut p, inputs.root, path, src)
		invalid := parse_error(p, path, src)
		flat.end_payload_scope(payload)
		if invalid.rule_id != '' {
			return unresolved_result(invalid)
		}
	}
	return none
}

// add_suggestion proposes to replace expected at the fix offset of f. Two findings at one
// offset give one suggestion, as their edits would overlap.
fn add_suggestion(variant string, f config.Finding, src string, expected string, replacement string, mut found FixAnalysis) {
	at := f.fix_offset - 1
	if at > src.len - expected.len
		|| unsafe { src.substr_unsafe(at, at + expected.len) } != expected {
		return
	}
	key := '${f.file}\x00${at}'
	if index := found.suggestions[key] {
		// Variants arrive one after the other, so the last name tells a repetition.
		if variant != '' && (found.profiles[index].len == 0
			|| found.profiles[index].last() != variant) {
			found.profiles[index] << variant
		}
		return
	}
	if f.file !in found.line_starts {
		found.line_starts[f.file] = line_offsets(src)
	}
	starts := found.line_starts[f.file]
	// The last line that starts at or before the key holds it.
	mut low := 0
	mut high := starts.len - 1
	for low < high {
		mid := (low + high + 1) / 2
		if starts[mid] <= at {
			low = mid
		} else {
			high = mid - 1
		}
	}
	col := at - starts[low] + 1
	found.suggestions[key] = found.fixes.len
	if variant != '' {
		found.profiles[found.fixes.len] = [variant]
	}
	found.fixes << Fix{
		mode:        .suggestion
		file:        f.file
		line:        low + 1
		col:         col
		end_line:    low + 1
		end_col:     col + expected.len
		rule_id:     f.rule_id
		expected:    expected
		replacement: replacement
		reason:      f.message
	}
}

// line_offsets returns where each line of src starts.
fn line_offsets(src string) []int {
	mut starts := []int{cap: 64}
	if src != '' {
		starts << 0
	}
	for i := 0; i + 1 < src.len; i++ {
		if src[i] == `\n` {
			starts << i + 1
		}
	}
	return starts
}

// line_text returns line index of src without its terminator.
fn line_text(src string, starts []int, index int) string {
	start := starts[index]
	mut end := if index + 1 < starts.len { starts[index + 1] } else { src.len }
	if end > start && src[end - 1] == `\n` {
		end--
		if end > start && src[end - 1] == `\r` {
			end--
		}
	}
	return unsafe { src.substr_unsafe(start, end) }
}

// directive_comment_at returns where the comment starts in a line that holds nothing but
// one directive, or -1.
fn directive_comment_at(line string) int {
	mut comment := 0
	for comment < line.len && (line[comment] == ` ` || line[comment] == `\t`) {
		comment++
	}
	if comment > line.len - 2 || line[comment] != `/` || line[comment + 1] != `/` {
		return -1
	}
	mut marker := comment + 2
	for marker < line.len && (line[marker] == ` ` || line[marker] == `\t`) {
		marker++
	}
	rest := unsafe { line.substr_unsafe(marker, line.len) }
	// A lone carriage return would take the code after it along with the line.
	if !rest.starts_with(allow_marker) || line.contains_u8(`\r`)
		|| unsafe { rest.substr_unsafe(allow_marker.len, rest.len) }.contains(allow_marker)
		|| has_second_comment(rest) {
		return -1
	}
	return comment
}

// has_second_comment reports whether text may hold a comment of its own after the reason:
// a `//` that does not follow a URL scheme, or any `/*`. A reason that names a path such
// as src/*.v is kept too: losing a fix is better than losing a comment.
fn has_second_comment(text string) bool {
	for i := 2; i + 1 < text.len; i++ {
		if text[i] != `/` {
			continue
		}
		before := text[i - 1]
		if text[i + 1] == `/` && before != `/` && (before != `:` || !text[i - 2].is_alnum()) {
			return true
		}
		if text[i + 1] == `*` {
			return true
		}
	}
	return false
}

// comment_offsets reports which of the wanted offsets, ascending apart from -1, start a
// comment: a directive inside a string or a block comment does not. It asks the scanner,
// as the comments of the parser lack the one after a bodyless `fn C.` declaration.
fn comment_offsets(src string, wanted []int) []bool {
	mut comments := []bool{len: wanted.len}
	// The preferences and the scanner do not free what they allocate.
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	mut prefs := pref.new_preferences()
	mut s := scanner.new_scanner(prefs, .scan_comments)
	s.init(token.File.unindexed('', src.len), src)
	mut next := 0
	for {
		tok := s.scan()
		if tok == .eof {
			break
		}
		if tok != .comment {
			continue
		}
		for next < wanted.len && wanted[next] < s.pos {
			next++
		}
		if next < wanted.len && wanted[next] == s.pos {
			comments[next] = true
		}
	}
	return comments
}

// remove_stale_directives adds the automatic fixes of one file and returns its new content.
fn remove_stale_directives(path string, src string, variants []FixVariant, mut found FixAnalysis) ?FileChange {
	allows, _ := scan_inline_suppressions(path, src)
	if allows.len == 0 {
		return none
	}
	// A directive is stale when every variant that checked it found it unused.
	mut stale := []bool{len: allows.len}
	mut by_line := map[int]int{}
	mut candidates := 0
	for i, a in allows {
		by_line[a.line] = i
		mut checked := 0
		if config.is_known_rule(a.rule_id) {
			for variant in variants {
				if variant.pol.effective_severity(a.rule_id, path) != .off {
					checked++
				}
			}
		}
		stale[i] = checked > 0 && found.stale[line_key(path, a.line)] == checked
		if stale[i] {
			candidates++
		}
	}
	if candidates == 0 {
		return none
	}
	starts := line_offsets(src)
	// Where the comment of each removable directive starts, or -1.
	mut at := []int{len: allows.len, init: -1}
	for i, a in allows {
		if stale[i] {
			comment := directive_comment_at(line_text(src, starts, a.line - 1))
			if comment >= 0 {
				at[i] = starts[a.line - 1] + comment
			}
		}
	}
	comments := comment_offsets(src, at)
	mut removed := []int{cap: candidates}
	mut chosen := []InlineAllow{cap: candidates}
	// The rule of the nearest kept directive above, through removed lines only.
	mut above := ''
	mut last_line := 0
	for i, a in allows {
		if a.line != last_line + 1 {
			above = ''
		}
		last_line = a.line
		mut remove := comments[i]
		// Directives on neighbouring lines cover a common line.
		for neighbour in [a.line - 1, a.line + 1]! {
			if neighbour in by_line && !stale[by_line[neighbour]] {
				remove = false
			}
		}
		// A file without a final newline ends unterminated only if the newline before its last
		// line can go too. After an empty line it cannot, so that directive stays.
		if remove && a.line == starts.len && src[src.len - 1] != `\n` {
			kept := last_kept(a.line - 1, removed)
			remove = kept == 0 || line_text(src, starts, kept - 1).len > 0
		}
		// Without this line the directive above would start to cover the next one.
		if remove && above != '' && above in found.active[line_key(path, a.line + 1)] {
			remove = false
		}
		if !remove {
			above = a.rule_id
			continue
		}
		removed << a.line
		chosen << a
	}
	if removed.len == 0 {
		return none
	}
	cut := cut_line(src, starts, removed)
	for a in chosen {
		add_automatic_fix(path, src, starts, a, cut, variants, mut found)
	}
	return FileChange{
		file:    path
		content: without_lines(src, starts, removed)
		removed: removed
	}
}

fn add_automatic_fix(path string, src string, starts []int, a InlineAllow, cut int, variants []FixVariant, mut found FixAnalysis) {
	start := starts[a.line - 1]
	end := if a.line < starts.len { starts[a.line] } else { src.len }
	terminated := src[end - 1] == `\n`
	mut profiles := []string{cap: variants.len}
	for variant in variants {
		if variant.name != '' && variant.pol.effective_severity(a.rule_id, path) != .off {
			profiles << variant.name
		}
	}
	mut line := a.line
	mut col := 1
	mut from := start
	// The first edit of the block that ends the file also takes the newline before it.
	if cut > 0 && a.line == cut + 1 {
		line = cut
		col = line_text(src, starts, cut - 1).len + 1
		from = starts[cut - 1] + col - 1
	}
	found.fixes << Fix{
		mode:     .automatic
		file:     path
		line:     line
		col:      col
		end_line: if terminated { a.line + 1 } else { a.line }
		end_col:  if terminated { 1 } else { end - start + 1 }
		rule_id:  a.rule_id
		expected: unsafe { src.substr_unsafe(from, end) }
		reason:   'stale inline suppression vlint:allow(${a.rule_id}) matched no finding'
		profiles: profiles
	}
}

// cut_line returns the line that stays but loses its newline, so that a file without a
// final newline still has none after its last lines are removed, or 0.
fn cut_line(src string, starts []int, removed []int) int {
	if src == '' || src[src.len - 1] == `\n` || removed.len == 0 || removed.last() != starts.len {
		return 0
	}
	return last_kept(starts.len, removed)
}

// last_kept returns the number of the last line that stays, or 0.
fn last_kept(lines int, removed []int) int {
	mut line := lines
	mut i := removed.len - 1
	for i >= 0 && removed[i] == line {
		line--
		i--
	}
	return line
}

fn without_lines(src string, starts []int, removed []int) string {
	mut out := strings.new_builder(src.len)
	defer { unsafe { out.free() } }
	mut next := 0
	for i, start in starts {
		if next < removed.len && removed[next] == i + 1 {
			next++
			continue
		}
		end := if i + 1 < starts.len { starts[i + 1] } else { src.len }
		out.write_string(unsafe { src.substr_unsafe(start, end) })
	}
	text := copy_builder(mut out)
	if cut_line(src, starts, removed) > 0 {
		trimmed := text.len - if text.ends_with('\r\n') { 2 } else { 1 }
		return unsafe { text.substr_unsafe(0, trimmed) }
	}
	return text
}

// check_result lints the new contents and rejects any finding that the old ones lacked,
// including a parse error.
fn check_result(inputs FixInputs, variants []FixVariant, changes []FileChange, counts []map[string]int, max_jobs int) ?FixReport {
	mut sources := inputs.v_sources.clone()
	mut removed := map[string][]int{}
	for change in changes {
		sources[change.file] = change.content
		removed[change.file] = change.removed
	}
	// A buffer, the only target of its run, is shared with the sibling symlinks to it.
	if inputs.filter_targets {
		target := changes[0]
		original := inputs.v_sources[target.file]
		for path, src in inputs.v_sources {
			if src.str == original.str {
				sources[path] = target.content
				removed[path] = target.removed
			}
		}
	}
	for v, variant in variants {
		report := lint_variant(inputs, variant.pol, sources, max_jobs)
		mut seen := map[string]int{}
		for f in report.findings {
			key := count_key(f, old_line(removed[f.file], f.line))
			seen[key]++
			if seen[key] > counts[v][key] {
				return rejected_result(f)
			}
		}
	}
	return none
}

fn rejected_result(f config.Finding) FixReport {
	return fix_fail('VL-E007', 'VL-E007: nothing written, the fix would add a finding: ${f.file}:${f.line}: ${f.rule_id}: ${f.message}')
}

// old_line maps a line of the new content back to the line it had before the removals.
fn old_line(removed []int, line int) int {
	mut low := 0
	mut high := removed.len
	for low < high {
		mid := (low + high) / 2
		// removed[mid] - mid is the new line number of what followed that removal.
		if removed[mid] - mid <= line {
			low = mid + 1
		} else {
			high = mid
		}
	}
	return line + low
}

fn compare_fixes(a &Fix, b &Fix) int {
	if a.file != b.file {
		return if a.file < b.file { -1 } else { 1 }
	}
	if a.line != b.line {
		return a.line - b.line
	}
	if a.col != b.col {
		return a.col - b.col
	}
	return int(a.mode) - int(b.mode)
}

// shift_suggestions moves the suggestions in replaced files to their new line numbers.
fn shift_suggestions(mut fixes []Fix, replaced []FileChange) {
	mut removed := map[string][]int{}
	for change in replaced {
		removed[change.file] = change.removed
	}
	for i, f in fixes {
		if f.mode != .suggestion || f.file !in removed {
			continue
		}
		lines := removed[f.file]
		mut low := 0
		mut high := lines.len
		for low < high {
			mid := (low + high) / 2
			if lines[mid] < f.line {
				low = mid + 1
			} else {
				high = mid
			}
		}
		fixes[i] = Fix{
			...f
			line:     f.line - low
			end_line: f.end_line - low
		}
	}
}

// write_changes replaces the changed files and returns why it stopped, or an empty string.
// Nothing is written unless every linted input is unchanged and every target is replaceable.
fn write_changes(inputs FixInputs, changes []FileChange, mut applied []string) string {
	if changes.len == 0 {
		return ''
	}
	mut failure := changed_input(inputs.root, inputs.v_sources)
	if failure == '' {
		failure = changed_input(inputs.root, inputs.build_sources)
	}
	if failure != '' {
		return failure
	}
	root_real := normalize_slashes(os.real_path(inputs.root))
	for change in changes {
		full := os.join_path(inputs.root, change.file)
		// vlint:allow(mem-or-err-leak): the error is released with the fix arena
		typ := input_file_type(full, false) or {
			return 'VL-E007: cannot read input: ${change.file}: ${err.msg()}'
		}
		// A symlinked directory on the way could lead the write outside the root.
		if typ != .regular || normalize_slashes(os.real_path(full)) != normalize_slashes(os.join_path(root_real,
			change.file)) {
			return 'VL-E007: not replacing a symlink or a file that is not regular: ${change.file}'
		}
	}
	for change in changes {
		replace_source(os.join_path(inputs.root, change.file), inputs.v_sources[change.file],
			// vlint:allow(mem-or-err-leak): the error is released with the fix arena
			change.content) or { return 'VL-E007: cannot replace ${change.file}: ${err.msg()}' }
		applied << change.file
	}
	return ''
}

// changed_input reports the first input that no longer holds what was linted.
fn changed_input(root string, sources map[string]string) string {
	mut paths := []string{cap: sources.len}
	for path, _ in sources {
		paths << path
	}
	paths.sort()
	for path in paths {
		// vlint:allow(mem-or-err-leak): the error is released with the fix arena
		current := read_lint_input(os.join_path(root, path)) or {
			return 'VL-E007: cannot read input: ${path}: ${err.msg()}'
		}
		if current != sources[path] {
			return 'VL-E007: file changed since it was linted: ${path}'
		}
	}
	return ''
}

// unchanged_source fails unless path is still a regular file with the linted content.
fn unchanged_source(path string, linted string) ! {
	if input_file_type(path, false)! != .regular {
		return error('not a regular file')
	}
	if os.read_file(path)! != linted {
		return error('file changed since it was linted')
	}
}

// replace_source renames a complete temporary file of the same directory over path,
// keeping its permissions. The temporary file never survives a failure.
fn replace_source(path string, linted string, content string) ! {
	pending := '${os.dir(path)}${os.path_separator}.vlint-fix-${os.getpid()}-${time.sys_mono_now()}'
	// Set once the temporary file is this run's to remove.
	mut staged := false
	defer {
		if staged {
			os.rm(pending) or {}
		}
	}
	$if windows {
		// This create is not exclusive, and a failed write can leave a part behind.
		staged = true
		os.write_file(pending, content)!
		unchanged_source(path, linted)!
		wide_pending := pending.to_wide()
		defer { unsafe { free(wide_pending) } }
		wide_path := path.to_wide()
		defer { unsafe { free(wide_path) } }
		if C.MoveFileExW(wide_pending, wide_path, 1) == 0 {
			return error('rename failed')
		}
	} $else {
		write_staged(path, pending, content)!
		staged = true
		unchanged_source(path, linted)!
		if C.rename(&char(pending.str), &char(path.str)) != 0 {
			return os.error_posix()
		}
	}
	staged = false
}

// write_staged creates pending with the content and with the owner and mode of path. A
// failure removes pending only if this call created it.
fn write_staged(path string, pending string, content string) ! {
	$if !windows {
		info := &C.stat{}
		defer { unsafe { free(info) } }
		if C.lstat(&char(path.str), info) != 0 {
			return os.error_posix()
		}
		fd := C.open(&char(pending.str),
			C.O_WRONLY | C.O_CREAT | C.O_EXCL | C.O_CLOEXEC | C.O_NOFOLLOW, 0o600)
		if fd < 0 {
			return os.error_posix()
		}
		mut open := true
		mut complete := false
		defer {
			if open {
				C.close(fd)
			}
			if !complete {
				os.rm(pending) or {}
			}
		}
		mut written := 0
		for written < content.len {
			n := int(C.write(fd, unsafe { content.str + written }, content.len - written))
			if n <= 0 {
				if n < 0 && C.errno == C.EINTR {
					continue
				}
				return os.error_posix()
			}
			written += n
		}
		// Keeping the owner is best effort; it has to precede the mode, which it can clear.
		C.fchown(fd, u32(info.st_uid), u32(info.st_gid))
		if C.fchmod(fd, u32(info.st_mode) & 0o7777) != 0 || C.fsync(fd) != 0 {
			return os.error_posix()
		}
		open = false
		if C.close(fd) != 0 {
			return os.error_posix()
		}
		complete = true
	}
}

// write_diff_path writes one side of a diff header so that patch reads any file name.
fn write_diff_path(mut out strings.Builder, side string, file string) {
	mut quoted := false
	for b in file {
		if b < 32 || b == `"` || b == `\\` {
			quoted = true
			break
		}
	}
	if !quoted {
		out.write_string(side)
		out.write_string(file)
		// The tab ends a name that holds a space.
		if file.contains_u8(` `) {
			out.write_u8(`\t`)
		}
		return
	}
	out.write_u8(`"`)
	out.write_string(side)
	for b in file {
		if b == `"` || b == `\\` {
			out.write_u8(`\\`)
			out.write_u8(b)
		} else if b < 32 {
			out.write_u8(`\\`)
			out.write_u8(`0` + (b >> 6))
			out.write_u8(`0` + ((b >> 3) & 7))
			out.write_u8(`0` + (b & 7))
		} else {
			out.write_u8(b)
		}
	}
	out.write_u8(`"`)
}

fn write_diff_line(mut out strings.Builder, prefix u8, line string) {
	out.write_u8(prefix)
	out.write_string(line)
	if line == '' || line[line.len - 1] != `\n` {
		out.write_string('\n\\ No newline at end of file\n')
	}
}

fn write_diff_range(mut out strings.Builder, before int, count int) {
	// An empty range names the line before it.
	out.write_decimal(i64(if count == 0 { before } else { before + 1 }))
	out.write_u8(`,`)
	out.write_decimal(i64(count))
}

// write_unified_diff writes the hunks, with three lines of context, that turn src into content.
fn write_unified_diff(mut out strings.Builder, file string, src string, removed []int, content string) {
	starts := line_offsets(src)
	cut := cut_line(src, starts, removed)
	mut changed := []int{cap: removed.len + 1}
	if cut > 0 {
		changed << cut
	}
	changed << removed
	changed.sort()
	out.write_string('--- ')
	write_diff_path(mut out, 'a/', file)
	out.write_string('\n+++ ')
	write_diff_path(mut out, 'b/', file)
	out.write_u8(`\n`)
	mut gone := 0 // Lines removed before the current hunk.
	mut next := 0
	for next < changed.len {
		first := changed[next]
		mut last := next
		// Changes at most six unchanged lines apart share a hunk.
		for last + 1 < changed.len && changed[last + 1] - changed[last] <= 7 {
			last++
		}
		from := if first > 3 { first - 3 } else { 1 }
		to := if changed[last] + 3 < starts.len { changed[last] + 3 } else { starts.len }
		mut hunk_gone := 0
		for i in next .. last + 1 {
			if changed[i] != cut {
				hunk_gone++
			}
		}
		out.write_string('@@ -')
		write_diff_range(mut out, from - 1, to - from + 1)
		out.write_string(' +')
		write_diff_range(mut out, from - 1 - gone, to - from + 1 - hunk_gone)
		out.write_string(' @@\n')
		mut line := from
		for line <= to {
			if next > last || changed[next] != line {
				write_diff_line(mut out, ` `, source_line(src, starts, line))
				line++
				continue
			}
			// All lines of one block leave before the line that replaces the first.
			mut replacement := ''
			for next <= last && changed[next] == line {
				write_diff_line(mut out, `-`, source_line(src, starts, line))
				if line == cut {
					// The last line of the new content is the cut one.
					replacement = unsafe {
						content.substr_unsafe(content.len - line_text(src, starts, line - 1).len,
							content.len)
					}
				}
				next++
				line++
			}
			if replacement != '' {
				write_diff_line(mut out, `+`, replacement)
			}
		}
		gone += hunk_gone
	}
}

// source_line returns a line of src with its terminator; line counts from 1.
fn source_line(src string, starts []int, line int) string {
	end := if line < starts.len { starts[line] } else { src.len }
	return unsafe { src.substr_unsafe(starts[line - 1], end) }
}

fn retain_fix(f Fix) Fix {
	return Fix{
		...f
		file:        f.file.clone()
		rule_id:     f.rule_id.clone()
		expected:    f.expected.clone()
		replacement: f.replacement.clone()
		reason:      f.reason.clone()
		profiles:    retain_names(f.profiles)
	}
}

fn retain_fix_report(report FixReport) FixReport {
	mut fixes := []Fix{cap: report.fixes.len}
	for f in report.fixes {
		fixes << retain_fix(f)
	}
	return FixReport{
		...report
		error_code:    report.error_code.clone()
		error_message: report.error_message.clone()
		applied_files: retain_names(report.applied_files)
		fixes:         fixes
		diff:          report.diff.clone()
	}
}

// free releases everything a returned report owns.
pub fn (rep &FixReport) free() {
	unsafe {
		for f in rep.fixes {
			f.file.free()
			f.rule_id.free()
			f.expected.free()
			f.replacement.free()
			f.reason.free()
			f.profiles.free()
		}
		rep.fixes.free()
		rep.applied_files.free()
		rep.error_code.free()
		rep.error_message.free()
		rep.diff.free()
	}
}

// format_fix_json renders a deterministic JSON fix report.
pub fn format_fix_json(rep FixReport) string {
	mut out := strings.new_builder(rep.fixes.len * 320 + 256)
	defer { unsafe { out.free() } }
	out.write_string('{"exit_code":')
	out.write_decimal(i64(rep.exit_code))
	out.write_string(',"ok":')
	out.write_string(if rep.ok { 'true' } else { 'false' })
	out.write_string(',"error_code":')
	write_json_str(mut out, rep.error_code)
	out.write_string(',"fix_count":')
	out.write_decimal(i64(rep.fix_count))
	out.write_string(',"suggestion_count":')
	out.write_decimal(i64(rep.suggestion_count))
	out.write_string(',"applied_files":')
	write_json_names(mut out, rep.applied_files)
	out.write_string(',"fixes":[')
	for i, f in rep.fixes {
		if i > 0 {
			out.write_u8(`,`)
		}
		out.write_string('{"mode":')
		out.write_string(if f.mode == .automatic { '"automatic"' } else { '"suggestion"' })
		out.write_string(',"file":')
		write_json_str(mut out, f.file)
		out.write_string(',"line":')
		out.write_decimal(i64(f.line))
		out.write_string(',"col":')
		out.write_decimal(i64(f.col))
		out.write_string(',"end_line":')
		out.write_decimal(i64(f.end_line))
		out.write_string(',"end_col":')
		out.write_decimal(i64(f.end_col))
		out.write_string(',"rule_id":')
		write_json_str(mut out, f.rule_id)
		out.write_string(',"expected":')
		write_json_str(mut out, f.expected)
		out.write_string(',"replacement":')
		write_json_str(mut out, f.replacement)
		out.write_string(',"reason":')
		write_json_str(mut out, f.reason)
		out.write_string(',"profiles":')
		write_json_names(mut out, f.profiles)
		out.write_u8(`}`)
	}
	out.write_string(']}')
	return copy_builder(mut out)
}

// format_fix_text renders a preview as the diff followed by the suggestions, an apply run
// as one line per written fix and suggestion, and a failure as its message.
pub fn format_fix_text(rep FixReport) string {
	mut out := strings.new_builder(rep.diff.len + rep.fixes.len * 80 + 64)
	defer { unsafe { out.free() } }
	if rep.error_code != '' {
		out.write_string(rep.error_message)
		out.write_u8(`\n`)
		for file in rep.applied_files {
			out.write_string('already replaced: ')
			out.write_string(file)
			out.write_u8(`\n`)
		}
		return copy_builder(mut out)
	}
	if !rep.apply {
		out.write_string(rep.diff)
	}
	for f in rep.fixes {
		if f.mode == .automatic && !rep.apply {
			continue
		}
		out.write_string(f.file)
		out.write_u8(`:`)
		// An edit that starts with a newline removes the line after the one it starts on.
		after := f.mode == .automatic && f.expected[0] in [`\n`, `\r`]!
		out.write_decimal(i64(if after { f.line + 1 } else { f.line }))
		if f.mode == .automatic {
			out.write_string(': removed stale suppression [')
			out.write_string(f.rule_id)
			out.write_string(']\n')
		} else {
			out.write_string(': suggestion [')
			out.write_string(f.rule_id)
			out.write_string('] replace `')
			out.write_string(f.expected)
			out.write_string('` with `')
			out.write_string(f.replacement)
			out.write_string('`\n')
		}
	}
	return copy_builder(mut out)
}
