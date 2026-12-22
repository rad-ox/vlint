module config

import hash.fnv1a
import os
import strings

pub const vlint_version = '0.4.1'
pub const pinned_v_version = '0.5.3'

pub enum Severity {
	off
	warn
	error
}

// str returns the lowercase policy string for Severity.
pub fn (s Severity) str() string {
	return match s {
		.off { 'off' }
		.warn { 'warn' }
		.error { 'error' }
	}
}

pub struct PathOverride {
pub:
	glob  string
	rules map[string]Severity
}

pub struct VVersion {
pub:
	major int
	minor int
	patch int
}

// cmp compares versions lexicographically by major, minor, then patch.
pub fn (a VVersion) cmp(b VVersion) int {
	if a.major != b.major {
		return if a.major < b.major { -1 } else { 1 }
	}
	if a.minor != b.minor {
		return if a.minor < b.minor { -1 } else { 1 }
	}
	if a.patch != b.patch {
		return if a.patch < b.patch { -1 } else { 1 }
	}
	return 0
}

fn scan_v_version(raw string, start int, end int) ?VVersion {
	mut parts := [3]int{}
	mut part := 0
	mut digits := 0
	for i := start; i < end; i++ {
		ch := raw[i]
		if ch == `.` && part < 2 && digits > 0 {
			part++
			digits = 0
		} else if ch >= `0` && ch <= `9` && digits < 9 {
			parts[part] = parts[part] * 10 + int(ch - `0`)
			digits++
		} else {
			return none
		}
	}
	if part != 2 || digits == 0 {
		return none
	}
	return VVersion{parts[0], parts[1], parts[2]}
}

fn parse_v_version_bounds(raw string, start int, end int) !VVersion {
	return scan_v_version(raw, start, end) or {
		return error('VL-E003: invalid [profile].v_version (expected major.minor.patch with up to 9 digits per component)')
	}
}

// parse_v_version parses an exact version without trimming or allocating substrings.
pub fn parse_v_version(raw string) !VVersion {
	return parse_v_version_bounds(raw, 0, raw.len)
}

// VersionRange describes inclusive bounds, with absent bounds left open.
pub struct VersionRange {
pub:
	has_min bool
	min     VVersion
	has_max bool
	max     VVersion
}

fn is_version_space(ch u8) bool {
	return ch == ` ` || (ch >= 9 && ch <= 13)
}

// parse_v_version_range accepts a pin, an inclusive interval, or a single inclusive bound.
pub fn parse_v_version_range(raw string) !VersionRange {
	mut start := 0
	mut end := raw.len
	for start < end && is_version_space(raw[start]) {
		start++
	}
	for start < end && is_version_space(raw[end - 1]) {
		end--
	}
	if end - start >= 2 && raw[start + 1] == `=` {
		if raw[start] == `>` {
			return VersionRange{
				has_min: true
				min:     parse_v_version_bounds(raw, start + 2, end)!
			}
		}
		if raw[start] == `<` {
			return VersionRange{
				has_max: true
				max:     parse_v_version_bounds(raw, start + 2, end)!
			}
		}
	}
	mut sep := start
	for sep < end - 1 && (raw[sep] != `.` || raw[sep + 1] != `.`) {
		sep++
	}
	if sep < end - 1 {
		lo := parse_v_version_bounds(raw, start, sep)!
		hi := parse_v_version_bounds(raw, sep + 2, end)!
		if lo.cmp(hi) > 0 {
			return error('VL-E003: invalid [profile].v_version: inverted version range')
		}
		return VersionRange{
			has_min: true
			min:     lo
			has_max: true
			max:     hi
		}
	}
	version := parse_v_version_bounds(raw, start, end)!
	return VersionRange{
		has_min: true
		min:     version
		has_max: true
		max:     version
	}
}

// overlaps reports whether the ranges share at least one version.
pub fn (a VersionRange) overlaps(b VersionRange) bool {
	if a.has_max && b.has_min && a.max.cmp(b.min) < 0 {
		return false
	}
	if b.has_max && a.has_min && b.max.cmp(a.min) < 0 {
		return false
	}
	return true
}

// min_at_least reports whether a lower bound guarantees version v or newer.
pub fn (r VersionRange) min_at_least(v VVersion) bool {
	return r.has_min && r.min.cmp(v) >= 0
}

// rule_version_range returns the catalogue's supported compiler versions for a rule.
pub fn rule_version_range(rule_id string) VersionRange {
	meta := lookup_rule(rule_id) or { return VersionRange{} }
	return meta.version_range()
}

fn (meta RuleMeta) version_range() VersionRange {
	spec := meta.version_spec
	if spec == '' || spec == 'all' || spec == 'all (0.5.3 caps)' {
		return VersionRange{}
	}
	return parse_v_version_range(spec) or {
		unsafe { err.free() }
		VersionRange{}
	}
}

pub struct CompilerCaps {
pub:
	loop_defer_fn_multi_run  bool
	fused_string_bytes_pred  bool
	fused_trim_space_lit_eq  bool
	fused_lower_ascii_lit_eq bool
}

struct ResolvedFilePolicy {
	file     string
	lowering bool
	rules    map[string]Severity
}

pub struct Policy {
pub:
	version                   int
	gc_none                   bool
	prod                      bool
	development               bool // A [[matrix]] entry declared prod = false.
	v_version                 string
	v_range                   VersionRange
	vlib_c_symbols            []string
	non_owning_string_sinks   []string
	owned_string_slice_ctors  []string
	nonowning_containers      []string
	banned_io_globs           []string
	monolith_main_max_files   int
	monolith_main_max_imports int
	include                   []string
	exclude                   []string
	build_files               []string
	baseline_path             string
	rules                     map[string]Severity
	overrides                 []PathOverride
	matrix                    []MatrixEntry
	resolved                  &ResolvedFilePolicy = unsafe { nil }
}

// rule_applies_to_version reports whether the rule supports the configured target.
pub fn (p Policy) rule_applies_to_version(rule_id string) bool {
	meta := lookup_rule(rule_id) or { return true }
	return p.meta_applies_to_version(meta)
}

fn (p Policy) meta_applies_to_version(meta RuleMeta) bool {
	affected := meta.version_range()
	if meta.exact_version_pin {
		// Compiler-bug advisories pinned to a specific V release require an explicit pin.
		return p.v_range == affected
	}
	return affected.overlaps(p.v_range)
}

// v_caps returns only capabilities supported by every version in the range.
pub fn (p Policy) v_caps() CompilerCaps {
	v053 := p.v_range.min_at_least(VVersion{0, 5, 3})
	return CompilerCaps{
		loop_defer_fn_multi_run:  v053
		fused_string_bytes_pred:  v053
		fused_trim_space_lit_eq:  v053
		fused_lower_ascii_lit_eq: v053
	}
}

// RelatedLocation is one supporting source location of a traced finding.
pub struct RelatedLocation {
pub:
	role     string
	file     string
	line     int
	col      int
	end_line int
	end_col  int
	message  string
}

// TraceLimit marks a build input that the trace analysis cannot resolve.
pub struct TraceLimit {
pub:
	code    string
	file    string
	line    int
	message string
}

// CompareStatus says how a directory comparison saw a finding; ordinary lint leaves it unset.
pub enum CompareStatus {
	unset
	added
	policy
	uncertain
}

// str returns the report spelling of the status.
pub fn (s CompareStatus) str() string {
	return match s {
		.unset { '' }
		.added { 'new' }
		.policy { 'policy' }
		.uncertain { 'uncertain' }
	}
}

pub struct Finding {
pub:
	file            string
	line            int
	col             int
	rule_id         string
	severity        Severity
	message         string
	fingerprint     string
	end_line        int
	end_col         int
	reason          string
	related         []RelatedLocation
	related_ordered bool // Formatters treat related as an ordered sequence of steps.
	status          CompareStatus
	cause_build     bool     // A new finding disappears with the base build files.
	cause_code      bool     // A new finding is absent from the base code.
	grouped         bool     // One build line standing for the related affected locations.
	baselined       bool     // Silenced by the baseline, not by an inline suppression.
	profiles        []string // Matrix entries that report the finding.
	not_checked     []string // Matrix entries where gc_none or the version rules it out.
	// 1-based byte offset in the file of the text a suggested fix replaces; 0 when unknown.
	fix_offset int
}

// clone_related returns an independent copy that owns the array and every string.
pub fn clone_related(src []RelatedLocation) []RelatedLocation {
	if src.len == 0 {
		return []RelatedLocation{}
	}
	mut out := []RelatedLocation{cap: src.len}
	for loc in src {
		out << owned_location(loc)
	}
	return out
}

fn owned_location(loc RelatedLocation) RelatedLocation {
	return RelatedLocation{
		...loc
		role:    loc.role.clone()
		file:    loc.file.clone()
		message: loc.message.clone()
	}
}

// free_related releases an array of related locations and every string it owns.
pub fn free_related(related []RelatedLocation) {
	unsafe {
		for loc in related {
			loc.role.free()
			loc.file.free()
			loc.message.free()
		}
		related.free()
	}
}

// free_trace releases the reason and related locations that a finding owns.
pub fn (f &Finding) free_trace() {
	unsafe { f.reason.free() }
	free_related(f.related)
}

// effective_end_line returns the explicit span end line, or the start line for a point.
pub fn (f Finding) effective_end_line() int {
	return if f.end_line > 0 { f.end_line } else { f.line }
}

// effective_end_col returns the explicit span end column, or the start column for a point.
pub fn (f Finding) effective_end_col() int {
	return if f.end_col > 0 { f.end_col } else { f.col }
}

// parse_severity converts a policy severity string into Severity fail-closed.
pub fn parse_severity(raw string) !Severity {
	return match raw {
		'off' { Severity.off }
		'warn' { Severity.warn }
		'error' { Severity.error }
		else { error('VL-E002: invalid severity "${raw}" (expected off, warn, or error)') }
	}
}

// extract_error_code extracts a leading VL-ENNN code from an error message, or empty string.
pub fn extract_error_code(msg string) string {
	if msg.len >= 7 && msg[0..4] == 'VL-E' {
		mut end := 4
		for end < msg.len && msg[end] >= `0` && msg[end] <= `9` {
			end++
		}
		if end > 4 {
			return msg[0..end]
		}
	}
	return ''
}

// load_policy reads and validates a vlint.toml file fail-closed (VL-E001 if missing).
pub fn load_policy(path string) !Policy {
	if path == '' || !path_is_file(path) {
		return error('VL-E001: policy file not found: ${path}')
	}
	text := read_policy_file(path)!
	defer { unsafe { text.free() } }
	return parse_policy(text)
}

fn read_policy_file(path string) !string {
	return os.read_file(path) or {
		msg := err.msg()
		unsafe { err.free() }
		defer { unsafe { msg.free() } }
		return error('VL-E001: cannot read policy file ${path}: ${msg}')
	}
}

pub struct PolicyCheckResult {
pub:
	policy              Policy
	enabled_rules       []string
	disabled_rules      []string
	version_gated_rules []string
}

// check_policy_strict validates policy text and reports the status of base rules.
pub fn check_policy_strict(text string) !PolicyCheckResult {
	return parse_policy_strict(text)
}

// parse_policy_strict rejects unknown keys in addition to validating a v2 policy.
pub fn parse_policy_strict(text string) !PolicyCheckResult {
	p := parse_policy_impl(text, true)!
	ids := known_rule_ids()
	defer { unsafe { (&array(&ids)).free() } }
	mut enabled := []string{cap: ids.len}
	mut disabled := []string{cap: ids.len}
	mut gated := []string{cap: ids.len}
	for id in ids {
		meta := lookup_rule(id) or { continue }
		if p.rules[id] == .off || (meta.gc_none_only && !p.gc_none) {
			disabled << id
		} else if !p.meta_applies_to_version(meta) {
			gated << id
		} else {
			enabled << id
		}
	}
	return PolicyCheckResult{
		policy:              p
		enabled_rules:       enabled
		disabled_rules:      disabled
		version_gated_rules: gated
	}
}

// load_policy_strict reads a policy file and validates it using strict mode.
pub fn load_policy_strict(path string) !PolicyCheckResult {
	if path == '' || !os.exists(path) {
		return error('VL-E001: policy file not found: ${path}')
	}
	text := read_policy_file(path)!
	defer { unsafe { text.free() } }
	return parse_policy_strict(text)
}

// bind_file pre-resolves every effective non-off rule severity for file_path once
// so repeated rule lookups during AST walks run in O(1) without re-scanning the
// catalogue, re-parsing version ranges, or re-evaluating override globs.
pub fn (p Policy) bind_file(file_path string) Policy {
	mut matched_ov := []int{cap: p.overrides.len}
	for i, ov in p.overrides {
		if match_glob(ov.glob, file_path) {
			matched_ov << i
		}
	}
	mut resolved := map[string]Severity{}
	mut lowering := false
	for family in rule_families {
		for i := 0; i < family.len; i++ {
			meta := family.at(i)
			if !p.meta_applies_to_profile(meta) {
				continue
			}
			mut sev := p.rules[meta.id]
			for ov_idx in matched_ov {
				if ov_sev := p.overrides[ov_idx].rules[meta.id] {
					sev = ov_sev
				}
			}
			if sev != .off {
				resolved[meta.id] = sev
				if meta.requires_lowering {
					lowering = true
				}
			}
		}
	}
	return Policy{
		...p
		resolved: &ResolvedFilePolicy{
			file:     file_path
			lowering: lowering
			rules:    resolved
		}
	}
}

// effective_severity resolves the severity of an applicable rule after matching [[override]] entries.
pub fn (p Policy) effective_severity(rule_id string, file_path string) Severity {
	if !isnil(p.resolved) && p.resolved.file == file_path {
		return p.resolved.rules[rule_id]
	}
	meta := lookup_rule(rule_id) or { return .off }
	return p.effective_meta_severity(meta, file_path)
}

fn (p Policy) meta_applies_to_profile(meta RuleMeta) bool {
	return (!meta.gc_none_only || p.gc_none) && p.meta_applies_to_version(meta)
}

fn (p Policy) effective_meta_severity(meta RuleMeta, file_path string) Severity {
	if !p.meta_applies_to_profile(meta) {
		return .off
	}
	// A missing base rule uses the zero value, .off. An absent override
	// instead preserves the severity inherited from previous layers.
	mut sev := p.rules[meta.id]
	for ov in p.overrides {
		if match_glob(ov.glob, file_path) {
			if ov_sev := ov.rules[meta.id] {
				sev = ov_sev
			}
		}
	}
	return sev
}

enum RuleNeed {
	lowering
	float_guards
	comptime
	storage
	vlib_shadowing
	struct_layouts
	type_aliases
	main_modules
}

fn (need RuleNeed) matches(meta RuleMeta) bool {
	return match need {
		.lowering { meta.requires_lowering }
		.float_guards { meta.prepare.float_guards }
		.comptime { meta.prepare.comptime_decls }
		.storage { meta.prepare.storage_effects }
		.vlib_shadowing { meta.prepare.vlib_shadowing }
		.struct_layouts { meta.prepare.struct_layouts }
		.type_aliases { meta.prepare.type_aliases }
		.main_modules { meta.prepare.main_modules }
	}
}

fn (p Policy) any_rule_needs(need RuleNeed, for_path bool, file_path string) bool {
	for family in rule_families {
		for i := 0; i < family.len; i++ {
			meta := family.at(i)
			if !need.matches(meta) {
				continue
			}
			if for_path {
				if p.effective_meta_severity(meta, file_path) != .off {
					return true
				}
			} else if p.meta_applies_to_profile(meta) {
				if p.rules[meta.id] != .off {
					return true
				}
				for ov in p.overrides {
					if ov.rules[meta.id] != .off {
						return true
					}
				}
			}
		}
	}
	return false
}

// any_rule_requires_lowering reports whether an effective rule needs lowering for file_path.
pub fn (p Policy) any_rule_requires_lowering(file_path string) bool {
	if !isnil(p.resolved) && p.resolved.file == file_path {
		return p.resolved.lowering
	}
	return p.any_rule_needs(.lowering, true, file_path)
}

// any_rule_needs_float_guards reports whether any policy layer enables float guard preparation.
pub fn (p Policy) any_rule_needs_float_guards() bool {
	return p.any_rule_needs(.float_guards, false, '')
}

// any_rule_needs_comptime reports whether any policy layer enables comptime preparation.
pub fn (p Policy) any_rule_needs_comptime() bool {
	return p.any_rule_needs(.comptime, false, '')
}

// any_rule_needs_comptime_for reports whether an effective rule needs comptime preparation.
pub fn (p Policy) any_rule_needs_comptime_for(file_path string) bool {
	return p.any_rule_needs(.comptime, true, file_path)
}

// any_rule_needs_storage reports whether any policy layer enables storage-effect preparation.
pub fn (p Policy) any_rule_needs_storage() bool {
	return p.any_rule_needs(.storage, false, '')
}

// any_rule_needs_storage_for reports whether an effective rule needs storage-effect preparation.
pub fn (p Policy) any_rule_needs_storage_for(file_path string) bool {
	return p.any_rule_needs(.storage, true, file_path)
}

// any_rule_needs_vlib_shadowing reports whether any policy layer enables vlib shadow preparation.
pub fn (p Policy) any_rule_needs_vlib_shadowing() bool {
	return p.any_rule_needs(.vlib_shadowing, false, '')
}

// any_rule_needs_struct_layouts reports whether any policy layer enables struct layout preparation.
pub fn (p Policy) any_rule_needs_struct_layouts() bool {
	return p.any_rule_needs(.struct_layouts, false, '')
}

// any_rule_needs_struct_layouts_for reports whether an effective rule needs struct layout preparation.
pub fn (p Policy) any_rule_needs_struct_layouts_for(file_path string) bool {
	return p.any_rule_needs(.struct_layouts, true, file_path)
}

// any_rule_needs_type_aliases reports whether any policy layer enables type-alias preparation.
pub fn (p Policy) any_rule_needs_type_aliases() bool {
	return p.any_rule_needs(.type_aliases, false, '')
}

// any_rule_needs_type_aliases_for reports whether an effective rule needs type-alias preparation.
pub fn (p Policy) any_rule_needs_type_aliases_for(file_path string) bool {
	return p.any_rule_needs(.type_aliases, true, file_path)
}

// any_rule_needs_main_modules reports whether any policy layer enables main-module aggregation.
pub fn (p Policy) any_rule_needs_main_modules() bool {
	return (p.monolith_main_max_files > 0 || p.monolith_main_max_imports > 0)
		&& p.any_rule_needs(.main_modules, false, '')
}

pub struct PathExplanation {
pub:
	path                string
	included            bool
	matched_include     string
	excluded_by         string
	matched_overrides   []string
	enabled_rules       []string
	version_gated_rules []string
	effective_rules     map[string]Severity
}

fn first_matching_glob(globs []string, rel_path string) string {
	for pat in globs {
		if match_glob(pat, rel_path) {
			return pat
		}
	}
	return ''
}

fn skipped_path_segment(rel_path string) string {
	// Match engine directory discovery, not the policy's project-specific exclusions.
	for segment in ['.git', '.build', '.toolchain', '.drift-work']! {
		for i := 0; i + segment.len <= rel_path.len; i++ {
			if i > 0 && rel_path[i - 1] != `/` {
				continue
			}
			end := i + segment.len
			if (end == rel_path.len || rel_path[end] == `/`)
				&& unsafe { tos(rel_path.str + i, segment.len) } == segment {
				return segment
			}
		}
	}
	return ''
}

// explain_path describes input selection and resolves ordered severity overrides.
pub fn (p Policy) explain_path(rel_path string) PathExplanation {
	matched_include := first_matching_glob(p.include, rel_path)
	mut excluded_by := skipped_path_segment(rel_path)
	is_build_file := rel_path in p.build_files
	if is_build_file {
		// Explicit build inputs are consumed independently of directory discovery.
		excluded_by = ''
	} else if excluded_by == '' {
		excluded_by = first_matching_glob(p.exclude, rel_path)
	}
	mut matches := []string{cap: p.overrides.len}
	mut configured := p.rules.clone()
	defer { unsafe { configured.free() } }
	for ov in p.overrides {
		if match_glob(ov.glob, rel_path) {
			matches << ov.glob
			for id, sev in ov.rules {
				configured[id] = sev
			}
		}
	}
	ids := known_rule_ids()
	defer { unsafe { (&array(&ids)).free() } }
	mut effective := map[string]Severity{}
	mut enabled := []string{cap: ids.len}
	mut gated := []string{cap: ids.len}
	for id in ids {
		meta := lookup_rule(id) or { continue }
		mut sev := configured[id]
		if meta.gc_none_only && !p.gc_none {
			sev = .off
		} else if sev != .off {
			if p.meta_applies_to_version(meta) {
				enabled << id
			} else {
				gated << id
				sev = .off
			}
		}
		effective[id] = sev
	}
	return PathExplanation{
		path:                rel_path
		included:            is_build_file || (rel_path.ends_with('.v') && matched_include != ''
			&& excluded_by == '')
		matched_include:     matched_include
		excluded_by:         excluded_by
		matched_overrides:   matches
		enabled_rules:       enabled
		version_gated_rules: gated
		effective_rules:     effective
	}
}

// format_path_explanation renders an explanation in deterministic catalogue order.
pub fn format_path_explanation(exp PathExplanation) string {
	mut out := strings.new_builder(512)
	defer { unsafe { out.free() } }
	out.write_string('Path: ')
	out.writeln(exp.path)
	out.write_string('Included: ')
	out.writeln(exp.included.str())
	out.write_string('Matched include: ')
	out.writeln(if exp.matched_include == '' { '(none)' } else { exp.matched_include })
	out.write_string('Excluded by: ')
	out.writeln(if exp.excluded_by == '' { '(none)' } else { exp.excluded_by })
	out.write_string('Matched overrides:')
	write_explanation_list(mut out, exp.matched_overrides)
	out.write_string('Enabled rules:')
	write_explanation_list(mut out, exp.enabled_rules)
	out.write_string('Version-gated rules:')
	write_explanation_list(mut out, exp.version_gated_rules)
	out.writeln('Effective severities:')
	ids := known_rule_ids()
	defer { unsafe { (&array(&ids)).free() } }
	for id in ids {
		out.write_string('  ')
		out.write_string(id)
		out.write_string(': ')
		out.writeln(exp.effective_rules[id].str())
	}
	return copy_builder_text(mut out)
}

fn write_explanation_list(mut out strings.Builder, values []string) {
	if values.len == 0 {
		out.writeln(' (none)')
		return
	}
	for value in values {
		out.write_u8(` `)
		out.write_string(value)
	}
	out.writeln('')
}

// enabled_rule_ids returns sorted applicable rule IDs with severity warn or error in base rules.
pub fn (p Policy) enabled_rule_ids() []string {
	ids := known_rule_ids()
	defer { unsafe { (&array(&ids)).free() } }
	mut out := []string{cap: ids.len}
	for id in ids {
		meta := lookup_rule(id) or { continue }
		if p.rules[id] != .off && p.meta_applies_to_profile(meta) {
			out << id
		}
	}
	return out
}

// is_vlib_c_symbol reports whether sym is listed in policy [profile].vlib_c_symbols.
pub fn (p Policy) is_vlib_c_symbol(sym string) bool {
	for s in p.vlib_c_symbols {
		if s == sym {
			return true
		}
	}
	return false
}

// is_non_owning_string_sink reports whether sym is listed in policy [profile].non_owning_string_sinks.
pub fn (p Policy) is_non_owning_string_sink(sym string) bool {
	for s in p.non_owning_string_sinks {
		if s == sym {
			return true
		}
	}
	return false
}

// is_nonowning_container reports whether sym is listed in policy [profile].nonowning_containers.
pub fn (p Policy) is_nonowning_container(sym string) bool {
	for s in p.nonowning_containers {
		if s == sym {
			return true
		}
	}
	return false
}

// is_banned_io_path reports whether rel_path matches any [profile].banned_io_globs pattern.
pub fn (p Policy) is_banned_io_path(rel_path string) bool {
	for pat in p.banned_io_globs {
		if match_glob(pat, rel_path) {
			return true
		}
	}
	return false
}

// should_lint_path checks whether rel_path matches include globs and does not match exclude globs.
pub fn (p Policy) should_lint_path(rel_path string) bool {
	mut included := false
	for pat in p.include {
		if match_glob(pat, rel_path) {
			included = true
			break
		}
	}
	if !included {
		return false
	}
	for pat in p.exclude {
		if match_glob(pat, rel_path) {
			return false
		}
	}
	return true
}

// make_fingerprint computes a stable hex fingerprint for baseline ratcheting across line shifts.
pub fn make_fingerprint(file string, rule_id string, line_text string) string {
	trimmed := line_text.trim_space()
	payload := '${file}\x00${rule_id}\x00${trimmed}'
	defer {
		unsafe {
			payload.free()
			trimmed.free()
		}
	}
	sum := fnv1a.sum64_string(payload)
	return sum.hex_full()
}

// line_at returns the 1-based line text from src without splitting the entire source string.
pub fn line_at(src string, line_1based int) string {
	if line_1based <= 0 || src == '' {
		return ''
	}
	mut cur := 1
	mut start := 0
	for i := 0; i < src.len; i++ {
		if cur == line_1based {
			start = i
			mut end := i
			for end < src.len && src[end] != `\n` {
				end++
			}
			if end > start && src[end - 1] == `\r` {
				end--
			}
			return src[start..end]
		}
		if src[i] == `\n` {
			cur++
		}
	}
	return ''
}
