module config

import hash.fnv1a
import os
import strings

pub const vlint_version = '0.3.9'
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

pub struct Policy {
pub:
	version                  int
	gc_none                  bool
	prod                     bool
	v_version                string
	v_range                  VersionRange
	vlib_c_symbols           []string
	non_owning_string_sinks  []string
	owned_string_slice_ctors []string
	nonowning_containers     []string
	banned_io_globs          []string
	include                  []string
	exclude                  []string
	build_files              []string
	baseline_path            string
	rules                    map[string]Severity
	overrides                []PathOverride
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

pub struct Finding {
pub:
	file        string
	line        int
	col         int
	rule_id     string
	severity    Severity
	message     string
	fingerprint string
	end_line    int
	end_col     int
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

struct TomlVal {
	kind          u8 // 0=none, 1=int, 2=bool, 3=string, 4=str_array, 5=inline table
	ival          i64
	oversized_int string // borrowed spelling for an integer outside i64
	bval          bool
	sval          string
	sarr          []string
	inline_rules  []TomlRawRule
}

struct TomlRawRule {
	id           string
	category     string
	has_severity bool
	severity     string
}

struct TomlRawOverride {
mut:
	has_glob  bool
	glob      string
	has_rules bool
	rules     []TomlRawRule
}

struct TomlParser {
	src string
mut:
	pos int
}

fn (mut tp TomlParser) skip_ws_only() {
	for tp.pos < tp.src.len && (tp.src[tp.pos] == ` ` || tp.src[tp.pos] == `\t`) {
		tp.pos++
	}
}

fn (mut tp TomlParser) skip_ws_and_comments_multiline() {
	for tp.pos < tp.src.len {
		ch := tp.src[tp.pos]
		if ch == ` ` || ch == `\t` || ch == `\r` || ch == `\n` {
			tp.pos++
		} else if ch == `#` {
			for tp.pos < tp.src.len && tp.src[tp.pos] != `\n` {
				tp.pos++
			}
		} else {
			break
		}
	}
}

fn (mut tp TomlParser) expect_line_end() ! {
	tp.skip_ws_only()
	if tp.pos < tp.src.len && tp.src[tp.pos] == `#` {
		for tp.pos < tp.src.len && tp.src[tp.pos] != `\n` {
			tp.pos++
		}
	}
	if tp.pos >= tp.src.len {
		return
	}
	if tp.src[tp.pos] == `\r` {
		tp.pos++
		if tp.pos < tp.src.len && tp.src[tp.pos] == `\n` {
			tp.pos++
		}
		return
	}
	if tp.src[tp.pos] == `\n` {
		tp.pos++
		return
	}
	return error('VL-E003: malformed vlint.toml: unexpected trailing token')
}

// Copy through a borrow so V 0.5.3 keeps the caller's builder header on the stack.
fn copy_builder_text(mut out strings.Builder) string {
	return out.str()
}

fn is_bare_toml_key_char(ch u8) bool {
	return (ch >= `a` && ch <= `z`) || (ch >= `A` && ch <= `Z`) || (ch >= `0` && ch <= `9`)
		|| ch == `_` || ch == `-`
}

fn (mut tp TomlParser) parse_string() !string {
	if tp.pos >= tp.src.len {
		return error('VL-E003: malformed vlint.toml: expected string')
	}
	q := tp.src[tp.pos]
	if q == `'` {
		tp.pos++
		start := tp.pos
		for tp.pos < tp.src.len && tp.src[tp.pos] != `'` {
			if tp.src[tp.pos] == `\n` || tp.src[tp.pos] == `\r` {
				return error('VL-E003: malformed vlint.toml: unterminated literal string')
			}
			tp.pos++
		}
		if tp.pos >= tp.src.len {
			return error('VL-E003: malformed vlint.toml: unterminated literal string')
		}
		res := tp.src[start..tp.pos]
		tp.pos++
		return res
	}
	if q != `"` {
		return error('VL-E003: malformed vlint.toml: expected quoted string')
	}
	tp.pos++
	mut sb := strings.new_builder(16)
	defer {
		unsafe { sb.free() }
	}
	for tp.pos < tp.src.len {
		ch := tp.src[tp.pos]
		if ch == `"` {
			tp.pos++
			return copy_builder_text(mut sb)
		}
		if ch == `\n` || ch == `\r` {
			return error('VL-E003: malformed vlint.toml: unterminated string')
		}
		if ch == `\\` {
			tp.pos++
			if tp.pos >= tp.src.len {
				return error('VL-E003: malformed vlint.toml: unterminated escape')
			}
			esc := tp.src[tp.pos]
			tp.pos++
			match esc {
				`"` { sb.write_u8(`"`) }
				`\\` { sb.write_u8(`\\`) }
				`n` { sb.write_u8(`\n`) }
				`r` { sb.write_u8(`\r`) }
				`t` { sb.write_u8(`\t`) }
				else { return error('VL-E003: malformed vlint.toml: unsupported escape sequence') }
			}
			continue
		}
		sb.write_u8(ch)
		tp.pos++
	}
	return error('VL-E003: malformed vlint.toml: unterminated string')
}

fn (mut tp TomlParser) parse_key_part() !string {
	tp.skip_ws_only()
	if tp.pos >= tp.src.len {
		return error('VL-E003: malformed vlint.toml: expected key')
	}
	if tp.src[tp.pos] == `"` || tp.src[tp.pos] == `'` {
		return tp.parse_string()
	}
	start := tp.pos
	for tp.pos < tp.src.len && is_bare_toml_key_char(tp.src[tp.pos]) {
		tp.pos++
	}
	if tp.pos == start {
		return error('VL-E003: malformed vlint.toml: invalid key')
	}
	return tp.src[start..tp.pos]
}

fn (mut tp TomlParser) parse_dotted_key() ![]string {
	mut parts := []string{cap: 3}
	mut ok := false
	defer {
		if !ok {
			unsafe { parts.free() }
		}
	}
	parts << tp.parse_key_part()!
	for {
		tp.skip_ws_only()
		if tp.pos < tp.src.len && tp.src[tp.pos] == `.` {
			tp.pos++
			parts << tp.parse_key_part()!
			continue
		}
		break
	}
	ok = true
	return parts
}

fn free_toml_value(val TomlVal) {
	match val.kind {
		3 {
			unsafe { val.sval.free() }
		}
		4 {
			free_toml_strings(val.sarr)
		}
		5 {
			free_raw_rule_strings(val.inline_rules)
			unsafe { (&array(&val.inline_rules)).free() }
		}
		else {}
	}
}

fn free_toml_strings(items []string) {
	for item in items {
		unsafe { item.free() }
	}
	unsafe { (&array(&items)).free() }
}

fn free_raw_rule_strings(entries []TomlRawRule) {
	for entry in entries {
		unsafe {
			entry.id.free()
			entry.severity.free()
		}
	}
}

fn (mut tp TomlParser) parse_inline_rule() !TomlRawRule {
	key := tp.parse_key_part()!
	mut ok := false
	defer {
		if !ok {
			unsafe { key.free() }
		}
	}
	tp.skip_ws_only()
	if tp.pos >= tp.src.len || tp.src[tp.pos] != `=` {
		return error('VL-E003: malformed vlint.toml: expected = in inline table')
	}
	tp.pos++
	tp.skip_ws_only()
	severity := tp.parse_string()!
	ok = true
	return TomlRawRule{
		id:           key
		has_severity: true
		severity:     severity
	}
}

fn (mut tp TomlParser) parse_value() !TomlVal {
	tp.skip_ws_only()
	if tp.pos >= tp.src.len {
		return error('VL-E003: malformed vlint.toml: missing value')
	}
	ch := tp.src[tp.pos]
	if ch == `"` || ch == `'` {
		s := tp.parse_string()!
		return TomlVal{
			kind: 3
			sval: s
		}
	}
	if ch == `[` {
		tp.pos++
		mut items := []string{cap: 4}
		mut ok := false
		defer {
			if !ok {
				unsafe { items.free() }
			}
		}
		for {
			tp.skip_ws_and_comments_multiline()
			if tp.pos >= tp.src.len {
				return error('VL-E003: malformed vlint.toml: unterminated array')
			}
			if tp.src[tp.pos] == `]` {
				tp.pos++
				break
			}
			items << tp.parse_string()!
			tp.skip_ws_and_comments_multiline()
			if tp.pos >= tp.src.len {
				return error('VL-E003: malformed vlint.toml: unterminated array')
			}
			if tp.src[tp.pos] == `,` {
				tp.pos++
				continue
			}
			if tp.src[tp.pos] == `]` {
				tp.pos++
				break
			}
			return error('VL-E003: malformed vlint.toml: expected comma or ] in array')
		}
		ok = true
		return TomlVal{
			kind: 4
			sarr: items
		}
	}
	if ch == `{` {
		tp.pos++
		mut tbl := []TomlRawRule{cap: 4}
		mut ok := false
		defer {
			if !ok {
				free_raw_rule_strings(tbl)
				unsafe { (&array(&tbl)).free() }
			}
		}
		for {
			tp.skip_ws_only()
			if tp.pos >= tp.src.len {
				return error('VL-E003: malformed vlint.toml: unterminated inline table')
			}
			if tp.src[tp.pos] == `}` {
				tp.pos++
				break
			}
			tbl << tp.parse_inline_rule()!
			tp.skip_ws_only()
			if tp.pos < tp.src.len && tp.src[tp.pos] == `,` {
				tp.pos++
				continue
			}
			ok = true
			if tp.pos < tp.src.len && tp.src[tp.pos] == `}` {
				tp.pos++
				break
			}
			return error('VL-E003: malformed vlint.toml: expected comma or } in inline table')
		}
		return TomlVal{
			kind:         5
			inline_rules: tbl
		}
	}
	start := tp.pos
	for tp.pos < tp.src.len {
		c := tp.src[tp.pos]
		if c == ` ` || c == `\t` || c == `\r` || c == `\n` || c == `#` {
			break
		}
		tp.pos++
	}
	raw := unsafe { tos(tp.src.str + start, tp.pos - start) }
	if raw == 'true' {
		return TomlVal{
			kind: 2
			bval: true
		}
	}
	if raw == 'false' {
		return TomlVal{
			kind: 2
			bval: false
		}
	}
	if raw.len > 0 {
		mut neg := false
		mut i := 0
		if raw[0] == `-` || raw[0] == `+` {
			neg = raw[0] == `-`
			i = 1
		}
		if i < raw.len {
			mut acc := u64(0)
			limit := u64(1) << 63
			max_magnitude := if neg { limit } else { limit - 1 }
			mut digits := 0
			mut ok := true
			mut overflow := false
			for i < raw.len {
				c := raw[i]
				if c == `_` {
					i++
					continue
				}
				if c < `0` || c > `9` {
					ok = false
					break
				}
				digit := u64(c - `0`)
				overflow = overflow || acc > (max_magnitude - digit) / 10
				if !overflow {
					acc = acc * 10 + digit
				}
				digits++
				i++
			}
			if ok && digits > 0 {
				if overflow {
					return TomlVal{
						kind:          1
						oversized_int: raw
					}
				}
				// The i64 minimum has no positive i64 counterpart.
				magnitude := if acc == limit { i64(acc - 1) } else { i64(acc) }
				return TomlVal{
					kind: 1
					ival: if neg { -magnitude - i64(acc == limit) } else { magnitude }
				}
			}
		}
	}
	return error('VL-E003: malformed vlint.toml: invalid value "${raw}"')
}

// parse_policy parses and validates raw vlint.toml text with zero hidden defaults.
pub fn parse_policy(text string) !Policy {
	return parse_policy_impl(text, false)
}

fn unknown_policy_key(key string, section string) IError {
	if section == '' {
		return error('VL-E003: unknown key "${key}" in top-level')
	}
	if section == 'override' {
		return error('VL-E003: unknown key "${key}" in [[override]]')
	}
	return error('VL-E003: unknown key "${key}" in [${section}]')
}

fn strict_policy_key_allowed(key string, section string) bool {
	if _ := rule_table_category(section) {
		return true
	}
	return match section {
		'' { key == 'version' }
		'profile' {
			key in ['gc_none', 'prod', 'v_version', 'vlib_c_symbols', 'owned_string_slice_ctors',
				'non_owning_string_sinks', 'nonowning_containers', 'banned_io_globs']!
		}
		'paths' { key in ['include', 'exclude', 'build_files']! }
		'baseline' { key == 'path' }
		'override' { key == 'glob' || key == 'rules' }
		else { false }
	}
}

fn rule_table_category(section string) ?string {
	return match section {
		'rules', 'override.rules' { '' }
		'rules.build', 'override.rules.build' { 'build' }
		'rules.ffi', 'override.rules.ffi' { 'ffi' }
		'rules.memory', 'override.rules.memory' { 'memory' }
		else { none }
	}
}

fn category_rule_table(category string, is_override bool) string {
	return match category {
		'build' {
			if is_override { 'override.rules.build' } else { 'rules.build' }
		}
		'ffi' {
			if is_override { 'override.rules.ffi' } else { 'rules.ffi' }
		}
		'memory' {
			if is_override { 'override.rules.memory' } else { 'rules.memory' }
		}
		else { '?' }
	}
}

fn policy_section_name(parts []string, is_array_table bool) string {
	if parts.len == 1 {
		if is_array_table {
			return if parts[0] == 'override' { 'override' } else { '?' }
		}
		return match parts[0] {
			'profile' { 'profile' }
			'paths' { 'paths' }
			'baseline' { 'baseline' }
			'rules' { 'rules' }
			else { '?' }
		}
	}
	if !is_array_table && parts.len >= 2 {
		if parts.len == 2 && parts[0] == 'rules' {
			return category_rule_table(parts[1], false)
		}
		if parts[0] == 'override' && parts[1] == 'rules' {
			if parts.len == 2 {
				return 'override.rules'
			}
			if parts.len == 3 {
				return category_rule_table(parts[2], true)
			}
		}
	}
	return '?'
}

fn strict_policy_section_allowed(section string) bool {
	return section != '?'
}

fn dotted_policy_section(section string, parts []string) string {
	if section == '' {
		// Override tables are members of a preceding [[override]], not top-level keys.
		if parts[0] == 'override' {
			return '?'
		}
		return policy_section_name(parts, false)
	}
	if section == 'override' && parts[0] == 'rules' {
		if parts.len == 1 {
			return 'override.rules'
		}
		if parts.len == 2 {
			return category_rule_table(parts[1], true)
		}
	}
	if parts.len == 1 && section in ['rules', 'override.rules']! {
		return category_rule_table(parts[0], section == 'override.rules')
	}
	return '?'
}

fn raw_policy_rule(key string, category string, val TomlVal) TomlRawRule {
	return TomlRawRule{
		id:           key.clone()
		category:     category
		has_severity: val.kind == 3
		severity:     val.sval
	}
}

fn parse_rule_entries(entries []TomlRawRule, is_override bool) !map[string]Severity {
	mut rules := map[string]Severity{}
	mut ok := false
	defer {
		if !ok {
			unsafe { rules.free() }
		}
	}
	for entry in entries {
		id := entry.id
		actual := rule_category(id)
		if actual == '' {
			return error('VL-E002: unknown rule id "${id}"')
		}
		if entry.category != '' && actual != entry.category {
			return error('VL-E002: rule "${id}" belongs to category "${actual}", not "${entry.category}"')
		}
		if id in rules {
			return error('VL-E002: duplicate rule id "${id}" in policy')
		}
		if !entry.has_severity {
			label := if is_override { 'override severity' } else { 'rule severity' }
			return error('VL-E002: ${label} for "${id}" must be a string')
		}
		rules[id] = parse_severity(entry.severity)!
	}
	ok = true
	return rules
}

fn remove_empty_toml_strings(mut values []string) {
	mut kept := 0
	for i, item in values {
		if item.len == 0 {
			unsafe { item.free() }
		} else {
			if kept != i {
				values[kept] = item
			}
			kept++
		}
	}
	values.trim(kept)
}

fn unsupported_policy_version(version string) IError {
	return error('VL-E003: unsupported policy version ${version} (expected 2; migrate VLNNN rule IDs to canonical semantic IDs)')
}

fn parse_policy_impl(text string, strict bool) !Policy {
	mut tp := TomlParser{
		src: text
	}
	return parse_policy_tokens(mut tp, strict)
}

fn parse_policy_tokens(mut tp TomlParser, strict bool) !Policy {
	mut section := ''
	mut has_version := false
	mut version := i64(0)
	mut has_profile := false
	mut has_gc_none := false
	mut gc_none := false
	mut prod := false
	mut v_version := ''
	mut v_range := VersionRange{}
	mut vlib_c_symbols := []string{}
	mut non_owning_string_sinks := []string{}
	mut owned_string_slice_ctors := []string{}
	mut nonowning_containers := []string{}
	mut banned_io_globs := []string{}
	mut has_paths := false
	mut has_include := false
	mut include_raw := []string{}
	mut exclude := []string{}
	mut build_files := []string{}
	mut baseline_path := ''
	mut has_rules := false
	mut policy_ok := false
	defer {
		if !policy_ok {
			unsafe {
				v_version.free()
				baseline_path.free()
			}
			free_toml_strings(vlib_c_symbols)
			free_toml_strings(non_owning_string_sinks)
			free_toml_strings(owned_string_slice_ctors)
			free_toml_strings(nonowning_containers)
			free_toml_strings(banned_io_globs)
			free_toml_strings(include_raw)
			free_toml_strings(exclude)
			free_toml_strings(build_files)
		}
	}
	mut rules_raw := []TomlRawRule{cap: 4}
	defer {
		free_raw_rule_strings(rules_raw)
		unsafe { (&array(&rules_raw)).free() }
	}
	mut raw_overrides := []TomlRawOverride{cap: 4}
	defer {
		for entry in raw_overrides {
			free_raw_rule_strings(entry.rules)
			unsafe {
				(&array(&entry.rules)).free()
				if !policy_ok {
					entry.glob.free()
				}
			}
		}
		unsafe { (&array(&raw_overrides)).free() }
	}

	for {
		tp.skip_ws_and_comments_multiline()
		if tp.pos >= tp.src.len {
			break
		}
		if tp.src[tp.pos] == `[` {
			tp.pos++
			is_array_table := tp.pos < tp.src.len && tp.src[tp.pos] == `[`
			if is_array_table {
				tp.pos++
			}
			mut parts := tp.parse_dotted_key()!
			defer { unsafe { parts.free() } }
			tp.skip_ws_only()
			if is_array_table {
				if tp.pos + 1 >= tp.src.len || tp.src[tp.pos] != `]` || tp.src[tp.pos + 1] != `]` {
					return error('VL-E003: malformed vlint.toml: expected ]]')
				}
				tp.pos += 2
			} else {
				if tp.pos >= tp.src.len || tp.src[tp.pos] != `]` {
					return error('VL-E003: malformed vlint.toml: expected ]')
				}
				tp.pos++
			}
			tp.expect_line_end()!
			sec := policy_section_name(parts, is_array_table)
			if strict && !strict_policy_section_allowed(sec) {
				unknown := parts.join('.')
				defer { unsafe { unknown.free() } }
				return unknown_policy_key(unknown, '')
			}
			if is_array_table {
				if sec == 'override' {
					raw_overrides << TomlRawOverride{
						rules: []TomlRawRule{cap: 4}
					}
					section = 'override'
				} else {
					section = sec
				}
			} else {
				section = sec
				if sec == 'profile' {
					has_profile = true
				} else if sec == 'paths' {
					has_paths = true
				} else if _ := rule_table_category(sec) {
					if sec.starts_with('override.') {
						if raw_overrides.len == 0 {
							return error('VL-E003: [${sec}] requires preceding [[override]]')
						}
						raw_overrides[raw_overrides.len - 1].has_rules = true
					} else {
						has_rules = true
					}
				}
			}
			continue
		}

		mut key_parts := tp.parse_dotted_key()!
		defer { unsafe { key_parts.free() } }
		tp.skip_ws_only()
		if tp.pos >= tp.src.len || tp.src[tp.pos] != `=` {
			return error('VL-E003: malformed vlint.toml: expected =')
		}
		tp.pos++

		mut eff_sec := section
		key := key_parts[key_parts.len - 1]
		if key_parts.len > 1 {
			eff_sec = dotted_policy_section(section, key_parts[..key_parts.len - 1])
			if strict && eff_sec == '?' {
				full_key := key_parts.join('.')
				defer { unsafe { full_key.free() } }
				return unknown_policy_key(full_key, section)
			}
		}
		if strict && !strict_policy_key_allowed(key, eff_sec) {
			return unknown_policy_key(key, eff_sec)
		}
		val := tp.parse_value()!
		mut moved := false
		defer {
			if !moved {
				free_toml_value(val)
			}
		}
		tp.expect_line_end()!

		if category := rule_table_category(eff_sec) {
			if eff_sec.starts_with('override.') {
				if raw_overrides.len == 0 {
					return error('VL-E003: [${eff_sec}] requires preceding [[override]]')
				}
				idx := raw_overrides.len - 1
				raw_overrides[idx].has_rules = true
				raw_overrides[idx].rules << raw_policy_rule(key, category, val)
			} else {
				has_rules = true
				rules_raw << raw_policy_rule(key, category, val)
			}
			moved = val.kind == 3
			continue
		}

		match eff_sec {
			'' {
				if key == 'version' {
					if val.kind != 1 {
						return error('VL-E003: top-level "version" must be an integer')
					}
					has_version = true
					version = val.ival
					if val.oversized_int != '' {
						return unsupported_policy_version(val.oversized_int)
					}
					if version != 2 {
						label := version.str()
						defer { unsafe { label.free() } }
						return unsupported_policy_version(label)
					}
				}
			}
			'profile' {
				has_profile = true
				if key == 'gc_none' {
					if val.kind != 2 {
						return error('VL-E003: [profile].gc_none must be a boolean')
					}
					has_gc_none = true
					gc_none = val.bval
				} else if key == 'v_version' {
					if val.kind != 3 {
						return error('VL-E003: [profile].v_version must be a string')
					}
					v_range = parse_v_version_range(val.sval)!
					unsafe { v_version.free() }
					v_version = val.sval
					moved = true
				} else if key == 'vlib_c_symbols' {
					if val.kind != 4 {
						return error('VL-E003: [profile].vlib_c_symbols must be an array')
					}
					free_toml_strings(vlib_c_symbols)
					vlib_c_symbols = val.sarr
					moved = true
				} else if key == 'owned_string_slice_ctors' {
					if val.kind != 4 {
						return error('VL-E003: [profile].owned_string_slice_ctors must be an array')
					}
					free_toml_strings(owned_string_slice_ctors)
					owned_string_slice_ctors = val.sarr
					moved = true
				} else if key == 'non_owning_string_sinks' {
					if val.kind != 4 {
						return error('VL-E003: [profile].non_owning_string_sinks must be an array')
					}
					free_toml_strings(non_owning_string_sinks)
					non_owning_string_sinks = val.sarr
					remove_empty_toml_strings(mut non_owning_string_sinks)
					moved = true
				} else if key == 'prod' {
					if val.kind != 2 {
						return error('VL-E003: [profile].prod must be a boolean')
					}
					prod = val.bval
				} else if key == 'banned_io_globs' {
					if val.kind != 4 {
						return error('VL-E003: [profile].banned_io_globs must be an array')
					}
					free_toml_strings(banned_io_globs)
					banned_io_globs = val.sarr
					remove_empty_toml_strings(mut banned_io_globs)
					moved = true
				} else if key == 'nonowning_containers' {
					if val.kind != 4 {
						return error('VL-E003: [profile].nonowning_containers must be an array')
					}
					free_toml_strings(nonowning_containers)
					nonowning_containers = val.sarr
					remove_empty_toml_strings(mut nonowning_containers)
					moved = true
				}
			}
			'paths' {
				has_paths = true
				if key == 'include' {
					if val.kind != 4 {
						return error('VL-E003: [paths].include must be an array')
					}
					has_include = true
					free_toml_strings(include_raw)
					include_raw = val.sarr
					moved = true
				} else if key == 'exclude' {
					if val.kind != 4 {
						return error('VL-E003: [paths].exclude must be an array')
					}
					free_toml_strings(exclude)
					exclude = val.sarr
					moved = true
				} else if key == 'build_files' {
					if val.kind != 4 {
						return error('VL-E003: [paths].build_files must be an array')
					}
					free_toml_strings(build_files)
					build_files = val.sarr
					moved = true
				}
			}
			'baseline' {
				if key == 'path' {
					if val.kind != 3 {
						return error('VL-E003: [baseline].path must be a string')
					}
					unsafe { baseline_path.free() }
					baseline_path = val.sval
					moved = true
				}
			}
			'override' {
				if raw_overrides.len > 0 {
					idx := raw_overrides.len - 1
					if key == 'glob' {
						if val.kind != 3 {
							return error('VL-E003: [[override]].glob must be a string')
						}
						raw_overrides[idx].has_glob = true
						unsafe { raw_overrides[idx].glob.free() }
						raw_overrides[idx].glob = val.sval
						moved = true
					} else if key == 'rules' {
						if val.kind != 5 {
							return error('VL-E003: [[override]].rules must be a table')
						}
						raw_overrides[idx].has_rules = true
						raw_overrides[idx].rules << val.inline_rules
						unsafe { (&array(&val.inline_rules)).free() }
						moved = true
					}
				}
			}
			else {}
		}
	}

	if !has_version {
		return error('VL-E003: missing required top-level "version"')
	}
	if !has_profile {
		return error('VL-E003: missing required [profile] table')
	}
	if !has_gc_none {
		return error('VL-E003: missing required [profile].gc_none boolean')
	}
	if !has_paths {
		return error('VL-E003: missing required [paths] table')
	}
	if !has_include {
		return error('VL-E003: missing required [paths].include list')
	}
	if include_raw.len == 0 {
		return error('VL-E003: [paths].include must not be empty')
	}
	remove_empty_toml_strings(mut include_raw)
	if include_raw.len == 0 {
		return error('VL-E003: [paths].include must contain at least one non-empty glob')
	}
	if !has_rules {
		return error('VL-E003: missing required [rules] table')
	}

	rules := parse_rule_entries(rules_raw, false)!

	mut overrides := []PathOverride{cap: raw_overrides.len}
	mut overrides_ok := false
	defer {
		if !overrides_ok {
			unsafe {
				rules.free()
				for override in overrides {
					override.rules.free()
				}
				(&array(&overrides)).free()
			}
		}
	}
	for entry in raw_overrides {
		if !entry.has_glob {
			return error('VL-E003: [[override]] entry missing required "glob"')
		}
		if entry.glob.len == 0 {
			return error('VL-E003: [[override]].glob must not be empty')
		}
		if !entry.has_rules {
			return error('VL-E003: [[override]] entry missing required "rules" table')
		}
		ov_rules := parse_rule_entries(entry.rules, true)!
		overrides << PathOverride{
			glob:  entry.glob
			rules: ov_rules
		}
	}
	policy_ok = true
	overrides_ok = true

	return Policy{
		version:                  int(version)
		gc_none:                  gc_none
		prod:                     prod
		v_version:                v_version
		v_range:                  v_range
		vlib_c_symbols:           vlib_c_symbols
		non_owning_string_sinks:  non_owning_string_sinks
		owned_string_slice_ctors: owned_string_slice_ctors
		nonowning_containers:     nonowning_containers
		banned_io_globs:          banned_io_globs
		include:                  include_raw
		exclude:                  exclude
		build_files:              build_files
		baseline_path:            baseline_path
		rules:                    rules
		overrides:                overrides
	}
}

// effective_severity resolves the severity of an applicable rule after matching [[override]] entries.
pub fn (p Policy) effective_severity(rule_id string, file_path string) Severity {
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

// match_glob matches a relative POSIX path against a glob supporting `*`, `?`, and `**`.
pub fn match_glob(pattern string, path string) bool {
	return match_glob_idx(pattern, 0, path, 0)
}

fn match_glob_idx(pat string, pi_start int, path string, si_start int) bool {
	mut pi := pi_start
	mut si := si_start
	for pi < pat.len {
		if pat[pi] == `/` && pi + 3 == pat.len && pat[pi + 1] == `*`
			&& pat[pi + 2] == `*` {
			return si == path.len || path[si] == `/`
		}
		if pi + 1 < pat.len && pat[pi] == `*` && pat[pi + 1] == `*`
			&& (pi == 0 || pat[pi - 1] == `/`) {
			if pi + 2 == pat.len {
				return true
			}
			if pat[pi + 2] == `/` {
				if match_glob_idx(pat, pi + 3, path, si) {
					return true
				}
				for k := si; k < path.len; k++ {
					if path[k] == `/` && match_glob_idx(pat, pi + 3, path, k + 1) {
						return true
					}
				}
				return false
			}
		}
		if pat[pi] == `*` {
			next_pi := pi + 1
			for k := si; k <= path.len; k++ {
				if k > si && path[k - 1] == `/` {
					break
				}
				if match_glob_idx(pat, next_pi, path, k) {
					return true
				}
			}
			return false
		}
		if si >= path.len {
			return false
		}
		if pat[pi] == `?` {
			if path[si] == `/` {
				return false
			}
			pi++
			si++
			continue
		}
		if pat[pi] != path[si] {
			return false
		}
		pi++
		si++
	}
	return si == path.len
}
