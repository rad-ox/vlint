module config

import strings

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
	unsafe { parts.flags.set(.noslices) }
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
	unsafe { parts.flags.clear(.noslices) }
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
		unsafe { items.flags.set(.noslices) }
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
		unsafe { items.flags.clear(.noslices) }
		ok = true
		return TomlVal{
			kind: 4
			sarr: items
		}
	}
	if ch == `{` {
		tp.pos++
		mut tbl := []TomlRawRule{cap: 4}
		unsafe { tbl.flags.set(.noslices) }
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
			if tp.pos < tp.src.len && tp.src[tp.pos] == `}` {
				tp.pos++
				break
			}
			return error('VL-E003: malformed vlint.toml: expected comma or } in inline table')
		}
		unsafe { tbl.flags.clear(.noslices) }
		ok = true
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
				'non_owning_string_sinks', 'nonowning_containers', 'banned_io_globs',
				'monolith_main_max_files', 'monolith_main_max_imports']!
		}
		'paths' { key in ['include', 'exclude', 'build_files']! }
		'baseline' { key == 'path' }
		'override' { key == 'glob' || key == 'rules' }
		'matrix' { key in ['name', 'gc_none', 'v_version', 'prod']! }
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
			return match parts[0] {
				'override' { 'override' }
				'matrix' { 'matrix' }
				else { '?' }
			}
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
	mut monolith_main_max_files := 0
	mut monolith_main_max_imports := 0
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
	unsafe { rules_raw.flags.set(.noslices) }
	defer {
		free_raw_rule_strings(rules_raw)
		unsafe { (&array(&rules_raw)).free() }
	}
	mut raw_overrides := []TomlRawOverride{cap: 4}
	unsafe { raw_overrides.flags.set(.noslices) }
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

	mut raw_matrix := []TomlRawMatrix{cap: 4}
	defer {
		// On success the matrix entries own the strings.
		if !policy_ok {
			free_raw_matrix_strings(raw_matrix)
		}
		unsafe { (&array(&raw_matrix)).free() }
	}
	unsafe { raw_matrix.flags.set(.noslices) }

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
					mut ov_rules := []TomlRawRule{cap: 4}
					unsafe { ov_rules.flags.set(.noslices) }
					raw_overrides << TomlRawOverride{
						rules: ov_rules
					}
					section = 'override'
				} else if sec == 'matrix' {
					raw_matrix << TomlRawMatrix{}
					section = 'matrix'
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
				} else if key == 'monolith_main_max_files' {
					monolith_main_max_files = parse_nonneg_profile_int(key, val)!
				} else if key == 'monolith_main_max_imports' {
					monolith_main_max_imports = parse_nonneg_profile_int(key, val)!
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
			'matrix' {
				if raw_matrix.len > 0 {
					set_matrix_key(mut raw_matrix[raw_matrix.len - 1], key, val)!
					// Accepted names and versions are strings that the entry keeps.
					moved = key in ['name', 'v_version']!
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
	matrix := build_matrix_entries(raw_matrix)!
	policy_ok = true
	overrides_ok = true

	return Policy{
		version:                   int(version)
		gc_none:                   gc_none
		prod:                      prod
		v_version:                 v_version
		v_range:                   v_range
		vlib_c_symbols:            vlib_c_symbols
		non_owning_string_sinks:   non_owning_string_sinks
		owned_string_slice_ctors:  owned_string_slice_ctors
		nonowning_containers:      nonowning_containers
		banned_io_globs:           banned_io_globs
		monolith_main_max_files:   monolith_main_max_files
		monolith_main_max_imports: monolith_main_max_imports
		include:                   include_raw
		exclude:                   exclude
		build_files:               build_files
		baseline_path:             baseline_path
		rules:                     rules
		overrides:                 overrides
		matrix:                    matrix
	}
}

fn parse_nonneg_profile_int(key string, val TomlVal) !int {
	if val.kind != 1 || val.oversized_int != '' || val.ival < 0 || val.ival > max_int {
		return error('VL-E003: [profile].${key} must be a non-negative integer')
	}
	return int(val.ival)
}
