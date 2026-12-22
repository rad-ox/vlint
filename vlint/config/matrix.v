module config

// [[matrix]] tables: named variants of [profile] that --matrix lints one by one.

// MatrixEntry is one declared [[matrix]] table. A key the table omits is inherited
// from [profile].
pub struct MatrixEntry {
pub:
	name          string
	has_gc_none   bool
	gc_none       bool
	has_v_version bool
	v_version     string
	v_range       VersionRange
	has_prod      bool
	prod          bool
}

// matrix_entries returns the declared entries in declaration order. The result is
// a view that the policy owns.
pub fn (p Policy) matrix_entries() []MatrixEntry {
	return p.matrix
}

// matrix_policy derives the policy that one entry is linted with: the base policy
// with the keys of the entry applied. An explicit prod = false makes it a
// development policy, for which build recipes do not activate -prod rules.
pub fn (p Policy) matrix_policy(entry MatrixEntry) Policy {
	return Policy{
		...p
		gc_none:     if entry.has_gc_none { entry.gc_none } else { p.gc_none }
		v_version:   if entry.has_v_version { entry.v_version } else { p.v_version }
		v_range:     if entry.has_v_version { entry.v_range } else { p.v_range }
		prod:        if entry.has_prod { entry.prod } else { p.prod }
		development: entry.has_prod && !entry.prod
		resolved:    unsafe { nil }
	}
}

// rule_applies_to_profile reports whether gc_none and the target version let the
// rule run at all, whatever its severity is.
pub fn (p Policy) rule_applies_to_profile(rule_id string) bool {
	meta := lookup_rule(rule_id) or { return true }
	return p.meta_applies_to_profile(meta)
}

struct TomlRawMatrix {
mut:
	has_name      bool
	name          string
	has_gc_none   bool
	gc_none       bool
	has_v_version bool
	v_version     string
	v_range       VersionRange
	has_prod      bool
	prod          bool
}

fn is_matrix_name(name string) bool {
	for ch in name {
		if !is_bare_toml_key_char(ch) && ch != `.` {
			return false
		}
	}
	return name != ''
}

// set_matrix_key stores one key of a [[matrix]] table. The entry takes over the
// string of an accepted name or v_version. Unknown keys are left to strict mode.
// It returns no value: on V 0.5.3 a !bool unwrap here heap-promotes the parser's
// locals (vlang/v#33658).
fn set_matrix_key(mut entry TomlRawMatrix, key string, val TomlVal) ! {
	match key {
		'name' {
			if val.kind != 3 || !is_matrix_name(val.sval) {
				return error("VL-E003: [[matrix]].name must be a nonempty string of letters, digits, '-', '_' or '.'")
			}
			unsafe { entry.name.free() }
			entry.has_name = true
			entry.name = val.sval
		}
		'gc_none' {
			if val.kind != 2 {
				return error('VL-E003: [[matrix]].gc_none must be a boolean')
			}
			entry.has_gc_none = true
			entry.gc_none = val.bval
		}
		'v_version' {
			if val.kind != 3 {
				return error('VL-E003: [[matrix]].v_version must be a string')
			}
			entry.v_range = parse_v_version_range(val.sval) or {
				unsafe { err.free() }
				return error('VL-E003: invalid [[matrix]].v_version "${val.sval}" (expected a version pin, bound or range)')
			}
			unsafe { entry.v_version.free() }
			entry.has_v_version = true
			entry.v_version = val.sval
		}
		'prod' {
			if val.kind != 2 {
				return error('VL-E003: [[matrix]].prod must be a boolean')
			}
			entry.has_prod = true
			entry.prod = val.bval
		}
		else {}
	}
}

// build_matrix_entries requires a unique name in every table. The entries take
// over the strings of the raw tables.
fn build_matrix_entries(raw []TomlRawMatrix) ![]MatrixEntry {
	mut seen := map[string]bool{}
	defer { unsafe { seen.free() } }
	mut entries := []MatrixEntry{cap: raw.len}
	mut ok := false
	defer {
		if !ok {
			unsafe { entries.free() }
		}
	}
	for r in raw {
		if !r.has_name {
			return error('VL-E003: [[matrix]] entry missing required "name"')
		}
		if r.name in seen {
			return error('VL-E003: duplicate [[matrix]].name "${r.name}"')
		}
		seen[r.name] = true
		entries << MatrixEntry{
			name:          r.name
			has_gc_none:   r.has_gc_none
			gc_none:       r.gc_none
			has_v_version: r.has_v_version
			v_version:     r.v_version
			v_range:       r.v_range
			has_prod:      r.has_prod
			prod:          r.prod
		}
	}
	ok = true
	return entries
}

fn free_raw_matrix_strings(raw []TomlRawMatrix) {
	for r in raw {
		unsafe {
			r.name.free()
			r.v_version.free()
		}
	}
}
