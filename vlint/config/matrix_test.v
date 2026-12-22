module config

const matrix_base_toml = 'version = 2\n[profile]\ngc_none = true\nv_version = "0.5.3"\nprod = true\nbanned_io_globs = ["a/**"]\n[paths]\ninclude = ["**/*.v"]\n[rules.memory]\nmem-loop-alloc = "error"\n'

fn matrix_toml(entries string) string {
	return matrix_base_toml + entries
}

fn assert_policy_rejected(entries string, message string) {
	text := matrix_toml(entries)
	if _ := parse_policy(text) {
		assert false, 'accepted: ${entries}'
	} else {
		assert err.msg().starts_with('VL-E003:'), err.msg()
		assert err.msg().contains(message), err.msg()
	}
	if _ := parse_policy_strict(text) {
		assert false, 'accepted in strict mode: ${entries}'
	} else {
		assert err.msg().starts_with('VL-E003:'), err.msg()
		assert err.msg().contains(message), err.msg()
	}
}

fn test_entries_are_listed_in_declaration_order() {
	pol := parse_policy(matrix_toml('[[matrix]]\nname = "z-1"\n[[matrix]]\nname = "A.b_c"\n[[matrix]]\nname = "9"\n')) or {
		panic(err)
	}
	assert pol.matrix_entries().map(it.name) == ['z-1', 'A.b_c', '9']
	without := parse_policy(matrix_base_toml) or { panic(err) }
	assert without.matrix_entries().len == 0
}

fn test_omitted_keys_are_inherited_from_profile() {
	pol := parse_policy(matrix_toml('[[matrix]]\nname = "same"\n')) or { panic(err) }
	derived := pol.matrix_policy(pol.matrix_entries()[0])
	assert derived.gc_none
	assert derived.prod
	assert !derived.development
	assert derived.v_version == '0.5.3'
	assert derived.v_range == pol.v_range
	assert derived.banned_io_globs == ['a/**']
	assert derived.rules == pol.rules
}

fn test_declared_keys_override_profile() {
	pol := parse_policy(matrix_toml("[[matrix]]\nname = 'other'\ngc_none = false\nv_version = '>=0.5.4'\nprod = false\n")) or {
		panic(err)
	}
	derived := pol.matrix_policy(pol.matrix_entries()[0])
	assert !derived.gc_none
	assert !derived.prod
	assert derived.development
	assert derived.v_version == '>=0.5.4'
	assert derived.v_range == parse_v_version_range('>=0.5.4') or { panic(err) }
	assert !derived.rule_applies_to_profile('mem-loop-alloc')
	assert pol.rule_applies_to_profile('mem-loop-alloc')
	// The base policy is left alone.
	assert pol.gc_none && pol.prod && !pol.development
}

fn test_declared_prod_true_is_not_development() {
	pol := parse_policy('version = 2\n[profile]\ngc_none = false\n[paths]\ninclude = ["**/*.v"]\n[rules]\n[[matrix]]\nname = "release"\nprod = true\n') or {
		panic(err)
	}
	derived := pol.matrix_policy(pol.matrix_entries()[0])
	assert derived.prod
	assert !derived.development
}

fn test_bad_entries_fail_in_both_modes() {
	assert_policy_rejected('[[matrix]]\ngc_none = true\n', 'missing required "name"')
	assert_policy_rejected('[[matrix]]\nname = ""\n', 'nonempty')
	assert_policy_rejected('[[matrix]]\nname = "a b"\n', 'letters, digits')
	assert_policy_rejected('[[matrix]]\nname = "a,b"\n', 'letters, digits')
	assert_policy_rejected('[[matrix]]\nname = "é"\n', 'letters, digits')
	assert_policy_rejected('[[matrix]]\nname = 1\n', 'letters, digits')
	assert_policy_rejected('[[matrix]]\nname = "a"\ngc_none = "true"\n', '[[matrix]].gc_none')
	assert_policy_rejected('[[matrix]]\nname = "a"\nprod = 1\n', '[[matrix]].prod')
	assert_policy_rejected('[[matrix]]\nname = "a"\nv_version = 53\n', '[[matrix]].v_version')
	assert_policy_rejected('[[matrix]]\nname = "a"\nv_version = "latest"\n', '[[matrix]].v_version')
	assert_policy_rejected('[[matrix]]\nname = "a"\n[[matrix]]\nname = "a"\n', 'duplicate [[matrix]].name "a"')
}

fn test_unknown_matrix_keys_fail_only_in_strict_mode() {
	for entries in ['[[matrix]]\nname = "a"\nos = "linux"\n', '[[matrix]]\nname = "a"\nx.y = 1\n',
		'[matrix]\nname = "a"\n', '[[matrix]]\nname = "a"\n[matrix.extra]\nprod = true\n'] {
		text := matrix_toml(entries)
		if _ := parse_policy_strict(text) {
			assert false, 'accepted in strict mode: ${entries}'
		} else {
			assert err.msg().starts_with('VL-E003: unknown key'), err.msg()
		}
		parse_policy(text) or { panic(err) }
	}
}

fn test_matrix_tables_leave_neighbouring_tables_alone() {
	pol := parse_policy_strict(matrix_toml('[[matrix]]\nname = "a"\n[[override]]\nglob = "x/**"\n[override.rules]\nmem-loop-alloc = "off"\n[[matrix]]\nname = "b"\n[baseline]\npath = "b.jsonl"\n')) or {
		panic(err)
	}.policy
	assert pol.matrix_entries().map(it.name) == ['a', 'b']
	assert pol.overrides.len == 1
	assert pol.baseline_path == 'b.jsonl'
}
