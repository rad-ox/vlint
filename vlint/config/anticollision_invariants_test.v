module config

import os

fn repo_root_from_test() string {
	cwd := os.getwd()
	if os.is_file(os.join_path(cwd, 'vlint.toml')) && os.is_dir(os.join_path(cwd, 'vlint')) {
		return cwd
	}
	parent := os.dir(cwd)
	if os.is_file(os.join_path(parent, 'vlint.toml')) && os.is_dir(os.join_path(parent, 'vlint')) {
		return parent
	}
	grandparent := os.dir(parent)
	if os.is_file(os.join_path(grandparent, 'vlint.toml'))
		&& os.is_dir(os.join_path(grandparent, 'vlint')) {
		return grandparent
	}
	return cwd
}

fn check_rule_assets(root string, meta RuleMeta) {
	contract_file := '${meta.contract}.toml'
	contract_path := os.join_path(root, '.drift', 'contracts', contract_file)
	defer {
		unsafe {
			contract_path.free()
			contract_file.free()
		}
	}
	if meta.contract != '' {
		assert os.is_file(contract_path), 'missing DRIFT contract for rule ${meta.id}: ${contract_path}'
	} else {
		assert meta.id == 'mem-interface-close-leak', 'unexpected unbound rule ${meta.id}'
	}
	catalogue_file := 'catalogue_${meta.family}.v'
	family_catalogue := os.join_path(root, 'vlint', 'config', catalogue_file)
	defer {
		unsafe {
			family_catalogue.free()
			catalogue_file.free()
		}
	}
	assert os.is_file(family_catalogue), 'missing family catalogue file for rule ${meta.id}: ${family_catalogue}'
}

fn test_catalogue_anti_collision_grammar_and_contracts() {
	validate_catalogue() or { panic(err) }
	root := repo_root_from_test()
	metas := all_rule_meta()
	defer { unsafe { (&array(&metas)).free() } }
	assert metas.len == rule_count()
	for i, meta in metas {
		if i > 0 {
			assert metas[i - 1].id < meta.id, 'catalogue order must be strictly sorted: ${metas[i - 1].id} vs ${meta.id}'
		}
		check_rule_assets(root, meta)
	}
}

fn trim_ascii_view(s string) string {
	mut lo := 0
	mut hi := s.len
	for lo < hi && is_version_space(s[lo]) {
		lo++
	}
	for hi > lo && is_version_space(s[hi - 1]) {
		hi--
	}
	return unsafe { s.substr_unsafe(lo, hi) }
}

fn test_repo_policy_v2_is_category_partitioned_and_alphabetical() {
	root := repo_root_from_test()
	policy_path := os.join_path(root, 'vlint.toml')
	defer { unsafe { policy_path.free() } }
	res := load_policy_strict(policy_path) or { panic(err) }
	assert res.policy.version == 2
	assert res.policy.rules.len == rule_count(), 'repo vlint.toml must configure every registered rule explicitly'

	raw := os.read_file(policy_path) or { panic(err) }
	defer { unsafe { raw.free() } }
	mut section := ''
	mut last_key := ''
	mut seen_build := false
	mut seen_ffi := false
	mut seen_memory := false

	mut pos := 0
	for pos < raw.len {
		mut end := pos
		for end < raw.len && raw[end] != `\n` {
			end++
		}
		mut line_end := end
		if line_end > pos && raw[line_end - 1] == `\r` {
			line_end--
		}
		line := trim_ascii_view(unsafe { raw.substr_unsafe(pos, line_end) })
		pos = if end < raw.len { end + 1 } else { raw.len }
		if line.len == 0 || line[0] == `#` {
			continue
		}
		if line[0] == `[` {
			assert line != '[rules]', 'repo vlint.toml must partition rules under [rules.build], [rules.ffi], [rules.memory]'
			section = line
			last_key = ''
			if section == '[rules.build]' {
				seen_build = true
			} else if section == '[rules.ffi]' {
				seen_ffi = true
			} else if section == '[rules.memory]' {
				seen_memory = true
			}
			continue
		}
		if section.starts_with('[rules.') {
			eq := line.index_u8(`=`)
			assert eq > 0, 'expected key = value in ${section}: ${line}'
			key := trim_ascii_view(unsafe { line.substr_unsafe(0, eq) })
			assert is_known_rule(key), 'unknown rule in repo vlint.toml: ${key}'
			if last_key.len > 0 {
				assert last_key < key, 'repo vlint.toml ${section} must stay alphabetically sorted: ${last_key} before ${key}'
			}
			last_key = key
		}
	}
	assert seen_build
	assert seen_ffi
	assert seen_memory
}

fn test_readme_rule_catalogue_matches_generator() {
	root := repo_root_from_test()
	readme_path := os.join_path(root, 'README.md')
	defer { unsafe { readme_path.free() } }
	readme := os.read_file(readme_path) or { panic(err) }
	defer { unsafe { readme.free() } }
	generated := format_rules_markdown()
	defer { unsafe { generated.free() } }
	assert readme.contains(generated), 'README.md rule catalogue is out of sync with vlint --list-rules --markdown'
}

fn is_numeric_vl_literal(s string) bool {
	if s.len != 5 || s[0] != `V` || s[1] != `L` {
		return false
	}
	return s[2] >= `0` && s[2] <= `9` && s[3] >= `0` && s[3] <= `9` && s[4] >= `0` && s[4] <= `9`
}

fn check_rule_literals_after_marker(path string, src string, marker string) {
	mut idx := 0
	for idx < src.len {
		found := src.index_after_(marker, idx)
		if found < 0 {
			break
		}
		start := found + marker.len
		mut end := start
		for end < src.len && src[end] != `'` {
			end++
		}
		if end > start && end < src.len {
			id := unsafe { src.substr_unsafe(start, end) }
			assert is_known_rule(id), '${path}: unregistered rule ID literal "${id}" after ${marker}'
		}
		idx = end + 1
	}
}

fn check_rule_source_file(rules_dir string, entry string) {
	full := os.join_path(rules_dir, entry)
	defer { unsafe { full.free() } }
	src := os.read_file(full) or { panic(err) }
	defer { unsafe { src.free() } }

	// Ban any numeric VLNNN literal inside non-test rule sources.
	mut i := 0
	for src.len - i > 6 {
		if src[i] == `'` && src[i + 6] == `'` {
			lit := unsafe { src.substr_unsafe(i + 1, i + 6) }
			assert !is_numeric_vl_literal(lit), '${entry}: forbidden numeric rule ID literal "${lit}"'
		}
		i++
	}
	// Verify all emitted / looked-up rule IDs are registered in the catalogue.
	for marker in ["emit('", "emit_rule('", "emit_lifetime('", "report_finding('",
		"effective_severity('", "severity('", "gc_none_severity('", "rule_id:     '"]! {
		check_rule_literals_after_marker(entry, src, marker)
	}
}

fn test_rule_sources_emit_only_registered_semantic_ids() {
	root := repo_root_from_test()
	rules_dir := os.join_path(root, 'vlint', 'rules')
	defer { unsafe { rules_dir.free() } }
	entries := os.ls(rules_dir) or { panic(err) }
	defer { unsafe { entries.free() } }
	for entry in entries {
		if !entry.ends_with('.v') || entry.ends_with('_test.v') {
			continue
		}
		check_rule_source_file(rules_dir, entry)
	}
}

fn test_vlint_version_matches_v_mod() {
	root := repo_root_from_test()
	vmod_path := os.join_path(root, 'v.mod')
	defer { unsafe { vmod_path.free() } }
	raw := os.read_file(vmod_path) or { panic(err) }
	defer { unsafe { raw.free() } }
	expected := "version: '${vlint_version}'"
	defer { unsafe { expected.free() } }
	assert raw.contains(expected), 'config.vlint_version (${vlint_version}) does not match v.mod'
}
