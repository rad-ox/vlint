module engine

import arena
import drift_v
import os
import x.json2
import vlint.config

const fix_head = 'version = 2\n[profile]\ngc_none = true\n[paths]\ninclude = ["**/*.v"]\nexclude = ["excluded_*.v"]\n'

const fix_loop_policy = fix_head + '[rules.memory]\nmem-loop-alloc = "error"\n'

const fix_off_policy = fix_head + '[rules.memory]\nmem-loop-alloc = "off"\n'

const fix_copy_policy = fix_head + '[rules.memory]\nmem-copy-zero-len-bug = "error"\n'

const fix_matrix_policy = fix_head +
	'[rules.build]\nbuild-prod-assert-hazard = "warn"\n[[matrix]]\nname = "dev"\nprod = false\n[[matrix]]\nname = "release"\nprod = true\n'

const fix_stale = 'module demo\n// vlint:allow(mem-loop-alloc): old reason\nfn a() int {\n\treturn 1\n}\n'

const fix_clean = 'module demo\nfn a() int {\n\treturn 1\n}\n'

const fix_allow = '// vlint:allow(mem-loop-alloc): old reason\n'

const fix_assert = 'module demo\nfn check(n int) {\n\t// vlint:allow(build-prod-assert-hazard): startup only\n\tassert n > 0\n}\n'

const fix_copy = 'module demo\nimport arrays\nfn f(src []int) []int {\n\tmut dst := []int{cap: src.len}\n\tarrays.copy(mut dst, src)\n\treturn dst\n}\n'

const fix_range_policy = fix_head + '[rules.memory]\nmem-range-clone-leak = "error"\n'

const fix_key_policy = fix_head + '[rules.memory]\nmem-map-key-clone-leak = "error"\n'

const fix_c_fn = 'module demo\nfn C.demo_fn() int\n'

const fix_range_clone = 'module demo\nfn f(s string) string {\n\treturn s[1..].clone()\n}\n'

const fix_key_clone = 'module demo\nfn f(m map[string]int, k string) int {\n\treturn m[k.clone()]\n}\n'

// fix_tree_root creates a fresh lint root with a policy below .build/ and returns its path.
fn fix_tree_root(name string, policy string, files map[string]string) !string {
	root := os.join_path(os.getwd(), '.build', 'vlint-fix-${os.getpid()}', name, 'root')
	if os.exists(os.dir(root)) {
		os.rmdir_all(os.dir(root))!
	}
	os.mkdir_all(root)!
	os.write_file(os.join_path(root, 'vlint.toml'), policy)!
	for path, content in files {
		full := os.join_path(root, path)
		os.mkdir_all(os.dir(full))!
		os.write_file(full, content)!
	}
	return root
}

fn fix_remove(root string) {
	os.rmdir_all(os.dir(root)) or {}
}

// fix_snapshot maps every entry below dir to its content, so that any write shows up.
fn fix_snapshot(dir string) map[string]string {
	mut out := map[string]string{}
	fix_snapshot_dir(dir, '', mut out)
	return out
}

fn fix_snapshot_dir(dir string, rel string, mut out map[string]string) {
	full_dir := if rel == '' { dir } else { os.join_path(dir, rel) }
	for entry in os.ls(full_dir) or { panic(err) } {
		// vlint:allow(mem-loop-alloc): test scratch, reclaimed at exit
		child := if rel == '' { entry } else { '${rel}/${entry}' }
		full := os.join_path(dir, child)
		if os.is_link(full) {
			out[child] = 'link'
		} else if os.is_dir(full) {
			out[child] = 'dir'
			fix_snapshot_dir(dir, child, mut out)
		} else {
			out[child] = os.read_file(full) or { panic(err) }
		}
	}
}

fn fix_changed(before map[string]string, after map[string]string) []string {
	mut changed := []string{cap: before.len + after.len}
	for path, content in after {
		if path !in before || before[path] != content {
			changed << path
		}
	}
	for path, _ in before {
		if path !in after {
			changed << path
		}
	}
	changed.sort()
	return changed
}

fn fix_run(root string, apply bool) FixReport {
	return run_fix(root, os.join_path(root, 'vlint.toml'), FixOptions{
		apply: apply
	})
}

fn fix_read(root string, path string) string {
	return os.read_file(os.join_path(root, path)) or { panic(err) }
}

fn fix_external_edit(root string) {
	path := os.join_path(root, 'a.v')
	text := os.read_file(path) or { panic(err) }
	os.write_file(path, text + '// edited\n') or { panic(err) }
}

struct FixFixture {
	policy string
	files  map[string]string
	mode   int
}

fn fix_fixture(source string) !FixFixture {
	one := fn (policy string, content string) FixFixture {
		return FixFixture{
			policy: policy
			files:  {
				'a.v': content
			}
		}
	}
	return match source {
		'stale-standalone-directive' {
			one(fix_loop_policy, fix_stale)
		}
		'stale-directive-crlf-mode-0640' {
			FixFixture{
				policy: fix_loop_policy
				files:  {
					'a.v': fix_stale.replace('\n', '\r\n')
				}
				mode:   0o640
			}
		}
		'stale-directive-after-other-comment-text' {
			one(fix_loop_policy, fix_stale.replace('// vlint', '// TODO vlint'))
		}
		'directive-for-rule-that-is-off' {
			one(fix_off_policy, fix_stale)
		}
		'arrays-copy-into-cap-only-slice' {
			one(fix_copy_policy, fix_copy)
		}
		'stale-directive-beside-unparseable-file' {
			FixFixture{
				policy: fix_loop_policy
				files:  {
					'a.v': fix_stale
					'b.v': 'module demo\nfn broken( {\n'
				}
			}
		}
		'directive-stale-in-dev-but-used-in-release-entry' {
			one(fix_matrix_policy, fix_assert)
		}
		'stale-directive-only-in-buffer' {
			one(fix_loop_policy, fix_clean)
		}
		'stale-directive-after-bodyless-c-fn' {
			one(fix_loop_policy, fix_c_fn + fix_allow + fix_clean.all_after('module demo\n'))
		}
		'string-range-clone-leak' {
			one(fix_range_policy, fix_range_clone)
		}
		'map-key-clone-leak' {
			one(fix_key_policy, fix_key_clone)
		}
		else {
			error('unknown fixture source ${source}')
		}
	}
}

// fix_apply_edits applies the automatic fixes of a report to content, from the last one.
fn fix_apply_edits(content string, fixes []Fix) string {
	mut text := content
	for i := fixes.len - 1; i >= 0; i-- {
		f := fixes[i]
		if f.mode != .automatic {
			continue
		}
		starts := line_offsets(text)
		start := starts[f.line - 1] + f.col - 1
		assert text[start..start + f.expected.len] == f.expected
		text = text[..start] + f.replacement + text[start + f.expected.len..]
	}
	return text
}

fn observe_fix_case(mut ctx drift_v.DriftContext, case_id string) ! {
	operation := ctx.when_str(case_id, 'operation')!
	source := ctx.when_str(case_id, 'source')!
	fixture := fix_fixture(source)!
	root := fix_tree_root(case_id, fixture.policy, fixture.files)!
	defer { fix_remove(root) }
	path := os.join_path(root, 'a.v')
	if fixture.mode != 0 {
		os.chmod(path, fixture.mode)!
	}
	cfg := os.join_path(root, 'vlint.toml')
	mut before := fix_snapshot(root)
	mut rep := FixReport{}
	mut file_after := ''
	match operation {
		'fix-diff' {
			rep = fix_run(root, false)
			file_after = fix_read(root, 'a.v')
		}
		'fix-apply' {
			rep = fix_run(root, true)
			file_after = fix_read(root, 'a.v')
		}
		'fix-apply-again' {
			assert fix_run(root, true).applied_files == ['a.v']
			before = fix_snapshot(root)
			rep = fix_run(root, true)
			file_after = fix_read(root, 'a.v')
		}
		'fix-apply-after-external-edit' {
			rep = run_fix(root, cfg, FixOptions{
				apply:        true
				before_write: fix_external_edit
			})
			// The edit is not a write of the run: it has to survive untouched.
			before['a.v'] += '// edited\n'
			file_after = fix_read(root, 'a.v')
		}
		'fix-diff-stdin' {
			rep = run_fix_on_buffer(root, cfg, 'a.v', fix_stale, FixOptions{})
			file_after = fix_apply_edits(fix_stale, rep.fixes)
		}
		else {
			return error('unknown operation ${operation}')
		}
	}
	changed := fix_changed(before, fix_snapshot(root))
	mode := os.stat(path)!.mode & 0o7777
	mut payload := format_fix_json(rep)
	payload = payload[..payload.len - 1] + ',"observed":{"file_after":' +
		json2.encode(file_after) + ',"mode_after":"${mode:04o}"},"_frame":{"V_SOURCE":{"writes":${changed.len}}}}'
	ctx.check_projection(case_id, payload)!
	if ctx.in_mutation {
		return
	}
	writes := if changed.len == 0 { []string{} } else { ['V_SOURCE'] }
	ctx.record_observation_with_writes(case_id, json2.decode[json2.Any](payload)!, writes)
}

fn run_fix_case(case_id string, test_name string) {
	// V registers closures in a process-wide map, so create this one outside the arena.
	body := fn [case_id] (mut ctx drift_v.DriftContext) ! {
		observe_fix_case(mut ctx, case_id)!
	}
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	res := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'vlint-engine-fix'
		test:     'vlint.engine.fix_test#${test_name}'
		cases:    [case_id]
		level:    'unit'
	}, body) or { panic(err) }
	assert res == 'passed'
}

fn test_diff_previews_stale_directive_without_writing() {
	run_fix_case('diff-previews-stale-directive-without-writing',
		'test_diff_previews_stale_directive_without_writing')
}

fn test_apply_removes_stale_directive_line() {
	run_fix_case('apply-removes-stale-directive-line',
		'test_apply_removes_stale_directive_line')
}

fn test_apply_twice_changes_nothing() {
	run_fix_case('apply-twice-changes-nothing', 'test_apply_twice_changes_nothing')
}

fn test_apply_keeps_crlf_and_permissions() {
	$if windows {
		return
	}
	run_fix_case('apply-keeps-crlf-and-permissions', 'test_apply_keeps_crlf_and_permissions')
}

fn test_directive_mixed_with_text_is_not_fixed() {
	run_fix_case('directive-mixed-with-text-is-not-fixed',
		'test_directive_mixed_with_text_is_not_fixed')
}

fn test_directive_for_disabled_rule_is_not_fixed() {
	run_fix_case('directive-for-disabled-rule-is-not-fixed',
		'test_directive_for_disabled_rule_is_not_fixed')
}

fn test_zero_length_copy_is_only_suggested() {
	run_fix_case('zero-length-copy-is-only-suggested',
		'test_zero_length_copy_is_only_suggested')
}

fn test_changed_file_is_refused() {
	run_fix_case('changed-file-is-refused', 'test_changed_file_is_refused')
}

fn test_parse_error_stops_every_write() {
	run_fix_case('parse-error-stops-every-write', 'test_parse_error_stops_every_write')
}

fn test_directive_used_by_another_matrix_entry_is_kept() {
	run_fix_case('directive-used-by-another-matrix-entry-is-kept',
		'test_directive_used_by_another_matrix_entry_is_kept')
}

fn test_diff_reads_the_editor_buffer() {
	run_fix_case('diff-reads-the-editor-buffer', 'test_diff_reads_the_editor_buffer')
}

fn test_apply_removes_stale_directive_after_bodyless_c_fn() {
	run_fix_case('apply-removes-stale-directive-after-bodyless-c-fn',
		'test_apply_removes_stale_directive_after_bodyless_c_fn')
}

fn test_range_clone_leak_is_only_suggested() {
	run_fix_case('range-clone-leak-is-only-suggested',
		'test_range_clone_leak_is_only_suggested')
}

fn test_map_key_clone_leak_is_only_suggested() {
	run_fix_case('map-key-clone-leak-is-only-suggested',
		'test_map_key_clone_leak_is_only_suggested')
}

// fix_check applies the fixes to one file and returns the report and the written content.
fn fix_check(name string, policy string, content string) (FixReport, string) {
	root := fix_tree_root(name, policy, {
		'a.v': content
	}) or { panic(err) }
	defer { fix_remove(root) }
	preview := fix_run(root, false)
	assert fix_read(root, 'a.v') == content
	rep := fix_run(root, true)
	after := fix_read(root, 'a.v')
	assert preview.fix_count == rep.fix_count, name
	assert preview.diff == rep.diff, name
	if rep.ok {
		assert fix_apply_edits(content, rep.fixes) == after, name
	}
	return rep, after
}

fn test_several_fixes_keep_line_endings_and_a_missing_final_newline() {
	source := 'module demo\n' + fix_allow + 'fn a() {}\n\n\t' + fix_allow + 'fn b() {}\n' +
		fix_allow.trim_right('\n')
	expected := 'module demo\nfn a() {}\n\nfn b() {}'
	for name, ending in {
		'lf':   '\n'
		'crlf': '\r\n'
	} {
		// vlint:allow(mem-loop-alloc): test scratch, reclaimed at exit
		rep, after := fix_check('several-${name}', fix_loop_policy, source.replace('\n', ending))
		assert rep.ok
		assert rep.fix_count == 3
		assert rep.applied_files == ['a.v']
		assert after == expected.replace('\n', ending)
		assert rep.fixes.map(it.line) == [2, 5, 6]
		assert rep.fixes[1].expected == '\t// vlint:allow(mem-loop-alloc): old reason' + ending
		// The last edit takes the newline before the unterminated line.
		assert rep.fixes[2].col == 'fn b() {}'.len + 1
		assert rep.fixes[2].expected == ending + fix_allow.trim_right('\n')
		assert rep.fixes[2].end_line == 7
		assert format_fix_text(rep).contains('a.v:7: removed stale suppression')
	}
}

fn test_unterminated_trailing_block_keeps_the_end_of_the_file() {
	last := fix_allow.trim_right('\n')
	for name, ending in {
		'lf':   '\n'
		'crlf': '\r\n'
	} {
		// vlint:allow(mem-loop-alloc): test scratch, reclaimed at exit
		mut rep, mut after := fix_check('block-${name}', fix_loop_policy,
			('module demo\n' + fix_allow + last).replace('\n', ending))
		assert rep.fix_count == 2
		assert after == 'module demo'
		// After an empty line the last directive cannot go without leaving a final newline.
		blank := ('module demo\n\n' + last).replace('\n', ending)
		// vlint:allow(mem-loop-alloc): test scratch, reclaimed at exit
		rep, after = fix_check('blank-${name}', fix_loop_policy, blank)
		assert rep.ok
		assert rep.fix_count == 0
		assert after == blank
		// vlint:allow(mem-loop-alloc): test scratch, reclaimed at exit
		rep, after = fix_check('blank-block-${name}', fix_loop_policy,
			('module demo\n\n' + fix_allow + last).replace('\n', ending))
		assert rep.fix_count == 1
		assert after == blank
	}
}

fn test_adjacent_directives_are_fixed_only_when_all_are_stale() {
	mut rep, mut after := fix_check('stacked-stale', fix_loop_policy, 'module demo\n' + fix_allow +
		fix_allow + fix_allow + 'fn a() {}\n')
	assert rep.fix_count == 3
	assert after == 'module demo\nfn a() {}\n'

	// The second directive is used, so the first one, which shares a line with it, stays.
	used := 'module demo\nfn a(xs []string) int {\n\tmut n := 0\n\tfor s in xs {\n\t\t// vlint:allow(mem-append-uncapped-alloc): old\n\t\t' +
		fix_allow + '\t\tn += s.split(",").len\n\t}\n\treturn n\n}\n'
	policy := fix_loop_policy + 'mem-append-uncapped-alloc = "error"\n'
	rep, after = fix_check('stale-beside-used', policy, used)
	assert rep.ok
	assert rep.fix_count == 0
	assert after == used

	// A directive for an unknown rule is never stale.
	unknown := 'module demo\n// vlint:allow(no-such-rule): x\n' + fix_allow + 'fn a() {}\n'
	rep, after = fix_check('stale-beside-unknown', fix_loop_policy, unknown)
	assert rep.fix_count == 0
	assert after == unknown
}

fn test_removal_never_extends_the_coverage_of_a_kept_directive() {
	// Without line 5 the trailing directive of line 4 would silence the finding of line 6.
	source := 'module demo\nfn a(xs []string) int {\n\tmut n := 0\n\tfor s in xs { // vlint:allow(mem-loop-alloc): trailing\n\t\t// vlint:allow(mem-append-uncapped-alloc): old\n\t\tn += s.split(",").len\n\t}\n\treturn n\n}\n'
	policy := fix_loop_policy + 'mem-append-uncapped-alloc = "error"\n'
	rep, after := fix_check('coverage', policy, source)
	assert rep.ok
	assert rep.fix_count == 0
	assert after == source
}

fn test_only_a_real_line_comment_with_one_motivated_directive_is_fixed() {
	for name, source in {
		'string':        'module demo\nconst s = "\n' + fix_allow + '"\n'
		'interpolation': "module demo\nfn a(n int) string {\n\treturn '\${n}\n" + fix_allow + "'\n}\n"
		'block':         'module demo\n/*\n' + fix_allow + '*/\nfn a() {}\n'
		'nested':        'module demo\n/* /* */\n' + fix_allow + '*/\nfn a() {}\n'
		'trailing':      'module demo\nfn a() {} ' + fix_allow
		'two':           'module demo\n// vlint:allow(mem-loop-alloc): a vlint:allow(mem-loop-alloc): b\n'
		'triple':        'module demo\n/// vlint:allow(mem-loop-alloc): a\n'
		'carriage':      'module demo\n// vlint:allow(mem-loop-alloc): a\rfn a() {}\n'
		'unknown':       'module demo\n// vlint:allow(no-such-rule): a\n'
		'suffix':        'module demo\n// vlint:allow(mem-loop-alloc): old // TODO keep me\nfn a() {}\n'
		'tight':         'module demo\n// vlint:allow(mem-loop-alloc): old// TODO keep me\nfn a() {}\n'
		'block suffix':  'module demo\n// vlint:allow(mem-loop-alloc): old /* TODO keep me */\nfn a() {}\n'
		'tight block':   'module demo\n// vlint:allow(mem-loop-alloc): old/* TODO keep me */\nfn a() {}\n'
		'path glob':     'module demo\n// vlint:allow(mem-loop-alloc): see src/*.v\nfn a() {}\n'
	} {
		// vlint:allow(mem-loop-alloc): test scratch, reclaimed at exit
		rep, after := fix_check('kept-${name}', fix_loop_policy, source)
		assert rep.ok, '${name}: ${rep.error_message}'
		assert rep.fix_count == 0, name
		assert after == source, name
	}
}

fn test_url_in_the_reason_is_not_a_second_comment() {
	rep, after := fix_check('url', fix_loop_policy,
		'module demo\n// vlint:allow(mem-loop-alloc): see https://example.com/a and file:///b\nfn a() {}\n')
	assert rep.fix_count == 1
	assert after == 'module demo\nfn a() {}\n'
}

fn test_buffer_fails_on_a_broken_sibling() {
	for name, sibling in {
		'parse':     'module demo\nfn broken( {\n'
		'directive': 'module demo\n// vlint:allow(mem-loop-alloc)\n'
	} {
		// vlint:allow(mem-loop-alloc): test scratch, reclaimed at exit
		root := fix_tree_root('sibling-${name}', fix_loop_policy, {
			'a.v': sibling
		}) or { panic(err) }
		defer { fix_remove(root) }
		rep := run_fix_on_buffer(root, os.join_path(root, 'vlint.toml'), 'b.v', fix_stale,
			FixOptions{})
		assert rep.exit_code == 2, name
		assert rep.error_code == 'VL-E007', name
		assert rep.error_message.contains(' a.v:'), rep.error_message
		assert rep.fixes.len == 0
	}
}

fn test_directive_without_reason_and_excluded_file_write_nothing() {
	rep, after := fix_check('no-reason', fix_loop_policy, fix_stale +
		'// vlint:allow(mem-loop-alloc)\n')
	assert rep.error_code == 'VL-E007'
	assert rep.exit_code == 2
	assert after == fix_stale + '// vlint:allow(mem-loop-alloc)\n'

	root := fix_tree_root('excluded', fix_loop_policy, {
		'excluded_a.v': fix_stale
	}) or { panic(err) }
	defer { fix_remove(root) }
	excluded := fix_run(root, true)
	assert excluded.ok
	assert excluded.fixes.len == 0
	assert fix_read(root, 'excluded_a.v') == fix_stale
}

fn test_policy_and_input_failures() {
	root := fix_tree_root('failures', fix_loop_policy, {
		'a.v': fix_stale
	}) or { panic(err) }
	defer { fix_remove(root) }
	cfg := os.join_path(root, 'vlint.toml')
	assert run_fix(root, os.join_path(root, 'none.toml'), FixOptions{}).error_code == 'VL-E001'
	assert run_fix(os.join_path(root, 'none'), cfg, FixOptions{}).error_code == 'VL-E003'
	assert run_fix_on_buffer(root, cfg, 'a.v', fix_stale, FixOptions{
		apply: true
	}).error_code == 'VL-E003'
	assert run_fix_on_buffer(root, cfg, '../a.v', fix_stale, FixOptions{}).error_code == 'VL-E003'
	assert run_fix_on_buffer(root, cfg, '.', fix_stale, FixOptions{}).error_code == 'VL-E007'
	assert run_fix_on_buffer(root, cfg, 'a.v', 'module demo\nfn (', FixOptions{}).error_code == 'VL-E007'
	excluded := run_fix_on_buffer(root, cfg, 'excluded_a.v', fix_stale, FixOptions{})
	assert excluded.ok
	assert excluded.fixes.len == 0
	$if !windows {
		os.symlink('missing.v', os.join_path(root, 'dangling.v')) or { panic(err) }
		unreadable := fix_run(root, true)
		assert unreadable.error_code == 'VL-E007'
		assert unreadable.applied_files == []
		assert fix_read(root, 'a.v') == fix_stale
	}
}

fn test_symlinks_are_refused_before_any_write() {
	$if windows {
		return
	}
	for name in ['file', 'directory'] {
		// vlint:allow(mem-loop-alloc): test scratch, reclaimed at exit
		root := fix_tree_root('symlink-${name}', fix_loop_policy, {
			'a.v': fix_stale
		}) or { panic(err) }
		defer { fix_remove(root) }
		outside := os.join_path(os.dir(root), 'outside')
		os.mkdir(outside) or { panic(err) }
		os.write_file(os.join_path(outside, 'b.v'), fix_stale) or { panic(err) }
		if name == 'file' {
			os.symlink('../outside/b.v', os.join_path(root, 'b.v')) or { panic(err) }
		} else {
			os.symlink('../outside', os.join_path(root, 'sub')) or { panic(err) }
		}
		rep := fix_run(root, true)
		assert rep.error_code == 'VL-E007', name
		assert rep.applied_files == []
		assert rep.fix_count == 2
		assert fix_read(root, 'a.v') == fix_stale
		assert os.read_file(os.join_path(outside, 'b.v')) or { panic(err) } == fix_stale
	}
}

fn test_read_only_directory_reports_replaced_files_and_leaves_no_temporary() {
	$if windows {
		return
	}
	// The superuser can write into a read-only directory.
	if os.getuid() == 0 {
		return
	}
	root := fix_tree_root('read-only', fix_loop_policy, {
		'a.v':   fix_stale
		'z/b.v': fix_stale
	}) or { panic(err) }
	defer { fix_remove(root) }
	locked := os.join_path(root, 'z')
	os.chmod(locked, 0o500) or { panic(err) }
	defer { os.chmod(locked, 0o700) or {} }
	rep := fix_run(root, true)
	assert rep.error_code == 'VL-E007'
	assert rep.applied_files == ['a.v']
	assert fix_read(root, 'a.v') == fix_clean
	assert fix_read(root, 'z/b.v') == fix_stale
	assert (os.ls(locked) or { panic(err) }) == ['b.v']
	assert format_fix_text(rep).ends_with('\nalready replaced: a.v\n')
}

fn test_staging_keeps_a_file_it_did_not_create() {
	$if windows {
		return
	}
	root := fix_tree_root('staged', fix_loop_policy, {
		'a.v':   fix_stale
		'taken': 'other\n'
	}) or { panic(err) }
	defer { fix_remove(root) }
	mut failed := false
	write_staged(os.join_path(root, 'a.v'), os.join_path(root, 'taken'), fix_clean) or {
		failed = true
	}
	assert failed
	assert fix_read(root, 'taken') == 'other\n'
}

fn test_apply_leaves_no_temporary_file() {
	root := fix_tree_root('temporary', fix_loop_policy, {
		'a.v': fix_stale
	}) or { panic(err) }
	defer { fix_remove(root) }
	assert fix_run(root, true).ok
	mut names := os.ls(root) or { panic(err) }
	names.sort()
	assert names == ['a.v', 'vlint.toml']
}

fn test_patch_applies_the_preview_like_apply() {
	patch := os.find_abs_path_of_executable('patch') or {
		eprintln('skipping: patch is not available')
		return
	}
	mut long := 'module demo\n' + fix_allow
	long += 'fn f0() {}\nfn f1() {}\nfn f2() {}\nfn f3() {}\nfn f4() {}\nfn f5() {}\nfn f6() {}\nfn f7() {}\nfn f8() {}\n'
	long += fix_allow + 'fn g() {}\nfn h() {}\n' + fix_allow + 'fn i() {}\n'
	files := {
		'a.v':           fix_stale
		'long.v':        long
		'crlf.v':        fix_stale.replace('\n', '\r\n')
		'no_newline.v':  'module demo\nfn a() {}\n' + fix_allow.trim_right('\n')
		'blank_end.v':   'module demo\n\n' + fix_allow + fix_allow.trim_right('\n')
		'block_end.v':   'module demo\n' + fix_allow + fix_allow.trim_right('\n')
		'only.v':        fix_allow
		'sub dir/b c.v': fix_stale
		'copy.v':        fix_copy
	}
	policy := fix_loop_policy + 'mem-copy-zero-len-bug = "error"\n'
	root := fix_tree_root('patch', policy, files) or { panic(err) }
	defer { fix_remove(root) }
	preview := fix_run(root, false)
	assert preview.ok, preview.error_message
	assert preview.fix_count == 11
	assert preview.suggestion_count == 1
	text := format_fix_text(preview)
	assert text.ends_with('\ncopy.v:4: suggestion [mem-copy-zero-len-bug] replace `cap` with `len`\n')
	diff_path := os.join_path(os.dir(root), 'preview.diff')
	os.write_file(diff_path, text) or { panic(err) }
	res := os.exec([patch, '-p1', '-d', root, '-i', diff_path])
	assert res.exit_code == 0, res.output
	patched := fix_snapshot(root)
	for path, content in files {
		os.write_file(os.join_path(root, path), content) or { panic(err) }
	}
	applied := fix_run(root, true)
	assert applied.ok, applied.error_message
	assert applied.applied_files.len == 8
	assert fix_snapshot(root) == patched
	assert patched['no_newline.v'] == 'module demo\nfn a() {}'
	assert patched['blank_end.v'] == 'module demo\n\n' + fix_allow.trim_right('\n')
	assert patched['block_end.v'] == 'module demo'
	assert patched['only.v'] == ''
}

fn test_suggestion_points_at_the_key_of_the_initializer() {
	// Two copies into one slice give one suggestion; the key is on its own line.
	source := 'module demo\nimport arrays\n' + fix_allow +
		"fn f(src []int) []int {\n\tmut dst := []int{ // cap: '}'\n\t\tcap: g(cap: 1, s: '{cap: \${src.len}}')\n\t}\n\tarrays.copy(mut dst, src)\n\tarrays.copy(mut dst, src)\n\treturn dst\n}\n"
	root := fix_tree_root('suggestion', fix_loop_policy + 'mem-copy-zero-len-bug = "error"\n', {
		'a.v': source
	}) or { panic(err) }
	defer { fix_remove(root) }
	preview := fix_run(root, false)
	assert preview.suggestion_count == 1
	suggestion := preview.fixes[1]
	assert suggestion.line == 6
	assert suggestion.col == 3
	assert suggestion.end_col == 6
	// After the directive is gone the suggestion follows its line.
	applied := fix_run(root, true)
	assert applied.fixes[1].line == 5
	lines := fix_read(root, 'a.v').split('\n')
	assert lines[4].starts_with('\t\tcap: ')
	// The fixes are ordered by the lines they report, also after that shift.
	stacked := 'module demo\nimport arrays\n' + fix_allow + fix_allow + fix_allow +
		fix_copy.all_after('import arrays\n')
	os.write_file(os.join_path(root, 'a.v'), stacked) or { panic(err) }
	shifted := fix_run(root, true)
	assert shifted.fixes.map(it.line) == [3, 4, 4, 5]
	assert shifted.fixes.map(it.mode) == [.automatic, .automatic, .suggestion, .automatic]
}

fn test_matrix_entries_are_named_in_profiles() {
	rep, _ := fix_check('profiles-automatic', fix_matrix_policy, 'module demo\n// vlint:allow(build-prod-assert-hazard): old\nfn a() {}\n')
	assert rep.fix_count == 1
	assert rep.fixes[0].profiles == ['dev', 'release']

	policy := fix_copy_policy + '[[matrix]]\nname = "gc"\ngc_none = false\n[[matrix]]\nname = "manual"\n'
	suggested, _ := fix_check('profiles-suggestion', policy, fix_copy)
	assert suggested.suggestion_count == 1
	assert suggested.fixes[0].profiles == ['gc', 'manual']
}

fn test_result_with_a_new_finding_is_rejected() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	root := fix_tree_root('check-result', fix_loop_policy, {
		'a.v': fix_stale
	}) or { panic(err) }
	defer { fix_remove(root) }
	pol := config.load_policy(os.join_path(root, 'vlint.toml')) or { panic(err) }
	inputs := FixInputs{
		root:      root
		v_sources: {
			'a.v': fix_stale
		}
	}
	variants := [FixVariant{
		pol: pol
	}]
	counts := [map[string]int{}]
	failure := check_result(inputs, variants, [
		FileChange{
			file:    'a.v'
			content: 'module demo\nfn broken( {\n'
			removed: [2]
		},
	], counts, 1) or {
		assert false
		return
	}
	assert failure.error_code == 'VL-E007'
	assert failure.error_message.contains('VL000')
}

fn test_old_line_skips_removed_lines() {
	assert [1, 2, 3, 4].map(old_line([2, 3, 6], it)) == [1, 4, 5, 7]
}

fn test_directive_after_bodyless_c_fn_is_fixed_only_as_a_real_line_comment() {
	for name, source in {
		'string':   fix_c_fn + 'const s = "\n' + fix_allow + '"\n'
		'block':    fix_c_fn + '/*\n' + fix_allow + '*/\nfn a() {}\n'
		'mixed':    fix_c_fn + '// TODO vlint:allow(mem-loop-alloc): old\nfn a() {}\n'
		'trailing': 'module demo\nfn C.demo_fn() int ' + fix_allow
	} {
		// vlint:allow(mem-loop-alloc): test scratch, reclaimed at exit
		rep, after := fix_check('c-fn-kept-${name}', fix_loop_policy, source)
		assert rep.ok, '${name}: ${rep.error_message}'
		assert rep.fix_count == 0, name
		assert after == source, name
	}
	for name, ending in {
		'lf':   '\n'
		'crlf': '\r\n'
	} {
		source := (fix_c_fn + fix_allow + 'fn C.other_fn()\n' + fix_allow.trim_right('\n')).replace('\n',
			ending)
		// vlint:allow(mem-loop-alloc): test scratch, reclaimed at exit
		rep, after := fix_check('c-fn-${name}', fix_loop_policy, source)
		assert rep.ok, rep.error_message
		assert rep.fix_count == 2, name
		assert after == (fix_c_fn + 'fn C.other_fn()').replace('\n', ending), name
	}
}

// assert_no_fix_offset lints one file and expects findings, none with a fix offset.
fn assert_no_fix_offset(name string, policy string, content string, findings int) {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	root := fix_tree_root(name, policy, {
		'a.v': content
	}) or { panic(err) }
	defer { fix_remove(root) }
	pol := config.load_policy(os.join_path(root, 'vlint.toml')) or { panic(err) }
	report := lint_variant(FixInputs{
		root: root
	}, pol, {
		'a.v': content
	}, 1)
	assert report.error_code == ''
	assert report.findings.len == findings, '${report.findings}'
	for f in report.findings {
		assert f.fix_offset == 0, '${f.line}'
	}
}

fn test_clone_behind_blanks_or_comments_is_not_suggested() {
	source := 'module demo\nfn f(mut m map[string]int, s string, k string) {\n\t_ = s[1..] .clone()\n\t_ = s[1..]. clone()\n\t_ = s[1..].clone ()\n\t_ = s[1..].clone( /* c */ )\n\t_ = s[1..]/* c */.clone()\n\t_ = s[1..] // c\n\t\t.clone()\n\tm[k /* c */.clone()] = 1\n\t_ = k .clone() in m\n}\n'
	policy := fix_range_policy + 'mem-map-key-clone-leak = "error"\n'
	assert_no_fix_offset('clone-unsafe', policy, source, 8)
	rep, after := fix_check('clone-unsafe-apply', policy, source)
	assert rep.ok
	assert rep.fixes.len == 0
	assert after == source
}

fn test_clone_suggestions_cover_reads_writes_and_membership_and_are_never_applied() {
	source := 'module demo\nfn f(mut m map[string]int, s string, k string, xs []string) {\n' +
		fix_allow +
		'\tm[k.clone()] = 1\n\t_ = m[(xs[0].clone())]\n\t_ = k.clone() in m\n\t_ = k.clone() !in m\n\t_ = (s[1..]).clone()\n\t_ = m[s[1..].clone()]\n}\n'
	policy := fix_loop_policy +
		'mem-range-clone-leak = "error"\nmem-map-key-clone-leak = "error"\n'
	rep, after := fix_check('clone-shapes', policy, source)
	assert rep.ok, rep.error_message
	assert rep.fix_count == 1
	// The range and the key rule report the last clone, which gets one suggestion.
	assert rep.suggestion_count == 6
	assert after == source.replace(fix_allow, '')
	lines := after.split_into_lines()
	mut at := []int{cap: rep.suggestion_count}
	for f in rep.fixes {
		if f.mode != .suggestion {
			continue
		}
		at << f.line
		assert f.expected == '.clone()'
		assert f.replacement == ''
		assert f.reason.contains('.clone()')
		assert f.end_line == f.line
		assert f.end_col == f.col + f.expected.len
		assert lines[f.line - 1][f.col - 1..f.end_col - 1] == f.expected
	}
	assert at == [3, 4, 5, 6, 7, 8]
	assert format_fix_text(rep).contains('a.v:3: suggestion [mem-map-key-clone-leak] replace `.clone()` with ``\n')
}
