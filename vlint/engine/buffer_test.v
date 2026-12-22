module engine

import arena
import drift_v
import os
import x.json2

const buf_policy = 'version = 2\n[profile]\ngc_none = true\n[paths]\ninclude = ["**/*.v"]\nexclude = ["excluded_*.v", "skip/**"]\nbuild_files = ["Makefile"]\n[rules.ffi]\nffi-c-flag-hazard = "error"\nffi-float-cast-unchecked = "error"\n[rules.build]\nbuild-prod-assert-hazard = "warn"\n'

const buf_dirty = 'module demo\n#flag -ldl\n'

const buf_clean = 'module demo\n#flag linux -ldl\n'

const buf_cast = 'module demo\n\nfn to_int_checked(x f64) int {\n\tif !is_safe_float(x) {\n\t\treturn 0\n\t}\n\treturn int(x)\n}\n'

const buf_guard = 'module demo\n\nimport math\n\n#flag -ldl\n\nfn is_safe_float(x f64) bool {\n\treturn !math.is_nan(x) && !math.is_inf(x, 0)\n}\n'

const buf_assert = 'module demo\nfn check(n int) {\n\tassert n > 0\n}\n'

const buf_makefile = 'release:\n\tv -prod -o app .\n'

// buf_tree creates a fresh lint root with a policy below .build/ and returns its path.
fn buf_tree(name string, files map[string]string) !string {
	root := os.join_path(os.getwd(), '.build', 'vlint-buffer-${os.getpid()}', name, 'root')
	if os.exists(os.dir(root)) {
		os.rmdir_all(os.dir(root))!
	}
	os.mkdir_all(root)!
	os.write_file(os.join_path(root, 'vlint.toml'), buf_policy)!
	for path, content in files {
		full := os.join_path(root, path)
		os.mkdir_all(os.dir(full))!
		os.write_file(full, content)!
	}
	return root
}

fn buf_remove(root string) {
	os.rmdir_all(os.dir(root)) or {}
}

// buf_snapshot describes every entry below dir, so that any write shows up.
fn buf_snapshot(dir string) []string {
	mut entries := os.ls(dir) or { panic(err) }
	entries.sort()
	mut out := []string{cap: entries.len}
	for entry in entries {
		full := os.join_path(dir, entry)
		if os.is_link(full) {
			out << full
		} else if os.is_dir(full) {
			nested := buf_snapshot(full)
			out << full
			out << nested
		} else {
			content := os.read_file(full) or { panic(err) }
			out << full
			out << content
		}
	}
	return out
}

fn buf_run(root string, path string, content string, opts RunOptions) RunReport {
	return run_on_buffer_with_options(root, os.join_path(root, 'vlint.toml'), '', path, content,
		opts)
}

struct BufFixture {
	disk   map[string]string
	path   string
	buffer string
}

fn buf_fixture(source string) !BufFixture {
	return match source {
		'error-only-in-buffer' {
			BufFixture{
				disk:   {
					'a.v': buf_clean
				}
				path:   'a.v'
				buffer: buf_dirty
			}
		}
		'error-only-on-disk' {
			BufFixture{
				disk:   {
					'a.v': buf_dirty
				}
				path:   'a.v'
				buffer: buf_clean
			}
		}
		'error-in-buffer-of-new-file' {
			BufFixture{
				disk:   {
					'a.v': buf_clean
				}
				path:   'new.v'
				buffer: buf_dirty
			}
		}
		'path-outside-root' {
			BufFixture{
				disk:   {
					'a.v':          buf_clean
					'../outside.v': buf_clean
				}
				path:   '../outside.v'
				buffer: buf_dirty
			}
		}
		else {
			error('unknown fixture source ${source}')
		}
	}
}

fn observe_buffer_case(mut ctx drift_v.DriftContext, case_id string) ! {
	assert ctx.when_str(case_id, 'operation')! == 'lint-stdin'
	assert ctx.when_str(case_id, 'format')! == 'json'
	fixture := buf_fixture(ctx.when_str(case_id, 'source')!)!
	root := buf_tree(case_id, fixture.disk)!
	defer { buf_remove(root) }
	before := buf_snapshot(os.dir(root))
	rep := buf_run(root, fixture.path, fixture.buffer, RunOptions{})
	after := buf_snapshot(os.dir(root))
	assert after == before
	mut payload := format_json(rep)
	failed := rep.error_code != ''
	if failed {
		// A rejected path declares writes = []: there is no finding to report.
		assert rep.findings.len == 0
		payload = payload[..payload.len - 1] + ',"_frame":{"LINT_REPORT#buffer":{"writes":0}}}'
	}
	ctx.check_projection(case_id, payload)!
	if ctx.in_mutation {
		return
	}
	observed := json2.decode[json2.Any](payload)!
	if failed {
		ctx.record_observation_with_writes(case_id, observed, []string{})
	} else {
		ctx.record_observation(case_id, observed)
	}
}

fn run_buffer_case(case_id string, test_name string) {
	// V registers closures in a process-wide map, so create this one outside the arena.
	body := fn [case_id] (mut ctx drift_v.DriftContext) ! {
		observe_buffer_case(mut ctx, case_id)!
	}
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	res := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'vlint-engine-buffer'
		test:     'vlint.engine.buffer_test#${test_name}'
		cases:    [case_id]
		level:    'unit'
	}, body) or { panic(err) }
	assert res == 'passed'
}

fn test_buffer_finding_is_reported_while_disk_is_clean() {
	run_buffer_case('buffer-finding-is-reported-while-disk-is-clean',
		'test_buffer_finding_is_reported_while_disk_is_clean')
}

fn test_disk_finding_is_ignored_when_buffer_is_clean() {
	run_buffer_case('disk-finding-is-ignored-when-buffer-is-clean',
		'test_disk_finding_is_ignored_when_buffer_is_clean')
}

fn test_unsaved_new_file_is_linted() {
	run_buffer_case('unsaved-new-file-is-linted', 'test_unsaved_new_file_is_linted')
}

fn test_buffer_path_outside_root_fails_closed() {
	run_buffer_case('buffer-path-outside-root-fails-closed',
		'test_buffer_path_outside_root_fails_closed')
}

fn test_sibling_context_changes_the_result_as_with_files() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	root := buf_tree('siblings', {
		'pkg/target.v': buf_clean
		'pkg/guard.v':  buf_guard
	}) or { panic(err) }
	defer { buf_remove(root) }
	cfg := os.join_path(root, 'vlint.toml')

	// The sibling guard accepts the cast, and its own finding is not reported.
	for path in ['pkg/target.v', 'pkg/unsaved.v'] {
		guarded := buf_run(root, path, buf_cast, RunOptions{})
		assert guarded.ok, format_json(guarded)
		assert guarded.findings.len == 0
	}
	os.write_file(os.join_path(root, 'pkg/target.v'), buf_cast) or { panic(err) }
	assert run_on_files(root, cfg, '', ['pkg/target.v']).findings.len == 0

	os.rm(os.join_path(root, 'pkg/guard.v')) or { panic(err) }
	unguarded := buf_run(root, 'pkg/target.v', buf_cast, RunOptions{})
	assert unguarded.findings.len == 1
	assert unguarded.findings[0].rule_id == 'ffi-float-cast-unchecked'
	assert format_json(unguarded) == format_json(run_on_files(root, cfg, '', ['pkg/target.v']))
}

fn test_buffer_equal_to_disk_gives_the_report_of_files() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	files := {
		'a.v':           buf_dirty
		'crlf.v':        'module demo\r\n// vlint:allow(ffi-c-flag-hazard): vendored\r\n#flag -ldl\r\n#flag -lm\r\n#flag -lz\r\n'
		'nul.v':         'module demo\n#flag -ldl\n\x00#flag -lm\n'
		'stale.v':       'module demo\n// vlint:allow(ffi-c-flag-hazard): no longer needed\nfn ok() {}\n'
		'broken.v':      'module demo\nfn broken( {\n'
		'empty.v':       ''
		'assert.v':      buf_assert
		'excluded_a.v':  buf_dirty
		'notes.txt':     buf_dirty
		'sub/b.v':       buf_dirty
		'Makefile':      buf_makefile
		'baseline.json': ''
	}
	root := buf_tree('equal', files) or { panic(err) }
	defer { buf_remove(root) }
	cfg := os.join_path(root, 'vlint.toml')
	recorded := run_on_files(root, cfg, '', ['sub/b.v'])
	assert recorded.findings.len == 1
	os.write_file(os.join_path(root, 'baseline.json'), format_baseline_jsonl(recorded.findings)) or {
		panic(err)
	}
	options := [RunOptions{}, RunOptions{
		trace:              true
		check_suppressions: true
		fail_on_warn:       true
		max_jobs:           1
	}]
	before := buf_snapshot(root)
	for path, content in files {
		for opts in options {
			for baseline in ['', 'baseline.json'] {
				disk := run_on_files_with_options(root, cfg, baseline, [path], opts)
				buffer := run_on_buffer_with_options(root, cfg, baseline, path, content, opts)
				assert buffer.exit_code == disk.exit_code, path
				assert format_json(buffer) == format_json(disk), path
				assert format_text(buffer) == format_text(disk), path
				assert format_github(buffer) == format_github(disk), path
				assert format_sarif(buffer) == format_sarif(disk), path
				assert format_summary_json(buffer) == format_summary_json(disk), path
			}
		}
	}
	assert buf_snapshot(root) == before
	baselined := run_on_buffer(root, cfg, 'baseline.json', 'sub/b.v', buf_dirty)
	assert baselined.ok
	assert baselined.baseline_suppressed_count == 1
}

fn test_excluded_path_gives_a_clean_empty_report() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	root := buf_tree('excluded', {
		'excluded_a.v': buf_dirty
		'skip/b.v':     buf_dirty
		'Makefile':     buf_makefile
	}) or { panic(err) }
	defer { buf_remove(root) }
	for path in ['excluded_a.v', 'excluded_new.v', 'skip/b.v', 'skip/new.v', 'new.txt'] {
		rep := buf_run(root, path, buf_dirty, RunOptions{})
		assert rep.exit_code == 0, path
		assert rep.ok, path
		assert rep.error_code == '', path
		assert rep.findings.len == 0, path
		assert rep.suppressed_count == 0, path
	}
}

fn test_configured_build_file_is_read_from_the_buffer() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	root := buf_tree('build-file', {
		'a.v': buf_assert
	}) or { panic(err) }
	defer { buf_remove(root) }
	bad := 'build:\n\tv -cflags -ffast-math .\n'
	policy := buf_policy + 'build-fast-math-fp-conflict = "error"\n'
	os.write_file(os.join_path(root, 'vlint.toml'), policy) or { panic(err) }

	// The build file need not exist yet; the V sources are not targets.
	unsaved := buf_run(root, 'Makefile', bad, RunOptions{})
	assert unsaved.findings.len == 1, format_json(unsaved)
	assert unsaved.findings[0].file == 'Makefile'
	assert !os.exists(os.join_path(root, 'Makefile'))

	// A build file on disk is context for a V buffer, and replaced by a Makefile buffer.
	os.write_file(os.join_path(root, 'Makefile'), buf_makefile) or { panic(err) }
	context := buf_run(root, 'a.v', buf_assert, RunOptions{})
	assert context.findings.len == 1
	assert context.findings[0].rule_id == 'build-prod-assert-hazard'
	replaced := buf_run(root, 'Makefile', bad, RunOptions{})
	assert replaced.findings.len == 1
	assert replaced.findings[0].file == 'Makefile'
	assert buf_run(root, 'Makefile', buf_makefile, RunOptions{}).findings.len == 0
}

fn test_buffer_path_is_resolved_like_a_file_argument() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	root := buf_tree('paths', {
		'pkg/a.v':        buf_clean
		'../away/away.v': buf_clean
	}) or { panic(err) }
	defer { buf_remove(root) }
	cfg := os.join_path(root, 'vlint.toml')
	away := os.join_path(os.dir(root), 'away')

	for path in ['pkg/a.v', './pkg/a.v', 'pkg//a.v', 'pkg/../pkg/new.v',
		os.join_path(root, 'pkg', 'a.v'), os.join_path(root, 'pkg', 'new.v')] {
		rep := buf_run(root, path, buf_dirty, RunOptions{})
		assert rep.findings.len == 1, path
		assert rep.findings[0].file == if path.ends_with('new.v') { 'pkg/new.v' } else { 'pkg/a.v' }, path
	}

	$if !windows {
		os.symlink(away, os.join_path(root, 'out')) or { panic(err) }
		os.symlink(os.join_path(root, 'pkg'), os.join_path(root, 'alias')) or { panic(err) }
		os.symlink(os.join_path(away, 'away.v'), os.join_path(root, 'pkg/away.v')) or { panic(err) }
		os.symlink(root, os.join_path(away, 'back')) or { panic(err) }
		for path in ['out/away.v', 'out/new.v', 'pkg/away.v', 'out/../root_new.v'] {
			rep := buf_run(root, path, buf_dirty, RunOptions{})
			assert rep.exit_code == 2, path
			assert rep.error_code == 'VL-E003', path
			assert rep.findings.len == 0, path
		}
		for path in ['alias/new.v', os.join_path(away, 'back', 'pkg', 'new.v')] {
			rep := buf_run(root, path, buf_dirty, RunOptions{})
			assert rep.findings.len == 1, path
			assert rep.findings[0].file == 'pkg/new.v', path
		}
		// The root itself may be reached through a symlink.
		linked := run_on_buffer(os.join_path(away, 'back'), cfg, '', 'pkg/new.v', buf_dirty)
		assert linked.findings.len == 1
		assert linked.findings[0].file == 'pkg/new.v'

		os.symlink(os.join_path(root, 'gone.v'), os.join_path(root, 'dangling.v')) or { panic(err) }
		assert buf_run(root, 'dangling.v', buf_dirty, RunOptions{}).error_code == 'VL-E004'
	}
}

fn test_invalid_buffer_paths_fail_closed() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	root := buf_tree('invalid', {
		'pkg/a.v': buf_clean
	}) or { panic(err) }
	defer { buf_remove(root) }
	cfg := os.join_path(root, 'vlint.toml')
	before := buf_snapshot(root)
	for path in ['', '  ', 'a\x00.v', 'pkg/', 'missing/a.v', 'missing/excluded_a.v', 'missing/../a.v',
		'pkg/a.v/b.v', '../new.v'] {
		rep := buf_run(root, path, buf_dirty, RunOptions{})
		assert rep.exit_code == 2, path
		assert rep.error_code == 'VL-E003', path
	}
	assert buf_run(root, 'pkg', buf_dirty, RunOptions{}).error_code == 'VL-E004'
	assert run_on_buffer(os.join_path(root, 'none'), cfg, '', 'a.v', '').error_code == 'VL-E003'
	assert run_on_buffer(root, os.join_path(root, 'none.toml'), '', 'a.v', '').error_code == 'VL-E001'
	assert buf_snapshot(root) == before
}

// buf_assert_save_parity lints content before and after saving it at path, requires the same
// report from both and returns it.
fn buf_assert_save_parity(root string, path string, content string) RunReport {
	before := buf_snapshot(root)
	buffer := buf_run(root, path, content, RunOptions{})
	assert buf_snapshot(root) == before
	os.write_file(os.join_path(root, path), content) or { panic(err) }
	disk := run_on_files(root, os.join_path(root, 'vlint.toml'), '', [path])
	assert format_json(buffer) == format_json(disk), path
	return buffer
}

fn test_first_file_of_a_vlib_named_directory_matches_files_after_saving() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	root := buf_tree('vlib-shadow', {
		'impl/README': ''
	}) or { panic(err) }
	defer { buf_remove(root) }
	os.write_file(os.join_path(root, 'vlint.toml'), buf_policy +
		'build-submodule-vlib-conflict = "error"\n') or { panic(err) }
	for dir in ['net', 'mylib', 'net/deep'] {
		os.mkdir(os.join_path(root, dir)) or { panic(err) }
	}
	source := 'module net\nimport net.http\n'

	// Neither a test file, a nested one nor another directory name shadows vlib.
	for path in ['net/client_test.v', 'net/deep/client.v', 'mylib/client.v'] {
		assert buf_assert_save_parity(root, path, source).findings.len == 0, path
		os.rm(os.join_path(root, path)) or { panic(err) }
	}
	first := buf_assert_save_parity(root, 'net/client.v', source)
	assert first.findings.len == 1
	assert first.findings[0].rule_id == 'build-submodule-vlib-conflict'
	assert first.findings[0].line == 2

	$if !windows {
		// The vlib name may be a symlink to the directory of the buffer.
		os.rm(os.join_path(root, 'net/client.v')) or { panic(err) }
		os.symlink(os.join_path(root, 'impl'), os.join_path(root, 'os')) or { panic(err) }
		linked := buf_assert_save_parity(root, 'os/client.v', 'module os\nimport os.cmdline\n')
		assert linked.findings.len == 1
		assert linked.findings[0].file == 'impl/client.v'
	}
}

// Every name the rule treats as a vlib module has to be known to the buffer run too.
fn test_buffer_vlib_names_are_those_of_the_shadow_rule() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	rule := os.read_file(os.join_path(@VMODROOT, 'vlint/rules/build_vlib_shadow_rules.v')) or {
		panic(err)
	}
	list := rule.all_after('vlib_top_level_modules = [').all_before(']!').replace_each([
		'\n',
		'',
		'\t',
		'',
		' ',
		'',
	])
	quote := "'"
	assert list == quote + buffer_vlib_modules[..].join("','") + quote
}

fn test_sibling_alias_of_the_target_reads_the_buffer() {
	$if windows {
		return
	}
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	root := buf_tree('alias', {
		'pkg/guard_linux.v': buf_guard.replace('#flag -ldl\n\n', '')
	}) or { panic(err) }
	defer { buf_remove(root) }
	os.symlink('guard_linux.v', os.join_path(root, 'pkg/guard_freebsd.v')) or { panic(err) }
	// The buffer drops the guard that the disk content still shows through the alias.
	source := buf_cast.replace('fn to_int_checked', 'fn is_safe_float(x f64) bool { return x > 0 }\nfn to_int_checked')
	for path in ['pkg/guard_freebsd.v', 'pkg/guard_linux.v'] {
		os.write_file(os.join_path(root, 'pkg/guard_linux.v'), buf_guard.replace('#flag -ldl\n\n',
			'')) or { panic(err) }
		rep := buf_assert_save_parity(root, path, source)
		assert rep.findings.len == 1, path
		assert rep.findings[0].rule_id == 'ffi-float-cast-unchecked'
		assert rep.findings[0].file == 'pkg/guard_linux.v'
	}
}
