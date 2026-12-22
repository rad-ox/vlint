module main

import arena
import os
import vlint.config

fn test_parse_cli_fail_on_warn_flag_and_validation() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }

	cli := parse_cli(['--fail-on-warn', '--format', 'json', '.']) or { panic(err) }
	assert cli.command == .lint
	assert cli.fail_on_warn
	assert cli.format == 'json'

	// Switch rejects =value syntax.
	if _ := parse_cli(['--fail-on-warn=true', '.']) {
		assert false
	} else {
		assert err.msg().starts_with('VL-E003:')
		unsafe { err.free() }
	}

	// Lint-only switch rejected on non-lint commands.
	for bad_args in [['check-config', '--fail-on-warn'], ['--version', '--fail-on-warn'],
		['explain', 'mem-loop-alloc', '--fail-on-warn']]! {
		if _ := parse_cli(bad_args) {
			assert false
		} else {
			assert err.msg().starts_with('VL-E003:')
			unsafe { err.free() }
		}
	}
}

fn test_run_cli_fail_on_warn_uniform_across_formats_and_errors() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }

	root := os.join_path(os.getwd(), '.build', 'vlint-cli-fow-${os.getpid()}')
	os.mkdir_all(root) or { panic(err) }
	defer { os.rmdir_all(root) or { panic(err) } }
	cfg := os.join_path(root, 'vlint.toml')
	os.write_file(cfg, 'version = 2\n[profile]\ngc_none = true\n[paths]\ninclude = ["**/*.v"]\n[rules.memory]\nmem-loop-alloc = "warn"\n') or {
		panic(err)
	}
	warn_src := 'module demo\nfn work(xs []string) int {\n\tmut n := 0\n\tfor s in xs {\n\t\tn += s.split(",").len\n\t}\n\treturn n\n}\n'
	src_path := os.join_path(root, 'warn.v')
	os.write_file(src_path, warn_src) or { panic(err) }

	// Default behavior unchanged (0 on warn-only); --fail-on-warn exits 1 across all 4 formats.
	for fmt in ['text', 'json', 'github', 'sarif']! {
		assert run_cli(['--config', cfg, '--format', fmt, root]) == 0
		assert run_cli(['--fail-on-warn', '--config', cfg, '--format', fmt, root]) == 1
	}
	assert run_cli(['--fail-on-warn', '--config', cfg, '--format', 'text', '--summary', root]) == 1
	assert run_cli(['--fail-on-warn', '--config', cfg, '--format', 'json', '--summary', root]) == 1

	// Baseline + inline suppression clear residual warnings -> exit 0 even with --fail-on-warn.
	baseline := os.join_path(root, '.vlint-baseline.jsonl')
	assert run_cli(['--config', cfg, '--write-baseline', baseline, root]) == 0
	assert run_cli(['--fail-on-warn', '--config', cfg, '--baseline', baseline, root]) == 0

	// Clean source (0 findings) -> exit 0 with --fail-on-warn.
	os.write_file(src_path, 'module demo\nfn ok(a int) int { return a }\n') or { panic(err) }
	assert run_cli(['--fail-on-warn', '--config', cfg, root]) == 0

	// Config / invocation errors remain exit 2 with --fail-on-warn.
	missing_cfg := os.join_path(root, 'missing.toml')
	assert run_cli(['--fail-on-warn', '--config', missing_cfg, root]) == 2
	assert run_cli(['--fail-on-warn', '--format', 'xml', root]) == 2

	// No TOML fail_on_warn option exists (strict policy rejects it fail-closed with VL-E003).
	bad_toml := 'version = 2\n[profile]\ngc_none = true\nfail_on_warn = true\n[paths]\ninclude = ["**/*.v"]\n[rules.memory]\nmem-loop-alloc = "warn"\n'
	if _ := config.parse_policy_strict(bad_toml) {
		assert false
	} else {
		assert err.msg().starts_with('VL-E003:')
		unsafe { err.free() }
	}

	// check-config empty-glob check remains preserved (returns 1).
	empty_cfg := os.join_path(root, 'empty.toml')
	os.write_file(empty_cfg, 'version = 2\n[profile]\ngc_none = true\n[paths]\ninclude = ["nope/**/*.v"]\n[rules.memory]\nmem-loop-alloc = "warn"\n') or {
		panic(err)
	}
	assert run_cli(['check-config', '--config', empty_cfg, root]) == 1
}

fn test_trace_flag_parses_and_rejects_modes_without_findings() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }

	cli := parse_cli(['--trace', '--format', 'sarif', '.']) or { panic(err) }
	assert cli.trace
	for bad_args in [['--trace', '--summary'], ['--trace', '--write-baseline', 'b.jsonl'],
		['--trace', '--check-baseline', 'b.jsonl'], ['--trace', '--prune-baseline', 'b.jsonl'],
		['check-config', '--trace'], ['--trace=true']] {
		if _ := parse_cli(bad_args) {
			assert false, bad_args.str()
		} else {
			assert err.msg().starts_with('VL-E003:'), bad_args.str()
			unsafe { err.free() }
		}
		assert run_cli(bad_args) == 2
	}
}

fn test_compare_to_rejects_conflicting_modes() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }

	cli := parse_cli(['--compare-to', 'base', '--trace', '--fail-on-warn', '--format', 'sarif',
		'--config=vlint.toml', '--jobs', '2', '.']) or { panic(err) }
	assert cli.compare_to == 'base'
	for bad_args in [['--compare-to', 'base', '--files', 'a.v'],
		['--compare-to', 'base', '--files-from', 'list'], ['--compare-to', 'base', '--summary'],
		['--compare-to', 'base', '--baseline', 'b.jsonl'],
		['--compare-to', 'base', '--write-baseline', 'b.jsonl'],
		['--compare-to', 'base', '--check-baseline', 'b.jsonl'],
		['--compare-to', 'base', '--prune-baseline', 'b.jsonl'],
		['--compare-to', 'base', '--check-suppressions'], ['check-config', '--compare-to', 'base'],
		['--list-rules', '--compare-to', 'base'], ['--compare-to'], ['--compare-to=']] {
		if _ := parse_cli(bad_args) {
			assert false, bad_args.str()
		} else {
			assert err.msg().starts_with('VL-E003:'), bad_args.str()
			unsafe { err.free() }
		}
		assert run_cli(bad_args) == 2
	}
}

fn test_run_cli_compare_to_exit_codes() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }

	root := os.join_path(os.getwd(), '.build', 'vlint-cli-compare-${os.getpid()}')
	base := os.join_path(root, 'base')
	head := os.join_path(root, 'head')
	os.mkdir_all(base) or { panic(err) }
	os.mkdir_all(head) or { panic(err) }
	defer { os.rmdir_all(root) or { panic(err) } }
	policy := 'version = 2\n[profile]\ngc_none = true\n[paths]\ninclude = ["**/*.v"]\n[rules.memory]\nmem-loop-alloc = "warn"\n'
	clean := 'module demo\nfn ok(a int) int { return a }\n'
	for dir in [base, head] {
		os.write_file(os.join_path(dir, 'vlint.toml'), policy) or { panic(err) }
		os.write_file(os.join_path(dir, 'work.v'), clean) or { panic(err) }
	}
	assert run_cli(['--compare-to', base, head]) == 0
	os.write_file(os.join_path(head, 'work.v'),
		'module demo\nfn work(xs []string) int {\n\tmut n := 0\n\tfor s in xs {\n\t\tn += s.split(",").len\n\t}\n\treturn n\n}\n') or {
		panic(err)
	}
	for format in ['text', 'json', 'github', 'sarif']! {
		assert run_cli(['--compare-to', base, '--format', format, head]) == 0
		assert run_cli(['--compare-to', base, '--format', format, '--fail-on-warn', head]) == 1
	}
	assert run_cli(['--compare-to', os.join_path(root, 'none'), head]) == 2
	os.write_file(os.join_path(base, 'work.v'), 'module demo\nfn broken( {\n') or { panic(err) }
	assert run_cli(['--compare-to', base, head]) == 2
}

fn test_stdin_path_rejects_conflicting_modes() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }

	cli := parse_cli(['--stdin-path', 'a.v', '--format=sarif', '--trace', '--jobs', '2', '--config',
		'vlint.toml', '--baseline', 'b.jsonl', '--check-suppressions', '--fail-on-warn', '.']) or {
		panic(err)
	}
	assert cli.stdin_path == 'a.v'
	assert cli.root == '.'
	equals := parse_cli(['--stdin-path=dir/b c.v', '--summary']) or { panic(err) }
	assert equals.stdin_path == 'dir/b c.v'
	for bad_args in [['--stdin-path', 'a.v', '--files', 'a.v'],
		['--stdin-path', 'a.v', '--files-from', 'list'], ['--stdin-path', 'a.v', '--files-from',
			'-'], ['--stdin-path', 'a.v', '--compare-to', 'base'],
		['--stdin-path', 'a.v', '--write-baseline', 'b.jsonl'],
		['--stdin-path', 'a.v', '--check-baseline', 'b.jsonl'],
		['--stdin-path', 'a.v', '--prune-baseline', 'b.jsonl'],
		['--stdin-path', 'a.v', '--stdin-path', 'b.v'], ['--stdin-path', 'a.v', '--null'],
		['check-config', '--stdin-path', 'a.v'], ['--list-rules', '--stdin-path', 'a.v'],
		['--stdin-path'], ['--stdin-path=']] {
		if _ := parse_cli(bad_args) {
			assert false, bad_args.str()
		} else {
			assert err.msg().starts_with('VL-E003:'), bad_args.str()
			unsafe { err.free() }
		}
		assert run_cli(bad_args) == 2
	}
}

// feed_stdin replaces the process stdin with the content of path.
fn feed_stdin(path string, content string) {
	os.write_file(path, content) or { panic(err) }
	assert os.fd_close(0) == 0
	// The lowest free descriptor is the one just closed.
	assert os.open_file(path, 'r') or { panic(err) }.fd == 0
	C.clearerr(C.stdin)
}

fn C.clearerr(&C.FILE)

fn test_run_cli_stdin_path_reads_the_buffer_from_stdin() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }

	root := os.join_path(os.getwd(), '.build', 'vlint-cli-stdin-${os.getpid()}')
	os.mkdir_all(root) or { panic(err) }
	defer { os.rmdir_all(root) or { panic(err) } }
	cfg := os.join_path(root, 'vlint.toml')
	os.write_file(cfg, 'version = 2\n[profile]\ngc_none = true\n[paths]\ninclude = ["**/*.v"]\n[rules.ffi]\nffi-c-flag-hazard = "error"\n') or {
		panic(err)
	}
	source := os.join_path(root, 'a.v')
	clean := 'module demo\n#flag linux -ldl\n'
	os.write_file(source, clean) or { panic(err) }
	input := os.join_path(root, 'stdin.txt')

	// The reader keeps NUL bytes, CRLF and content longer than one read.
	exact := 'module demo\r\n\x00' + '// filler\r\n'.repeat(2000)
	feed_stdin(input, exact)
	assert load_stdin() or { panic(err) } == exact
	feed_stdin(input, '')
	assert load_stdin() or { panic(err) } == ''

	dirty := 'module demo\r\n#flag -ldl\r\n'
	for format in ['text', 'json', 'github', 'sarif']! {
		feed_stdin(input, dirty)
		assert run_cli(['--stdin-path', 'a.v', '--format', format, root]) == 1
		feed_stdin(input, clean)
		assert run_cli(['--stdin-path', source, '--format', format, root]) == 0
	}
	assert os.read_file(source) or { panic(err) } == clean
	feed_stdin(input, dirty)
	assert run_cli(['--stdin-path', 'new.v', root]) == 1
	assert !os.exists(os.join_path(root, 'new.v'))
	feed_stdin(input, dirty)
	assert run_cli(['--stdin-path', '../new.v', root]) == 2
}

fn test_v_diff_argument_errors() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }

	cli := parse_cli(['v-diff', '--config=p.toml', '--format', 'json', '0.5.3', '0.5.4', 'root']) or {
		panic(err)
	}
	assert cli.command == .v_diff
	assert cli.v_from == '0.5.3'
	assert cli.v_to == '0.5.4'
	assert cli.root == 'root'
	assert cli.cfg == 'p.toml'

	mut bad := [['v-diff'], ['v-diff', '0.5.3'], ['v-diff', '', '0.5.4'],
		['v-diff', '0.5.3', '0.5.4', 'root', 'extra'], ['check-config', 'v-diff', '0.5.3', '0.5.4']]
	for options in [['--summary'], ['--fail-on-warn'], ['--trace'], ['--check-suppressions'],
		['--jobs', '2'], ['--baseline', 'b.jsonl'], ['--write-baseline', 'b.jsonl'],
		['--check-baseline', 'b.jsonl'], ['--prune-baseline', 'b.jsonl'], ['--files', 'a.v'],
		['--files-from', 'list'], ['--null'], ['--compare-to', 'base'], ['--verbose'], ['--markdown'],
		['--template', 'minimal'], ['--out', 'o.toml'], ['--list-rules'], ['--unknown'],
		['--format', 'sarif'], ['--format', 'github']] {
		mut args := []string{cap: 3 + options.len}
		args << ['v-diff', '0.5.3', '0.5.4']
		args << options
		bad << args
	}
	for args in bad {
		if _ := parse_cli(args) {
			assert false, args.str()
		} else {
			assert err.msg().starts_with('VL-E003:'), args.str()
			unsafe { err.free() }
		}
		assert run_cli(args) == 2, args.str()
	}

	// Refused arguments still ask for a JSON report, wherever --format stands.
	rejected := rejected_v_diff(['--config', 'p.toml', 'v-diff', '0.5.3', '--unknown', '--format=json'])
	assert rejected.json
	assert rejected.from == '0.5.3'
	assert rejected.to == ''
	empty := rejected_v_diff(['v-diff', '--format', 'json', '', '0.5.4'])
	assert empty.from == ''
	assert empty.to == '0.5.4'
	assert !rejected_v_diff(['v-diff', '--format', 'json', '--format', 'text']).json
	assert !rejected_v_diff(['--format', 'json', 'root', 'v-diff']).json
}

fn test_run_cli_v_diff_exit_codes() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }

	root := os.join_path(os.getwd(), '.build', 'vlint-cli-v-diff-${os.getpid()}')
	os.mkdir_all(root) or { panic(err) }
	defer { os.rmdir_all(root) or { panic(err) } }
	os.write_file(os.join_path(root, 'vlint.toml'),
		'version = 2\n[profile]\ngc_none = true\n[paths]\ninclude = ["**/*.v"]\n[rules.memory]\nmem-map-delete-exit-leak = "error"\n') or {
		panic(err)
	}
	for format in ['text', 'json']! {
		assert run_cli(['v-diff', '--format', format, '0.5.3', '0.5.4', root]) == 0
		assert run_cli(['v-diff', '--config', os.join_path(root, 'vlint.toml'), '--format', format,
			'0.5.3', '0.5.4']) == 0
		assert run_cli(['v-diff', '--format', format, '0.5.3..0.5.4', '0.5.4', root]) == 2
		assert run_cli(['v-diff', '--format', format, '0.5.3', '0.5.4', os.join_path(root, 'none')]) == 2
	}
}

fn test_matrix_rejects_conflicting_modes() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }

	for good in [['--matrix', '.'], ['--matrix', '--trace', '--jobs', '2', '--config', 'p.toml'],
		['--matrix', '--fail-on-warn', '--format', 'sarif']] {
		cli := parse_cli(good) or { panic(err) }
		assert cli.matrix
		assert cli.command == .lint
	}
	for bad in [['--matrix', '--summary'], ['--matrix', '--files', 'a.v'],
		['--matrix', '--files-from', '-'], ['--matrix', '--compare-to', 'base'],
		['--matrix', '--stdin-path', 'a.v'], ['--matrix', '--check-suppressions'],
		['--matrix', '--baseline', 'b.jsonl'], ['--matrix', '--write-baseline', 'b.jsonl'],
		['--matrix', '--check-baseline', 'b.jsonl'], ['--matrix', '--prune-baseline', 'b.jsonl'],
		['check-config', '--matrix'], ['--list-rules', '--matrix'], ['--matrix=true']] {
		if _ := parse_cli(bad) {
			assert false, bad.join(' ')
		} else {
			assert err.msg().starts_with('VL-E003:'), err.msg()
			unsafe { err.free() }
		}
	}
}

fn test_run_cli_matrix_exit_codes() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }

	root := os.join_path(os.getwd(), '.build', 'vlint-cli-matrix-${os.getpid()}')
	os.mkdir_all(root) or { panic(err) }
	defer { os.rmdir_all(root) or { panic(err) } }
	cfg := os.join_path(root, 'vlint.toml')
	base := 'version = 2\n[profile]\ngc_none = false\n[paths]\ninclude = ["**/*.v"]\n[rules.memory]\nmem-loop-alloc = "warn"\n'
	os.write_file(os.join_path(root, 'warn.v'), 'module demo\nfn work(xs []string) int {\n\tmut n := 0\n\tfor s in xs {\n\t\tn += s.split(",").len\n\t}\n\treturn n\n}\n') or {
		panic(err)
	}
	os.write_file(cfg, base) or { panic(err) }
	assert run_cli(['--matrix', root]) == 2
	assert run_cli(['check-config', root]) == 0

	os.write_file(cfg, base + '[[matrix]]\nname = "manual"\ngc_none = true\n') or { panic(err) }
	for format in ['text', 'json', 'github', 'sarif']! {
		assert run_cli(['--matrix', '--format', format, root]) == 0
		assert run_cli(['--matrix', '--fail-on-warn', '--format', format, root]) == 1
		// Without --matrix only [profile] applies.
		assert run_cli(['--fail-on-warn', '--format', format, root]) == 0
	}
	assert run_cli(['check-config', root]) == 0
}

fn test_fix_rejects_conflicting_modes() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }

	cli := parse_cli(['fix', '--diff', '--stdin-path=a.v', '--format', 'json', '--jobs', '2', '--config',
		'p.toml', 'root']) or { panic(err) }
	assert cli.command == .fix
	assert cli.fix_diff && !cli.fix_apply
	assert cli.stdin_path == 'a.v'
	assert cli.root == 'root'
	assert cli.cfg == 'p.toml'
	applying := parse_cli(['fix', 'root', '--apply']) or { panic(err) }
	assert applying.fix_apply && applying.root == 'root'

	mut bad := [['fix'], ['fix', '--diff', '--apply'], ['fix', '--apply', '--stdin-path', 'a.v'],
		['fix', '--diff', 'root', 'extra'], ['--diff'], ['--apply', '.'], ['check-config', '--diff'],
		['v-diff', '--apply', '0.5.3', '0.5.4'], ['fix', '--apply', '--diff', '-h'],
		['fix', '--diff', '--help']]
	for options in [['--summary'], ['--fail-on-warn'], ['--trace'], ['--check-suppressions'],
		['--matrix'], ['--baseline', 'b.jsonl'], ['--write-baseline', 'b.jsonl'],
		['--check-baseline', 'b.jsonl'], ['--prune-baseline', 'b.jsonl'], ['--files', 'a.v'],
		['--files-from', 'list'], ['--null'], ['--compare-to', 'base'], ['--verbose'], ['--markdown'],
		['--template', 'minimal'], ['--out', 'o.toml'], ['--list-rules'], ['--unknown'],
		['--format', 'sarif'], ['--format', 'github']] {
		mut args := []string{cap: 2 + options.len}
		args << ['fix', '--diff']
		args << options
		bad << args
	}
	for args in bad {
		if _ := parse_cli(args) {
			assert false, args.str()
		} else {
			assert err.msg().starts_with('VL-E003:'), args.str()
			unsafe { err.free() }
		}
		assert run_cli(args) == 2, args.str()
	}
}

fn test_run_cli_fix_exit_codes() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }

	root := os.join_path(os.getwd(), '.build', 'vlint-cli-fix-${os.getpid()}')
	os.mkdir_all(root) or { panic(err) }
	defer { os.rmdir_all(root) or { panic(err) } }
	os.write_file(os.join_path(root, 'vlint.toml'),
		'version = 2\n[profile]\ngc_none = true\n[paths]\ninclude = ["**/*.v"]\n[rules.memory]\nmem-loop-alloc = "error"\n') or {
		panic(err)
	}
	source := os.join_path(root, 'a.v')
	stale := 'module demo\n// vlint:allow(mem-loop-alloc): old\nfn a() {}\n'
	os.write_file(source, stale) or { panic(err) }
	input := os.join_path(root, 'stdin.txt')

	for format in ['text', 'json']! {
		assert run_cli(['fix', '--diff', '--format', format, '--jobs', '2', root]) == 0
		feed_stdin(input, stale)
		assert run_cli(['fix', '--diff', '--format', format, '--stdin-path', 'a.v', root]) == 0
		feed_stdin(input, stale)
		assert run_cli(['fix', '--diff', '--format', format, '--stdin-path', '../a.v', root]) == 2
		assert run_cli(['fix', '--diff', '--format', format, os.join_path(root, 'none')]) == 2
	}
	assert os.read_file(source) or { panic(err) } == stale
	assert run_cli(['fix', '--apply', '--config', os.join_path(root, 'vlint.toml'), root]) == 0
	assert os.read_file(source) or { panic(err) } == 'module demo\nfn a() {}\n'
}
