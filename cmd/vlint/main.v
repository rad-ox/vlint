module main

import arena
import os
import strings
import vlint.config
import vlint.engine

fn C._setmode(int, int) int

$if !windows {
	// vlint:allow(ffi-c-fn-vlib-conflict): pinned V 0.5.3 C.stat binding matches libc signature for CLI path probe
	fn C.stat(&char, &C.stat) i32
	fn C.S_ISREG(u32) bool
}

enum Command {
	lint
	help
	version
	list_rules
	explain
	check_config
	explain_path
	init
	v_diff
	fix
}

// Options that take a value, as --flag=value or --flag value.
const value_options = ['--config', '--format', '--files', '--files-from', '--baseline',
	'--write-baseline', '--check-baseline', '--prune-baseline', '--jobs', '--template', '--out',
	'--explain', '--compare-to', '--stdin-path']!

struct CliArgs {
mut:
	command            Command
	root               string
	subject            string
	cfg                string
	format             string = 'text'
	summary            bool
	verbose            bool
	markdown           bool
	files              []string
	manifest           string
	stdin_path         string
	null_delimited     bool
	baseline           string
	write_baseline     string
	check_baseline     string
	prune_baseline     string
	max_jobs           int
	check_suppressions bool
	fail_on_warn       bool
	trace              bool
	matrix             bool
	compare_to         string
	template           string
	out                string
	v_from             string
	v_to               string
	fix_diff           bool
	fix_apply          bool
}

fn print_usage() {
	println('usage: vlint [options] [root_dir]
       vlint check-config [--config <vlint.toml>] [root_dir]
       vlint explain-path [--config <vlint.toml>] <rel_path> [root_dir]
       vlint explain <rule-id>  (alias: --explain)
       vlint init --template <name> [--out <vlint.toml>]
       vlint v-diff [--config <vlint.toml>] [--format text|json] <from> <to> [root_dir]
       vlint fix (--diff|--apply) [--config <vlint.toml>] [--format text|json] [--jobs <N>] [root_dir]
       vlint fix --diff --stdin-path <file> [root_dir]
       vlint --list-rules [--verbose|-v|--markdown]
       vlint --version|-V

Options (values accept --flag=value or --flag value):
  --config <path>          Policy file (default: <root_dir>/vlint.toml)
  --format <format>        text (default), json, github, or sarif
  --summary               Aggregate diagnostics (text and json only)
  --files <p1,p2,...>      Select files by comma-separated path (repeatable)
  --files-from <path|->    Select files from newline-delimited data or stdin
  --null, -0              Read --files-from paths delimited by NUL
  --stdin-path <file>     Lint stdin in place of <file>, as --files <file> would
  --jobs <N>               Cap lint workers at a positive integer
  --check-suppressions    Report stale inline suppressions
  --fail-on-warn          Exit 1 if any residual warnings remain
  --trace                 Explain findings (not with --summary or baseline maintenance)
  --matrix                Lint every [[matrix]] entry of the policy and merge the findings
  --diff                  With fix: preview the automatic fixes and suggestions
  --apply                 With fix: write the automatic fixes
  --compare-to <base_dir>  Lint base_dir too and report what root_dir introduces
  --baseline <path>        Override the lint baseline
  --write-baseline <path>  Atomically record current findings
  --check-baseline <path>  Report stale baseline entries without writing
  --prune-baseline <path>  Atomically remove stale baseline entries
  --help, -h              Show this help

File selection uses same-directory context, not imported modules or unselected
callers. Baseline maintenance modes require full-tree lint and are mutually exclusive.')
}

fn main() {
	mut scratch := arena.new()
	scratch.push()
	code := run_cli(os.args[1..])
	scratch.pop()
	scratch.free()
	exit(code)
}

fn cli_error(err IError) int {
	eprintln(err.msg())
	unsafe { err.free() }
	return 2
}

fn parse_cli(args []string) !CliArgs {
	mut cli := CliArgs{
		files: []string{cap: args.len}
	}
	mut i := 0
	for i < args.len {
		arg := args[i]
		i++
		if !arg.starts_with('-') {
			cli.add_positional(arg)!
			continue
		}
		eq := arg.index_u8(`=`)
		name := if eq >= 0 { unsafe { arg.substr_unsafe(0, eq) } } else { arg }
		if name in value_options {
			mut value := ''
			if eq >= 0 {
				value = unsafe { arg.substr_unsafe(eq + 1, arg.len) }
			} else if i < args.len && (args[i] == '-' || !args[i].starts_with('-')) {
				value = args[i]
				i++
			}
			if value == '' {
				return error('VL-E003: ${name} requires a value')
			}
			cli.set_value(name, value)!
		} else if eq < 0 && cli.set_switch(name)! {
			continue
		} else {
			return error('VL-E003: unknown option "${arg}"')
		}
	}
	cli.validate()!
	return cli
}

fn (mut cli CliArgs) set_command(command Command) ! {
	if cli.command != .lint || cli.root != '' {
		return error('VL-E003: unexpected extra command or arguments before command')
	}
	cli.command = command
}

fn (mut cli CliArgs) add_positional(arg string) ! {
	if cli.command == .lint && cli.root == '' {
		command := match arg {
			'explain' { Command.explain }
			'check-config' { Command.check_config }
			'explain-path' { Command.explain_path }
			'init' { Command.init }
			'v-diff' { Command.v_diff }
			'fix' { Command.fix }
			else { Command.lint }
		}
		if command != .lint {
			cli.command = command
			return
		}
	}
	if cli.command in [.explain, .explain_path] && cli.subject == '' && arg != '' {
		cli.subject = arg
		return
	}
	if cli.command == .v_diff {
		if arg == '' {
			return error('VL-E003: v-diff takes no empty arguments')
		}
		if cli.v_from == '' {
			cli.v_from = arg
			return
		}
		if cli.v_to == '' {
			cli.v_to = arg
			return
		}
	}
	if cli.command in [.lint, .check_config, .explain_path, .v_diff, .fix] && cli.root == ''
		&& arg != '' {
		cli.root = arg
		return
	}
	return error('VL-E003: unexpected extra positional argument "${arg}"')
}

fn (mut cli CliArgs) set_switch(name string) !bool {
	match name {
		'-h', '--help' {
			// Help would replace the command and hide what fix has to refuse.
			if cli.command == .fix {
				return error('VL-E003: fix does not take ${name}')
			}
			cli.command = .help
		}
		'-V', '--version' { cli.set_command(.version)! }
		'--list-rules' { cli.set_command(.list_rules)! }
		'--verbose', '-v' { cli.verbose = true }
		'--markdown' { cli.markdown = true }
		'--summary' { cli.summary = true }
		'--null', '-0' { cli.null_delimited = true }
		'--check-suppressions' { cli.check_suppressions = true }
		'--fail-on-warn' { cli.fail_on_warn = true }
		'--trace' { cli.trace = true }
		'--matrix' { cli.matrix = true }
		'--diff' { cli.fix_diff = true }
		'--apply' { cli.fix_apply = true }
		else { return false }
	}
	return true
}

fn (mut cli CliArgs) set_value(name string, value string) ! {
	match name {
		'--config' { cli.cfg = value }
		'--format' { cli.format = value }
		'--files' { cli.files << value }
		'--files-from' {
			if cli.manifest != '' {
				return error('VL-E003: --files-from may only be specified once')
			}
			cli.manifest = value
		}
		'--stdin-path' {
			if cli.stdin_path != '' {
				return error('VL-E003: --stdin-path may only be specified once')
			}
			cli.stdin_path = value
		}
		'--baseline' { cli.baseline = value }
		'--write-baseline' { cli.write_baseline = value }
		'--check-baseline' { cli.check_baseline = value }
		'--prune-baseline' { cli.prune_baseline = value }
		'--jobs' { cli.max_jobs = parse_jobs(value)! }
		'--template' { cli.template = value }
		'--compare-to' { cli.compare_to = value }
		'--out' { cli.out = value }
		'--explain' {
			cli.set_command(.explain)!
			cli.subject = value
		}
		else {}
	}
}

fn parse_jobs(value string) !int {
	mut jobs := 0
	for digit in value {
		if digit < `0` || digit > `9` || jobs > (max_int - int(digit - `0`)) / 10 {
			return error('VL-E003: --jobs requires a positive integer')
		}
		jobs = jobs * 10 + int(digit - `0`)
	}
	if jobs == 0 {
		return error('VL-E003: --jobs requires a positive integer')
	}
	return jobs
}

fn (cli CliArgs) validate() ! {
	if cli.format !in ['text', 'json', 'github', 'sarif']! {
		return error('VL-E003: invalid --format "${cli.format}" (expected text, json, github, or sarif)')
	}
	if cli.summary && cli.format in ['github', 'sarif']! {
		return error('VL-E003: --summary requires text or json format')
	}
	if cli.trace && cli.summary {
		return error('VL-E003: --trace cannot be combined with --summary')
	}
	if cli.null_delimited && cli.manifest == '' {
		return error('VL-E003: --null requires --files-from')
	}
	if cli.verbose && cli.markdown {
		return error('VL-E003: --verbose and --markdown are mutually exclusive')
	}
	if (cli.verbose || cli.markdown) && cli.command != .list_rules {
		return error('VL-E003: --verbose and --markdown require --list-rules')
	}
	if (cli.template != '' || cli.out != '') && cli.command != .init {
		return error('VL-E003: --template and --out require init')
	}
	if cli.command in [.explain, .explain_path] && cli.subject == '' {
		return error('VL-E003: explain requires a rule ID; explain-path requires a relative path')
	}
	baseline_modes := int(cli.write_baseline != '') + int(cli.check_baseline != '') +
		int(cli.prune_baseline != '')
	if baseline_modes > 1 {
		return error('VL-E003: --write-baseline, --check-baseline, and --prune-baseline are mutually exclusive')
	}
	if cli.stdin_path != '' && (cli.files.len > 0 || cli.manifest != '' || cli.compare_to != ''
		|| baseline_modes != 0) {
		return error('VL-E003: --stdin-path cannot be combined with --files, --files-from, --compare-to, or baseline maintenance')
	}
	if baseline_modes != 0 && cli.trace {
		return error('VL-E003: --trace cannot be combined with baseline maintenance')
	}
	if baseline_modes != 0 && cli.baseline != '' {
		return error('VL-E003: --baseline cannot be combined with baseline maintenance')
	}
	if baseline_modes != 0 && (cli.files.len > 0 || cli.manifest != '') {
		return error('VL-E003: --files and --files-from cannot be combined with baseline maintenance')
	}
	if cli.compare_to != '' && (cli.files.len > 0 || cli.manifest != '' || cli.summary
		|| cli.baseline != '' || baseline_modes != 0 || cli.check_suppressions) {
		return error('VL-E003: --compare-to cannot be combined with --files, --files-from, --summary, --baseline, baseline maintenance, or --check-suppressions')
	}
	if cli.matrix && (cli.files.len > 0 || cli.manifest != '' || cli.summary
		|| cli.compare_to != '' || cli.baseline != '' || baseline_modes != 0
		|| cli.check_suppressions || cli.stdin_path != '') {
		return error('VL-E003: --matrix cannot be combined with --summary, --files, --files-from, --stdin-path, --compare-to, --check-suppressions, --baseline, or baseline maintenance')
	}
	if cli.command == .v_diff {
		if cli.v_to == '' {
			return error('VL-E003: v-diff requires <from> and <to> versions')
		}
		if cli.format !in ['text', 'json']! {
			return error('VL-E003: v-diff supports --format text or json')
		}
	}
	if cli.command == .fix {
		if cli.fix_diff == cli.fix_apply {
			return error('VL-E003: fix requires exactly one of --diff and --apply')
		}
		if cli.format !in ['text', 'json']! {
			return error('VL-E003: fix supports --format text or json')
		}
		if cli.stdin_path != '' && cli.fix_apply {
			return error('VL-E003: --stdin-path cannot be combined with --apply')
		}
	} else if cli.command != .help && (cli.fix_diff || cli.fix_apply) {
		return error('VL-E003: --diff and --apply require fix')
	}
	if cli.command !in [.lint, .help] && (baseline_modes != 0 || cli.baseline != ''
		|| cli.files.len > 0 || cli.manifest != '' || cli.summary
		|| (cli.format != 'text' && cli.command !in [.v_diff, .fix])
		|| (cli.max_jobs != 0 && cli.command != .fix) || cli.check_suppressions
		|| cli.fail_on_warn || cli.trace || cli.compare_to != '' || cli.matrix
		|| (cli.stdin_path != '' && cli.command != .fix)) {
		return error('VL-E003: lint options cannot be combined with this command')
	}
	if cli.cfg != ''
		&& cli.command !in [.lint, .help, .check_config, .explain_path, .v_diff, .fix] {
		return error('VL-E003: --config is not applicable to this command')
	}
}

// RejectedVDiff is what arguments that parse_cli refused still say about v-diff.
struct RejectedVDiff {
mut:
	json bool
	from string
	to   string
}

// rejected_v_diff finds whether refused arguments asked for a JSON v-diff report.
// parse_cli stops at the first error, so it scans every argument again.
fn rejected_v_diff(args []string) RejectedVDiff {
	mut found := RejectedVDiff{}
	mut command := ''
	mut format := ''
	mut positionals := 0
	mut i := 0
	for i < args.len {
		arg := args[i]
		i++
		if !arg.starts_with('-') {
			// Count the positions, so that an empty version keeps its place.
			match positionals {
				0 { command = arg }
				1 { found.from = arg }
				2 { found.to = arg }
				else {}
			}
			positionals++
			continue
		}
		eq := arg.index_u8(`=`)
		name := if eq >= 0 { unsafe { arg.substr_unsafe(0, eq) } } else { arg }
		if name !in value_options {
			continue
		}
		mut value := ''
		if eq >= 0 {
			value = unsafe { arg.substr_unsafe(eq + 1, arg.len) }
		} else if i < args.len && (args[i] == '-' || !args[i].starts_with('-')) {
			value = args[i]
			i++
		}
		if name == '--format' {
			format = value
		}
	}
	found.json = command == 'v-diff' && format == 'json'
	return found
}

fn render_v_diff(rep config.VDiffReport, json bool) int {
	if json {
		if !rep.ok {
			eprintln(rep.error_message)
		}
		println(config.format_v_diff_json(rep))
	} else if rep.ok {
		print(config.format_v_diff_text(rep))
	} else {
		eprint(config.format_v_diff_text(rep))
	}
	return rep.exit_code
}

fn read_manifest(file os.File) !string {
	mut out := strings.new_builder(4096)
	defer { unsafe { out.free() } }
	mut chunk := []u8{len: 4096}
	for {
		n := file.read(mut chunk) or {
			// Testing in a variable keeps err from being smartcast: free() on a smartcast
			// value releases a pointer read from the Eof value instead of the error box.
			eof := err is os.Eof
			if !eof {
				return err
			}
			unsafe { err.free() }
			break
		}
		if n == 0 {
			break
		}
		unsafe { out.write_ptr(chunk.data, n) }
	}
	return out.str()
}

fn load_stdin() !string {
	$if windows {
		// The CRT's default text mode can alter CRLF in a source or a NUL-delimited path.
		if C._setmode(0, C._O_BINARY) < 0 {
			return error('cannot set stdin to binary mode')
		}
	}
	return read_manifest(os.stdin())
}

fn load_manifest(path string) !string {
	if path == '-' {
		return load_stdin()
	}
	check_manifest_file(path)!
	mut file := os.open(path)!
	defer { file.close() }
	return read_manifest(file)
}

fn check_manifest_file(path string) ! {
	$if windows {
		info := os.stat(path)!
		if info.get_filetype() != .regular {
			return error('not a regular file')
		}
	} $else {
		// In V 0.5.3, os.stat heap-promotes its C buffer without releasing it.
		info := &C.stat{}
		defer { unsafe { free(info) } }
		if C.stat(&char(path.str), info) != 0 {
			return error('cannot stat file')
		}
		if !C.S_ISREG(u32(info.st_mode)) {
			return error('not a regular file')
		}
	}
}

fn count_entries(raw string, delimiter u8) int {
	mut count := 1
	for b in raw {
		if b == delimiter {
			count++
		}
	}
	return count
}

fn append_entries(raw string, delimiter u8, mut paths []string) ! {
	mut empty_nul_entry := false
	initial_count := paths.len
	mut start := 0
	for i := 0; i <= raw.len; i++ {
		if i < raw.len && raw[i] != delimiter {
			if delimiter != 0 && raw[i] == 0 {
				return error('VL-E003: NUL in newline-delimited manifest; use --null')
			}
			continue
		}
		mut left := start
		mut right := i
		start = i + 1
		if delimiter == `,` {
			for left < right && raw[left] in [` `, `\t`] {
				left++
			}
			for right > left && raw[right - 1] in [` `, `\t`] {
				right--
			}
			if left == right {
				return error('VL-E003: --files contains an empty file path')
			}
		} else if delimiter == `\n` && right > left && raw[right - 1] == `\r` {
			right--
		}
		if left < right {
			path := raw[left..right]
			paths << manifest_target(path)
		} else if delimiter == 0 && i < raw.len {
			empty_nul_entry = true
		}
	}
	if empty_nul_entry && paths.len > initial_count {
		return error('VL-E003: --files-from contains an empty NUL-delimited path')
	}
}

fn manifest_target(path string) string {
	// Prefix a relative path that starts with whitespace so the file API's
	// legacy trimming for CSV input does not trim a literal path component.
	if path[0] in [` `, `\t`] {
		return './${path}'
	}
	return path
}

fn (cli CliArgs) target_files() ![]string {
	raw := if cli.manifest != '' {
		load_manifest(cli.manifest) or {
			message := 'VL-E004: cannot read file manifest ${cli.manifest}: ${err.msg()}'
			unsafe { err.free() }
			return error(message)
		}
	} else {
		''
	}
	delimiter := if cli.null_delimited { u8(0) } else { `\n` }
	mut cap := count_entries(raw, delimiter)
	for csv in cli.files {
		cap += count_entries(csv, `,`)
	}
	mut paths := []string{cap: cap}
	mut ok := false
	defer {
		if !ok {
			unsafe { paths.free() }
		}
	}
	append_entries(raw, delimiter, mut paths)!
	if cli.manifest != '' && paths.len == 0 {
		return error('VL-E003: --files-from produced no file paths')
	}
	for csv in cli.files {
		append_entries(csv, `,`, mut paths)!
	}
	ok = true
	return paths
}

fn render_report(rep engine.RunReport, cli CliArgs) int {
	match cli.format {
		'json' {
			if rep.error_code == 'VL-E004' {
				eprintln(rep.error_message)
			}
			println(if cli.summary {
				engine.format_summary_json(rep)
			} else {
				engine.format_json(rep)
			})
		}
		'github' {
			print(engine.format_github(rep))
		}
		'sarif' {
			println(engine.format_sarif(rep))
		}
		else {
			text := if cli.summary {
				engine.format_summary_text(rep)
			} else {
				engine.format_text(rep)
			}
			if rep.exit_code == 2 {
				eprint(text)
			} else {
				print(text)
			}
		}
	}
	return rep.exit_code
}

fn check_config(root string, cfg string) int {
	res := config.load_policy_strict(cfg) or { return cli_error(err) }
	matched := engine.count_matched_files(root, res.policy) or { return cli_error(err) }
	version := if res.policy.v_version == '' { '(unscoped)' } else { res.policy.v_version }
	println('config ok: ${cfg}')
	println('v_version: ${version}')
	println('gc_none: ${res.policy.gc_none}')
	println('enabled_rules: ${res.enabled_rules.len}')
	println('version_gated_rules: ${res.version_gated_rules.len}')
	println('disabled_rules: ${res.disabled_rules.len}')
	println('matched_files: ${matched}')
	if res.policy.matrix_entries().len > 0 {
		println('matrix_entries: ${res.policy.matrix_entries().len}')
	}
	if 'ffi-banned-io-hazard' in res.enabled_rules && res.policy.banned_io_globs.len == 0 {
		eprintln('warning: ffi-banned-io-hazard is enabled with empty [profile].banned_io_globs')
	}
	if 'build-monolith-main-perf' in res.enabled_rules
		&& res.policy.monolith_main_max_files == 0 && res.policy.monolith_main_max_imports == 0 {
		eprintln('warning: build-monolith-main-perf is enabled with no [profile].monolith_main_max_files or [profile].monolith_main_max_imports threshold')
	}
	if matched == 0 {
		eprintln('warning: [paths].include matched 0 files under ${root}')
		return 1
	}
	return 0
}

fn run_lint(cli CliArgs, root string, cfg string) int {
	opts := engine.RunOptions{
		max_jobs:           cli.max_jobs
		check_suppressions: cli.check_suppressions
		fail_on_warn:       cli.fail_on_warn
		trace:              cli.trace
	}
	if cli.write_baseline != '' {
		rep := engine.run_on_dir_unbaselined_with_options(root, cfg, opts)
		count := engine.write_baseline_atomic(cli.write_baseline, rep) or { return cli_error(err) }
		println('wrote ${count} baseline entries to ${cli.write_baseline}')
		return 0
	}
	if cli.prune_baseline != '' {
		_, kept, removed := engine.prune_baseline_on_dir(root, cfg, cli.prune_baseline, opts) or {
			return cli_error(err)
		}
		println('pruned ${cli.prune_baseline}: kept ${kept}, removed ${removed}')
		return 0
	}
	rep := if cli.matrix {
		engine.run_matrix(root, cfg, opts)
	} else if cli.compare_to != '' {
		// Without --config each side reads its own vlint.toml.
		engine.run_compare(cli.compare_to, root, cli.cfg, opts)
	} else if cli.check_baseline != '' {
		engine.check_baseline_on_dir(root, cfg, cli.check_baseline, opts)
	} else if cli.files.len > 0 || cli.manifest != '' {
		targets := cli.target_files() or { return cli_error(err) }
		engine.run_on_files_with_options(root, cfg, cli.baseline, targets, opts)
	} else if cli.stdin_path != '' {
		content := load_stdin() or {
			eprintln('VL-E004: cannot read stdin: ${err.msg()}')
			unsafe { err.free() }
			return 2
		}
		engine.run_on_buffer_with_options(root, cfg, cli.baseline, cli.stdin_path, content, opts)
	} else {
		engine.run_on_dir_with_options(root, cfg, cli.baseline, opts)
	}
	return render_report(rep, cli)
}

fn run_fix(cli CliArgs, root string, cfg string) int {
	opts := engine.FixOptions{
		apply:    cli.fix_apply
		max_jobs: cli.max_jobs
	}
	rep := if cli.stdin_path == '' {
		engine.run_fix(root, cfg, opts)
	} else if content := load_stdin() {
		engine.run_fix_on_buffer(root, cfg, cli.stdin_path, content, opts)
	} else {
		failed := engine.fix_input_failure('stdin: ${err.msg()}')
		unsafe { err.free() }
		failed
	}
	if cli.format == 'json' {
		if rep.error_code != '' {
			eprintln(rep.error_message)
		}
		println(engine.format_fix_json(rep))
	} else if rep.error_code != '' {
		eprint(engine.format_fix_text(rep))
	} else {
		print(engine.format_fix_text(rep))
	}
	return rep.exit_code
}

fn run_cli(args []string) int {
	cli := parse_cli(args) or {
		rejected := rejected_v_diff(args)
		if !rejected.json {
			return cli_error(err)
		}
		message := err.msg()
		unsafe { err.free() }
		return render_v_diff(config.v_diff_failure(rejected.from, rejected.to, message), true)
	}
	root := if cli.root == '' { '.' } else { cli.root }
	cfg := if cli.cfg == '' { os.join_path(root, 'vlint.toml') } else { cli.cfg }
	match cli.command {
		.help {
			print_usage()
		}
		.version {
			println('vlint ${config.vlint_version} (parser: V ${config.pinned_v_version})')
		}
		.list_rules {
			if cli.verbose {
				print(config.format_rules_verbose())
			} else if cli.markdown {
				print(config.format_rules_markdown())
			} else {
				ids := config.known_rule_ids()
				defer { unsafe { (&array(&ids)).free() } }
				for id in ids {
					println(id)
				}
			}
		}
		.explain {
			text := config.format_rule_explanation(cli.subject) or { return cli_error(err) }
			print(text)
		}
		.check_config {
			return check_config(root, cfg)
		}
		.explain_path {
			policy := config.load_policy(cfg) or { return cli_error(err) }
			print(config.format_path_explanation(policy.explain_path(cli.subject)))
		}
		.init {
			if cli.template == '' {
				templates := config.known_init_templates()
				eprintln('VL-E003: init requires --template (available: ${templates.join(', ')})')
				return 2
			}
			out := if cli.out == '' { 'vlint.toml' } else { cli.out }
			config.write_init_template(cli.template, out) or { return cli_error(err) }
			println('wrote ${out} (template: ${cli.template})')
		}
		.fix {
			return run_fix(cli, root, cfg)
		}
		.v_diff {
			return render_v_diff(config.run_v_diff(cfg, cli.v_from, cli.v_to), cli.format == 'json')
		}
		.lint {
			return run_lint(cli, root, cfg)
		}
	}
	return 0
}
