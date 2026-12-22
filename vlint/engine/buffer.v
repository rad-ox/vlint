module engine

import arena
import os
import vlint.config

#include <errno.h>

// The names build-submodule-vlib-conflict treats as vlib modules; a test keeps both lists equal.
const buffer_vlib_modules = ['archive', 'arena', 'arrays', 'benchmark', 'bitfield', 'bytes', 'cache',
	'cell', 'cli', 'clipboard', 'cmp', 'compress', 'config', 'context', 'coroutines', 'crypto',
	'datatypes', 'db', 'debug', 'dl', 'encoding', 'eventbus', 'flag', 'hash', 'i18n', 'io', 'json2',
	'log', 'maps', 'math', 'metrics', 'mime', 'net', 'orm', 'os', 'path', 'pool', 'rand', 'ratelimit',
	'readline', 'regex', 'runtime', 'semver', 'simd', 'strconv', 'strings', 'sync', 'term', 'time',
	'toml', 'trace', 'uuid', 'wasm', 'x', 'yaml']!

// run_on_buffer lints content in place of the file at path and reports what run_on_files would
// report for that one file: same-directory V sources and configured build files come from disk.
// path is absolute or relative to root. The file need not exist, but its directory must, and both
// must resolve inside root. Nothing is written.
pub fn run_on_buffer(root string, policy_path string, baseline_override string, path string, content string) RunReport {
	return run_on_buffer_with_options(root, policy_path, baseline_override, path, content,
		RunOptions{})
}

// run_on_buffer_with_options lints the buffer with explicit run options.
pub fn run_on_buffer_with_options(root string, policy_path string, baseline_override string, path string, content string, opts RunOptions) RunReport {
	mut inputs := arena.new()
	defer { inputs.free() }
	inputs.push()
	report := run_buffer_input(root, policy_path, baseline_override, path, content, opts)
	inputs.pop()
	return retain_report(inputs, RunReport{
		...report
		traced: opts.trace
	})
}

fn run_buffer_input(root string, policy_path string, baseline_override string, path string, content string, opts RunOptions) RunReport {
	// libc would silently cut a path at a NUL byte.
	if trim_spaces_view(path).len == 0 || path.contains_u8(0) {
		return fail_report('VL-E003', 'VL-E003: --stdin-path requires a file path')
	}
	pol := config.load_policy(policy_path) or { return policy_failure(err) }
	if report := check_root(root) {
		return report
	}
	mut input := BufferInput{}
	if report := load_buffer_input(root, pol, path, content, mut input) {
		return report
	}
	return lint_targets(root, input.root_abs, pol, baseline_override, input.target_dirs,
		input.target_set, mut input.v_sources, mut input.build_sources, RunOptions{
			...opts
			unsaved_vlib: input.unsaved_vlib
		})
}

// BufferInput is the buffer as a lint target, before its context is read from disk.
struct BufferInput {
mut:
	root_abs      string
	rel           string
	v_sources     map[string]string
	build_sources map[string]string
	target_set    map[string]bool
	target_dirs   map[string]bool
	unsaved_vlib  []string
}

fn load_buffer_input(root string, pol config.Policy, path string, content string, mut input BufferInput) ?RunReport {
	input.root_abs = os.real_path(root)
	rel, failure := resolve_buffer_path(root, input.root_abs, path)
	if failure.error_code != '' {
		return failure
	}
	input.rel = rel
	// The content is copied into the input arena, like a file read from disk, so that the
	// report never refers to the caller's buffer.
	if is_policy_build_file(pol, rel) {
		input.build_sources[rel] = content.clone()
		input.target_set[rel] = true
	} else if rel.ends_with('.v') && pol.should_lint_path(rel) {
		input.v_sources[rel] = content.clone()
		input.target_set[rel] = true
		input.target_dirs[dirname_posix(rel)] = true
		if report := add_buffer_aliases(root, input.root_abs, pol, rel, mut input.v_sources) {
			return report
		}
		if pol.any_rule_needs_vlib_shadowing() && !rel.ends_with('_test.v') {
			input.unsaved_vlib = vlib_names_of_dir(input.root_abs, dirname_posix(rel))
		}
	}
	return none
}

// add_buffer_aliases gives the buffer to the sibling symlinks that resolve to rel, so that the
// context never shows the disk content of the target.
fn add_buffer_aliases(root string, root_abs string, pol config.Policy, rel string, mut v_sources map[string]string) ?RunReport {
	rel_dir := dirname_posix(rel)
	dir_disk := if rel_dir == '' { root } else { os.join_path(root, rel_dir) }
	entries := os.ls(dir_disk) or { return unreadable_os_input(dir_disk, err) }
	for entry in entries {
		sib_rel := join_rel_posix(rel_dir, entry)
		if !entry.ends_with('.v') || sib_rel == rel || !pol.should_lint_path(sib_rel) {
			continue
		}
		sib_full := os.join_path(dir_disk, entry)
		typ := input_file_type(sib_full, false) or { return unreadable_os_input(sib_full, err) }
		if typ != .symbolic_link {
			continue
		}
		resolved := rel_from_root(root_abs, os.real_path(sib_full)) or { continue }
		if resolved == rel {
			v_sources[sib_rel] = v_sources[rel]
		}
	}
	return none
}

// vlib_names_of_dir returns the top-level vlib module names that lead to rel_dir. The shadow
// index reads the disk, where a buffer not yet saved does not make its directory a module.
fn vlib_names_of_dir(root_abs string, rel_dir string) []string {
	dir := os.real_path(os.join_path(root_abs, rel_dir))
	mut names := []string{cap: buffer_vlib_modules.len}
	for name in buffer_vlib_modules {
		if os.real_path(os.join_path(root_abs, name)) == dir {
			names << name
		}
	}
	return names
}

// resolve_buffer_path returns path relative to root_abs after following symlinks: those of
// the file when it exists, otherwise those of its directory.
fn resolve_buffer_path(root string, root_abs string, path string) (string, RunReport) {
	full := if os.is_abs_path(path) { path } else { os.join_path(root, path) }
	name := os.file_name(full)
	if name == '' {
		return '', fail_report_with_detail('VL-E003',
			'VL-E003: --stdin-path requires a file path: ', path)
	}
	dir := os.dir(full)
	dir_type := input_file_type(dir, true) or {
		if err.code() !in [C.ENOENT, C.ENOTDIR]! {
			return '', unreadable_os_input(dir, err)
		}
		unsafe { err.free() }
		os.FileType.unknown
	}
	if dir_type != .directory {
		return '', fail_report_with_detail('VL-E003', 'VL-E003: --stdin-path directory not found: ',
			path)
	}
	exists := input_exists(full) or { return '', unreadable_os_input(full, err) }
	mut resolved := ''
	if exists {
		typ := input_file_type(full, true) or { return '', unreadable_os_input(full, err) }
		if typ != .regular {
			return '', unreadable_input(full, 'not a regular file')
		}
		resolved = os.real_path(full)
	} else {
		resolved = os.join_path(os.real_path(dir), name)
	}
	rel := rel_from_root(root_abs, resolved) or {
		return '', fail_report_with_detail('VL-E003', 'VL-E003: --stdin-path is outside root: ',
			path)
	}
	return rel, RunReport{}
}
