module engine

import arena
import os
import vlint.config

#include <errno.h>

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
	root_abs := os.real_path(root)
	rel, failure := resolve_buffer_path(root, root_abs, path)
	if failure.error_code != '' {
		return failure
	}

	mut v_sources := map[string]string{}
	mut build_sources := map[string]string{}
	mut target_set := map[string]bool{}
	mut target_dirs := map[string]bool{}
	// The content is copied into the input arena, like a file read from disk, so that the
	// report never refers to the caller's buffer.
	if is_policy_build_file(pol, rel) {
		build_sources[rel] = content.clone()
		target_set[rel] = true
	} else if rel.ends_with('.v') && pol.should_lint_path(rel) {
		v_sources[rel] = content.clone()
		target_set[rel] = true
		target_dirs[dirname_posix(rel)] = true
	}
	return lint_targets(root, root_abs, pol, baseline_override, target_dirs, target_set, mut
		v_sources, mut build_sources, opts)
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
