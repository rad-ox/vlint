module engine

import arena
import os
import strings
import vlint.config

#include <errno.h>

$if !windows && !freestanding && !syscalls {
	// vlint:allow(ffi-c-fn-vlib-conflict): pinned V 0.5.3 C.stat/C.lstat bindings match libc signature for input_file_type
	fn C.stat(&char, &C.stat) i32
	// vlint:allow(ffi-c-fn-vlib-conflict): pinned V 0.5.3 C.stat/C.lstat bindings match libc signature for input_file_type
	fn C.lstat(&char, &C.stat) i32
}

fn input_exists(path string) !bool {
	input_file_type(path, false) or {
		if err.code() == C.ENOENT {
			unsafe { err.free() }
			return false
		}
		return err
	}
	return true
}

fn input_file_type(path string, follow_symlinks bool) !os.FileType {
	$if windows || freestanding || syscalls {
		info := if follow_symlinks { os.stat(path)! } else { os.lstat(path)! }
		return info.get_filetype()
	} $else {
		// Own the libc scratch buffer explicitly with the pinned V 0.5.3 compiler.
		info := &C.stat{}
		defer { unsafe { free(info) } }
		rc := if follow_symlinks {
			C.stat(&char(path.str), info)
		} else {
			C.lstat(&char(path.str), info)
		}
		if rc != 0 {
			return os.error_posix()
		}
		return os.Stat{ mode: u32(info.st_mode) }.get_filetype()
	}
}

fn read_lint_input(path string) !string {
	if input_file_type(path, true)! != .regular {
		return error('not a regular file')
	}
	return os.read_file(path)
}

fn load_baseline_text(root string, pol config.Policy, baseline_override string) string {
	resolved_base := resolve_baseline_path(root, pol, baseline_override)
	if resolved_base != '' && config.path_is_file(resolved_base) {
		return os.read_file(resolved_base) or { '' }
	}
	return ''
}

fn normalize_slashes(p string) string {
	mut has_backslash := false
	for b in p {
		if b == `\\` {
			has_backslash = true
			break
		}
	}
	if !has_backslash {
		return p
	}
	mut sb := strings.new_builder(p.len)
	defer {
		unsafe { sb.free() }
	}
	for b in p {
		sb.write_u8(if b == `\\` { `/` } else { b })
	}
	return sb.str()
}

fn rel_from_root(root_abs string, full_abs string) ?string {
	mut r := normalize_slashes(root_abs)
	for r.len > 1 && r[r.len - 1] == `/` {
		r = r[..r.len - 1]
	}
	f := normalize_slashes(full_abs)
	if !f.starts_with(r) || f.len <= r.len {
		return none
	}
	if r == '/' {
		return f[1..]
	}
	if f[r.len] != `/` {
		return none
	}
	return f[r.len + 1..]
}

fn dirname_posix(rel string) string {
	mut last_slash := -1
	for i := 0; i < rel.len; i++ {
		if rel[i] == `/` {
			last_slash = i
		}
	}
	if last_slash < 0 {
		return ''
	}
	return rel[..last_slash]
}

fn join_rel_posix(dir string, name string) string {
	if dir == '' {
		return name
	}
	mut sb := strings.new_builder(dir.len + 1 + name.len)
	defer {
		unsafe { sb.free() }
	}
	sb.write_string(dir)
	sb.write_u8(`/`)
	sb.write_string(name)
	return sb.str()
}

fn is_policy_build_file(pol config.Policy, rel string) bool {
	for bf in pol.build_files {
		if bf == rel {
			return true
		}
	}
	return false
}

fn collect_rel_files(root string, rel_dir string, pol config.Policy, mut out []string) ?RunReport {
	cur_dir := if rel_dir == '' { root } else { os.join_path(root, rel_dir) }
	entries := os.ls(cur_dir) or { return unreadable_os_input(cur_dir, err) }
	for entry in entries {
		if entry == '.git' || entry == '.build' || entry == '.toolchain' || entry == '.drift-work' {
			continue
		}
		rel := join_rel_posix(rel_dir, entry)
		full := os.join_path(cur_dir, entry)
		eligible := entry.ends_with('.v') && pol.should_lint_path(rel)
		typ := input_file_type(full, true) or {
			if eligible || err.code() != C.ENOENT {
				return unreadable_os_input(full, err)
			}
			unsafe { err.free() }
			continue
		}
		if typ == .directory {
			if report := collect_rel_files(root, rel, pol, mut out) {
				return report
			}
		} else if eligible {
			out << rel
		}
	}
	return none
}

// count_matched_files counts discovered V sources and existing configured build files.
pub fn count_matched_files(root string, pol config.Policy) !int {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	count, report := count_policy_inputs(root, pol)
	scratch.pop()
	if report.error_code != '' {
		return error(retain_lint_string(scratch, report.error_message))
	}
	return count
}

fn count_policy_inputs(root string, pol config.Policy) (int, RunReport) {
	mut sources := []string{cap: 64}
	if report := collect_rel_files(root, '', pol, mut sources) {
		return 0, report
	}
	mut matched := map[string]bool{}
	for path in sources {
		matched[path] = true
	}
	for path in pol.build_files {
		full := os.join_path(root, path)
		exists := input_exists(full) or {
			return 0, unreadable_os_input(full, err)
		}
		if exists {
			typ := input_file_type(full, true) or { return 0, unreadable_os_input(full, err) }
			if typ != .regular {
				return 0, unreadable_input(full, 'not a regular file')
			}
			matched[path] = true
		}
	}
	return matched.len, RunReport{}
}
