module rules

import os
import v.flat
import vlint.config

const vlib_top_level_modules = ['archive', 'arena', 'arrays', 'benchmark', 'bitfield', 'bytes',
	'cache', 'cell', 'cli', 'clipboard', 'cmp', 'compress', 'config', 'context', 'coroutines',
	'crypto', 'datatypes', 'db', 'debug', 'dl', 'encoding', 'eventbus', 'flag', 'hash', 'i18n',
	'io', 'json2', 'log', 'maps', 'math', 'metrics', 'mime', 'net', 'orm', 'os', 'path', 'pool',
	'rand', 'ratelimit', 'readline', 'regex', 'runtime', 'semver', 'simd', 'strconv', 'strings',
	'sync', 'term', 'time', 'toml', 'trace', 'uuid', 'wasm', 'x', 'yaml']!

fn is_vlib_top_level_module(name string) bool {
	for m in vlib_top_level_modules {
		if m == name {
			return true
		}
	}
	return false
}

fn dir_contains_v_source(dir_path string) bool {
	entries := os.ls(dir_path) or {
		unsafe { err.free() }
		return false
	}
	defer {
		unsafe { entries.free() }
	}
	for e in entries {
		if e.ends_with('.v') && !e.ends_with('_test.v') {
			return true
		}
	}
	return false
}

// collect_shadowed_vlib_dirs returns top-level subdirectories under root that contain
// V sources and collide with standard vlib top-level module names.
pub fn collect_shadowed_vlib_dirs(root string) map[string]bool {
	mut shadowed := map[string]bool{}
	if root == '' {
		return shadowed
	}
	entries := os.ls(root) or {
		unsafe { err.free() }
		return shadowed
	}
	defer {
		unsafe { entries.free() }
	}
	for e in entries {
		if e == '' || e[0] == `.` || !is_vlib_top_level_module(e) {
			continue
		}
		sub := os.join_path(root, e)
		is_mod := config.path_is_dir(sub) && dir_contains_v_source(sub)
		unsafe { sub.free() }
		if is_mod {
			shadowed[e] = true
		}
	}
	return shadowed
}

fn import_root_segment(mod_path string) string {
	for i, b in mod_path {
		if b == `.` {
			return unsafe { mod_path.substr_unsafe(0, i) }
		}
	}
	return mod_path
}

// check_vlib_shadowing_with_dirs checks imports against a precomputed set of
// local top-level submodule directories colliding with vlib.
pub fn check_vlib_shadowing_with_dirs(file_path string, src string, ast &flat.FlatAst, pol config.Policy, shadowed map[string]bool) []config.Finding {
	sev := pol.effective_severity('build-submodule-vlib-conflict', file_path)
	if sev == .off || shadowed.len == 0 {
		return []config.Finding{}
	}
	mut out := []config.Finding{cap: 4}
	unsafe { out.flags.set(.noslices) }
	for raw_id in ast.file_node_ids {
		for id in ast.children_of(ast.node(flat.NodeId(raw_id))) {
			n := ast.node(id)
			if n.kind != .import_decl {
				continue
			}
			top := import_root_segment(n.value)
			if top in shadowed {
				line0, col0 := flat_pos_line_col(ast, src, n.pos)
				line_text := config.line_at(src, line0 + 1)
				out << config.Finding{
					file:        file_path
					line:        line0 + 1
					col:         col0 + 1
					rule_id:     'build-submodule-vlib-conflict'
					severity:    sev
					message:     'bare vlib import is shadowed by top-level directory in this repository; rename the local submodule or qualify the import'
					fingerprint: config.make_fingerprint(file_path, 'build-submodule-vlib-conflict',
						line_text)
				}
				unsafe { line_text.free() }
			}
		}
	}
	return out
}

// check_vlib_shadowing checks imports in a single file against root's top-level directories.
pub fn check_vlib_shadowing(root string, file_path string, src string, ast &flat.FlatAst, pol config.Policy) []config.Finding {
	shadowed := collect_shadowed_vlib_dirs(root)
	defer { unsafe { shadowed.free() } }
	return check_vlib_shadowing_with_dirs(file_path, src, ast, pol, shadowed)
}
