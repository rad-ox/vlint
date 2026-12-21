module rules

import strings
import v.flat
import vlint.config

fn test_global_mutation_name(ast &flat.FlatAst, callee &flat.Node, os_imp OsIoImports) string {
	if callee.kind == .selector {
		name := callee.value
		if name !in ['chdir', 'setenv', 'unsetenv'] {
			return ''
		}
		base := ast.child_node(callee, 0)
		if base.kind == .ident && base.value in os_imp.aliases {
			return name
		}
		return ''
	}
	if callee.kind == .ident && callee.value in os_imp.selective
		&& callee.value in ['chdir', 'setenv', 'unsetenv'] {
		return callee.value
	}
	return ''
}

fn test_global_mutation_message(name string) string {
	if name == 'chdir' {
		return 'os.chdir mutates process-global working directory in a test file; prefer child-scoped p.set_work_folder(...) for parallel-safe tests and test bundling'
	}
	return if name == 'setenv' {
		'os.setenv mutates process-global environment in a test file; prefer child-scoped p.set_environment(...) for parallel-safe tests and test bundling'
	} else {
		'os.unsetenv mutates process-global environment in a test file; prefer child-scoped p.set_environment(...) for parallel-safe tests and test bundling'
	}
}

// check_test_global_mutations flags os.chdir, os.setenv, and os.unsetenv calls in *_test.v files.
pub fn check_test_global_mutations(file_path string, src string, ast &flat.FlatAst, pol config.Policy) []config.Finding {
	if !is_test_source_path(file_path) {
		return []config.Finding{}
	}
	sev := pol.effective_severity('build-test-global-hazard', file_path)
	if sev == .off {
		return []config.Finding{}
	}
	mut os_imp := collect_os_io_imports(ast)
	defer { os_imp.free() }
	if os_imp.aliases.len == 0 && os_imp.selective.len == 0 {
		return []config.Finding{}
	}
	mut out := []config.Finding{cap: 4}
	unsafe { out.flags.set(.noslices) }
	for raw_id in ast.file_node_ids {
		walk_test_global_mutations(file_path, src, ast, os_imp, sev, flat.NodeId(raw_id), mut out)
	}
	return out
}

fn walk_test_global_mutations(file_path string, src string, ast &flat.FlatAst, os_imp OsIoImports, sev config.Severity, id flat.NodeId, mut out []config.Finding) {
	if id < 0 {
		return
	}
	n := ast.node(id)
	if n.kind == .call {
		children := ast.children_of(n)
		if children.len > 0 {
			callee := ast.node(children[0])
			name := test_global_mutation_name(ast, callee, os_imp)
			if name != '' {
				emit_build_finding(file_path, src, ast, 'build-test-global-hazard', sev, n.pos,
					test_global_mutation_message(name), mut out)
			}
		}
	}
	for child in ast.children_of(n) {
		walk_test_global_mutations(file_path, src, ast, os_imp, sev, child, mut out)
	}
}

struct MainModuleFile {
	path     string
	dir      string
	is_main  bool
	is_test  bool
	mod_line int
	mod_col  int
	imports  []string
}

// MainModuleIndex aggregates per-file module main declarations and imports across shards.
pub struct MainModuleIndex {
mut:
	files []MainModuleFile
}

// free releases owned file records and import lists.
pub fn (mut idx MainModuleIndex) free() {
	unsafe {
		for f in idx.files {
			f.path.free()
			f.dir.free()
			for imp in f.imports {
				imp.free()
			}
			(&array(&f.imports)).free()
		}
		(&array(&idx.files)).free()
	}
}

// collect records module main membership and import paths for one parsed AST unit.
pub fn (mut idx MainModuleIndex) collect(path string, src string, a &flat.FlatAst) {
	mut is_main := false
	mut mod_line := 1
	mut mod_col := 1
	mut imports := []string{cap: 4}
	unsafe { imports.flags.set(.noslices) }
	for raw_id in a.file_node_ids {
		for id in a.children_of(a.node(flat.NodeId(raw_id))) {
			n := a.node(id)
			if n.kind == .module_decl {
				if n.value_text() == 'main' {
					is_main = true
					line0, col0 := flat_pos_line_col(a, src, n.pos)
					mod_line = line0 + 1
					mod_col = col0 + 1
				}
			} else if n.kind == .import_decl && n.value != '' {
				imports << n.value.clone()
			}
		}
	}
	if !is_main {
		unsafe {
			for imp in imports {
				imp.free()
			}
			(&array(&imports)).free()
		}
		return
	}
	dir, _ := platform_split_dir_base(path)
	if idx.files.cap == 0 {
		idx.files = []MainModuleFile{cap: 8}
		unsafe { idx.files.flags.set(.noslices) }
	}
	idx.files << MainModuleFile{
		path:     path.clone()
		dir:      dir.clone()
		is_main:  true
		is_test:  is_test_source_path(path)
		mod_line: mod_line
		mod_col:  mod_col
		imports:  imports
	}
}

fn (mut idx MainModuleIndex) append_cloned(f MainModuleFile) {
	mut imports := []string{cap: f.imports.len}
	unsafe { imports.flags.set(.noslices) }
	for imp in f.imports {
		if imp.len > 0 {
			imports << imp.clone()
		}
	}
	if idx.files.cap == 0 {
		idx.files = []MainModuleFile{cap: 8}
		unsafe { idx.files.flags.set(.noslices) }
	}
	idx.files << MainModuleFile{
		path:     f.path.clone()
		dir:      f.dir.clone()
		is_main:  f.is_main
		is_test:  f.is_test
		mod_line: f.mod_line
		mod_col:  f.mod_col
		imports:  imports
	}
}

// merge copies another shard's collected main-module records without sharing ownership.
pub fn (mut idx MainModuleIndex) merge(other MainModuleIndex) {
	for f in other.files {
		idx.append_cloned(f)
	}
}

fn dir_to_dotted_module(dir string) string {
	if dir == '' {
		return ''
	}
	mut has_sep := false
	for ch in dir {
		if ch == `/` || ch == `\\` {
			has_sep = true
			break
		}
	}
	if !has_sep {
		return dir.clone()
	}
	mut sb := strings.new_builder(dir.len)
	defer { unsafe { sb.free() } }
	for ch in dir {
		sb.write_u8(if ch == `/` || ch == `\\` { `.` } else { ch })
	}
	return sb.str()
}

fn collect_internal_module_dirs(v_sources map[string]string) map[string]bool {
	mut dirs := map[string]bool{}
	for path, _ in v_sources {
		dir, _ := platform_split_dir_base(path)
		if dir == '' {
			continue
		}
		dotted := dir_to_dotted_module(dir)
		if dotted != '' && dotted !in dirs {
			dirs[dotted] = true
		}
		unsafe { dotted.free() }
	}
	return dirs
}

struct MainDirStats {
mut:
	file_count   int
	anchor_path  string
	anchor_line  int
	anchor_col   int
	anchor_main  bool
	seen_imports map[string]bool
}

fn (mut s MainDirStats) free() {
	unsafe { s.seen_imports.free() }
}

fn format_monolith_main_message(file_count int, max_files int, files_over bool, import_count int, max_imports int, imports_over bool) string {
	if files_over && imports_over {
		return 'module main directory has ${file_count} non-test .v files (threshold ${max_files}) and ${import_count} internal imports (threshold ${max_imports}); split cohesive sub-packages so white-box *_test.v files do not recompile the entire closure'
	}
	if files_over {
		return 'module main directory has ${file_count} non-test .v files (threshold ${max_files}); split cohesive sub-packages so white-box *_test.v files do not recompile the entire closure'
	}
	return 'module main directory has ${import_count} distinct internal imports (threshold ${max_imports}); split cohesive sub-packages so white-box *_test.v files do not recompile the entire closure'
}

fn emit_monolith_main_finding(st MainDirStats, v_sources map[string]string, sev config.Severity, max_files int, files_over bool, max_imports int, imports_over bool, mut out []config.Finding) {
	line_text := config.line_at(v_sources[st.anchor_path], st.anchor_line)
	out << config.Finding{
		file:        st.anchor_path.clone()
		line:        st.anchor_line
		col:         st.anchor_col
		rule_id:     'build-monolith-main-perf'
		severity:    sev
		message:     format_monolith_main_message(st.file_count, max_files, files_over,
			st.seen_imports.len, max_imports, imports_over)
		fingerprint: config.make_fingerprint(st.anchor_path, 'build-monolith-main-perf', line_text)
	}
	unsafe { line_text.free() }
}

// check_monolith_main_modules emits at most one finding per module main directory exceeding
// configured [profile].monolith_main_max_files or [profile].monolith_main_max_imports thresholds.
pub fn check_monolith_main_modules(idx &MainModuleIndex, v_sources map[string]string, pol config.Policy) []config.Finding {
	max_files := pol.monolith_main_max_files
	max_imports := pol.monolith_main_max_imports
	if max_files <= 0 && max_imports <= 0 {
		return []config.Finding{}
	}
	mut internal_dirs := if max_imports > 0 {
		collect_internal_module_dirs(v_sources)
	} else {
		map[string]bool{}
	}
	defer { unsafe { internal_dirs.free() } }

	mut stats := map[string]MainDirStats{}
	defer {
		for _, mut st in stats {
			st.free()
		}
		unsafe { stats.free() }
	}
	for f in idx.files {
		if !f.is_main || f.is_test {
			continue
		}
		mut st := stats[f.dir] or { MainDirStats{} }
		st.file_count++
		_, base := platform_split_dir_base(f.path)
		is_main_v := base == 'main.v'
		if st.anchor_path == '' || (is_main_v && !st.anchor_main)
			|| (is_main_v == st.anchor_main && f.path < st.anchor_path) {
			st.anchor_path = f.path
			st.anchor_line = f.mod_line
			st.anchor_col = f.mod_col
			st.anchor_main = is_main_v
		}
		if max_imports > 0 {
			for imp in f.imports {
				if imp in internal_dirs && imp !in st.seen_imports {
					st.seen_imports[imp] = true
				}
			}
		}
		stats[f.dir] = st
	}

	mut dir_keys := stats.keys()
	defer {
		unsafe {
			for k in dir_keys {
				k.free()
			}
			(&array(&dir_keys)).free()
		}
	}
	dir_keys.sort()

	mut out := []config.Finding{cap: 4}
	unsafe { out.flags.set(.noslices) }
	for dir in dir_keys {
		st := stats[dir]
		files_over := max_files > 0 && st.file_count > max_files
		imports_over := max_imports > 0 && st.seen_imports.len > max_imports
		if !files_over && !imports_over {
			continue
		}
		sev := pol.effective_severity('build-monolith-main-perf', st.anchor_path)
		if sev == .off {
			continue
		}
		emit_monolith_main_finding(st, v_sources, sev, max_files, files_over, max_imports,
			imports_over, mut out)
	}
	return out
}
