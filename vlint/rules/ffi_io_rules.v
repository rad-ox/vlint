module rules

import v.flat
import v.token
import vlint.config

struct OpenFlags {
mut:
	has_cloexec  bool
	has_nofollow bool
	has_creat    bool
	has_excl     bool
	unknown      bool
}

struct OsIoImports {
mut:
	aliases   map[string]bool
	selective map[string]bool
}

fn (mut imp OsIoImports) free() {
	unsafe {
		imp.aliases.free()
		imp.selective.free()
	}
}

fn collect_os_io_imports(ast &flat.FlatAst) OsIoImports {
	mut imp := OsIoImports{}
	for raw_id in ast.file_node_ids {
		for id in ast.children_of(ast.node(flat.NodeId(raw_id))) {
			n := ast.node(id)
			if n.kind != .import_decl || short_fn_name(n.value) != 'os' {
				continue
			}
			alias := n.typ_text()
			if alias != '' {
				imp.aliases[alias] = true
			} else {
				imp.aliases['os'] = true
			}
			for child_id in ast.children_of(n) {
				sym := ast.node(child_id)
				if sym.kind == .ident && sym.value != '' {
					imp.selective[sym.value] = true
				}
			}
		}
	}
	return imp
}

fn is_banned_os_io_name(name string) bool {
	return name.starts_with('write_file') || name in ['read_file', 'read_bytes', 'read_lines',
		'open', 'create', 'open_file', 'open_append', 'cp', 'mv', 'truncate']!
}

fn emit_ffi_io_finding(file_path string, src string, ast &flat.FlatAst, rule_id string, sev config.Severity, pos token.Pos, msg string, mut out []config.Finding) {
	if sev == .off {
		return
	}
	line0, col0 := flat_pos_line_col(ast, src, pos)
	line_text := config.line_at(src, line0 + 1)
	defer { unsafe { line_text.free() } }
	out << config.Finding{
		file:        file_path
		line:        line0 + 1
		col:         col0 + 1
		rule_id:     rule_id
		severity:    sev
		message:     msg
		fingerprint: config.make_fingerprint(file_path, rule_id, line_text)
	}
}

fn append_ffi_io_rules(file_path string, src string, ast &flat.FlatAst, pol config.Policy, mut out []config.Finding) {
	sev_cloexec := pol.effective_severity('ffi-open-missing-cloexec', file_path)
	sev_nofollow := pol.effective_severity('ffi-open-missing-nofollow', file_path)
	sev_creat := pol.effective_severity('ffi-open-creat-hazard', file_path)
	sev_banned := if pol.is_banned_io_path(file_path) {
		pol.effective_severity('ffi-banned-io-hazard', file_path)
	} else {
		config.Severity.off
	}
	if sev_cloexec == .off && sev_nofollow == .off && sev_creat == .off && sev_banned == .off {
		return
	}
	mut os_imp := if sev_banned != .off {
		collect_os_io_imports(ast)
	} else {
		OsIoImports{}
	}
	defer { os_imp.free() }
	mut const_flags := map[string]OpenFlags{}
	defer { unsafe { const_flags.free() } }
	if sev_cloexec != .off || sev_nofollow != .off || sev_creat != .off {
		collect_module_open_flag_consts(ast, mut const_flags)
	}
	mut local_flags := map[string]OpenFlags{}
	defer { unsafe { local_flags.free() } }
	for raw_id in ast.file_node_ids {
		walk_ffi_io(file_path, src, ast, os_imp, const_flags, mut local_flags, sev_cloexec,
			sev_nofollow, sev_creat, sev_banned, flat.NodeId(raw_id), mut out)
	}
}

fn collect_module_open_flag_consts(ast &flat.FlatAst, mut const_flags map[string]OpenFlags) {
	for raw_id in ast.file_node_ids {
		for id in ast.children_of(ast.node(flat.NodeId(raw_id))) {
			n := ast.node(id)
			if n.kind == .const_decl {
				for child_id in ast.children_of(n) {
					cf := ast.node(child_id)
					if cf.kind == .const_field && cf.value != '' {
						val := ast.child_node(cf, 0)
						mut fl := OpenFlags{}
						collect_open_flags(ast, val, const_flags, map[string]OpenFlags{}, mut fl)
						if !fl.unknown {
							const_flags[cf.value] = fl
						}
					}
				}
			}
		}
	}
}

enum OpenCallKind {
	none
	open_or_open64
	openat
	creat
}

fn c_open_call_kind(ast &flat.FlatAst, callee &flat.Node) OpenCallKind {
	if callee.kind != .selector {
		return .none
	}
	base := ast.child_node(callee, 0)
	if base.kind != .ident || base.value != 'C' {
		return .none
	}
	return match callee.value {
		'open', 'open64' { OpenCallKind.open_or_open64 }
		'openat' { .openat }
		'creat' { .creat }
		else { .none }
	}
}

fn is_banned_os_io_callee(ast &flat.FlatAst, callee &flat.Node, os_imp OsIoImports) string {
	if callee.kind == .selector {
		name := callee.value
		if !is_banned_os_io_name(name) {
			return ''
		}
		base := ast.child_node(callee, 0)
		if base.kind == .ident && base.value in os_imp.aliases {
			return 'os.${name}'
		}
		return ''
	}
	if callee.kind == .ident && callee.value in os_imp.selective
		&& is_banned_os_io_name(callee.value) {
		return 'os.${callee.value}'
	}
	return ''
}

fn is_literal_open_path(ast &flat.FlatAst, n &flat.Node) bool {
	return match n.kind {
		.paren, .cast_expr {
			is_literal_open_path(ast, ast.child_node(n, 0))
		}
		.selector {
			n.value == 'str' && is_literal_open_path(ast, ast.child_node(n, 0))
		}
		.string_literal {
			true
		}
		.prefix {
			n.op == .amp && is_literal_open_path(ast, ast.child_node(n, 0))
		}
		else {
			false
		}
	}
}

fn merge_open_flag_name(name string, mut flags OpenFlags) bool {
	match name {
		'O_CLOEXEC', 'o_cloexec' {
			flags.has_cloexec = true
			return true
		}
		'O_NOFOLLOW', 'o_nofollow' {
			flags.has_nofollow = true
			return true
		}
		'O_CREAT', 'o_creat' {
			flags.has_creat = true
			return true
		}
		'O_EXCL', 'o_excl' {
			flags.has_excl = true
			return true
		}
		'O_RDONLY', 'o_rdonly', 'O_WRONLY', 'o_wronly', 'O_RDWR', 'o_rdwr', 'O_APPEND', 'o_append',
		'O_TRUNC', 'o_trunc', 'O_NONBLOCK', 'o_nonblock', 'O_SYNC', 'o_sync', 'O_DSYNC', 'o_dsync',
		'O_DIRECTORY', 'o_directory', 'O_NOCTTY', 'o_noctty', 'O_LARGEFILE', 'o_largefile',
		'O_DIRECT', 'o_direct', 'O_TMPFILE', 'o_tmpfile', 'O_PATH', 'o_path', 'O_ASYNC', 'o_async' {
			return true
		}
		else {
			return false
		}
	}
}

fn collect_open_flags(ast &flat.FlatAst, raw &flat.Node, const_flags map[string]OpenFlags, local_flags map[string]OpenFlags, mut flags OpenFlags) {
	match raw.kind {
		.infix {
			if raw.op == .pipe {
				collect_open_flags(ast, ast.child_node(raw, 0), const_flags, local_flags, mut flags)
				collect_open_flags(ast, ast.child_node(raw, 1), const_flags, local_flags, mut flags)
			} else {
				flags.unknown = true
			}
		}
		.paren, .cast_expr {
			collect_open_flags(ast, ast.child_node(raw, 0), const_flags, local_flags, mut flags)
		}
		.int_literal {
			// Literal 0 is O_RDONLY on POSIX.
			if raw.value != '0' {
				flags.unknown = true
			}
		}
		.selector {
			if !merge_open_flag_name(raw.value, mut flags) {
				flags.unknown = true
			}
		}
		.ident {
			if fl := local_flags[raw.value] {
				flags.has_cloexec = flags.has_cloexec || fl.has_cloexec
				flags.has_nofollow = flags.has_nofollow || fl.has_nofollow
				flags.has_creat = flags.has_creat || fl.has_creat
				flags.has_excl = flags.has_excl || fl.has_excl
				flags.unknown = flags.unknown || fl.unknown
			} else if fl := const_flags[raw.value] {
				flags.has_cloexec = flags.has_cloexec || fl.has_cloexec
				flags.has_nofollow = flags.has_nofollow || fl.has_nofollow
				flags.has_creat = flags.has_creat || fl.has_creat
				flags.has_excl = flags.has_excl || fl.has_excl
				flags.unknown = flags.unknown || fl.unknown
			} else if !merge_open_flag_name(raw.value, mut flags) {
				flags.unknown = true
			}
		}
		else {
			flags.unknown = true
		}
	}
}

fn check_open_flags_call(file_path string, src string, ast &flat.FlatAst, call_node &flat.Node, path_node &flat.Node, flags OpenFlags, sev_cloexec config.Severity, sev_nofollow config.Severity, sev_creat config.Severity, mut out []config.Finding) {
	if flags.unknown {
		return
	}
	if sev_cloexec != .off && !flags.has_cloexec {
		emit_ffi_io_finding(file_path, src, ast, 'ffi-open-missing-cloexec', sev_cloexec,
			call_node.pos,
			'C.open() family call omits O_CLOEXEC, risking file-descriptor leaks across exec', mut
			out)
	}
	if sev_nofollow != .off && !flags.has_nofollow && !is_literal_open_path(ast, path_node) {
		emit_ffi_io_finding(file_path, src, ast, 'ffi-open-missing-nofollow', sev_nofollow,
			call_node.pos,
			'C.open() family call on a non-literal path omits O_NOFOLLOW, risking symlink traversal',
			mut out)
	}
	if sev_creat != .off && flags.has_creat && !flags.has_excl {
		emit_ffi_io_finding(file_path, src, ast, 'ffi-open-creat-hazard', sev_creat, call_node.pos,
			'C.open() family call uses O_CREAT without O_EXCL', mut out)
	}
}

fn walk_ffi_io(file_path string, src string, ast &flat.FlatAst, os_imp OsIoImports, const_flags map[string]OpenFlags, mut local_flags map[string]OpenFlags, sev_cloexec config.Severity, sev_nofollow config.Severity, sev_creat config.Severity, sev_banned config.Severity, id flat.NodeId, mut out []config.Finding) {
	if id < 0 {
		return
	}
	n := ast.node(id)
	if n.kind == .fn_decl || n.kind == .fn_literal {
		mut fn_locals := map[string]OpenFlags{}
		defer { unsafe { fn_locals.free() } }
		for child in ast.children_of(n) {
			walk_ffi_io(file_path, src, ast, os_imp, const_flags, mut fn_locals, sev_cloexec,
				sev_nofollow, sev_creat, sev_banned, child, mut out)
		}
		return
	}
	if n.kind == .decl_assign {
		children := ast.children_of(n)
		if children.len >= 2 {
			lhs := ast.node(children[0])
			rhs := ast.node(children[1])
			walk_ffi_io(file_path, src, ast, os_imp, const_flags, mut local_flags, sev_cloexec,
				sev_nofollow, sev_creat, sev_banned, children[1], mut out)
			if lhs.kind == .ident && lhs.value != '' && lhs.value != '_' {
				mut fl := OpenFlags{}
				collect_open_flags(ast, rhs, const_flags, local_flags, mut fl)
				if !fl.unknown {
					local_flags[lhs.value] = fl
				} else {
					local_flags.delete(lhs.value)
				}
			}
			return
		}
	}
	if n.kind == .assign {
		lhs := ast.child_node(n, 0)
		if lhs.kind == .ident && lhs.value != '' {
			// Any reassignment (including |=, =, etc.) invalidates or marks unknown unless plain '='.
			if n.op == .assign {
				rhs := ast.child_node(n, 1)
				mut fl := OpenFlags{}
				collect_open_flags(ast, rhs, const_flags, local_flags, mut fl)
				if !fl.unknown {
					local_flags[lhs.value] = fl
				} else {
					local_flags.delete(lhs.value)
				}
			} else {
				local_flags.delete(lhs.value)
			}
		}
	}
	if n.kind == .call {
		children := ast.children_of(n)
		if children.len > 0 {
			callee := ast.node(children[0])
			open_kind := if sev_cloexec != .off || sev_nofollow != .off || sev_creat != .off {
				c_open_call_kind(ast, callee)
			} else {
				OpenCallKind.none
			}
			match open_kind {
				.open_or_open64 {
					if children.len >= 3 {
						path_node := ast.node(children[1])
						flags_node := ast.node(children[2])
						mut flags := OpenFlags{}
						collect_open_flags(ast, flags_node, const_flags, local_flags, mut flags)
						check_open_flags_call(file_path, src, ast, n, path_node, flags,
							sev_cloexec, sev_nofollow, sev_creat, mut out)
					}
				}
				.openat {
					if children.len >= 4 {
						path_node := ast.node(children[2])
						flags_node := ast.node(children[3])
						mut flags := OpenFlags{}
						collect_open_flags(ast, flags_node, const_flags, local_flags, mut flags)
						check_open_flags_call(file_path, src, ast, n, path_node, flags,
							sev_cloexec, sev_nofollow, sev_creat, mut out)
					}
				}
				.creat {
					if children.len >= 2 {
						path_node := ast.node(children[1])
						flags := OpenFlags{
							has_creat: true
						}
						check_open_flags_call(file_path, src, ast, n, path_node, flags,
							sev_cloexec, sev_nofollow, sev_creat, mut out)
					}
				}
				.none {
					if sev_banned != .off {
						hit := is_banned_os_io_callee(ast, callee, os_imp)
						if hit != '' {
							unsafe { hit.free() }
							emit_ffi_io_finding(file_path, src, ast, 'ffi-banned-io-hazard',
								sev_banned, n.pos,
								'banned os file I/O helper matched [profile].banned_io_globs; use bounded descriptor-based I/O',
								mut out)
						}
					}
				}
			}
		}
	}
	for child in ast.children_of(n) {
		walk_ffi_io(file_path, src, ast, os_imp, const_flags, mut local_flags, sev_cloexec,
			sev_nofollow, sev_creat, sev_banned, child, mut out)
	}
}
