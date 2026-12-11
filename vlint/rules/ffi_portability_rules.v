module rules

import v.flat
import v.token
import vlint.config

// Lowercase object-like C macros defined by Windows <winsock2.h>/<inaddr.h>
// (and <ws2tcpip.h>) that V 0.5.3 does not escape in c_reserved_names.
const windows_socket_macro_names = ['s_imp', 's_net', 's_host', 's_lh', 's_impno', 's_addr', 'h_addr',
	's6_addr']!

// Win32 <windows.h> API symbols omitted from V 0.5.3 c_winapi_extern_symbols
// (vlang/v#33872). Declaring fn C.<sym>(...) in V emits conflicting C prototypes
// after #include <windows.h> whenever a #flag directive is active.
const windows_omitted_extern_winapi_names = ['ConnectNamedPipe', 'CreateEvent', 'CreateFileMappingW',
	'CreateMutex', 'CreateNamedPipeW', 'CreateSemaphore', 'DisconnectNamedPipe', 'ExitProcess',
	'FlushFileBuffers', 'FlushViewOfFile', 'GetCurrentProcessId', 'GetEnvironmentVariableW',
	'GetFileAttributesExW', 'GetTickCount64', 'LockFileEx', 'MapViewOfFile', 'ReleaseMutex',
	'ReleaseSemaphore', 'ReplaceFileW', 'SetEnvironmentVariableW', 'SetEvent', 'UnlockFileEx',
	'UnmapViewOfFile', 'WideCharToMultiByte']!

fn is_windows_socket_macro(name string) bool {
	for m in windows_socket_macro_names {
		if name == m {
			return true
		}
	}
	return false
}

fn is_windows_omitted_extern_winapi(name string) bool {
	for s in windows_omitted_extern_winapi_names {
		if name == s {
			return true
		}
	}
	return false
}

fn emit_win_proto_conflict(file_path string, src string, ast &flat.FlatAst, sev config.Severity, pos token.Pos, mut out []config.Finding) {
	line0, col0 := flat_pos_line_col(ast, src, pos)
	line_text := config.line_at(src, line0 + 1)
	defer { unsafe { line_text.free() } }
	out << config.Finding{
		file:        file_path
		line:        line0 + 1
		col:         col0 + 1
		rule_id:     'ffi-win-proto-conflict'
		severity:    sev
		message:     'Win32 fn C.* symbol is omitted from V 0.5.3 c_winapi_extern_symbols (vlang/v#33872) and emits a conflicting prototype after <windows.h>; reuse vlib declarations or a C header shim'
		fingerprint: config.make_fingerprint(file_path, 'ffi-win-proto-conflict', line_text)
	}
}

fn walk_win_proto_conflicts(file_path string, src string, ast &flat.FlatAst, sev config.Severity, id flat.NodeId, mut out []config.Finding) {
	if id < 0 {
		return
	}
	n := ast.node(id)
	if n.kind == .c_fn_decl {
		if n.value.starts_with('C:') && is_windows_omitted_extern_winapi(short_fn_name(n.value)) {
			emit_win_proto_conflict(file_path, src, ast, sev, n.pos, mut out)
		}
		return
	}
	for child in ast.children_of(n) {
		walk_win_proto_conflicts(file_path, src, ast, sev, child, mut out)
	}
}

fn append_win_proto_conflicts(file_path string, src string, ast &flat.FlatAst, pol config.Policy, mut out []config.Finding) {
	sev := pol.effective_severity('ffi-win-proto-conflict', file_path)
	if sev == .off {
		return
	}
	for raw_id in ast.file_node_ids {
		walk_win_proto_conflicts(file_path, src, ast, sev, flat.NodeId(raw_id), mut out)
	}
}

fn emit_win_macro_conflict(file_path string, src string, ast &flat.FlatAst, sev config.Severity, pos token.Pos, mut out []config.Finding) {
	line0, col0 := flat_pos_line_col(ast, src, pos)
	line_text := config.line_at(src, line0 + 1)
	defer { unsafe { line_text.free() } }
	out << config.Finding{
		file:        file_path
		line:        line0 + 1
		col:         col0 + 1
		rule_id:     'ffi-win-macro-conflict'
		severity:    sev
		message:     'V identifier collides with a Windows <winsock2.h>/<inaddr.h> C macro on V 0.5.3; rename it for Windows portability'
		fingerprint: config.make_fingerprint(file_path, 'ffi-win-macro-conflict', line_text)
	}
}

fn walk_win_macro_conflicts(file_path string, src string, ast &flat.FlatAst, sev config.Severity, id flat.NodeId, mut out []config.Finding) {
	if id < 0 {
		return
	}
	n := ast.node(id)
	match n.kind {
		.c_fn_decl {
			return
		}
		.struct_decl {
			if n.value.starts_with('C.') || n.value.starts_with('JS.') {
				return
			}
			for child in ast.children_of(n) {
				f := ast.node(child)
				if f.kind == .field_decl && is_windows_socket_macro(f.value) {
					emit_win_macro_conflict(file_path, src, ast, sev, f.pos, mut out)
				}
			}
			return
		}
		.fn_decl {
			if n.value.starts_with('C:') || n.value.starts_with('JS:') {
				return
			}
			fname := short_fn_name(n.value)
			if is_windows_socket_macro(fname) {
				emit_win_macro_conflict(file_path, src, ast, sev, n.pos, mut out)
			}
			for child in ast.children_of(n) {
				c := ast.node(child)
				if c.kind == .param {
					if is_windows_socket_macro(c.value) {
						emit_win_macro_conflict(file_path, src, ast, sev, c.pos, mut out)
					}
				} else {
					walk_win_macro_conflicts(file_path, src, ast, sev, child, mut out)
				}
			}
			return
		}
		.fn_literal {
			for child in ast.children_of(n) {
				c := ast.node(child)
				if c.kind == .param {
					if is_windows_socket_macro(c.value) {
						emit_win_macro_conflict(file_path, src, ast, sev, c.pos, mut out)
					}
				} else {
					walk_win_macro_conflicts(file_path, src, ast, sev, child, mut out)
				}
			}
			return
		}
		.const_field {
			cname := short_fn_name(n.value)
			if is_windows_socket_macro(cname) {
				emit_win_macro_conflict(file_path, src, ast, sev, n.pos, mut out)
			}
			for child in ast.children_of(n) {
				walk_win_macro_conflicts(file_path, src, ast, sev, child, mut out)
			}
			return
		}
		.decl_assign {
			lhs_count := if n.value != '' { n.value.int() } else { 1 }
			for i := 0; i < lhs_count && i < n.children_count; i++ {
				lhs := ast.child_node(n, i)
				if lhs.kind == .ident && is_windows_socket_macro(lhs.value) {
					emit_win_macro_conflict(file_path, src, ast, sev, lhs.pos, mut out)
				}
			}
			for i := lhs_count; i < n.children_count; i++ {
				walk_win_macro_conflicts(file_path, src, ast, sev, ast.child(n, i), mut out)
			}
			return
		}
		.for_in_stmt {
			for i := 0; i < 2 && i < n.children_count; i++ {
				v := ast.child_node(n, i)
				if v.kind == .ident && is_windows_socket_macro(v.value) {
					emit_win_macro_conflict(file_path, src, ast, sev, v.pos, mut out)
				}
			}
			for i := 2; i < n.children_count; i++ {
				walk_win_macro_conflicts(file_path, src, ast, sev, ast.child(n, i), mut out)
			}
			return
		}
		else {}
	}
	for child in ast.children_of(n) {
		walk_win_macro_conflicts(file_path, src, ast, sev, child, mut out)
	}
}

// append_win_macro_conflicts checks for V identifiers colliding with Windows socket header macros.
fn append_win_macro_conflicts(file_path string, src string, ast &flat.FlatAst, pol config.Policy, mut out []config.Finding) {
	sev := pol.effective_severity('ffi-win-macro-conflict', file_path)
	if sev == .off {
		return
	}
	for raw_id in ast.file_node_ids {
		walk_win_macro_conflicts(file_path, src, ast, sev, flat.NodeId(raw_id), mut out)
	}
}

fn append_ffi_portability_rules(file_path string, src string, ast &flat.FlatAst, pol config.Policy, mut out []config.Finding) {
	append_win_macro_conflicts(file_path, src, ast, pol, mut out)
	append_win_proto_conflicts(file_path, src, ast, pol, mut out)
}

// check_ffi_portability_rules evaluates the FFI portability rules on a parsed V file.
pub fn check_ffi_portability_rules(file_path string, src string, ast &flat.FlatAst, pol config.Policy) []config.Finding {
	mut out := []config.Finding{cap: 4}
	unsafe { out.flags.set(.noslices) }
	append_ffi_portability_rules(file_path, src, ast, pol, mut out)
	return out
}
