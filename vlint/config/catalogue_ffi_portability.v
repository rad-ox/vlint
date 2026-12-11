module config

const ffi_portability_family = FamilyInfo{'ffi', 'ffi_portability', 'vlint-rules-ffi-portability'}

const ffi_portability_catalogue = [
	RuleMeta{
		...describe_rule('ffi-win-macro-conflict', ffi_portability_family, 'portability', 'high', false,
			'0.5.3', 'V identifiers matching Windows <winsock2.h>/<inaddr.h> lowercase macros (s_imp, s_net, s_host, s_lh, s_impno, s_addr, h_addr, s6_addr) fail to compile on Windows under V 0.5.3.',
			'Rename the V variable, parameter, function, or non-C struct field to avoid colliding with Windows socket header macros.')
		exact_version_pin: true
		origin:            .compiler_bug
		upstream_issue:    'https://github.com/vlang/v/issues/33856'
	},
	RuleMeta{
		...describe_rule('ffi-win-proto-conflict', ffi_portability_family, 'portability', 'high', false,
			'0.5.3', 'Declaring fn C.* for Win32 <windows.h> symbols omitted from V 0.5.3 c_winapi_extern_symbols (e.g. FlushFileBuffers, GetCurrentProcessId, GetTickCount64) emits conflicting C prototypes after <windows.h> when #flag directives are present.',
			'Reuse vlib declarations (import os, os.getpid(), etc.) or wrap the call in a C header shim instead of redeclaring the Win32 fn C.* prototype in V source.')
		exact_version_pin: true
		origin:            .compiler_bug
		upstream_issue:    'https://github.com/vlang/v/issues/33872'
	},
]!
