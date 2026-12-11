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
]!
