module config

const ffi_numeric_family = FamilyInfo{'ffi', 'ffi_numeric', 'vlint-rules-ffi-numeric'}

const ffi_numeric_catalogue = [
	RuleMeta{
		...describe_rule('ffi-float-product-sign-bug', ffi_numeric_family, 'correctness', 'medium', false, 'all',
			'Multiplying two floats to check sign can underflow to 0.0 or overflow to Inf.', 'Compare the signs of the two operands directly after handling exact zero.')
		template_severity: .warn
	},
	describe_rule('ffi-div64-hi-unchecked', ffi_numeric_family, 'safety', 'high', false, 'all',
		'math.bits.div_64(hi, lo, y) panics with hardware #DE when hi >= y.', 'Prove hi < y (via modulo or an explicit guard) before calling div_64.'),
	describe_rule('ffi-local-header-hazard', ffi_numeric_family, 'portability', 'high', false, 'all',
		'An included local C header uses unguarded ISA intrinsics or Win32 Vista+/Win7+ APIs unsupported by bundled tcc.',
		'Guard ISA includes by target architecture and guard Win32 Vista+/Win7+ APIs with !defined(__TINYC__) and _WIN32_WINNT.'),
]!
