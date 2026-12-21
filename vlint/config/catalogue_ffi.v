module config

const ffi_family = FamilyInfo{'ffi', 'ffi', 'vlint-rules-ffi'}

const ffi_catalogue = [
	RuleMeta{
		...describe_rule('ffi-c-flag-hazard', ffi_family, 'portability', 'high', false, 'all',
			'A C compiler flag is not scoped to a supported OS.', 'Add an OS selector or move the flag to the platform build recipe.')
		in_minimal_template: true
	},
	RuleMeta{
		...describe_rule('ffi-tos-c-call-hazard', ffi_family, 'safety', 'critical', false, 'all',
			'A string made with tos reaches a C call that may require NUL termination.', 'Use a NUL-terminated buffer or a length-aware C API.')
		in_minimal_template: true
	},
	describe_rule('ffi-c-fn-vlib-conflict', ffi_family, 'correctness', 'high', false, 'all',
		'A C function declaration collides with a known vlib C symbol.', 'Use the existing vlib declaration or give the wrapper a distinct name.'),
	RuleMeta{
		...describe_rule('ffi-float-cast-unchecked', ffi_family, 'safety', 'high', false, 'all',
			'A float-to-integer cast lacks durable finite-value and range checks.', 'Reject non-finite and out-of-range values before casting.')
		prepare:             PrepareDeps{ float_guards: true }
		in_minimal_template: true
	},
	RuleMeta{
		...describe_rule('ffi-int-ptr-abi', ffi_family, 'safety', 'critical', false, '>=0.5.0',
			'An ambiguous int type in C-facing storage may have the wrong ABI width.', 'Use the matching fixed-width C-facing field, alias, or pointer element type.')
		in_minimal_template: true
	},
	RuleMeta{
		...describe_rule('ffi-const-align-abi', ffi_family, 'safety', 'critical', false, 'all',
			'A constant alignment passed to an allocation API is not a positive power of two.', 'Pass a positive power of two satisfying the API-specific alignment requirements.')
		in_minimal_template: true
	},
	describe_rule('ffi-isa-header-hazard', ffi_family, 'portability', 'critical', false, 'all',
		'An ISA-specific header is unguarded or a compiler flag raises the ISA for the translation unit.',
		'Guard the header and isolate ISA-specific code behind target-specific compilation.'),
	describe_rule('ffi-aligned-alloc-hazard', ffi_family, 'portability', 'high', false, 'all',
		'A C11 aligned allocation has a non-multiple size or uses the wrong deallocator.',
		'Round the C11 size up with overflow checking and pair each allocator with its matching free.'),
	describe_rule('ffi-libc-v-free-mismatch', ffi_family, 'safety', 'high', false, 'all',
		'A libc-allocated pointer is released with V free() or returned as an owned V string via tos().',
		'Release libc allocations with C.free() and clone into a V string via tos_clone() before freeing the C buffer.'),
	describe_rule('ffi-open-missing-cloexec', ffi_family, 'safety', 'high', false, 'all',
		'C.open() omits O_CLOEXEC, risking file-descriptor leaks across exec.',
		'Include C.O_CLOEXEC in the open flags.'),
	RuleMeta{
		...describe_rule('ffi-open-missing-nofollow', ffi_family, 'safety', 'medium', false, 'all',
			'C.open() on a non-literal path omits O_NOFOLLOW, risking symlink traversal.',
			'Include C.O_NOFOLLOW in the open flags for dynamic paths.')
		template_severity: .warn
	},
	RuleMeta{
		...describe_rule('ffi-open-creat-hazard', ffi_family, 'safety', 'medium', false, 'all',
			'C.open() uses O_CREAT without both O_EXCL and O_NOFOLLOW.',
			'Add C.O_EXCL and C.O_NOFOLLOW when creating files with C.open().')
		template_severity: .warn
	},
	RuleMeta{
		...describe_rule('ffi-banned-io-hazard', ffi_family, 'safety', 'medium', false, 'all',
			'A file matching [profile].banned_io_globs calls a banned os file I/O helper (os.read_file, os.read_bytes, os.write_file*).',
			'Use bounded, safe descriptor-based I/O instead of whole-file os helpers.')
		template_severity: .warn
	},
]!
