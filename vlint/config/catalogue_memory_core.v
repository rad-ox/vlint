module config

const memory_core_family = FamilyInfo{'memory', 'memory_core', 'vlint-rules-memory-core'}

const memory_core_catalogue = [
	describe_rule('mem-loop-alloc', memory_core_family, 'performance', 'high', true,
		'all (0.5.3 caps)', 'A loop allocates strings or slices without a proven non-allocating context.',
		'Hoist the allocation, reuse storage, or scan the input directly.'),
	describe_rule('mem-append-uncapped-alloc', memory_core_family, 'performance', 'high', false, 'all',
		'A loop appends to a slice declared without reserved capacity.', 'Reserve enough capacity before the loop.'),
	RuleMeta{
		...describe_rule('mem-const-cap-grow-leak', memory_core_family, 'correctness', 'medium', true,
			'all', 'A slice initialized with a constant cap and appended in a loop without .noslices leaks superseded backing arrays under -gc none when it grows past cap. An outer caller-owned arena cannot be seen locally, so the rule is off in templates.',
			'Set `unsafe { xs.flags.set(.noslices) }` (clearing it before returning if callers may slice it) or pre-size `cap:` from the input length.')
		template_severity: .off
	},
	describe_rule('mem-or-err-leak', memory_core_family, 'correctness', 'high', true, 'all',
		'An or-block drops an owned error without freeing or propagating it.', 'Free the error once after use, or propagate it to transfer ownership.'),
	describe_rule('mem-loop-clone-alloc', memory_core_family, 'performance', 'high', false,
		'all', 'An unconditional clone in a loop makes a fresh copy each iteration.', 'Hoist the clone or guard it so copies happen only when needed.'),
	describe_rule('mem-to-wide-buf-leak', memory_core_family, 'correctness', 'high', true, 'all',
		'A string.to_wide() buffer is discarded or left owned on a local exit.', 'Name the buffer and free it after the last use, or transfer ownership.'),
	RuleMeta{
		...describe_rule('mem-posix-stat-leak', memory_core_family, 'correctness', 'medium',
			true, '0.5.3', 'V 0.5.3 can leak the heap-promoted libc stat buffer via os.stat/os.lstat and transitive vlib/os wrappers (os.is_dir, os.is_file, os.is_link, os.file_size, os.mkdir_all, etc.) under -gc none.',
			'Use a verified compiler fix or a platform wrapper that owns or keeps the libc stat buffer explicitly.')
		exact_version_pin:   true
		template_severity:   .warn
		in_minimal_template: true
		origin:              .compiler_bug
		upstream_issue:      'https://github.com/vlang/v/issues/33522'
	},
]!
