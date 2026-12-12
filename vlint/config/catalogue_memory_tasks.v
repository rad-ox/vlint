module config

const memory_tasks_family = FamilyInfo{'memory', 'memory_tasks', 'vlint-rules-memory-tasks'}

const memory_tasks_catalogue = [
	RuleMeta{
		...describe_rule('mem-interface-box-leak', memory_tasks_family, 'correctness', 'high', true,
			'0.5.3', 'Passing a concrete struct or &Struct to an interface parameter boxes the wrapper via memdup and leaks 16 bytes per call under V 0.5.3 -gc none.',
			'Use generic static dispatch or a zero-allocation callback+voidptr wrapper struct instead of interface boxing under -gc none.')
		exact_version_pin: true
		origin:            .compiler_bug
		upstream_issue:    'https://github.com/vlang/v/issues/33855'
	},
	RuleMeta{
		...describe_rule('mem-io-break-hazard', memory_tasks_family, 'correctness', 'medium', false,
			'all', 'An unconditional break in a .read() or-block or a vlib io.cp/io.read_all call silently swallows non-EOF I/O errors.',
			'Inspect the error explicitly for EOF (e.g. `if err is io.Eof { ... break }`) and propagate all non-EOF errors.')
		template_severity: .warn
		origin:            .vlib_bug
		upstream_issue:    'https://github.com/vlang/v/issues/33857'
	},
	describe_rule('mem-result-ierror-hazard', memory_tasks_family, 'correctness', 'high', false,
		'all', 'A !IError function with conditional or multiple non-error() returns treats IError-typed error guards as Ok(IError) instead of Err, silently bypassing or-blocks and ! propagation.',
		'Return ! (void Result), ?IError, or a total IError instead of !IError, or fail only via error()/! propagation.'),
	RuleMeta{
		...describe_rule('mem-struct-ptr-eq-hazard', memory_tasks_family, 'safety', 'critical', false,
			'0.5.3', 'Comparing &Struct pointers with == or != lowers to a deep by-value struct dereference on V 0.5.3, risking data races and hidden copies.',
			'Cast both pointer operands with voidptr(...) for pointer identity comparisons.')
		exact_version_pin: true
		origin:            .compiler_bug
		upstream_issue:    'https://github.com/vlang/v/issues/33854'
	},
	RuleMeta{
		...describe_rule('mem-vlib-log-leak', memory_tasks_family, 'correctness', 'high', true,
			'0.5.3', 'Importing vlib log under V 0.5.3 -gc none leaks a 24-byte boxed os.File (output_stream = stderr) in log.init() and every Log/ThreadSafeLog instance because Log.free() never releases it.',
			'Avoid importing vlib log in -gc none code (use an explicit manual-memory logger or stderr write helper) until vlib/log releases boxed output_stream.')
		exact_version_pin: true
		origin:            .vlib_bug
		upstream_issue:    'https://github.com/vlang/v/issues/33871'
	},
]!
