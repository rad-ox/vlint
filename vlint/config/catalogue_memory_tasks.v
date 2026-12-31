module config

const memory_tasks_family = FamilyInfo{'memory', 'memory_tasks', 'vlint-rules-memory-tasks'}

const memory_tasks_catalogue = [
	RuleMeta{
		...describe_rule('mem-concurrent-slice-hazard', memory_tasks_family, 'safety', 'high',
			false, '0.5.3', 'Concurrently sub-slicing a shared array across spawned tasks writes header.has_slices non-atomically in V 0.5.3, causing a TSan data race in array.mark_buffer_has_slices.',
			'Pre-mark shared arrays on the coordinator thread before spawning workers (e.g. `_ = unsafe { buf[0..0] }`).')
		exact_version_pin: true
		template_severity: .warn
		origin:            .vlib_bug
	},
	RuleMeta{
		...describe_rule('mem-hidden-memdup-leak', memory_tasks_family, 'correctness', 'high',
			true, '0.5.3', 'Returning &static_var, passing &local to a call while returning/storing local, or taking &elem in `for x in s.arr` triggers unfreed memdup heap promotion under V 0.5.3 -gc none.',
			'Keep static variables encapsulated without returning &static, pass mut parameters instead of &local, and iterate struct array fields by index (`for i in 0 .. s.arr.len`).')
		exact_version_pin: true
		template_severity: .warn
		origin:            .compiler_bug
		upstream_issue:    'https://github.com/vlang/v/issues/35499'
	},
	RuleMeta{
		...describe_rule('mem-interface-box-leak', memory_tasks_family, 'correctness', 'high', true,
			'0.5.3', 'Passing a concrete struct or &Struct to an interface parameter boxes the wrapper via memdup and leaks 16 bytes per call under V 0.5.3 -gc none.',
			'Use generic static dispatch or a zero-allocation callback+voidptr wrapper struct instead of interface boxing under -gc none.')
		exact_version_pin: true
		origin:            .compiler_bug
		upstream_issue:    'https://github.com/vlang/v/issues/33855'
	},
	RuleMeta{
		...describe_rule('mem-interface-close-leak', memory_tasks_family, 'correctness', 'high',
			true, '0.5.3', 'Flags local non-generic interface close() declarations and close() calls on visibly by-value receivers of a same-file interface or a known imported vlib interface. These calls can leak a 16-byte wrapper via memdup under V 0.5.3 -gc none (V-08).',
			'Rename a local interface method and its implementations to shutdown() or dispose(); for a known vlib interface, close the concrete value or borrow the interface rather than dispatching on a by-value copy.')
		contract:          ''
		exact_version_pin: true
		template_severity: .warn
		origin:            .compiler_bug
		prepare:           PrepareDeps{ vlib_shadowing: true }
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
		...describe_rule('mem-spawn-stack-addr-leak', memory_tasks_family, 'correctness', 'high',
			true, '0.5.3', 'Taking the address of a stack local (including via voidptr(&x)) inside a function containing spawn and passing it to spawn or storing it in a struct/array/variable promotes x to heap via memdup without free under V 0.5.3 -gc none.',
			'Allocate shared worker targets explicitly on the heap (`mut x := &T{...}` with `defer { unsafe { free(x) } }`) or take addresses of heap-backed slice elements (`&arr[i]`).')
		exact_version_pin: true
		origin:            .compiler_bug
		upstream_issue:    'https://github.com/vlang/v/issues/35004'
	},
	RuleMeta{
		...describe_rule('mem-struct-ptr-eq-hazard', memory_tasks_family, 'safety', 'critical', false,
			'0.5.3', 'Comparing &Struct pointers with == or != lowers to a deep by-value struct dereference on V 0.5.3, risking data races and hidden copies.',
			'Cast both pointer operands with voidptr(...) for pointer identity comparisons.')
		exact_version_pin: true
		origin:            .compiler_bug
		upstream_issue:    'https://github.com/vlang/v/issues/33854'
	},
	RuleMeta{
		...describe_rule('mem-uninit-voidptr-hazard', memory_tasks_family, 'correctness', 'medium',
			false, 'all', 'Allocating []Struct{len: ...} without init: when Struct declares a voidptr field with no default triggers V uninitialized reference-field notices.',
			'Initialize voidptr fields with `= unsafe { nil }` in the struct declaration or supply an explicit `init:` expression.')
		template_severity: .warn
	},
	RuleMeta{
		...describe_rule('mem-vlib-log-leak', memory_tasks_family, 'correctness', 'high', true,
			'0.5.3', 'Importing vlib log under V 0.5.3 -gc none leaks a 24-byte boxed os.File (output_stream = stderr) in log.init() and every Log/ThreadSafeLog instance because Log.free() never releases it.',
			'Avoid importing vlib log in -gc none code (use an explicit manual-memory logger or stderr write helper) until vlib/log releases boxed output_stream.')
		exact_version_pin: true
		origin:            .vlib_bug
		upstream_issue:    'https://github.com/vlang/v/issues/33871'
	},
	RuleMeta{
		...describe_rule('mem-vlib-os-list-leak', memory_tasks_family, 'correctness', 'high', true,
			'0.5.3', 'V 0.5.3 os.read_lines and os.walk_ext leak internal buffers under -gc none even when the caller frees the returned []string.',
			'Replace os.read_lines by binding content := os.read_file(path)!, calling content.split_into_lines() and freeing both; replace os.walk_ext with an os.ls traversal that frees each listing and path (os.walk also leaks on 0.5.3).')
		exact_version_pin: true
		template_severity: .warn
		origin:            .vlib_bug
		upstream_issue:    'https://github.com/vlang/v/issues/38712'
	},
]!
