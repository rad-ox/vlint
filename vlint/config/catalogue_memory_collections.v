module config

const memory_collections_family = FamilyInfo{'memory', 'memory_collections', 'vlint-rules-memory-collections'}

const memory_collections_catalogue = [
	RuleMeta{
		...describe_rule('mem-generic-fixed-array-leak', memory_collections_family, 'correctness', 'high',
			true, '0.5.3', 'A generic struct with a direct or transitive intra-module by-value fixed-size array field and mut methods heap-promotes stack locals via memdup under V 0.5.3 -gc none.',
			'Replace the fixed-size array field with explicit scalar fields, pointer/slice indirection, or explicit heap backing storage.')
		exact_version_pin: true
		prepare:           PrepareDeps{ struct_layouts: true }
		origin:            .compiler_bug
		upstream_issue:    'https://github.com/vlang/v/issues/33697'
	},
	RuleMeta{
		...describe_rule('mem-iterator-receiver-leak', memory_collections_family, 'correctness',
			'medium', true, 'all', 'A method returning a struct literal that captures its &Container receiver risks heap escape or dangling references under -gc none.',
			'Capture the internal backing pointer and metadata fields rather than &Container.')
		template_severity: .warn
	},
	RuleMeta{
		...describe_rule('mem-narrow-result-leak', memory_collections_family, 'correctness',
			'medium', true, '0.5.3', 'Direct propagation (!) of a narrow-scalar Result alongside local resources cleaned up via defer or direct .destroy()/.close()/.free() can trigger V 0.5.3 memdup heap-promotion leaks.',
			'Isolate narrow-scalar Result checks in a helper function taking mut &T or &T.')
		exact_version_pin: true
		prepare:           PrepareDeps{ struct_layouts: true }
		template_severity: .warn
		origin:            .compiler_bug
		upstream_issue:    'https://github.com/vlang/v/issues/33658'
	},
	RuleMeta{
		...describe_rule('mem-or-discard-codegen-bug', memory_collections_family, 'correctness', 'high',
			false, '0.5.3', 'Blank-discard `_ = call() or { ... }` with a non-diverging or-block can lower as multi-return and emit invalid C under V 0.5.3 GCC when an unrelated same-named method returns a tuple.',
			'Rewrite as `if _ := call() {} else { ... }` or diverge from the or-block.')
		exact_version_pin: true
		origin:            .compiler_bug
		upstream_issue:    'https://github.com/vlang/v/issues/33698'
	},
	describe_rule('mem-vcalloc-unchecked', memory_collections_family, 'safety', 'high', true, 'all',
		'vcalloc/vcalloc_noscan uses an unchecked size multiplication or omits a nil check under -gc none.',
		'Validate the byte product in u64 against max_int and check the returned pointer against nil.'),
	describe_rule('mem-unsigned-add-overflow', memory_collections_family, 'safety', 'high', false,
		'all', 'Adding two non-constant unsigned integers inside a ceiling comparison (a + b > max) can wrap around.',
		'Validate b <= max and compare remaining headroom (a > max - b) instead.'),
	describe_rule('mem-unsigned-mul-overflow', memory_collections_family, 'safety', 'high', false,
		'all', 'Multiplying two non-constant unsigned integers inside a ceiling comparison (a * b > max) can wrap around before comparison.',
		'Validate b != 0 and compare against ceiling division (a > max / b) or use checked_mul_u64.'),
	RuleMeta{
		...describe_rule('mem-struct-reset-map-leak', memory_collections_family, 'correctness',
			'high', true, 'all', 'Resetting a receiver via StructType{} inside destroy/free/close re-allocates default-initialized map fields via new_map() under -gc none.',
			'Reset scalar and pointer fields individually instead of assigning a default-initialized struct literal.')
		prepare: PrepareDeps{ struct_layouts: true }
	},
	RuleMeta{
		...describe_rule('mem-conditional-map-destroy-leak', memory_collections_family, 'correctness',
			'high', true, 'all', 'Guarding .free()/.destroy() of a by-value map or map-bearing struct field behind a condition false on default init leaks new_map() storage under -gc none.',
			'Unconditionally free/destroy by-value map fields or heap-box optional state behind a nullable pointer so default-initialized instances do not leak.')
		prepare: PrepareDeps{ struct_layouts: true }
	},
	RuleMeta{
		...describe_rule('mem-nonowning-container-leak', memory_collections_family, 'correctness',
			'high', true, 'all', 'Instantiating a configured non-owning generic container with a heap-owning type argument leaks elements under -gc none.',
			'Store POD/non-owning values, wrap elements behind explicit owner lifecycle management, or use an owning container.')
		prepare: PrepareDeps{ struct_layouts: true }
		origin:  .code_invariant
	},
	RuleMeta{
		...describe_rule('mem-probe-loop-hazard', memory_collections_family, 'correctness', 'medium',
			false, 'all', 'A for {} or for cond {} loop that probes an array with a wrapping index (& mask or % n) and no bound on the slots visited never ends when the table is full and the key is absent. A load factor guaranteed elsewhere cannot be seen, so the rule is off in templates.',
			'Bound the loop by the slot count, e.g. for _ in 0 .. slots, or leave it after that many probes.')
		template_severity: .off
	},
	RuleMeta{
		...describe_rule('mem-map-delete-exit-leak', memory_collections_family, 'correctness', 'high',
			true, '0.5.3', 'A for-in loop that deletes from the map it iterates runs over a copy of the map, and return, ! or ? propagation, or a labelled jump out of the loop leaks the copy under V 0.5.3 -gc none.',
			'Record the result, break, and return after the loop, or collect the keys and delete after the loop.')
		exact_version_pin: true
		origin:            .compiler_bug
		upstream_issue:    'https://github.com/vlang/v/issues/35687'
		prepare:           PrepareDeps{ struct_layouts: true }
	},
]!
