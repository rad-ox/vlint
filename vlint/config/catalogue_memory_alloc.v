module config

const memory_alloc_family = FamilyInfo{'memory', 'memory_alloc', 'vlint-rules-memory-alloc'}

const memory_alloc_catalogue = [
	describe_rule('mem-bytestr-buf-leak', memory_alloc_family, 'correctness', 'high', true, 'all',
		'Converting a byte buffer to a string leaves owned byte storage unreleased.', 'Free the byte buffer after conversion when it is no longer needed.'),
	describe_rule('mem-map-keys-alloc', memory_alloc_family, 'performance', 'medium', false, 'all',
		'A for-in loop materializes map keys where direct iteration suffices.', 'Iterate over the map directly. Without GC, release each string key with `unsafe { k.free() }` unless an arena owns it.'),
	RuleMeta{
		...describe_rule('mem-linear-slice-perf', memory_alloc_family, 'performance', 'medium', false,
			'all', 'A linear search of a growing slice inside a loop can become quadratic.', 'Track membership in a map or set, or otherwise bound each search.')
		template_severity: .warn
	},
	describe_rule('mem-typed-array-uaf', memory_alloc_family, 'safety', 'critical', true, 'all',
		'Typed-array free can touch already freed elements or leave an unsafe live alias.', 'Separate element release from backing storage release and end all uses first.'),
	describe_rule('mem-builder-buf-leak', memory_alloc_family, 'correctness', 'high', true, 'all',
		'A local string builder leaves its buffer unreleased.', 'Free the builder when done or explicitly transfer ownership.'),
	RuleMeta{
		...describe_rule('mem-loop-concat-alloc', memory_alloc_family, 'performance', 'medium', true, 'all',
			'Repeated string concatenation in a loop allocates replacement strings.', 'Use a sized builder and free it after obtaining the result.')
		template_severity: .warn
	},
	RuleMeta{
		...describe_rule('mem-map-values-alloc', memory_alloc_family, 'performance', 'medium', true, 'all',
			'A map values slice is allocated only to iterate or test its entries.', 'Iterate over the map and apply the predicate directly to its values.')
		template_severity: .warn
	},
	RuleMeta{
		...describe_rule('mem-loop-defer-hazard', memory_alloc_family, 'safety', 'high', false,
			'all (0.5.3 caps)', 'A function defer in a loop is unsafe on older compilers or captures loop-local state.',
			'Use scope defer or move each iteration into a helper with its own lifetime.')
		origin: .compiler_bug
	},
	RuleMeta{
		...describe_rule('mem-chained-array-alloc', memory_alloc_family, 'performance', 'medium', true, 'all',
			'Chained slice operations in a loop allocate intermediate arrays.', 'Fuse the traversal or keep and free each owned intermediate.')
		template_severity: .warn
	},
	RuleMeta{
		...describe_rule('mem-loop-case-alloc', memory_alloc_family, 'performance', 'medium', true,
			'all (0.5.3 caps)', 'A loop performs allocating case conversion without proven reuse or release.',
			'Normalize once, compare without allocating, or free the converted string.')
		template_severity: .warn
	},
	RuleMeta{
		...describe_rule('mem-for-sorted-alloc', memory_alloc_family, 'performance', 'medium', true, 'all',
			'A loop iterates an allocating sorted copy of a slice.', 'Sort an owned slice in place, or name and free the sorted copy.')
		template_severity: .warn
	},
	RuleMeta{
		...describe_rule('mem-builder-str-leak', memory_alloc_family, 'correctness', 'medium', true, 'all',
			'An anonymous builder string result is consumed without ownership transfer.', 'Bind and free the resulting string after the non-owning use.')
		template_severity: .warn
	},
	RuleMeta{
		...describe_rule('mem-string-bytes-alloc', memory_alloc_family, 'performance', 'medium', true,
			'all (0.5.3 caps)', 'Converting a string to bytes just to test or iterate it can allocate a slice.',
			'Scan string bytes by index or explicitly manage the allocated slice.')
		template_severity: .warn
	},
	RuleMeta{
		...describe_rule('mem-split-index-alloc', memory_alloc_family, 'performance', 'medium', true, 'all',
			'Indexing or taking an endpoint of split or fields allocates an anonymous slice.', 'Scan for the delimiter or bind and free the owned result.')
		template_severity: .warn
	},
	describe_rule('mem-range-result-leak', memory_alloc_family, 'correctness', 'high', false,
		'all', 'An owned string range is discarded or used without preserving its ownership.',
		'Use a non-allocating scan or bind and release the owned result.'),
	describe_rule('mem-range-probe-alloc', memory_alloc_family, 'performance', 'high', false,
		'all', 'A temporary string range is allocated only for a probe.', 'Compare or inspect the original string at the relevant bounds.'),
	RuleMeta{
		...describe_rule('mem-loop-invariant-alloc', memory_alloc_family, 'performance', 'medium', false,
			'all', 'A loop repeatedly calls an allocating function with invariant inputs.', 'Hoist the call if its result can safely be reused across iterations.')
		prepare:           PrepareDeps{ storage_effects: true }
		template_severity: .warn
	},
	RuleMeta{
		...describe_rule('mem-sort-join-alloc', memory_alloc_family, 'performance', 'medium', false,
			'all', 'A sort comparator constructs joined strings on each comparison.', 'Precompute sort keys or compare the components without joining.')
		template_severity: .warn
	},
	RuleMeta{
		...describe_rule('mem-double-map-perf', memory_alloc_family, 'performance', 'medium', false, 'all',
			'A map membership guard repeats the same lookup to read the value.', 'Bind the value from a single optional map lookup.')
		template_severity: .warn
	},
	RuleMeta{
		...describe_rule('mem-slice-delete-zero-perf', memory_alloc_family, 'performance', 'medium', false,
			'all', 'Removing from the start of a slice in a loop repeatedly shifts its backing storage.',
			'Use a cursor, queue, or tail removal when order permits.')
		template_severity: .warn
	},
	describe_rule('mem-copy-zero-len-bug', memory_alloc_family, 'correctness', 'high', false,
		'all', 'arrays.copy copies no elements when the destination has capacity but zero length.',
		'Set the destination length or append to the reserved slice.'),
	describe_rule('mem-range-affix-alloc', memory_alloc_family, 'performance', 'high',
		false, 'all', 'A prefix or suffix test allocates a temporary string range.', 'Test the original string directly or compare at bounded offsets.'),
	describe_rule('mem-range-clone-leak', memory_alloc_family, 'correctness', 'high',
		false, 'all', 'Chaining .clone() on a string range slice allocates a second owned copy and leaks the intermediate slice under -gc none.',
		'Use the owned string range slice directly without .clone().'),
	describe_rule('mem-map-key-clone-leak', memory_alloc_family, 'correctness', 'high',
		false, 'all', 'Passing a .clone() call as a map key leaks the temporary clone because map writes clone keys internally and lookups never take ownership.',
		'Pass the key expression directly without .clone().'),
	RuleMeta{
		...describe_rule('mem-loop-runes-alloc', memory_alloc_family, 'performance', 'medium', true, 'all',
			'A loop allocates rune slices without releasing them.', 'Iterate without materializing runes, or hoist and free the slice.')
		template_severity: .warn
	},
	RuleMeta{
		...describe_rule('mem-into-direct-alloc', memory_alloc_family, 'performance', 'medium', false, 'all',
			'A *_into function performs a direct heap allocation (slice init, .clone(), string concat/interpolation, or allocating method).',
			'Write directly into the caller-supplied buffer without allocating.')
		template_severity: .warn
	},
	RuleMeta{
		...describe_rule('mem-interp-sink-leak', memory_alloc_family, 'correctness', 'medium', true, 'all',
			'A string interpolation passed directly to a builtin print function leaks its temporary string under -gc none.',
			'Bind the interpolated string to a local variable and free it after printing, or print the parts separately without allocating.')
		template_severity: .off
	},
]!
