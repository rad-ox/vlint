module config

const memory_hardware_family = FamilyInfo{'memory', 'memory_hardware', 'vlint-rules-memory-hardware'}

const memory_hardware_catalogue = [
	describe_rule('mem-arena-protocol-hazard', memory_hardware_family, 'safety', 'critical', false,
		'>=0.5.3', 'Arena scopes are unbalanced, popped out of order, or destroyed while active.',
		'Pair push and pop in stack order before resetting or freeing the arena.'),
	describe_rule('mem-arena-reset-uaf', memory_hardware_family, 'safety', 'critical', false,
		'>=0.5.3', 'A value or outer container can retain allocations from a dead arena.', 'Consume the value before reset or migrate it to longer-lived storage.'),
	RuleMeta{
		...describe_rule('mem-direct-array-oob', memory_hardware_family, 'safety', 'critical', false, 'all',
			'Unchecked array indexing relies on a production-erased assert or a proven unsafe offset.',
			'Keep a bounds guard in production or use checked indexing.')
		in_minimal_template: true
	},
	describe_rule('mem-view-owner-free-uaf', memory_hardware_family, 'safety', 'critical',
		true, 'all', 'A borrowed slice view is used or returned after the owner has been freed.',
		'Keep the owner alive through the last use or return an owned copy.'),
]!
