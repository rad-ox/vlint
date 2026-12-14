module config

const memory_lifetime_family = FamilyInfo{'memory', 'memory_lifetime', 'vlint-rules-memory-lifetime'}

const memory_lifetime_catalogue = [
	describe_rule('mem-push-free-uaf', memory_lifetime_family, 'safety', 'critical', true, 'all',
		'A retained slice or map element is freed while the container can still use it.', 'Transfer ownership to the container or store an independent owned copy.'),
	describe_rule('mem-borrowed-slice-uaf', memory_lifetime_family, 'safety', 'critical', true,
		'all', 'Deep-freeing a string slice also frees borrowed strings.', 'Free only the backing storage unless every element is owned.'),
	describe_rule('mem-elem-deep-free-uaf', memory_lifetime_family, 'safety', 'critical', true, 'all',
		'Deep-freeing a string slice repeats earlier element frees.', 'Choose one element-release path and release backing storage exactly once.'),
	describe_rule('mem-unsafe-mut-alias-hazard', memory_lifetime_family, 'safety', 'high',
		false, 'all', 'A mutable alias inside unsafe bypasses an immutable reference binding.',
		'Keep the alias immutable, copy the value, or require a mutable reference from the caller.'),
]!
