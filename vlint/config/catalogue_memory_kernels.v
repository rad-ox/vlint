module config

const memory_kernels_family = FamilyInfo{'memory', 'memory_kernels', 'vlint-rules-memory-kernels'}

const memory_kernels_catalogue = [
	describe_rule('mem-anon-slice-arg-leak', memory_kernels_family, 'correctness', 'high', true, 'all',
		'An anonymous slice literal or .bytes() argument allocates on the heap and leaks under -gc none.',
		'Bind the slice to a local variable and free it via defer or use a stack-allocated fixed array.'),
	describe_rule('mem-error-return-leak', memory_kernels_family, 'correctness', 'high',
		true, 'all', 'An owned local allocation lacks rollback cleanup before a fallible !/? propagation under -gc none.',
		'Add a rollback defer (e.g. defer { if !ok { unsafe { buf.free() } } }) before propagating errors.'),
	describe_rule('mem-signed-add-overflow', memory_kernels_family, 'safety', 'high', false,
		'all', 'Signed integer addition (i + K <= len) in a bounds check can overflow near max_int.',
		'Rewrite the bounds check against remaining length (len - i >= K or len - i < K).'),
]!
