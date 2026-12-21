module config

const memory_kernels_family = FamilyInfo{'memory', 'memory_kernels', 'vlint-rules-memory-kernels'}

const memory_kernels_catalogue = [
	describe_rule('mem-anon-slice-arg-leak', memory_kernels_family, 'correctness', 'high', true, 'all',
		'An anonymous slice literal or .bytes() argument allocates on the heap and leaks under -gc none.',
		'Bind the slice to a local variable and free it via defer or use a stack-allocated fixed array.'),
	describe_rule('mem-error-return-leak', memory_kernels_family, 'correctness', 'high',
		true, 'all', 'An owned local allocation lacks rollback cleanup before a fallible !/? propagation under -gc none.',
		'Add a rollback defer (e.g. defer { if !ok { unsafe { buf.free() } } }) before propagating errors.'),
	RuleMeta{
		...describe_rule('mem-fixed-array-slice-leak', memory_kernels_family, 'correctness',
			'high', true, 'all', 'Slicing a fixed-size array (arr[..] / arr[a..b]) heap-copies via new_array_from_c_array and leaks under -gc none even when bound and freed.',
			'Use a borrowed view with .nofree | .nogrow flags, copy explicitly into []T{len: n}, or pass the fixed array by value.')
		origin:         .compiler_bug
		upstream_issue: 'https://github.com/vlang/v/issues/35421'
	},
	describe_rule('mem-noscan-generic-hazard', memory_kernels_family, 'safety', 'high', false,
		'all', 'Allocating generic type T with malloc_noscan or vcalloc_noscan hides heap pointers inside T from Boehm GC under default GC.',
		'Use GC-scanned malloc(int(sizeof(T))) or vcalloc(int(sizeof(T))) for generic type parameters.'),
	describe_rule('mem-signed-add-overflow', memory_kernels_family, 'safety', 'high', false,
		'all', 'Signed integer addition (i + K <= len) in a bounds check can overflow near max_int.',
		'Rewrite the bounds check against remaining length (len - i >= K or len - i < K).'),
]!
