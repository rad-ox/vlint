module config

const memory_kernels_family = FamilyInfo{'memory', 'memory_kernels', 'vlint-rules-memory-kernels'}

const memory_kernels_catalogue = [
	describe_rule('mem-anon-slice-arg-leak', memory_kernels_family, 'correctness', 'high', true, 'all',
		'An anonymous slice literal or .bytes() argument allocates on the heap and leaks under -gc none.',
		'Bind the slice to a local variable and free it via defer or use a stack-allocated fixed array.'),
	describe_rule('mem-error-return-leak', memory_kernels_family, 'correctness', 'high',
		true, 'all', 'An owned local allocation lacks rollback cleanup before a fallible !/? propagation under -gc none.',
		'Add a rollback defer (e.g. defer { if !ok { unsafe { buf.free() } } }) before propagating errors.'),
	describe_rule('mem-fixed-array-slice-leak', memory_kernels_family, 'correctness', 'high',
		true, 'all', 'Slicing a fixed-size array (arr[..]) as an anonymous call argument heap-copies via new_array_from_c_array and leaks under -gc none.',
		'Bind the slice to a variable and free it via defer, or pass a pre-allocated dynamic slice or fixed array by value.'),
	describe_rule('mem-noscan-generic-hazard', memory_kernels_family, 'safety', 'high', false,
		'all', 'Allocating generic type T with malloc_noscan or vcalloc_noscan hides heap pointers inside T from Boehm GC under default GC.',
		'Use GC-scanned malloc(int(sizeof(T))) or vcalloc(int(sizeof(T))) for generic type parameters.'),
	describe_rule('mem-signed-add-overflow', memory_kernels_family, 'safety', 'high', false,
		'all', 'Signed integer addition (i + K <= len) in a bounds check can overflow near max_int.',
		'Rewrite the bounds check against remaining length (len - i >= K or len - i < K).'),
]!
