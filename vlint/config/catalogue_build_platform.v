module config

const build_platform_family = FamilyInfo{'build', 'build_platform', 'vlint-rules-build-platform'}

const build_platform_catalogue = [
	describe_rule('build-os-suffix-hazard', build_platform_family, 'portability', 'medium', false,
		'all', 'A file uses a non-standard OS fallback suffix (such as _other.c.v or _nonlinux.v) that V compiles unconditionally on every OS.',
		'Rename the portable fallback file to use the recognized _default.v or _default.c.v suffix.'),
]!
