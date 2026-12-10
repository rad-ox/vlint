module config

const build_shadow_family = FamilyInfo{'build', 'build_shadow', 'vlint-rules-build-shadow'}

const build_shadow_catalogue = [
	RuleMeta{
		...describe_rule('build-submodule-vlib-conflict', build_shadow_family, 'portability', 'high', false, 'all',
			'A bare import is shadowed by a top-level submodule directory matching a vlib module name.',
			'Rename the colliding local submodule directory or qualify imports to avoid shadowing vlib.')
		prepare: PrepareDeps{ vlib_shadowing: true }
	},
]!
