module config

const build_family = FamilyInfo{'build', 'build', 'vlint-rules-build'}

const build_catalogue = [
	RuleMeta{
		...describe_rule('build-comptime-guard-mismatch', build_family, 'correctness', 'high', false, 'all',
			'A compile-time conditional declaration is used without a compatible guard.',
			'Match the declaration guard (\$if, _d_<flag>.v, or _notd_<flag>.v) at the call site, or provide a fallback.')
		prepare: PrepareDeps{ comptime_decls: true }
	},
	describe_rule('build-vet-stdout-unchecked', build_family, 'correctness', 'high', false, 'all',
		'A V vet recipe checks exit status without requiring empty diagnostics.', 'Capture both stdout and stderr and fail if either contains output.'),
	describe_rule('build-prod-fp-contract-hazard', build_family, 'correctness', 'high', false, 'all',
		'A production V build lacks the required floating-point contraction setting.',
		'Pass -ffp-contract=off in the production C compiler flags.'),
	RuleMeta{
		...describe_rule('build-prod-lto-perf', build_family, 'performance', 'medium', false, '>=0.5.0',
			'V -prod enables LTO even for monolithic C output.',
			'Pass -cflags -fno-lto (or include -fno-lto in the quoted C flags) unless cross-TU LTO is intentional.')
		origin:            .compiler_bug
		upstream_issue:    'https://github.com/vlang/v/issues/34194'
		template_severity: .warn
	},
	describe_rule('build-fast-math-fp-conflict', build_family, 'correctness', 'high', false, 'all',
		'Fast-math build flags can invalidate IEEE-754 finite-value guards.', 'Remove the fast-math flags from strict floating-point code.'),
	RuleMeta{
		...describe_rule('build-prod-assert-hazard', build_family, 'correctness', 'high', false,
			'all', 'Production -prod builds strip assert statements from non-test files.',
			'Replace runtime invariants with explicit error returns or panic checks in production code.')
		template_severity: .warn
	},
	RuleMeta{
		...describe_rule('build-sum-alias-hazard', build_family, 'correctness', 'high', false,
			'0.5.3', 'A sum type declares alias-equivalent variants or an `is` check tests an aliased variant (V 0.5.3 expands `is` across all alias-equivalent variants while `match` uses exact type tags).',
			'Wrap distinct semantic roles in newtype structs instead of type aliases inside sum types.')
		exact_version_pin: true
		prepare:           PrepareDeps{ type_aliases: true }
		origin:            .compiler_bug
	},
]!
