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
]!
