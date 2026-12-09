module engine

import vlint.config

fn test_pointer_rule_state_is_reclaimed_between_runs() {
	policy := config.Policy{
		gc_none: true
		rules:   {
			'VL047': config.Severity.error
			'VL049': config.Severity.error
		}
	}
	sources := {
		'pointer.v': 'module demo
fn probe(path string, retry bool) {
	wide := path.to_wide()
	if retry { return }
	unsafe { free(wide) }
	win := C._aligned_malloc(100, 64)
	unsafe { free(win) }
}
'
	}
	build := map[string]string{}
	defer {
		unsafe {
			policy.rules.free()
			sources.free()
			build.free()
		}
	}
	for _ in 0 .. 6 {
		report := run_on_memory(policy, sources, build, '')
		defer { release_lifetime_findings(report.findings) }
		assert report.findings.len == 2
		assert report.findings[0].rule_id == 'VL047'
		assert report.findings[1].rule_id == 'VL049'
	}
}

fn test_file_arenas_do_not_reclaim_an_earlier_report() {
	policy := config.Policy{
		gc_none: true
		rules:   {
			'VL008': config.Severity.warn
		}
	}
	sources := {
		'a/caller.v':   'module demo\nfn caller() { guarded() }\n'
		'z/provider.v': 'module demo\n\$if feature ? {\n\tfn guarded() {}\n}\n'
		'a/broken.v':   'module demo\nfn broken( { return }\n'
		'a/blank.v':    'module demo\n'
		'a/empty.v':    'module demo\n'
		'b/a.v':        'module demo\n'
		'b/b.v':        'module demo\n'
		'b/c.v':        'module demo\n'
		'c/a.v':        'module demo\n'
		'c/b.v':        'module demo\n'
		'c/c.v':        'module demo\n'
		'z/blank.v':    'module demo\n'
	}
	build := map[string]string{}
	defer {
		unsafe {
			policy.rules.free()
			sources.free()
			build.free()
		}
	}
	first := run_on_memory(policy, sources, build, '')
	defer { release_lifetime_findings(first.findings) }
	for _ in 0 .. 5 {
		report := run_on_memory(policy, sources, build, '')
		assert report.findings.len == 2
		assert report.findings[0] == first.findings[0]
		assert report.findings[1] == first.findings[1]
		release_lifetime_findings(report.findings)
	}
	assert first.findings[0].rule_id == 'VL000'
	assert first.findings[1].rule_id == 'VL008'
}

fn test_lifetime_rule_state_is_reclaimed_between_runs() {
	policy := config.Policy{
		gc_none: true
		rules:   {
			'VL032': config.Severity.error
			'VL033': config.Severity.error
			'VL034': config.Severity.error
		}
	}
	sources := {
		'ownership.v': 'module demo
fn work(s string, borrowed []string, flag bool, mut out []string) {
	x := s.clone()
	defer { unsafe { x.free() } }
	if flag {
		out << x
	} else {
		unsafe { borrowed.free() }
	}
	xs := s.split(",")
	for x in xs {
		unsafe { x.free() }
	}
	unsafe { xs.free() }
}
'
	}
	build := map[string]string{}
	defer {
		unsafe {
			policy.rules.free()
			sources.free()
			build.free()
		}
	}
	first := run_on_memory(policy, sources, build, '')
	defer { release_lifetime_findings(first.findings) }
	for _ in 0 .. 5 {
		report := run_on_memory(policy, sources, build, '')
		assert report.findings.len == 3
		assert report.findings == first.findings
		release_lifetime_findings(report.findings)
	}
	assert first.findings[0].rule_id == 'VL032'
	assert first.findings[1].rule_id == 'VL033'
	assert first.findings[2].rule_id == 'VL034'
}

fn test_split_siblings_keep_target_ast_and_resolve_storage_until_ambiguous() {
	policy := config.Policy{
		overrides: [
			config.PathOverride{
				glob:  'target.v'
				rules: {
					'VL029': config.Severity.warn
				}
			},
		]
	}
	mut sources := {
		'target.v':  'module demo
struct Holder {
mut:
	paths []string
}
fn work(entries []string) {
	paths := []string{len: 1, init: "stable/path"}
	mut ctx := Holder{}
	forward(paths, mut ctx)
	for e in entries {
		ctx.paths[0] = e
		for f in paths {
			use(f.split("/"))
		}
	}
}
'
		'forward.v': 'module demo\nfn forward(paths []string, mut ctx Holder) { copy_first(paths, mut ctx) }\n'
		'copy.v':    'module demo\nfn copy_first(paths []string, mut ctx Holder) { ctx.paths = [paths[0]] }\n'
		'broken.v':  'module demo\nfn broken( { return }\n'
		'allow.v':   'module demo\n// vlint:allow(VL029)\n'
		'a.v':       'module demo\n'
		'b.v':       'module demo\n'
		'c.v':       'module demo\n'
		'd.v':       'module demo\n'
		'e.v':       'module demo\n'
		'f.v':       'module demo\n'
		'g.v':       'module demo\n'
	}
	build := map[string]string{}
	targets := {
		'target.v': true
	}
	defer {
		unsafe {
			policy.rules.free()
			policy.overrides[0].rules.free()
			policy.overrides.free()
			sources.free()
			build.free()
			targets.free()
		}
	}
	first := run_on_memory_filtered(policy, sources, build, '', true, targets)
	defer { release_lifetime_findings(first.findings) }
	assert first.findings.len == 1
	assert first.findings[0].file == 'target.v'
	assert first.findings[0].rule_id == 'VL029'
	sources['duplicate.v'] = sources['copy.v']
	second := run_on_memory_filtered(policy, sources, build, '', true, targets)
	defer { release_lifetime_findings(second.findings) }
	assert second.ok
	assert second.findings.len == 0
}

fn release_lifetime_findings(findings []config.Finding) {
	unsafe {
		for f in findings {
			f.file.free()
			f.message.free()
			f.fingerprint.free()
		}
		findings.free()
	}
}
