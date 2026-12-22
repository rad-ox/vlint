module engine

import os
import vlint.config

// Golden pins for three pilot rules: every expected string is today's byte-exact output.

const golden_prod_makefile = 'release:\n\tv -prod -o app .\n'

const golden_dev_makefile = 'release:\n\tv -o app .\n'

const golden_assert_source = 'module demo
fn first(n int) {
	assert n > 0
}

fn second(n int) {
	assert n > 0
}
'

const golden_push_free_source = 'module demo
fn collect(src string) []string {
	mut items := []string{}
	item := src.clone()
	items << item
	unsafe { item.free() }
	return items
}
'

const golden_push_clone_source = 'module demo
fn collect(src string) []string {
	mut items := []string{}
	item := src.clone()
	items << item.clone()
	unsafe { item.free() }
	return items
}
'

const golden_tos_source = 'module demo
fn C.puts(s &char) i32

fn show(p &u8, n int) {
	v := unsafe { tos(p, n) }
	C.puts(v.str)
}
'

const golden_tos_length_source = 'module demo
fn C.write(fd i32, buf voidptr, count usize) isize

fn show(p &u8, n int) {
	v := unsafe { tos(p, n) }
	C.write(1, v.str, usize(v.len))
}
'

const golden_text = 'assert.v:3:2: warn [build-prod-assert-hazard] assert is stripped in V -prod builds; replace with an explicit error return or panic check
assert.v:7:2: warn [build-prod-assert-hazard] assert is stripped in V -prod builds; replace with an explicit error return or panic check
mem.v:6:16: error [mem-push-free-uaf] value retained in a slice or map is freed under -gc none
tos.v:6:2: error [ffi-tos-c-call-hazard] non-NUL-terminated tos view passed directly to C function
'

const golden_json = r'{"exit_code":1,"ok":false,"error_code":"","diagnostic_count":4,"suppressed_count":0,"baseline_suppressed_count":0,' +
	r'"rule_ids":["build-prod-assert-hazard","build-prod-assert-hazard","mem-push-free-uaf","ffi-tos-c-call-hazard"],' +
	r'"severities":["warn","warn","error","error"],"diagnostics":[' +
	r'{"file":"assert.v","line":3,"col":2,"rule_id":"build-prod-assert-hazard","severity":"warn","message":"assert is stripped in V -prod builds; replace with an explicit error return or panic check","fingerprint":"9a22c48ac5c9d4eb","end_line":3,"end_col":2},' +
	r'{"file":"assert.v","line":7,"col":2,"rule_id":"build-prod-assert-hazard","severity":"warn","message":"assert is stripped in V -prod builds; replace with an explicit error return or panic check","fingerprint":"9a22c48ac5c9d4eb","end_line":7,"end_col":2},' +
	r'{"file":"mem.v","line":6,"col":16,"rule_id":"mem-push-free-uaf","severity":"error","message":"value retained in a slice or map is freed under -gc none","fingerprint":"b0f7bef4a05e782c","end_line":6,"end_col":16},' +
	r'{"file":"tos.v","line":6,"col":2,"rule_id":"ffi-tos-c-call-hazard","severity":"error","message":"non-NUL-terminated tos view passed directly to C function","fingerprint":"d0f08e353863e488","end_line":6,"end_col":2}' +
	r'],"schema_version":1}'

const golden_sarif_before_version = r'{"$schema":"https://json.schemastore.org/sarif-2.1.0.json","version":"2.1.0","runs":[{"tool":{"driver":{"name":"vlint","version":"'

const golden_sarif_after_version = r'","rules":[' +
	r'{"id":"build-prod-assert-hazard","name":"build-prod-assert-hazard","shortDescription":{"text":"Production -prod builds strip assert statements from non-test files."},"help":{"text":"Replace runtime invariants with explicit error returns or panic checks in production code."},"properties":{"category":"build","impact":"correctness","risk":"high","tags":["build","correctness","risk:high"]}},' +
	r'{"id":"ffi-tos-c-call-hazard","name":"ffi-tos-c-call-hazard","shortDescription":{"text":"A string made with tos reaches a C call that may require NUL termination."},"help":{"text":"Use a NUL-terminated buffer or a length-aware C API."},"properties":{"category":"ffi","impact":"safety","risk":"critical","tags":["ffi","safety","risk:critical"]}},' +
	r'{"id":"mem-push-free-uaf","name":"mem-push-free-uaf","shortDescription":{"text":"A retained slice or map element is freed while the container can still use it."},"help":{"text":"Transfer ownership to the container or store an independent owned copy."},"properties":{"category":"memory","impact":"safety","risk":"critical","tags":["memory","safety","risk:critical"]}}' +
	r']}},"results":[' +
	r'{"ruleId":"build-prod-assert-hazard","level":"warning","message":{"text":"assert is stripped in V -prod builds; replace with an explicit error return or panic check"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"assert.v"},"region":{"startLine":3,"startColumn":2,"endLine":3,"endColumn":2}}}]},' +
	r'{"ruleId":"build-prod-assert-hazard","level":"warning","message":{"text":"assert is stripped in V -prod builds; replace with an explicit error return or panic check"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"assert.v"},"region":{"startLine":7,"startColumn":2,"endLine":7,"endColumn":2}}}]},' +
	r'{"ruleId":"mem-push-free-uaf","level":"error","message":{"text":"value retained in a slice or map is freed under -gc none"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"mem.v"},"region":{"startLine":6,"startColumn":16,"endLine":6,"endColumn":16}}}]},' +
	r'{"ruleId":"ffi-tos-c-call-hazard","level":"error","message":{"text":"non-NUL-terminated tos view passed directly to C function"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"tos.v"},"region":{"startLine":6,"startColumn":2,"endLine":6,"endColumn":2}}}]}' +
	r']}]}'

const golden_github = '::warning file=assert.v,line=3,col=2,endLine=3,endColumn=2,title=build-prod-assert-hazard::assert is stripped in V -prod builds; replace with an explicit error return or panic check
::warning file=assert.v,line=7,col=2,endLine=7,endColumn=2,title=build-prod-assert-hazard::assert is stripped in V -prod builds; replace with an explicit error return or panic check
::error file=mem.v,line=6,col=16,endLine=6,endColumn=16,title=mem-push-free-uaf::value retained in a slice or map is freed under -gc none
::error file=tos.v,line=6,col=2,endLine=6,endColumn=2,title=ffi-tos-c-call-hazard::non-NUL-terminated tos view passed directly to C function
'

const golden_baseline = r'{"file":"assert.v","rule_id":"build-prod-assert-hazard","fingerprint":"9a22c48ac5c9d4eb"}
{"file":"assert.v","rule_id":"build-prod-assert-hazard","fingerprint":"9a22c48ac5c9d4eb"}
{"file":"mem.v","rule_id":"mem-push-free-uaf","fingerprint":"b0f7bef4a05e782c"}
{"file":"tos.v","rule_id":"ffi-tos-c-call-hazard","fingerprint":"d0f08e353863e488"}
'

fn golden_policy() config.Policy {
	return config.Policy{
		version:   2
		gc_none:   true
		v_version: '0.5.3'
		v_range:   config.parse_v_version_range('0.5.3') or { panic(err) }
		rules:     {
			'build-prod-assert-hazard': config.Severity.warn
			'mem-push-free-uaf':        config.Severity.error
			'ffi-tos-c-call-hazard':    config.Severity.error
		}
	}
}

fn golden_lint(sources map[string]string, makefile string, max_jobs int) RunReport {
	return run_on_memory_with_options(golden_policy(), sources, {
		'Makefile': makefile
	}, '', RunOptions{
		max_jobs: max_jobs
	})
}

fn release_golden_findings(findings []config.Finding) {
	unsafe {
		for f in findings {
			f.file.free()
			f.message.free()
			f.fingerprint.free()
		}
		findings.free()
	}
}

fn assert_golden_clean(path string, source string, makefile string) {
	rep := golden_lint({
		path: source
	}, makefile, 0)
	defer { release_golden_findings(rep.findings) }
	assert rep.error_code == ''
	assert rep.findings.len == 0, format_text(rep)
	assert rep.exit_code == 0
	assert rep.ok
}

fn test_golden_prod_assert_warns_and_shares_one_fingerprint() {
	rep := golden_lint({
		'assert.v': golden_assert_source
	}, golden_prod_makefile, 0)
	defer { release_golden_findings(rep.findings) }
	assert rep.findings.len == 2
	assert rep.findings[0].rule_id == 'build-prod-assert-hazard'
	assert rep.findings[0].severity == .warn
	assert rep.findings[0].line == 3
	assert rep.findings[1].rule_id == 'build-prod-assert-hazard'
	assert rep.findings[1].severity == .warn
	assert rep.findings[1].line == 7
	assert rep.findings[0].fingerprint == rep.findings[1].fingerprint
	assert rep.exit_code == 0
	assert rep.ok
}

fn test_golden_prod_assert_stays_clean_in_test_files_and_without_prod() {
	assert_golden_clean('assert_test.v', golden_assert_source, golden_prod_makefile)
	assert_golden_clean('assert.v', golden_assert_source, golden_dev_makefile)
}

fn test_golden_push_free_fails_and_pushed_clone_stays_clean() {
	rep := golden_lint({
		'mem.v': golden_push_free_source
	}, golden_prod_makefile, 0)
	defer { release_golden_findings(rep.findings) }
	assert rep.findings.len == 1
	assert rep.findings[0].rule_id == 'mem-push-free-uaf'
	assert rep.findings[0].severity == .error
	assert rep.exit_code == 1
	assert !rep.ok
	assert_golden_clean('mem.v', golden_push_clone_source, golden_prod_makefile)
}

fn test_golden_tos_c_call_fails_and_explicit_length_stays_clean() {
	rep := golden_lint({
		'tos.v': golden_tos_source
	}, golden_prod_makefile, 0)
	defer { release_golden_findings(rep.findings) }
	assert rep.findings.len == 1
	assert rep.findings[0].rule_id == 'ffi-tos-c-call-hazard'
	assert rep.findings[0].severity == .error
	assert rep.exit_code == 1
	assert !rep.ok
	assert_golden_clean('tos.v', golden_tos_length_source, golden_prod_makefile)
}

fn test_golden_formatters_and_baseline_are_byte_exact() {
	rep := golden_lint({
		'tos.v':    golden_tos_source
		'mem.v':    golden_push_free_source
		'assert.v': golden_assert_source
	}, golden_prod_makefile, 0)
	defer { release_golden_findings(rep.findings) }
	assert rep.exit_code == 1
	assert !rep.ok

	text := format_text(rep)
	json := format_json(rep)
	sarif := format_sarif(rep)
	github := format_github(rep)
	baseline := format_baseline_jsonl(rep.findings)
	want_sarif := golden_sarif_before_version + config.vlint_version + golden_sarif_after_version
	defer {
		unsafe {
			text.free()
			json.free()
			sarif.free()
			github.free()
			baseline.free()
			want_sarif.free()
		}
	}
	assert text == golden_text
	assert json == golden_json
	assert sarif == want_sarif
	assert github == golden_github
	assert baseline == golden_baseline
}

fn test_golden_json_is_identical_with_one_and_four_jobs() {
	// make test targets export VJOBS=1, which would silently keep both runs on one worker.
	// The engine reads VJOBS from this process, and V runs each test file in its own process.
	previous_jobs := os.getenv('VJOBS')
	// vlint:allow(build-test-global-hazard): runtime.nr_jobs reads only the process environment
	os.setenv('VJOBS', '4', true)
	// vlint:allow(build-test-global-hazard): restores the caller's VJOBS value
	defer { os.setenv('VJOBS', previous_jobs, true) }

	mut sources := map[string]string{}
	for dir in ['alpha', 'beta', 'delta', 'gamma'] {
		sources['${dir}/assert.v'] = golden_assert_source
		sources['${dir}/clean.v'] = golden_push_clone_source
		sources['${dir}/mem.v'] = golden_push_free_source
		sources['${dir}/tos.v'] = golden_tos_source
	}
	mut paths := sources.keys()
	paths.sort()
	// Prove that this input really fans out before comparing the two runs.
	for jobs in [1, 4] {
		mut shards, _ := lint_shards(paths, sources, false, jobs)
		assert shards.len == jobs
		for mut shard in shards {
			shard.free()
		}
	}

	serial := golden_lint(sources, golden_prod_makefile, 1)
	defer { release_golden_findings(serial.findings) }
	parallel := golden_lint(sources, golden_prod_makefile, 4)
	defer { release_golden_findings(parallel.findings) }
	assert serial.findings.len == 16
	assert serial.exit_code == 1
	assert !serial.ok
	assert parallel.exit_code == 1
	assert !parallel.ok
	serial_json := format_json(serial)
	parallel_json := format_json(parallel)
	defer {
		unsafe {
			serial_json.free()
			parallel_json.free()
		}
	}
	assert parallel_json == serial_json
}
