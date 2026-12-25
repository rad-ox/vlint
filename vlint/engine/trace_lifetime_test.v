module engine

import arena
import os
import v.flat
import v.parser
import v.pref
import vlint.config
import vlint.rules

fn release_traced_report(rep RunReport) {
	rep.free_trace()
	unsafe {
		for f in rep.findings {
			f.file.free()
			f.message.free()
			f.fingerprint.free()
		}
		rep.findings.free()
	}
}

fn traced_lifetime_policy() config.Policy {
	return config.Policy{
		version:   2
		gc_none:   true
		v_version: '0.5.3'
		v_range:   config.parse_v_version_range('0.5.3') or { panic(err) }
		rules:     {
			'build-prod-assert-hazard': config.Severity.warn
			'mem-push-free-uaf':        config.Severity.error
			'ffi-tos-c-call-hazard':    config.Severity.error
			'ffi-float-cast-unchecked': config.Severity.error // Forces cross-file preparation.
		}
	}
}

const traced_assert_source = 'module demo\nfn check(n int) {\n\tassert n > 0\n}\n'

const traced_suppressed_source = 'module demo\nfn check(n int) {\n\t// vlint:allow(build-prod-assert-hazard): startup only\n\tassert n > 0\n}\n'

const traced_push_free_source = 'module demo\nfn collect(src string) []string {\n\tmut items := []string{}\n\titem := src.clone()\n\titems << item\n\tunsafe { item.free() }\n\treturn items\n}\n'

// The += continuation, the target variable and both limits exercise every origin path.
const traced_makefile = 'FLAGS = -gc none\nFLAGS += \\\n\t-prod\nMODE = $(if $(R),-prod)\nrel: EXTRA := -cg\nrel: EXTRA += -prod\nbuild:\n\tv $(FLAGS) $(MODE) -o app . && ./pack.sh\nrel:\n\tv $(EXTRA) -o rel .\n'

fn test_traced_runs_are_reclaimed_serial_and_parallel() {
	previous_jobs := os.getenv('VJOBS')
	// vlint:allow(build-test-global-hazard): runtime.nr_jobs reads only the process environment
	os.setenv('VJOBS', '4', true)
	defer {
		// vlint:allow(build-test-global-hazard): restores the caller's VJOBS value
		os.setenv('VJOBS', previous_jobs, true)
		unsafe { previous_jobs.free() }
	}
	policy := traced_lifetime_policy()
	mut sources := {
		'alpha/a.v': traced_assert_source
		'alpha/b.v': traced_suppressed_source
		'alpha/c.v': traced_push_free_source
		'beta/a.v':  traced_assert_source
		'beta/b.v':  traced_assert_source
		'beta/c.v':  traced_assert_source
		'delta/a.v': traced_assert_source
		'delta/b.v': traced_assert_source
		'delta/c.v': traced_assert_source
		'gamma/a.v': traced_assert_source
		'gamma/b.v': traced_assert_source
		'gamma/c.v': traced_assert_source
	}
	build := {
		'Makefile': traced_makefile
	}
	fingerprint := config.make_fingerprint('beta/a.v', 'build-prod-assert-hazard', 'assert n > 0')
	baseline := '{"file":"beta/a.v","rule_id":"build-prod-assert-hazard","fingerprint":"' + fingerprint +
		'"}\n'
	defer {
		unsafe {
			policy.rules.free()
			sources.free()
			build.free()
			baseline.free()
			fingerprint.free()
		}
	}
	for jobs in [1, 4, 1, 4] {
		rep := run_on_memory_with_options(policy, sources, build, baseline, RunOptions{
			max_jobs: jobs
			trace:    true
		})
		assert rep.suppressed_count == 1
		assert rep.baseline_suppressed_count == 1
		assert rep.findings.len == 10
		assert rep.trace_limits.len == 2
		for f in rep.findings {
			if f.rule_id == 'build-prod-assert-hazard' {
				assert f.reason == 'build-file'
				assert f.related.len == 4
			} else if f.rule_id == 'mem-push-free-uaf' {
				assert f.reason == 'owned-copy'
				assert f.related.len == 2
			} else {
				assert f.reason == ''
				assert f.related.len == 0
			}
		}
		text := format_text(rep)
		json := format_json(rep)
		sarif := format_sarif(rep)
		github := format_github(rep)
		recorded := format_baseline_jsonl(rep.findings)
		checked := check_baseline_report(rep, recorded)
		assert checked.exit_code == 0
		unsafe {
			text.free()
			json.free()
			sarif.free()
			github.free()
			recorded.free()
		}
		release_traced_report(checked)
		release_traced_report(rep)
	}
}

fn test_traced_directory_and_file_runs_are_reclaimed() {
	// V 0.5.3 os.mkdir_all, os.rmdir_all and os.getwd leak under -gc none, so the
	// scratch directory is made with plain libc calls below the .build directory.
	pid := os.getpid().str()
	root := '.build/vlint-trace-lifetime-' + pid
	cfg := root + '/vlint.toml'
	source := root + '/check.v'
	makefile := root + '/Makefile'
	assert unsafe { C.mkdir(&char(root.str), 0o755) } == 0
	defer {
		unsafe {
			os.rm(cfg) or {}
			os.rm(source) or {}
			os.rm(makefile) or {}
			C.rmdir(&char(root.str))
			pid.free()
			root.free()
			cfg.free()
			source.free()
			makefile.free()
		}
	}
	os.write_file(cfg, 'version = 2\n[profile]\ngc_none = true\n[paths]\ninclude = ["**/*.v"]\nbuild_files = ["Makefile"]\n[rules.build]\nbuild-prod-assert-hazard = "warn"\n') or {
		panic(err)
	}
	os.write_file(source, traced_assert_source) or { panic(err) }
	os.write_file(makefile, traced_makefile) or { panic(err) }
	targets := ['check.v']
	defer { unsafe { (&array(&targets)).free() } }
	for _ in 0 .. 4 {
		full := run_on_dir_with_options(root, cfg, '', RunOptions{
			trace: true
		})
		assert full.findings.len == 1
		assert full.findings[0].related.len == 4
		assert full.trace_limits.len == 2
		release_traced_report(full)
		selected := run_on_files_with_options(root, cfg, '', targets, RunOptions{
			trace: true
		})
		assert selected.findings.len == 1
		assert selected.findings[0].related.len == 4
		release_traced_report(selected)
	}
}

fn release_build_analysis(analysis rules.BuildProdAnalysis) {
	unsafe {
		for loc in analysis.origins {
			loc.role.free()
			loc.file.free()
			loc.message.free()
		}
		analysis.origins.free()
		for limit in analysis.limits {
			limit.code.free()
			limit.file.free()
			limit.message.free()
		}
		analysis.limits.free()
	}
}

// No engine arena here: the public build search has to reclaim everything itself.
fn test_build_prod_search_is_reclaimed_without_an_arena() {
	// Duplicate recipes, joined += values, make functions, scripts and enough hits to grow arrays.
	makefiles := [
		'build:\n\tv -prod .\n',
		'FLAGS = -prod\na:\n\tv $(FLAGS) .\n\tv $(FLAGS) .\n\t./build.sh\n\t./build.sh\n',
		traced_makefile,
		'F = -cg\nF += -prod\nrel: F += -gc none\nrel:\n\tv $(F) -prod -prod -prod -prod -prod -prod -prod -prod -prod .\n',
		'M = $(if $(R),-prod)\nF = $(M) -prod\na:\n\tv $(F) $(if $(R),-prod) .\nb:\n\tv $(F) .\n',
		'build:\n\tv .\n',
	]!
	for makefile in makefiles {
		sources := {
			'Makefile': makefile
		}
		for _ in 0 .. 10 {
			uses_prod := rules.build_sources_use_prod(sources)
			analysis := rules.analyze_build_prod(sources)
			assert analysis.uses_prod == uses_prod
			release_build_analysis(analysis)
		}
		unsafe { sources.free() }
	}
}

// Parameters, views, shallow clones, guards, borrowed appends, cleared slices and
// loop element frees across branches, fallbacks and deferred exits.
const traced_slice_flow_source = 'module demo
fn borrow(xs []string, a string, pick bool) ! {
	mut out := xs.clone()
	defer { unsafe { out.free() } }
	out << a
	if pick {
		out = xs[..1]
		return
	}
	if head := xs[..1] {
		unsafe { head.free() }
	}
	risky() or { out << a }
	risky()!
	out.clear()
	out << a
	out << a
	out << a
	out << a
}
fn release(src string, n int) {
	mut xs := src.split(",")
	for i, x in xs {
		if i == 1 {
			unsafe { x.free() }
			break
		} else if i == 2 {
			unsafe { xs[i].free() }
			continue
		}
		defer { unsafe { x.free() } }
	}
	unsafe { xs.free() }
	xs.clear()
	for x in xs {
		unsafe { x.free() }
	}
	unsafe { xs.free() }
}
fn parameter(xs []string) {
	unsafe { xs.free() }
}
'

fn traced_slice_flow_policy() config.Policy {
	return config.Policy{
		version: 2
		gc_none: true
		rules:   {
			'mem-borrowed-slice-uaf': config.Severity.error
			'mem-elem-deep-free-uaf': config.Severity.error
		}
	}
}

fn test_traced_slice_flows_are_reclaimed_serial_and_parallel() {
	policy := traced_slice_flow_policy()
	sources := {
		'a/check.v': traced_slice_flow_source
		'b/check.v': traced_slice_flow_source
	}
	build := map[string]string{}
	defer {
		unsafe {
			policy.rules.free()
			sources.free()
			build.free()
		}
	}
	for jobs in [1, 2, 1, 2] {
		rep := run_on_memory_with_options(policy, sources, build, '', RunOptions{
			max_jobs: jobs
			trace:    true
		})
		assert rep.findings.len == 10
		for f in rep.findings {
			assert f.reason in ['borrowed-slice', 'elem-deep-free']
			assert f.related.len > 0
			assert f.related_ordered
		}
		json := format_json(rep)
		sarif := format_sarif(rep)
		unsafe {
			json.free()
			sarif.free()
		}
		release_traced_report(rep)
	}
}

// No engine arena around the check: the rule pass has to reclaim its trace itself.
fn test_traced_slice_flows_are_reclaimed_without_an_arena() {
	policy := traced_slice_flow_policy()
	mut inputs := arena.new()
	defer { inputs.free() }
	inputs.push()
	mut p := parser.Parser.new(&pref.Preferences{
		is_fmt:                         true
		preserve_comptime_conditionals: true
	})
	payload := flat.begin_payload_scope()
	ast := p.parse_text('check.v', traced_slice_flow_source)
	sources := {
		'check.v': traced_slice_flow_source
	}
	// The unused cross-file facts are inputs too; only the check runs outside.
	mut storage := rules.StorageProgram{}
	plain := rules.FileLintContext{}
	traced := rules.FileLintContext{
		trace: true
	}
	inputs.pop()
	defer {
		flat.end_payload_scope(payload)
		unsafe { policy.rules.free() }
	}
	for trace in [false, true, true] {
		findings := rules.check_parsed_file('', 'check.v', traced_slice_flow_source, ast,
			unsafe { nil }, sources, policy, mut storage, if trace { traced } else { plain })
		assert findings.len == 5
		for f in findings {
			assert (f.related.len > 0) == trace
			f.free_trace()
			unsafe { f.fingerprint.free() }
		}
		unsafe { findings.free() }
	}
}
