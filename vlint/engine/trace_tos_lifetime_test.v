module engine

import os
import vlint.config

// One variable origin, a reassigned one, an inline view, and a suppressed and a
// baselined finding, so that kept and discarded traces are both released.
const tos_lifetime_source = 'module demo
fn C.puts(s &char) i32

fn show(p &u8, n int) {
	mut v := unsafe { tos(p, n) }
	v = unsafe { tos(p, n - 1) }
	C.puts(v.str)
	C.puts(unsafe { tos(p, n) }.str)
	// vlint:allow(ffi-tos-c-call-hazard): the buffer is NUL-terminated
	C.puts(v.str)
}
'

fn release_tos_report(rep RunReport) {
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

fn test_traced_tos_runs_are_reclaimed_serial_and_parallel() {
	previous_jobs := os.getenv('VJOBS')
	// vlint:allow(build-test-global-hazard): runtime.nr_jobs reads only the process environment
	os.setenv('VJOBS', '4', true)
	defer {
		// vlint:allow(build-test-global-hazard): restores the caller's VJOBS value
		os.setenv('VJOBS', previous_jobs, true)
		unsafe { previous_jobs.free() }
	}
	policy := config.Policy{
		version: 2
		gc_none: true
		rules:   {
			'ffi-tos-c-call-hazard': config.Severity.error
		}
	}
	mut sources := {
		'alpha/a.v': tos_lifetime_source
		'beta/a.v':  tos_lifetime_source
		'delta/a.v': tos_lifetime_source
		'gamma/a.v': tos_lifetime_source
	}
	build := map[string]string{}
	fingerprint := config.make_fingerprint('beta/a.v', 'ffi-tos-c-call-hazard', 'C.puts(v.str)')
	baseline := '{"file":"beta/a.v","rule_id":"ffi-tos-c-call-hazard","fingerprint":"' + fingerprint +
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
		assert rep.suppressed_count == 4
		assert rep.baseline_suppressed_count == 1
		assert rep.findings.len == 7
		mut origins := 0
		for f in rep.findings {
			assert f.reason == 'tos-view'
			origins += f.related.len
		}
		assert origins == 3
		text := format_text(rep)
		json := format_json(rep)
		sarif := format_sarif(rep)
		github := format_github(rep)
		unsafe {
			text.free()
			json.free()
			sarif.free()
			github.free()
		}
		release_tos_report(rep)

		plain := run_on_memory_with_options(policy, sources, build, baseline, RunOptions{
			max_jobs: jobs
		})
		assert plain.findings.len == 7
		release_tos_report(plain)
	}
}
