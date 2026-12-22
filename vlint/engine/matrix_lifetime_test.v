module engine

import arena
import os
import vlint.config

fn release_matrix_report(rep RunReport) {
	rep.free_matrix()
	rep.free_trace()
	unsafe {
		for f in rep.findings {
			f.file.free()
			f.message.free()
			f.fingerprint.free()
		}
		rep.findings.free()
		rep.error_code.free()
		rep.error_message.free()
	}
}

const matrix_lifetime_policy = 'version = 2\n[profile]\ngc_none = true\nv_version = "0.5.3"\n[paths]\ninclude = ["**/*.v"]\nbuild_files = ["Makefile"]\n[rules.build]\nbuild-prod-assert-hazard = "warn"\n[rules.ffi]\nffi-float-cast-unchecked = "error"\n[rules.memory]\nmem-push-free-uaf = "error"\n[[matrix]]\nname = "dev"\nprod = false\n[[matrix]]\nname = "gc"\ngc_none = false\n[[matrix]]\nname = "old"\nv_version = "0.5.2"\nprod = true\n[[matrix]]\nname = "manual"\n'

const lifetime_assert_source = 'module demo\nfn check(n int) {\n\tassert n > 0\n}\n'

const lifetime_suppressed_source = 'module demo\nfn check(n int) {\n\t// vlint:allow(build-prod-assert-hazard): startup only\n\tassert n > 0\n}\n'

const lifetime_push_free_source = 'module demo\nfn collect(src string) []string {\n\tmut items := []string{}\n\titem := src.clone()\n\titems << item\n\tunsafe { item.free() }\n\treturn items\n}\n'

fn test_matrix_runs_are_reclaimed_serial_and_parallel() {
	previous_jobs := os.getenv('VJOBS')
	// vlint:allow(build-test-global-hazard): runtime.nr_jobs reads only the process environment
	os.setenv('VJOBS', '4', true)
	defer {
		// vlint:allow(build-test-global-hazard): restores the caller's VJOBS value
		os.setenv('VJOBS', previous_jobs, true)
		unsafe { previous_jobs.free() }
	}
	// A policy has no destructor, so it lives in its own arena.
	mut parsed := arena.new()
	defer { parsed.free() }
	parsed.push()
	policy := config.parse_policy(matrix_lifetime_policy) or { panic(err) }
	parsed.pop()
	mut sources := {
		'alpha/a.v': lifetime_assert_source
		'alpha/b.v': lifetime_suppressed_source
		'alpha/c.v': lifetime_push_free_source
		'beta/a.v':  lifetime_assert_source
		'beta/b.v':  lifetime_assert_source
		'beta/c.v':  lifetime_assert_source
		'delta/a.v': lifetime_assert_source
		'delta/b.v': lifetime_assert_source
		'delta/c.v': lifetime_assert_source
		'gamma/a.v': lifetime_assert_source
		'gamma/b.v': lifetime_assert_source
		'gamma/c.v': lifetime_assert_source
	}
	build := {
		'Makefile': 'build:\n\tv -prod -o app . && ./pack.sh\n'
	}
	defer {
		unsafe {
			sources.free()
			build.free()
		}
	}
	for jobs in [1, 4, 1, 4] {
		rep := run_matrix_on_memory(policy, sources, build, '', RunOptions{
			max_jobs: jobs
			trace:    true
		})
		assert rep.findings.len == 11
		assert rep.matrix.len == 4
		assert rep.suppressed_count == 1
		assert rep.trace_limits.len == 1
		for f in rep.findings {
			if f.rule_id == 'mem-push-free-uaf' {
				assert f.profiles.len == 3
				assert f.not_checked.len == 1
			} else {
				assert f.profiles.len == 3
				assert f.not_checked.len == 0
			}
		}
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
		release_matrix_report(rep)
	}
}

fn test_matrix_runs_from_disk_are_reclaimed() {
	// V 0.5.3 os.mkdir_all and os.getwd leak under -gc none, so the scratch
	// directory is made with plain libc calls below the .build directory.
	pid := os.getpid().str()
	root := '.build/vlint-matrix-lifetime-' + pid
	policy_path := root + '/vlint.toml'
	source_path := root + '/a.v'
	assert unsafe { C.mkdir(&char(root.str), 0o755) } == 0
	defer {
		unsafe {
			os.rm(policy_path) or { err.free() }
			os.rm(source_path) or { err.free() }
			C.rmdir(&char(root.str))
			source_path.free()
			policy_path.free()
			root.free()
			pid.free()
		}
	}
	os.write_file(policy_path, matrix_lifetime_policy) or { panic(err) }
	os.write_file(source_path, lifetime_push_free_source) or { panic(err) }
	for _ in 0 .. 4 {
		rep := run_matrix(root, policy_path, RunOptions{
			trace: true
		})
		assert rep.exit_code == 1
		assert rep.findings.len == 1
		release_matrix_report(rep)
		missing := run_matrix(root, root, RunOptions{})
		assert missing.error_code == 'VL-E001'
		release_matrix_report(missing)
	}
}
