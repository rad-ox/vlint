module engine

import os

fn release_compared_report(rep RunReport) {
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

const compared_loop_source = 'module demo\nfn work(xs []string) int {\n\tmut n := 0\n\tfor s in xs {\n\t\tn += s.split(",").len\n\t}\n\treturn n\n}\n'

const compared_assert_source = 'module demo\nfn check(n int) {\n\tassert n > 0\n}\n'

const compared_base_policy = 'version = 2\n[profile]\ngc_none = true\n[paths]\ninclude = ["**/*.v"]\nbuild_files = ["Makefile"]\n[rules.build]\nbuild-prod-assert-hazard = "warn"\n'

// The head policy adds a rule, so every replay runs.
const compared_head_policy = compared_base_policy + 'build-prod-lto-perf = "warn"\n[rules.memory]\nmem-loop-alloc = "error"\n'

const compared_files = ['base/vlint.toml', 'base/Makefile', 'base/assert.v', 'base/work.v',
	'head/vlint.toml', 'head/Makefile', 'head/assert.v', 'head/loop.v', 'head/broken.v']!

fn compared_path(root string, name string) string {
	return root + '/' + name
}

fn write_compared_file(root string, name string, content string) {
	path := compared_path(root, name)
	defer { unsafe { path.free() } }
	os.write_file(path, content) or { panic(err) }
}

fn test_compare_runs_are_reclaimed_serial_and_parallel() {
	// V 0.5.3 os.mkdir_all, os.rmdir_all and os.getwd leak under -gc none, so the
	// scratch directories are made with plain libc calls below the .build directory.
	pid := os.getpid().str()
	root := '.build/vlint-compare-lifetime-' + pid
	base := root + '/base'
	head := root + '/head'
	assert unsafe { C.mkdir(&char(root.str), 0o755) } == 0
	assert unsafe { C.mkdir(&char(base.str), 0o755) } == 0
	assert unsafe { C.mkdir(&char(head.str), 0o755) } == 0
	defer {
		unsafe {
			for name in compared_files {
				path := compared_path(root, name)
				os.rm(path) or { err.free() }
				path.free()
			}
			C.rmdir(&char(base.str))
			C.rmdir(&char(head.str))
			C.rmdir(&char(root.str))
			pid.free()
			root.free()
			base.free()
			head.free()
		}
	}
	write_compared_file(root, 'base/vlint.toml', compared_base_policy)
	write_compared_file(root, 'base/Makefile', 'build:\n\tv -o app .\n')
	write_compared_file(root, 'base/assert.v', compared_assert_source)
	write_compared_file(root, 'base/work.v', compared_loop_source)
	write_compared_file(root, 'head/vlint.toml', compared_head_policy)
	write_compared_file(root, 'head/Makefile', 'FLAGS = -prod\nbuild:\n\tv $(FLAGS) -o app . && ./pack.sh\n')
	write_compared_file(root, 'head/assert.v', compared_assert_source)
	write_compared_file(root, 'head/loop.v', compared_loop_source)

	for jobs in [1, 4, 1, 4] {
		for trace in [false, true]! {
			rep := run_compare(base, head, '', RunOptions{
				max_jobs: jobs
				trace:    trace
			})
			assert rep.error_code == ''
			assert rep.compare.added == 2
			assert rep.compare.policy == 1
			assert rep.findings.len == 3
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
			release_compared_report(rep)
		}
	}
	// Failure paths: an unparsed file, a missing base and a missing policy.
	write_compared_file(root, 'head/broken.v', 'module demo\nfn broken( {\n')
	missing := root + '/none'
	defer { unsafe { missing.free() } }
	for _ in 0 .. 4 {
		unparsed := run_compare(base, head, '', RunOptions{})
		assert unparsed.error_code == 'VL-E006'
		release_compared_report(unparsed)
		absent := run_compare(missing, head, '', RunOptions{})
		assert absent.error_code == 'VL-E003'
		release_compared_report(absent)
		unconfigured := run_compare(base, head, missing, RunOptions{})
		assert unconfigured.error_code == 'VL-E001'
		release_compared_report(unconfigured)
	}
}
