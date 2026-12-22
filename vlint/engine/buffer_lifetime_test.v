module engine

import os

fn release_buffer_report(rep RunReport) {
	rep.free_trace()
	unsafe {
		for f in rep.findings {
			f.file.free()
			f.message.free()
			f.fingerprint.free()
		}
		rep.findings.free()
		rep.silenced.free()
		rep.error_code.free()
		rep.error_message.free()
	}
}

fn test_buffer_runs_are_reclaimed() {
	// V 0.5.3 os.mkdir_all, os.rmdir_all and os.getwd leak under -gc none, so the
	// scratch directory is made with plain libc calls below the .build directory.
	pid := os.getpid().str()
	root := '.build/vlint-buffer-lifetime-' + pid
	cfg := root + '/vlint.toml'
	source := root + '/check.v'
	sibling := root + '/sibling.v'
	makefile := root + '/Makefile'
	assert unsafe { C.mkdir(&char(root.str), 0o755) } == 0
	defer {
		unsafe {
			os.rm(cfg) or {}
			os.rm(source) or {}
			os.rm(sibling) or {}
			os.rm(makefile) or {}
			C.rmdir(&char(root.str))
			pid.free()
			root.free()
			cfg.free()
			source.free()
			sibling.free()
			makefile.free()
		}
	}
	os.write_file(cfg, 'version = 2\n[profile]\ngc_none = true\n[paths]\ninclude = ["**/*.v"]\nexclude = ["excluded.v"]\nbuild_files = ["Makefile"]\n[rules.build]\nbuild-prod-assert-hazard = "warn"\n') or {
		panic(err)
	}
	os.write_file(source, 'module demo\n') or { panic(err) }
	os.write_file(sibling, 'module demo\nfn sibling() {}\n') or { panic(err) }
	os.write_file(makefile, 'build:\n\tv .\n') or { panic(err) }

	content := 'module demo\nfn check(n int) {\n\tassert n > 0\n\t// vlint:allow(build-prod-assert-hazard): startup only\n\tassert n > 1\n}\n'
	prod := 'build:\n\tv -prod .\n\t./pack.sh\n'
	for _ in 0 .. 4 {
		// Only the buffer copy of the Makefile turns -prod on.
		quiet := run_on_buffer(root, cfg, '', 'check.v', content)
		assert quiet.ok
		assert quiet.findings.len == 0
		release_buffer_report(quiet)

		build := run_on_buffer_with_options(root, cfg, '', 'Makefile', prod, RunOptions{
			trace: true
		})
		assert build.ok
		assert build.trace_limits.len == 1
		release_buffer_report(build)
	}
	os.write_file(makefile, prod) or { panic(err) }
	for _ in 0 .. 4 {
		for path in ['check.v', 'unsaved.v']! {
			rep := run_on_buffer_with_options(root, cfg, '', path, content, RunOptions{
				trace:              true
				check_suppressions: true
			})
			assert rep.findings.len == 1
			assert rep.findings[0].related.len > 0
			assert rep.suppressed_count == 1
			release_buffer_report(rep)
		}
		excluded := run_on_buffer(root, cfg, '', 'excluded.v', content)
		assert excluded.ok
		release_buffer_report(excluded)
		for path in ['', '../outside.v', 'missing/a.v', 'check.v/a.v', '.', 'sub/']! {
			failed := run_on_buffer(root, cfg, '', path, content)
			assert failed.exit_code == 2
			release_buffer_report(failed)
		}
	}
}
