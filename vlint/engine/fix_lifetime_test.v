module engine

import os

fn C.unlink(&char) i32

fn lifetime_external_edit(root string) {
	path := root + '/check.v'
	os.write_file(path, 'module demo\n') or { panic(err) }
	unsafe { path.free() }
}

fn test_fix_runs_are_reclaimed() {
	// V 0.5.3 os.mkdir_all, os.rmdir_all and os.getwd leak under -gc none, so the
	// scratch directory is made with plain libc calls below the .build directory.
	pid := os.getpid().str()
	root := '.build/vlint-fix-lifetime-' + pid
	cfg := root + '/vlint.toml'
	source := root + '/check.v'
	sibling := root + '/sibling.v'
	broken := root + '/broken.v'
	link := root + '/link.v'
	assert unsafe { C.mkdir(&char(root.str), 0o755) } == 0
	defer {
		unsafe {
			os.rm(cfg) or {}
			os.rm(source) or {}
			os.rm(sibling) or {}
			// broken and link are already gone: a failing os.rm leaks its error.
			C.unlink(&char(broken.str))
			C.unlink(&char(link.str))
			C.rmdir(&char(root.str))
			pid.free()
			root.free()
			cfg.free()
			source.free()
			sibling.free()
			broken.free()
			link.free()
		}
	}
	os.write_file(cfg, 'version = 2\n[profile]\ngc_none = true\n[paths]\ninclude = ["**/*.v"]\n[rules.memory]\nmem-loop-alloc = "error"\nmem-copy-zero-len-bug = "error"\nmem-range-clone-leak = "error"\nmem-map-key-clone-leak = "error"\n[[matrix]]\nname = "gc"\ngc_none = false\n[[matrix]]\nname = "manual"\n') or {
		panic(err)
	}
	stale := 'module demo\nimport arrays\n// vlint:allow(mem-loop-alloc): old\nfn f(src []int) []int {\n\tmut dst := []int{cap: src.len}\n\tarrays.copy(mut dst, src)\n\treturn dst\n}\n'
	other := 'module demo\r\n// vlint:allow(mem-loop-alloc): old\r\nfn g() {}\r\n// vlint:allow(mem-loop-alloc): old'
	// A directive after a bodyless C declaration, and clones with and without a suggestion.
	clones := 'module demo\nfn C.demo_fn() int\n// vlint:allow(mem-loop-alloc): old\nfn h(mut m map[string]int, s string, k string) {\n\tm[k.clone()] = 1\n\t_ = k.clone() in m\n\t_ = m[s[1..].clone()]\n\t_ = s[1..] .clone()\n}\n'
	extra := root + '/clones.v'
	defer {
		unsafe {
			os.rm(extra) or {}
			extra.free()
		}
	}
	for _ in 0 .. 4 {
		os.write_file(source, stale) or { panic(err) }
		os.write_file(sibling, other) or { panic(err) }
		os.write_file(extra, clones) or { panic(err) }
		for apply in [false, true, true]! {
			rep := run_fix(root, cfg, FixOptions{
				apply: apply
			})
			assert rep.ok
			assert rep.suggestion_count == 4
			json := format_fix_json(rep)
			text := format_fix_text(rep)
			assert json.len > 0 && text.len > 0
			unsafe {
				json.free()
				text.free()
			}
			rep.free()
		}

		os.write_file(source, stale) or { panic(err) }
		refused := run_fix(root, cfg, FixOptions{
			apply:        true
			before_write: lifetime_external_edit
		})
		assert refused.error_code == 'VL-E007'
		refused.free()

		buffer := run_fix_on_buffer(root, cfg, 'check.v', stale, FixOptions{})
		assert buffer.fix_count == 1
		assert buffer.diff.len > 0
		buffer.free()

		for path in ['', '../outside.v', '.', 'check.v/a.v']! {
			failed := run_fix_on_buffer(root, cfg, path, stale, FixOptions{})
			assert failed.exit_code == 2
			failed.free()
		}

		os.write_file(broken, 'module demo\nfn broken( {\n') or { panic(err) }
		unparsed := run_fix(root, cfg, FixOptions{
			apply: true
		})
		assert unparsed.error_code == 'VL-E007'
		unparsed.free()
		os.rm(broken) or { panic(err) }

		$if !windows {
			os.write_file(source, stale) or { panic(err) }
			os.symlink('check.v', link) or { panic(err) }
			linked := run_fix(root, cfg, FixOptions{
				apply: true
			})
			assert linked.error_code == 'VL-E007'
			linked.free()
			os.rm(link) or { panic(err) }
		}

		missing := run_fix(root, broken, FixOptions{})
		assert missing.exit_code == 2
		missing.free()
		unreadable := fix_input_failure('stdin: closed')
		assert unreadable.error_code == 'VL-E007'
		unreadable.free()
	}
}
