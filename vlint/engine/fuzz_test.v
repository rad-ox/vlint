module engine

import arena
import os
import strconv
import strings
import vlint.config

struct FuzzRng {
mut:
	state u64
}

fn new_fuzz_rng(seed u64) FuzzRng {
	return FuzzRng{
		state: if seed == 0 { u64(0x9e3779b97f4a7c15) } else { seed }
	}
}

fn (mut r FuzzRng) next_u64() u64 {
	mut x := r.state
	x ^= x >> 12
	x ^= x << 25
	x ^= x >> 27
	r.state = x
	return x * u64(0x2545f4914f6cdd1d)
}

fn (mut r FuzzRng) intn(n int) int {
	if n <= 1 {
		return 0
	}
	return int(r.next_u64() % u64(n))
}

fn fuzz_seed() u64 {
	raw := os.getenv('FUZZ_SEED')
	defer { unsafe { raw.free() } }
	if raw == '' {
		return u64(0x564c494e54)
	}
	return strconv.parse_uint(raw, 0, 64) or {
		msg := err.msg()
		unsafe {
			err.free()
			msg.free()
		}
		u64(0x564c494e54)
	}
}

fn fuzz_iters(default_iters int) int {
	raw := os.getenv('FUZZ_ITERS')
	defer { unsafe { raw.free() } }
	if raw == '' {
		return default_iters
	}
	n := strconv.parse_int(raw, 10, 32) or {
		msg := err.msg()
		unsafe {
			err.free()
			msg.free()
		}
		return default_iters
	}
	return if n > 0 { int(n) } else { default_iters }
}

fn fuzz_mutate_bytes(seed_text string, mut rng FuzzRng, ops int) string {
	mut buf := []u8{cap: seed_text.len + 64}
	unsafe { buf.flags.set(.noslices) }
	for b in seed_text {
		buf << b
	}
	tokens := [
		'\n',
		'\r\n',
		'(',
		')',
		'{',
		'}',
		'[',
		']',
		'/*',
		'*/',
		'// vlint:allow(mem-loop-alloc)\n',
		'for { i = (i + 1) % t.len }\n',
		"println('v=\${x}')\n",
		'.next',
		'== true',
		'== false',
		'continue\n',
		'break\n',
		'exit(1)\n',
		'panic("x")\n',
		'unsafe { ',
		' or { ',
		'***',
		'/**/',
		'""',
		"'",
		'\\',
	]!
	for _ in 0 .. ops {
		choice := rng.intn(5)
		if choice == 0 && buf.len > 0 {
			// Flip one byte.
			idx := rng.intn(buf.len)
			buf[idx] = u8(32 + rng.intn(95))
		} else if choice == 1 && buf.len > 4 {
			// Delete a small slice.
			start := rng.intn(buf.len - 1)
			mut del := 1 + rng.intn(16)
			if start + del > buf.len {
				del = buf.len - start
			}
			for i := start; i + del < buf.len; i++ {
				buf[i] = buf[i + del]
			}
			buf.trim(buf.len - del)
		} else if choice == 2 && buf.len > 4 {
			// Truncate at random offset.
			buf.trim(1 + rng.intn(buf.len - 1))
		} else if choice == 3 && buf.len < 4096 {
			// Insert a structural token.
			tok := tokens[rng.intn(tokens.len)]
			pos := if buf.len == 0 { 0 } else { rng.intn(buf.len) }
			old_len := buf.len
			for _ in 0 .. tok.len {
				buf << 0
			}
			for i := old_len - 1; i >= pos; i-- {
				buf[i + tok.len] = buf[i]
			}
			for j in 0 .. tok.len {
				buf[pos + j] = tok[j]
			}
		} else if buf.len > 2 && buf.len < 4096 {
			// Duplicate a short segment.
			start := rng.intn(buf.len)
			mut span := 1 + rng.intn(24)
			if start + span > buf.len {
				span = buf.len - start
			}
			for k in 0 .. span {
				buf << buf[start + k]
			}
		}
	}
	out := buf.bytestr()
	unsafe { buf.free() }
	return out
}

fn free_policy(pol config.Policy) {
	unsafe {
		pol.v_version.free()
		pol.rules.free()
		pol.include.free()
		pol.exclude.free()
		pol.build_files.free()
		pol.non_owning_string_sinks.free()
		pol.owned_string_slice_ctors.free()
		pol.nonowning_containers.free()
		pol.banned_io_globs.free()
		pol.vlib_c_symbols.free()
		pol.baseline_path.free()
		for ov in pol.overrides {
			ov.glob.free()
			ov.rules.free()
		}
		pol.overrides.free()
		for m in pol.matrix {
			m.name.free()
			m.v_version.free()
		}
		pol.matrix.free()
	}
}

fn test_fuzz_policy_parser_and_globs() {
	seed := fuzz_seed()
	iters := fuzz_iters(24)
	mut rng := new_fuzz_rng(seed)
	base_policies := [
		'version = 2\n[profile]\ngc_none = true\nv_version = "0.5.3"\n[paths]\ninclude = ["**/*.v"]\n[rules.memory]\nmem-loop-alloc = "error"\n',
		'version = 2\n[profile]\ngc_none = false\n[[matrix]]\nname = "a"\ngc_none = true\nv_version = "0.5.3"\n[[override]]\nglob = "**/*_test.v"\nrules = { mem-loop-alloc = "off" }\n',
		'version = 2\n[rules]\nmem-probe-loop-hazard = "warn"\nmem-interp-sink-leak = "off"\n',
	]!
	for i in 0 .. iters {
		base := base_policies[i % base_policies.len]
		mutated := fuzz_mutate_bytes(base, mut rng, 1 + rng.intn(6))
		if checked := config.parse_policy_strict(mutated) {
			free_policy(checked.policy)
			unsafe {
				(&array(&checked.enabled_rules)).free()
				(&array(&checked.disabled_rules)).free()
				(&array(&checked.version_gated_rules)).free()
			}
		} else {
			msg := err.msg()
			unsafe {
				err.free()
				msg.free()
			}
		}
		unsafe { mutated.free() }

		// Fuzz glob matcher including multi-wildcard patterns.
		mut pat_sb := strings.new_builder(48)
		mut path_sb := strings.new_builder(48)
		pieces := ['**/', '*', '?', 'a', 'b', '/', '.v', '_test.v', 'src/', 'dir/']!
		plen := 2 + rng.intn(10)
		for _ in 0 .. plen {
			pat_sb.write_string(pieces[rng.intn(pieces.len)])
		}
		tlen := 2 + rng.intn(10)
		for _ in 0 .. tlen {
			path_sb.write_string(pieces[rng.intn(pieces.len)])
		}
		pat := pat_sb.str()
		path := path_sb.str()
		_ = config.match_glob(pat, path)
		unsafe {
			pat_sb.free()
			path_sb.free()
			pat.free()
			path.free()
		}

		// Fuzz version range parser.
		vseeds := ['0.5.3', '>=0.5.0', '0.5.0..0.5.3', '<0.5.4', 'all', '99999.0.1']!
		vmut := fuzz_mutate_bytes(vseeds[i % vseeds.len], mut rng, 1 + rng.intn(4))
		if _ := config.parse_v_version_range(vmut) {
		} else {
			msg := err.msg()
			unsafe {
				err.free()
				msg.free()
			}
		}
		unsafe { vmut.free() }
	}
}

fn fuzz_release_report(rep RunReport) {
	rep.free_trace()
	unsafe {
		for f in rep.findings {
			f.file.free()
			f.message.free()
			f.fingerprint.free()
			f.profiles.free()
			f.not_checked.free()
		}
		rep.findings.free()
		for row in rep.matrix {
			row.name.free()
			row.v_version.free()
		}
		rep.matrix.free()
	}
}

fn fuzz_fix_on_memory(pol config.Policy, path string, content string) FixReport {
	mut scope := arena.new()
	defer { scope.free() }
	scope.push()
	report := fix_inputs(pol, FixInputs{
		v_sources: {
			path: content
		}
	}, FixOptions{
		apply:    false
		max_jobs: 1
	})
	scope.pop()
	return retain_fix_report(report)
}

fn fuzz_all_rules_policy() config.Policy {
	ids := config.known_rule_ids()
	mut rule_map := map[string]config.Severity{}
	for id in ids {
		rule_map[id] = .warn
	}
	unsafe { ids.free() }
	return config.Policy{
		version:   2
		gc_none:   true
		prod:      true
		v_version: '0.5.3'
		v_range:   config.parse_v_version_range('0.5.3') or { panic(err) }
		rules:     rule_map
	}
}

fn test_fuzz_engine_all_rules_and_formatters() {
	seed := fuzz_seed()
	iters := fuzz_iters(24)
	mut rng := new_fuzz_rng(seed ^ u64(0x1111))
	policy := fuzz_all_rules_policy()
	defer { unsafe { policy.rules.free() } }
	corpus := [
		'module demo\nfn probe(t []int, key int) int {\n\tmut i := key % t.len\n\tfor {\n\t\tslot := t[i]\n\t\tif slot < 0 { return -1 }\n\t\tif slot != key { i = (i + 1) % t.len; continue }\n\t\treturn i\n\t}\n}\n',
		"module main\nfn main() {\n\tx := 1\n\tprintln('v=\${x}')\n\tif x > 0 { eprintln('bad \${x}'); exit(1) }\n}\n",
		'module demo\nfn drain(mut m map[int]int) int {\n\tfor k, _ in m {\n\t\tm.delete(k)\n\t\treturn k\n\t}\n\treturn 0\n}\n',
		"module demo\n// vlint:allow(mem-loop-alloc): ok\nfn loop(xs []string) int {\n\tmut n := 0\n\tfor s in xs { n += s.split(',').len }\n\treturn n\n}\n",
		"module demo\nimport arrays\nfn cp(src []int) {\n\tmut dst := []int{cap: src.len}\n\tarrays.copy(mut dst, src)\n\tmatch src.len {\n\t\t0, 1 { println('s=\${src.len}') }\n\t\telse {}\n\t}\n}\n",
	]!
	build := map[string]string{}
	empty_targets := map[string]bool{}
	defer {
		unsafe {
			build.free()
			empty_targets.free()
		}
	}
	for i in 0 .. iters {
		base := corpus[i % corpus.len]
		mutated := fuzz_mutate_bytes(base, mut rng, 1 + rng.intn(6))
		sources := {
			'fuzz.v': mutated
		}
		rep := run_on_root_filtered('', policy, sources, build, '', false, empty_targets,
			RunOptions{
				max_jobs: 1
				trace:    i % 2 == 0
			})
		for f in rep.findings {
			assert f.line >= 1, 'seed=${seed} iter=${i}: invalid line ${f.line}'
			assert f.col >= 1, 'seed=${seed} iter=${i}: invalid col ${f.col}'
			assert f.rule_id.len > 0, 'seed=${seed} iter=${i}: empty rule_id'
		}
		txt := format_text(rep)
		jsn := format_json(rep)
		sarif := format_sarif(rep)
		assert jsn.starts_with('{') && sarif.starts_with('{')
		unsafe {
			txt.free()
			jsn.free()
			sarif.free()
			fuzz_release_report(rep)
			sources.free()
			mutated.free()
		}
	}
}

fn test_fuzz_fix_on_mutated_directives() {
	seed := fuzz_seed()
	iters := fuzz_iters(20)
	mut rng := new_fuzz_rng(seed ^ u64(0x2222))
	policy := fuzz_all_rules_policy()
	defer { unsafe { policy.rules.free() } }
	corpus := [
		'module demo\nfn a() {\n\t// vlint:allow(mem-loop-alloc): stale\n\tprintln("ok")\n}\n',
		'module demo\r\nimport arrays\r\nfn b(src []int) {\r\n\t/* note */ // vlint:allow(mem-loop-alloc): stale\r\n\tmut dst := []int{cap: src.len}\r\n\tarrays.copy(mut dst, src)\r\n}\r\n',
		'module demo\n// vlint:allow(mem-probe-loop-hazard): stale\nfn c(t []int) { _ = t }',
	]!
	for i in 0 .. iters {
		base := corpus[i % corpus.len]
		mutated := fuzz_mutate_bytes(base, mut rng, 1 + rng.intn(5))
		rep := fuzz_fix_on_memory(policy, 'fuzz_fix.v', mutated)
		for fix in rep.fixes {
			assert fix.line >= 1 && fix.end_line >= fix.line, 'seed=${seed} iter=${i}: invalid fix span'
		}
		ftxt := format_fix_text(rep)
		fjsn := format_fix_json(rep)
		assert fjsn.starts_with('{')
		unsafe {
			ftxt.free()
			fjsn.free()
			mutated.free()
		}
		rep.free()
	}
}

fn test_fuzz_parallel_engine_determinism() {
	seed := fuzz_seed()
	iters := fuzz_iters(8)
	mut rng := new_fuzz_rng(seed ^ u64(0x3333))
	policy := fuzz_all_rules_policy()
	defer { unsafe { policy.rules.free() } }
	template := "module m\nfn f(t []int, k int) int {\n\tmut i := k % t.len\n\tprintln('k=\${k}')\n\tfor {\n\t\tif t[i] == k { return i }\n\t\ti = (i + 1) % t.len\n\t}\n}\n"
	build := map[string]string{}
	empty_targets := map[string]bool{}
	defer {
		unsafe {
			build.free()
			empty_targets.free()
		}
	}
	for iter in 0 .. iters {
		mut sources := map[string]string{}
		for k in 0 .. 12 {
			body := fuzz_mutate_bytes(template, mut rng, 1 + rng.intn(3))
			path := 'd${k % 4}/f${k}.v'
			sources[path] = body
			unsafe { path.free() }
		}
		serial := run_on_root_filtered('', policy, sources, build, '', false, empty_targets,
			RunOptions{
				max_jobs: 1
				trace:    true
			})
		parallel := run_on_root_filtered('', policy, sources, build, '', false, empty_targets,
			RunOptions{
				max_jobs: 4
				trace:    true
			})
		assert serial.findings.len == parallel.findings.len, 'seed=${seed} iter=${iter}: serial=${serial.findings.len} parallel=${parallel.findings.len}'
		for idx, f in serial.findings {
			pf := parallel.findings[idx]
			assert f.file == pf.file && f.line == pf.line && f.col == pf.col
				&& f.rule_id == pf.rule_id, 'seed=${seed} iter=${iter}: mismatch at ${idx}'
		}
		fuzz_release_report(serial)
		fuzz_release_report(parallel)
		unsafe {
			for _, v in sources {
				v.free()
			}
			sources.free()
		}
	}
}
