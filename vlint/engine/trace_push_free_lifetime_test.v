module engine

import arena
import v.flat
import v.parser
import v.pref
import vlint.config
import vlint.rules

// Branches, loops with breaks, deferred and fallible exits, local destinations,
// map stores and enough stores and frees to grow every trace array and map.
const push_free_lifetime_source = 'module demo
fn earlier(flag bool) int { if flag { return 1 } else { return 2 } }
fn mixed(src string, mut out []string, mut m map[int]string, n int) ! {
	mut item := src.clone()
	defer { unsafe { item.free() } }
	for i in 0 .. n {
		if i == 1 {
			out << item
			break
		} else if i == 2 {
			m[i] = item
			continue
		}
		item = src.to_upper()
	}
	risky() or {
		out << item
		return
	}
	risky()!
	if x := maybe() {
		out << x
		unsafe { x.free() }
	}
	mut local := []string{cap: 1}
	local << item
}
fn many(src string, mut out []string) {
	a := src.clone()
	b := src.clone()
	c := src.clone()
	d := src.clone()
	e, f := unsafe { a }, src[1..]
	out << a
	out << b
	out << c
	out << d
	out << a
	out << a
	out << a
	out << a
	out << a
	out << a
	out << a
	out << a
	out << a
	out << a
	out << a
	out << a
	unsafe { a.free() }
	unsafe { b.free() }
	unsafe { c.free() }
	unsafe { d.free() }
}
'

fn push_free_lifetime_policy() config.Policy {
	return config.Policy{
		version: 2
		gc_none: true
		rules:   {
			'mem-push-free-uaf': config.Severity.error
		}
	}
}

fn release_push_free_report(rep RunReport) {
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

fn test_push_free_traced_runs_are_reclaimed() {
	policy := push_free_lifetime_policy()
	sources := {
		'a/check.v': push_free_lifetime_source
		'b/check.v': push_free_lifetime_source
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
		assert rep.findings.len == 12
		for f in rep.findings {
			assert f.related.len > 0
			assert f.related_ordered
		}
		json := format_json(rep)
		sarif := format_sarif(rep)
		unsafe {
			json.free()
			sarif.free()
		}
		release_push_free_report(rep)
	}
}

// No engine arena around the check: the rule pass has to reclaim its trace itself.
fn test_push_free_trace_is_reclaimed_without_an_arena() {
	policy := push_free_lifetime_policy()
	mut inputs := arena.new()
	defer { inputs.free() }
	inputs.push()
	mut p := parser.Parser.new(&pref.Preferences{
		is_fmt:                         true
		preserve_comptime_conditionals: true
	})
	payload := flat.begin_payload_scope()
	ast := p.parse_text('check.v', push_free_lifetime_source)
	sources := {
		'check.v': push_free_lifetime_source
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
		findings := rules.check_parsed_file('', 'check.v', push_free_lifetime_source, ast, unsafe { nil },
			sources, policy, mut storage, if trace { traced } else { plain })
		assert findings.len == 6
		for f in findings {
			assert (f.related.len > 0) == trace
			f.free_trace()
			unsafe { f.fingerprint.free() }
		}
		unsafe { findings.free() }
	}
}
