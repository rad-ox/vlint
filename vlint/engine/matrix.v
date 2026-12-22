module engine

// --matrix: lint the sources once per [[matrix]] entry and report each finding once.
import arena
import strings
import vlint.config
import vlint.rules

// MatrixRow describes one linted entry in a matrix report.
pub struct MatrixRow {
pub:
	name      string
	gc_none   bool
	v_version string
	prod      bool // Whether -prod rules were active, declared or detected.
}

// MergedFinding is one finding of the matrix report and the entries that report it.
struct MergedFinding {
	finding config.Finding
	seq     int // First appearance, which orders findings that share a position.
mut:
	reported []int // Entry indexes in declaration order.
}

// run_matrix lints root once for every [[matrix]] entry of the policy, reading
// the sources once. A policy without entries fails closed. The report carries
// the largest suppressed and baselined counts of any entry.
pub fn run_matrix(root string, policy_path string, opts RunOptions) RunReport {
	mut inputs := arena.new()
	defer { inputs.free() }
	inputs.push()
	report := run_matrix_inputs(root, policy_path, opts)
	inputs.pop()
	// Early failures carry no flag, and a traced report always has trace_limits.
	return retain_report(inputs, RunReport{
		...report
		traced: opts.trace
	})
}

// run_matrix_on_memory lints in-memory sources once for every [[matrix]] entry.
pub fn run_matrix_on_memory(pol config.Policy, v_sources map[string]string, build_sources map[string]string, baseline_jsonl string, opts RunOptions) RunReport {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	report := run_matrix_entries('', pol, v_sources, build_sources, baseline_jsonl, opts)
	scratch.pop()
	return retain_report(scratch, RunReport{
		...report
		traced: opts.trace
	})
}

fn run_matrix_inputs(root string, policy_path string, opts RunOptions) RunReport {
	pol := config.load_policy(policy_path) or { return policy_failure(err) }
	if report := check_matrix_run(pol, opts) {
		return report
	}
	mut v_sources := map[string]string{}
	if report := load_v_sources(root, pol, mut v_sources) {
		return report
	}
	mut build_sources := map[string]string{}
	if report := load_build_sources(root, pol, mut build_sources) {
		return report
	}
	baseline_jsonl := load_baseline_text(root, pol, '')
	return run_matrix_entries(root, pol, v_sources, build_sources, baseline_jsonl, opts)
}

fn check_matrix_run(pol config.Policy, opts RunOptions) ?RunReport {
	if pol.matrix_entries().len == 0 {
		return fail_report('VL-E003', 'VL-E003: --matrix requires at least one [[matrix]] entry in the policy')
	}
	// A directive is stale only if no entry uses it, which one run cannot tell.
	if opts.check_suppressions {
		return fail_report('VL-E003', 'VL-E003: --matrix cannot be combined with --check-suppressions')
	}
	return none
}

// matrix_trace_context keeps the build files of a development entry from
// activating -prod rules. A traced run still lists what they leave unresolved.
fn matrix_trace_context(pol config.Policy, build_sources map[string]string, trace bool) TraceContext {
	if !pol.development {
		return new_trace_context(pol, build_sources, trace)
	}
	if !trace {
		return TraceContext{}
	}
	return TraceContext{
		enabled: true
		limits:  rules.analyze_build_prod(build_sources).limits
	}
}

fn run_matrix_entries(root string, pol config.Policy, v_sources map[string]string, build_sources map[string]string, baseline_jsonl string, opts RunOptions) RunReport {
	if report := check_matrix_run(pol, opts) {
		return report
	}
	entries := pol.matrix_entries()
	build_prod := rules.build_sources_use_prod(build_sources)
	targets := map[string]bool{}
	mut policies := []config.Policy{cap: entries.len}
	mut rows := []MatrixRow{cap: entries.len}
	mut merged := []MergedFinding{cap: 16}
	mut index := map[string][]int{}
	mut limits := []config.TraceLimit{}
	mut suppressed_count := 0
	mut baseline_suppressed_count := 0
	for e, entry in entries {
		entry_pol := pol.matrix_policy(entry)
		report := run_on_root_filtered(root, entry_pol, v_sources, build_sources, baseline_jsonl,
			false, targets, opts)
		if report.error_code != '' {
			return report
		}
		policies << entry_pol
		rows << MatrixRow{
			name:      entry.name
			gc_none:   entry_pol.gc_none
			v_version: entry_pol.v_version
			prod:      entry_pol.prod || (!entry_pol.development && build_prod)
		}
		if limits.len == 0 {
			limits = report.trace_limits.clone()
		}
		if report.suppressed_count > suppressed_count {
			suppressed_count = report.suppressed_count
		}
		if report.baseline_suppressed_count > baseline_suppressed_count {
			baseline_suppressed_count = report.baseline_suppressed_count
		}
		merge_entry_findings(e, report.findings, mut merged, mut index)
	}
	merged.sort_with_compare(compare_merged)

	mut findings := []config.Finding{cap: merged.len}
	mut has_failure := false
	for m in merged {
		findings << mark_finding(m, rows, policies)
		if m.finding.severity == .error || (opts.fail_on_warn && m.finding.severity == .warn) {
			has_failure = true
		}
	}
	return RunReport{
		exit_code:                 if has_failure { 1 } else { 0 }
		ok:                        !has_failure
		findings:                  findings
		suppressed_count:          suppressed_count
		baseline_suppressed_count: baseline_suppressed_count
		traced:                    opts.trace
		trace_limits:              limits
		matrix:                    rows
	}
}

// merge_entry_findings pairs the findings of one entry with those of earlier
// entries: same file, position, rule, severity, message and occurrence. index
// holds the merged positions behind each key, one per occurrence.
fn merge_entry_findings(entry int, findings []config.Finding, mut merged []MergedFinding, mut index map[string][]int) {
	mut occurrences := map[string]int{}
	for f in findings {
		key := matrix_key(f)
		nth := occurrences[key]
		occurrences[key] = nth + 1
		if nth < index[key].len {
			merged[index[key][nth]].reported << entry
			continue
		}
		index[key] << merged.len
		merged << MergedFinding{
			finding:  f
			seq:      merged.len
			reported: [entry]
		}
	}
}

fn matrix_key(f config.Finding) string {
	return '${f.file}\x00${f.line}\x00${f.col}\x00${f.rule_id}\x00${f.severity}\x00${f.message}'
}

fn compare_merged(a &MergedFinding, b &MergedFinding) int {
	order := compare_findings(&a.finding, &b.finding)
	return if order != 0 { order } else { a.seq - b.seq }
}

// mark_finding names the entries that report a finding and those that could not
// have: an entry in neither list checked the rule and found nothing.
fn mark_finding(m MergedFinding, rows []MatrixRow, policies []config.Policy) config.Finding {
	mut profiles := []string{cap: m.reported.len}
	mut not_checked := []string{cap: rows.len - m.reported.len}
	mut next := 0
	for e, row in rows {
		if next < m.reported.len && m.reported[next] == e {
			profiles << row.name
			next++
		} else if !policies[e].rule_applies_to_profile(m.finding.rule_id) {
			not_checked << row.name
		}
	}
	return config.Finding{
		...m.finding
		profiles:    profiles
		not_checked: not_checked
	}
}

// retain_names returns a copy that owns every name, whatever the source was.
fn retain_names(names []string) []string {
	if names.len == 0 {
		return []string{}
	}
	mut out := []string{cap: names.len}
	for name in names {
		out << name.clone()
	}
	return out
}

fn retain_matrix_rows(rows []MatrixRow) []MatrixRow {
	if rows.len == 0 {
		return []MatrixRow{}
	}
	mut out := []MatrixRow{cap: rows.len}
	for row in rows {
		out << MatrixRow{
			...row
			// vlint:allow(mem-loop-clone-alloc): the report owns every row string
			name:      row.name.clone()
			// vlint:allow(mem-loop-clone-alloc): the report owns every row string
			v_version: row.v_version.clone()
		}
	}
	return out
}

// free_matrix releases the entry rows and names of a returned matrix report,
// leaving other finding fields.
pub fn (rep &RunReport) free_matrix() {
	unsafe {
		for f in rep.findings {
			f.profiles.free()
			f.not_checked.free()
		}
		for row in rep.matrix {
			row.name.free()
			row.v_version.free()
		}
		rep.matrix.free()
	}
}

fn write_matrix_names(mut out strings.Builder, names []string) {
	for i, name in names {
		if i > 0 {
			out.write_string(', ')
		}
		out.write_string(name)
	}
}

// write_matrix_suffix ends a finding line with the entries behind it. Entry
// names need no escaping in any format.
fn write_matrix_suffix(mut out strings.Builder, f config.Finding) {
	out.write_string(' [profiles: ')
	write_matrix_names(mut out, f.profiles)
	if f.not_checked.len > 0 {
		out.write_string('; not checked: ')
		write_matrix_names(mut out, f.not_checked)
	}
	out.write_u8(`]`)
}

fn write_json_names(mut buf strings.Builder, names []string) {
	buf.write_u8(`[`)
	for i, name in names {
		if i > 0 {
			buf.write_u8(`,`)
		}
		write_json_str(mut buf, name)
	}
	buf.write_u8(`]`)
}

// write_json_marks writes the profiles and not_checked members of one finding.
fn write_json_marks(mut buf strings.Builder, f config.Finding) {
	buf.write_string('"profiles":')
	write_json_names(mut buf, f.profiles)
	buf.write_string(',"not_checked":')
	write_json_names(mut buf, f.not_checked)
}

fn write_json_matrix(mut buf strings.Builder, rows []MatrixRow) {
	buf.write_string(',"matrix":[')
	for i, row in rows {
		if i > 0 {
			buf.write_u8(`,`)
		}
		buf.write_string('{"name":')
		write_json_str(mut buf, row.name)
		buf.write_string(',"gc_none":')
		buf.write_string(if row.gc_none { 'true' } else { 'false' })
		buf.write_string(',"v_version":')
		write_json_str(mut buf, row.v_version)
		buf.write_string(',"prod":')
		buf.write_string(if row.prod { 'true' } else { 'false' })
		buf.write_u8(`}`)
	}
	buf.write_u8(`]`)
}
