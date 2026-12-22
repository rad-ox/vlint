module engine

import strings
import vlint.config

const hex_digits = '0123456789ABCDEF'

// format_github renders a report as GitHub Actions workflow annotations.
pub fn format_github(rep RunReport) string {
	mut out := strings.new_builder(rep.findings.len * 140 + 64)
	defer { unsafe { out.free() } }
	if rep.error_code != '' {
		out.write_string('::error title=')
		write_github_escaped(mut out, rep.error_code, true)
		out.write_string('::')
		write_github_escaped(mut out, rep.error_message, false)
		out.write_u8(`\n`)
	}
	for f in rep.findings {
		out.write_string(if f.severity == .warn { '::warning file=' } else { '::error file=' })
		write_github_escaped(mut out, f.file, true)
		out.write_string(',line=')
		out.write_decimal(i64(f.line))
		out.write_string(',col=')
		out.write_decimal(i64(f.col))
		out.write_string(',endLine=')
		out.write_decimal(i64(f.effective_end_line()))
		out.write_string(',endColumn=')
		out.write_decimal(i64(f.effective_end_col()))
		out.write_string(',title=')
		write_github_escaped(mut out, f.rule_id, true)
		out.write_string('::')
		write_github_escaped(mut out, f.message, false)
		if rep.matrix.len > 0 {
			write_matrix_suffix(mut out, f)
		}
		write_github_related(mut out, f)
		out.write_u8(`\n`)
	}
	return copy_builder(mut out)
}

fn write_github_escaped(mut out strings.Builder, value string, property bool) {
	for b in value {
		if b in [`%`, `\r`, `\n`] || (property && b in [`,`, `:`]) {
			write_pct_encoded_byte(mut out, b)
		} else {
			out.write_u8(b)
		}
	}
}

fn write_pct_encoded_byte(mut out strings.Builder, b u8) {
	out.write_u8(`%`)
	out.write_u8(hex_digits[b >> 4])
	out.write_u8(hex_digits[b & 15])
}

// format_sarif renders a deterministic SARIF 2.1.0 report.
pub fn format_sarif(rep RunReport) string {
	mut out := strings.new_builder(rep.findings.len * 360 + 256)
	defer { unsafe { out.free() } }
	out.write_string('{"$schema":"https://json.schemastore.org/sarif-2.1.0.json","version":"2.1.0","runs":[{"tool":{"driver":{"name":"vlint","version":')
	write_json_str(mut out, config.vlint_version)
	out.write_string(',"rules":[')
	write_sarif_rules(mut out, rep.findings)
	out.write_string(']}},"results":[')
	for i, f in rep.findings {
		if i > 0 {
			out.write_u8(`,`)
		}
		write_sarif_result(mut out, f, rep.matrix.len > 0)
	}
	out.write_u8(`]`)
	if rep.error_code != '' {
		out.write_string(',"invocations":[{"executionSuccessful":false,"toolExecutionNotifications":[{"level":"error","descriptor":{"id":')
		write_json_str(mut out, rep.error_code)
		out.write_string('},"message":{"text":')
		write_json_str(mut out, rep.error_message)
		out.write_string('}}]}]')
	}
	out.write_string('}]}')
	return copy_builder(mut out)
}

// Copy through a borrow so V 0.5.3 keeps the caller's builder header on the stack.
fn copy_builder(mut out strings.Builder) string {
	return out.str()
}

fn write_sarif_rules(mut out strings.Builder, findings []config.Finding) {
	mut seen := map[string]bool{}
	mut ids := []string{cap: findings.len}
	defer {
		unsafe {
			seen.free()
			(&array(&ids)).free()
		}
	}
	for f in findings {
		if f.rule_id !in seen {
			seen[f.rule_id] = true
			ids << f.rule_id
		}
	}
	ids.sort()
	for i, id in ids {
		if i > 0 {
			out.write_u8(`,`)
		}
		out.write_string('{"id":')
		write_json_str(mut out, id)
		if id == 'VL000' {
			out.write_string(',"name":"parse-or-directive-error"')
		} else if config.is_known_rule(id) {
			meta := config.rule_meta(id) or { config.RuleMeta{} }
			out.write_string(',"name":')
			write_json_str(mut out, meta.id)
			out.write_string(',"shortDescription":{"text":')
			write_json_str(mut out, meta.summary)
			out.write_string('},"help":{"text":')
			write_json_str(mut out, meta.fix_hint)
			out.write_string('},"properties":{"category":')
			write_json_str(mut out, meta.category)
			out.write_string(',"impact":')
			write_json_str(mut out, meta.impact)
			out.write_string(',"risk":')
			write_json_str(mut out, meta.risk)
			out.write_string(',"tags":[')
			write_json_str(mut out, meta.category)
			out.write_u8(`,`)
			write_json_str(mut out, meta.impact)
			out.write_string(',"risk:')
			out.write_string(meta.risk)
			out.write_string('"]')
			if meta.origin != .code_invariant {
				out.write_string(',"origin":')
				write_json_str(mut out, meta.origin.str())
			}
			if meta.upstream_issue.len > 0 {
				out.write_string(',"upstream_issue":')
				write_json_str(mut out, meta.upstream_issue)
			}
			out.write_u8(`}`)
		}
		out.write_u8(`}`)
	}
}

fn write_sarif_result(mut out strings.Builder, f config.Finding, matrix bool) {
	out.write_string('{"ruleId":')
	write_json_str(mut out, f.rule_id)
	out.write_string(',"level":')
	write_json_str(mut out, if f.severity == .warn { 'warning' } else { 'error' })
	out.write_string(',"message":{"text":')
	write_sarif_message(mut out, f)
	out.write_u8(`}`)
	if f.status != .unset {
		out.write_string(',"baselineState":')
		out.write_string(if f.status == .policy { '"unchanged"' } else { '"new"' })
	}
	out.write_string(',"locations":[{')
	write_sarif_physical_location(mut out, f.file, f.line, f.col, f.effective_end_line(),
		f.effective_end_col())
	out.write_string('}]')
	write_sarif_trace(mut out, f)
	if matrix {
		out.write_string(',"properties":{')
		write_json_marks(mut out, f)
		out.write_u8(`}`)
	}
	out.write_u8(`}`)
}

// write_sarif_physical_location writes the physicalLocation member of a location object.
fn write_sarif_physical_location(mut out strings.Builder, file string, line int, col int, end_line int, end_col int) {
	out.write_string('"physicalLocation":{"artifactLocation":{"uri":')
	write_sarif_uri(mut out, file)
	out.write_string('},"region":{"startLine":')
	write_sarif_position(mut out, line)
	out.write_string(',"startColumn":')
	write_sarif_position(mut out, col)
	out.write_string(',"endLine":')
	write_sarif_position(mut out, end_line)
	out.write_string(',"endColumn":')
	write_sarif_position(mut out, end_col)
	out.write_string('}}')
}

fn write_sarif_position(mut out strings.Builder, position int) {
	out.write_decimal(i64(if position < 1 { 1 } else { position }))
}

fn write_sarif_uri(mut out strings.Builder, file string) {
	out.write_u8(`"`)
	for b in file {
		if b == `\\` {
			out.write_u8(`/`)
		} else if b.is_alnum() || b in [`/`, `.`, `-`, `_`, `~`] {
			out.write_u8(b)
		} else {
			write_pct_encoded_byte(mut out, b)
		}
	}
	out.write_u8(`"`)
}

struct RuleSummaryRow {
	rule_id  string
	severity config.Severity
	count    int
}

// format_text renders a RunReport in compact compiler-style file:line:col lines.
pub fn format_text(rep RunReport) string {
	if rep.error_code.len > 0 {
		mut sb := strings.new_builder(rep.error_message.len + 1)
		defer { unsafe { sb.free() } }
		sb.write_string(rep.error_message)
		sb.write_u8(`\n`)
		return copy_builder(mut sb)
	}
	mut out := strings.new_builder(rep.findings.len * 80 + 64)
	defer { unsafe { out.free() } }
	for f in rep.findings {
		out.write_string(f.file)
		out.write_u8(`:`)
		out.write_decimal(i64(f.line))
		out.write_u8(`:`)
		out.write_decimal(i64(f.col))
		out.write_string(': ')
		out.write_string(f.severity.str())
		out.write_string(' [')
		out.write_string(f.rule_id)
		out.write_string('] ')
		out.write_string(f.message)
		write_text_status(mut out, f)
		if rep.matrix.len > 0 {
			write_matrix_suffix(mut out, f)
		}
		out.write_u8(`\n`)
		write_text_related(mut out, f)
	}
	write_text_limits(mut out, rep.trace_limits)
	if rep.compared {
		write_text_counts(mut out, rep.compare)
	}
	return copy_builder(mut out)
}

// format_json renders a deterministic JSON report matching the vlint-cli@1 observation schema.
pub fn format_json(rep RunReport) string {
	mut buf := strings.new_builder(rep.findings.len * 128 + 256)
	defer { unsafe { buf.free() } }
	buf.write_string('{"exit_code":')
	buf.write_decimal(i64(rep.exit_code))
	buf.write_string(',"ok":')
	buf.write_string(if rep.ok { 'true' } else { 'false' })
	buf.write_string(',"error_code":')
	write_json_str(mut buf, rep.error_code)
	buf.write_string(',"diagnostic_count":')
	buf.write_decimal(i64(rep.findings.len))
	buf.write_string(',"suppressed_count":')
	buf.write_decimal(i64(rep.suppressed_count))
	buf.write_string(',"baseline_suppressed_count":')
	buf.write_decimal(i64(rep.baseline_suppressed_count))
	buf.write_string(',"rule_ids":[')
	for i, f in rep.findings {
		if i > 0 {
			buf.write_u8(`,`)
		}
		write_json_str(mut buf, f.rule_id)
	}
	buf.write_string('],"severities":[')
	for i, f in rep.findings {
		if i > 0 {
			buf.write_u8(`,`)
		}
		write_json_str(mut buf, f.severity.str())
	}
	buf.write_string('],"diagnostics":[')
	for i, f in rep.findings {
		if i > 0 {
			buf.write_u8(`,`)
		}
		buf.write_string('{"file":')
		write_json_str(mut buf, f.file)
		buf.write_string(',"line":')
		buf.write_decimal(i64(f.line))
		buf.write_string(',"col":')
		buf.write_decimal(i64(f.col))
		buf.write_string(',"rule_id":')
		write_json_str(mut buf, f.rule_id)
		buf.write_string(',"severity":')
		write_json_str(mut buf, f.severity.str())
		buf.write_string(',"message":')
		write_json_str(mut buf, f.message)
		buf.write_string(',"fingerprint":')
		write_json_str(mut buf, f.fingerprint)
		buf.write_string(',"end_line":')
		buf.write_decimal(i64(f.effective_end_line()))
		buf.write_string(',"end_col":')
		buf.write_decimal(i64(f.effective_end_col()))
		if rep.traced {
			write_json_finding_trace(mut buf, f)
		} else if f.grouped {
			write_json_related(mut buf, f.related)
		}
		if f.status != .unset {
			write_json_status(mut buf, f)
		}
		if rep.matrix.len > 0 {
			buf.write_u8(`,`)
			write_json_marks(mut buf, f)
		}
		buf.write_u8(`}`)
	}
	buf.write_u8(`]`)
	if rep.traced {
		write_json_limits(mut buf, rep.trace_limits)
	}
	if rep.compared {
		write_json_counts(mut buf, rep.compare)
	}
	if rep.matrix.len > 0 {
		write_json_matrix(mut buf, rep.matrix)
	}
	buf.write_string(',"schema_version":1}')
	return copy_builder(mut buf)
}

fn write_text_status(mut out strings.Builder, f config.Finding) {
	match f.status {
		.unset {}
		.added {
			out.write_string(' (new')
			if f.cause_build && f.cause_code {
				out.write_string(': build, code')
			} else if f.cause_build {
				out.write_string(': build')
			} else if f.cause_code {
				out.write_string(': code')
			}
			out.write_u8(`)`)
		}
		.policy {
			out.write_string(' (policy)')
		}
		.uncertain {
			out.write_string(' (uncertain)')
		}
	}
}

fn write_json_status(mut buf strings.Builder, f config.Finding) {
	buf.write_string(',"status":')
	write_json_str(mut buf, f.status.str())
	if f.status != .added {
		return
	}
	buf.write_string(',"causes":[')
	if f.cause_build {
		buf.write_string('"build"')
	}
	if f.cause_code {
		buf.write_string(if f.cause_build { ',"code"' } else { '"code"' })
	}
	buf.write_u8(`]`)
}

// write_json_related writes the related member of a build group in an untraced report.
fn write_json_related(mut buf strings.Builder, related []config.RelatedLocation) {
	buf.write_string(',"related":[')
	for i, loc in related {
		if i > 0 {
			buf.write_u8(`,`)
		}
		buf.write_string('{"role":')
		write_json_str(mut buf, loc.role)
		buf.write_string(',"file":')
		write_json_str(mut buf, loc.file)
		buf.write_string(',"line":')
		buf.write_decimal(i64(loc.line))
		buf.write_string(',"col":')
		buf.write_decimal(i64(loc.col))
		buf.write_string(',"end_line":')
		buf.write_decimal(i64(loc.end_line))
		buf.write_string(',"end_col":')
		buf.write_decimal(i64(loc.end_col))
		buf.write_string(',"message":')
		write_json_str(mut buf, loc.message)
		buf.write_u8(`}`)
	}
	buf.write_u8(`]`)
}

fn write_text_counts(mut out strings.Builder, counts CompareCounts) {
	out.write_string('compare: ')
	out.write_decimal(i64(counts.added))
	out.write_string(' new, ')
	out.write_decimal(i64(counts.policy))
	out.write_string(' policy, ')
	out.write_decimal(i64(counts.uncertain))
	out.write_string(' uncertain, ')
	out.write_decimal(i64(counts.existing))
	out.write_string(' existing, ')
	out.write_decimal(i64(counts.resolved))
	out.write_string(' resolved, ')
	out.write_decimal(i64(counts.hidden))
	out.write_string(' hidden\n')
}

fn write_json_counts(mut buf strings.Builder, counts CompareCounts) {
	buf.write_string(',"compare":{"new":')
	buf.write_decimal(i64(counts.added))
	buf.write_string(',"policy":')
	buf.write_decimal(i64(counts.policy))
	buf.write_string(',"uncertain":')
	buf.write_decimal(i64(counts.uncertain))
	buf.write_string(',"existing":')
	buf.write_decimal(i64(counts.existing))
	buf.write_string(',"resolved":')
	buf.write_decimal(i64(counts.resolved))
	buf.write_string(',"hidden":')
	buf.write_decimal(i64(counts.hidden))
	buf.write_u8(`}`)
}

fn severity_rank(s config.Severity) int {
	return match s {
		.error { 0 }
		.warn { 1 }
		.off { 2 }
	}
}

fn compare_summary_rows(a &RuleSummaryRow, b &RuleSummaryRow) int {
	if a.count != b.count {
		return if a.count > b.count { -1 } else { 1 }
	}
	if a.rule_id != b.rule_id {
		return if a.rule_id < b.rule_id { -1 } else { 1 }
	}
	ra := severity_rank(a.severity)
	rb := severity_rank(b.severity)
	if ra != rb {
		return if ra < rb { -1 } else { 1 }
	}
	return 0
}

fn free_summary_rows(mut rows []RuleSummaryRow) {
	unsafe {
		for row in rows {
			row.rule_id.free()
		}
		rows.free()
	}
}

fn build_summary_rows(findings []config.Finding) ([]RuleSummaryRow, int, int) {
	mut error_counts := map[string]int{}
	mut warn_counts := map[string]int{}
	mut off_counts := map[string]int{}
	defer {
		unsafe {
			error_counts.free()
			warn_counts.free()
			off_counts.free()
		}
	}
	mut error_total := 0
	mut warn_total := 0
	for f in findings {
		match f.severity {
			.error {
				error_counts[f.rule_id] = (error_counts[f.rule_id] or { 0 }) + 1
				error_total++
			}
			.warn {
				warn_counts[f.rule_id] = (warn_counts[f.rule_id] or { 0 }) + 1
				warn_total++
			}
			.off {
				off_counts[f.rule_id] = (off_counts[f.rule_id] or { 0 }) + 1
			}
		}
	}
	mut rows := []RuleSummaryRow{cap: error_counts.len + warn_counts.len + off_counts.len}
	for rule_id, count in error_counts {
		rows << RuleSummaryRow{
			rule_id:  rule_id
			severity: .error
			count:    count
		}
	}
	for rule_id, count in warn_counts {
		rows << RuleSummaryRow{
			rule_id:  rule_id
			severity: .warn
			count:    count
		}
	}
	for rule_id, count in off_counts {
		rows << RuleSummaryRow{
			rule_id:  rule_id
			severity: .off
			count:    count
		}
	}
	rows.sort_with_compare(compare_summary_rows)
	return rows, error_total, warn_total
}

fn write_json_str(mut sb strings.Builder, s string) {
	sb.write_u8(`"`)
	for b in s {
		match b {
			`"` {
				sb.write_u8(`\\`)
				sb.write_u8(`"`)
			}
			`\\` {
				sb.write_u8(`\\`)
				sb.write_u8(`\\`)
			}
			`\n` {
				sb.write_u8(`\\`)
				sb.write_u8(`n`)
			}
			`\r` {
				sb.write_u8(`\\`)
				sb.write_u8(`r`)
			}
			`\t` {
				sb.write_u8(`\\`)
				sb.write_u8(`t`)
			}
			else {
				if b < 32 {
					sb.write_string(r'\u00')
					sb.write_u8(hex_digits[b >> 4])
					sb.write_u8(hex_digits[b & 15])
				} else {
					sb.write_u8(b)
				}
			}
		}
	}
	sb.write_u8(`"`)
}

// format_summary_text renders per-(rule_id, severity) counts sorted by count desc, rule_id asc, severity_rank asc.
pub fn format_summary_text(rep RunReport) string {
	if rep.error_code.len > 0 {
		mut sb := strings.new_builder(rep.error_message.len + 1)
		defer {
			unsafe { sb.free() }
		}
		sb.write_string(rep.error_message)
		sb.write_u8(`\n`)
		return copy_builder(mut sb)
	}
	mut rows, error_total, warn_total := build_summary_rows(rep.findings)
	defer { free_summary_rows(mut rows) }
	mut sb := strings.new_builder(rows.len * 32 + 96)
	defer {
		unsafe { sb.free() }
	}
	sb.write_decimal(i64(rep.findings.len))
	sb.write_string(' diagnostics (')
	sb.write_decimal(i64(error_total))
	sb.write_string(' errors, ')
	sb.write_decimal(i64(warn_total))
	sb.write_string(' warnings)')
	if rep.suppressed_count > 0 || rep.baseline_suppressed_count > 0 {
		sb.write_string(' [suppressed: ')
		sb.write_decimal(i64(rep.suppressed_count))
		sb.write_string(', baseline: ')
		sb.write_decimal(i64(rep.baseline_suppressed_count))
		sb.write_u8(`]`)
	}
	sb.write_u8(`\n`)
	for row in rows {
		sb.write_string(row.rule_id)
		sb.write_string('  ')
		sev_str := row.severity.str()
		sb.write_string(sev_str)
		if sev_str.len == 4 {
			sb.write_string('   ')
		} else if sev_str.len == 3 {
			sb.write_string('    ')
		} else {
			sb.write_string('  ')
		}
		sb.write_decimal(i64(row.count))
		sb.write_u8(`\n`)
	}
	return copy_builder(mut sb)
}

// format_summary_json renders deterministic JSON summary counts keyed by (rule_id, severity).
pub fn format_summary_json(rep RunReport) string {
	mut rows, error_total, warn_total := build_summary_rows(rep.findings)
	defer { free_summary_rows(mut rows) }
	mut sb := strings.new_builder(rows.len * 64 + 224)
	defer {
		unsafe { sb.free() }
	}
	sb.write_string('{"exit_code":')
	sb.write_decimal(i64(rep.exit_code))
	sb.write_string(',"ok":')
	sb.write_string(if rep.ok { 'true' } else { 'false' })
	sb.write_string(',"error_code":')
	write_json_str(mut sb, rep.error_code)
	sb.write_string(',"diagnostic_count":')
	sb.write_decimal(i64(rep.findings.len))
	sb.write_string(',"error_count":')
	sb.write_decimal(i64(error_total))
	sb.write_string(',"warn_count":')
	sb.write_decimal(i64(warn_total))
	sb.write_string(',"suppressed_count":')
	sb.write_decimal(i64(rep.suppressed_count))
	sb.write_string(',"baseline_suppressed_count":')
	sb.write_decimal(i64(rep.baseline_suppressed_count))
	sb.write_string(',"rules":[')
	for i, row in rows {
		if i > 0 {
			sb.write_u8(`,`)
		}
		sb.write_string('{"rule_id":')
		write_json_str(mut sb, row.rule_id)
		sb.write_string(',"severity":')
		write_json_str(mut sb, row.severity.str())
		sb.write_string(',"count":')
		sb.write_decimal(i64(row.count))
		sb.write_u8(`}`)
	}
	sb.write_string(']}')
	return copy_builder(mut sb)
}
