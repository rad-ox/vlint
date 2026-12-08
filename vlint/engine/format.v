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
		out.write_u8(`\n`)
	}
	return out.str()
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
		write_sarif_result(mut out, f)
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
	return copy_sarif(mut out)
}

// Copy through a borrow so V 0.5.3 keeps the caller's builder header on the stack.
fn copy_sarif(mut out strings.Builder) string {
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
			write_json_str(mut out, meta.name)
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

fn write_sarif_result(mut out strings.Builder, f config.Finding) {
	out.write_string('{"ruleId":')
	write_json_str(mut out, f.rule_id)
	out.write_string(',"level":')
	write_json_str(mut out, if f.severity == .warn { 'warning' } else { 'error' })
	out.write_string(',"message":{"text":')
	write_json_str(mut out, f.message)
	out.write_string('},"locations":[{"physicalLocation":{"artifactLocation":{"uri":')
	write_sarif_uri(mut out, f.file)
	out.write_string('},"region":{"startLine":')
	write_sarif_position(mut out, f.line)
	out.write_string(',"startColumn":')
	write_sarif_position(mut out, f.col)
	out.write_string(',"endLine":')
	write_sarif_position(mut out, f.effective_end_line())
	out.write_string(',"endColumn":')
	write_sarif_position(mut out, f.effective_end_col())
	out.write_string('}}}]}')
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
