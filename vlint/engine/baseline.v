module engine

import arena
import os
import strings
import time
import vlint.config

fn C.MoveFileExW(existing_file_name &u16, new_file_name &u16, flags u32) i32

struct BaselineRow {
	file        string
	rule_id     string
	fingerprint string
	raw         string
}

const baseline_error_code = 'VL-E005'

// validate_baseline_write rejects an incomplete lint report before it can pin new debt.
pub fn validate_baseline_write(rep RunReport) RunReport {
	if rep.error_code != '' {
		return rep
	}
	for f in rep.findings {
		if f.rule_id == 'VL000' {
			return fail_report(baseline_error_code, 'VL-E005: refusing to write baseline while VL000 errors are present')
		}
	}
	return rep
}

// write_baseline_atomic replaces the baseline only after validation and a complete staged write.
pub fn write_baseline_atomic(path string, rep RunReport) !int {
	if rep.error_code != '' {
		return report_as_error(rep)
	}
	if validate_baseline_write(rep).error_code != '' {
		return error('VL-E005: refusing to write baseline while parse/suppression errors (VL000) are present')
	}
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	text := format_baseline_jsonl(rep.findings)
	replace_baseline(path, text) or {
		message := err.msg()
		unsafe { err.free() }
		scratch.pop()
		return error(retain_lint_string(scratch, message))
	}
	scratch.pop()
	return rep.findings.len
}

fn report_as_error(rep RunReport) IError {
	if rep.error_message.starts_with(rep.error_code) {
		return error(rep.error_message)
	}
	return error('${rep.error_code}: ${rep.error_message}')
}

fn resolve_baseline_path(root string, pol config.Policy, override string) string {
	path := if override != '' { override } else { pol.baseline_path }
	return if path == '' || os.is_abs_path(path) { path } else { os.join_path(root, path) }
}

fn read_baseline_strict(path string) !string {
	if path == '' {
		return error('VL-E005: no baseline path configured')
	}
	return read_lint_input(path) or {
		message := 'VL-E005: cannot read baseline ${path}: ${err.msg()}'
		unsafe { err.free() }
		return error(message)
	}
}

fn parse_baseline_strict(jsonl string) ![]BaselineRow {
	mut rows := []BaselineRow{cap: 16}
	unsafe { rows.flags.set(.noslices) }
	mut pos := 0
	mut line_nr := 1
	for pos < jsonl.len {
		mut end := pos
		for end < jsonl.len && jsonl[end] != `\n` {
			end++
		}
		mut line_end := end
		if line_end > pos && jsonl[line_end - 1] == `\r` {
			line_end--
		}
		if line_end > pos {
			line := unsafe { jsonl.substr_unsafe(pos, line_end) }
			row := decode_baseline_row(line) or {
				return error('VL-E005: malformed baseline entry on line ${line_nr}')
			}
			if row.rule_id == 'VL000' {
				return error('VL-E005: VL000 cannot be baselined (line ${line_nr})')
			}
			rows << row
		}
		pos = if end < jsonl.len { end + 1 } else { jsonl.len }
		line_nr++
	}
	return rows
}

fn finding_budgets(findings []config.Finding) map[string]int {
	mut counts := map[string]int{}
	for f in findings {
		key := baseline_key(f.file, f.rule_id, f.fingerprint)
		counts[key]++
		unsafe { key.free() }
	}
	return counts
}

fn consume_baseline_row(row BaselineRow, mut remaining map[string]int) bool {
	key := baseline_key(row.file, row.rule_id, row.fingerprint)
	defer { unsafe { key.free() } }
	count := remaining[key]
	if count == 0 {
		return false
	}
	remaining[key] = count - 1
	return true
}

// check_baseline_report reports every unmatched baseline row without changing the baseline.
pub fn check_baseline_report(rep RunReport, baseline_jsonl string) RunReport {
	validated := validate_baseline_write(rep)
	if validated.error_code != '' {
		return validated
	}
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	report := check_baseline_rows(rep, baseline_jsonl)
	scratch.pop()
	return retain_report(scratch, report)
}

fn check_baseline_rows(rep RunReport, baseline_jsonl string) RunReport {
	rows := parse_baseline_strict(baseline_jsonl) or {
		message := err.msg()
		unsafe { err.free() }
		return fail_report(baseline_error_code, message)
	}
	mut remaining := finding_budgets(rep.findings)
	mut stale := []config.Finding{cap: rows.len}
	for row in rows {
		if consume_baseline_row(row, mut remaining) {
			continue
		}
		stale << stale_baseline_finding(row)
	}
	return RunReport{
		ok:        stale.len == 0
		exit_code: if stale.len == 0 { 0 } else { 1 }
		findings:  stale
	}
}

fn stale_baseline_finding(row BaselineRow) config.Finding {
	return config.Finding{
		rule_id:  'VL000'
		severity: .error
		file:     row.file
		line:     1
		col:      1
		message:  'stale baseline entry for ${row.rule_id} (${row.fingerprint}) no longer matches any finding'
	}
}

// check_baseline_on_dir checks the baseline against full-tree, unbaselined lint.
pub fn check_baseline_on_dir(root string, policy_path string, baseline_override string, opts RunOptions) RunReport {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	report := check_dir_baseline(root, policy_path, baseline_override, opts)
	scratch.pop()
	return retain_report(scratch, report)
}

fn check_dir_baseline(root string, policy_path string, baseline_override string, opts RunOptions) RunReport {
	pol := config.load_policy(policy_path) or { return policy_failure(err) }
	rep := validate_baseline_write(run_dir_policy(root, pol, '', true, opts))
	if rep.error_code != '' {
		return rep
	}
	path := resolve_baseline_path(root, pol, baseline_override)
	baseline := read_baseline_strict(path) or {
		message := err.msg()
		unsafe { err.free() }
		return fail_report(baseline_error_code, message)
	}
	return check_baseline_rows(rep, baseline)
}

// prune_baseline_jsonl keeps only baseline rows matched by the observed findings.
pub fn prune_baseline_jsonl(rep RunReport, baseline_jsonl string) !(string, int, int) {
	validated := validate_baseline_write(rep)
	if validated.error_code != '' {
		return report_as_error(validated)
	}
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	text, kept, pruned := prune_baseline_rows(rep, baseline_jsonl) or {
		message := err.msg()
		unsafe { err.free() }
		scratch.pop()
		return error(retain_lint_string(scratch, message))
	}
	scratch.pop()
	return retain_lint_string(scratch, text), kept, pruned
}

fn prune_baseline_rows(rep RunReport, baseline_jsonl string) !(string, int, int) {
	rows := parse_baseline_strict(baseline_jsonl)!
	mut remaining := finding_budgets(rep.findings)
	mut text := strings.new_builder(baseline_jsonl.len)
	defer { unsafe { text.free() } }
	mut kept := 0
	for row in rows {
		if consume_baseline_row(row, mut remaining) {
			text.writeln(row.raw)
			kept++
		}
	}
	return text.str(), kept, rows.len - kept
}

// prune_baseline_on_dir atomically replaces an existing baseline with its matched rows.
pub fn prune_baseline_on_dir(root string, policy_path string, baseline_path string, opts RunOptions) !(RunReport, int, int) {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	kept, pruned := prune_dir_baseline(root, policy_path, baseline_path, opts) or {
		message := err.msg()
		unsafe { err.free() }
		scratch.pop()
		return error(retain_lint_string(scratch, message))
	}
	scratch.pop()
	return RunReport{ ok: true, baseline_suppressed_count: kept }, kept, pruned
}

fn prune_dir_baseline(root string, policy_path string, baseline_path string, opts RunOptions) !(int, int) {
	pol := config.load_policy(policy_path)!
	rep := validate_baseline_write(run_dir_policy(root, pol, '', true, opts))
	if rep.error_code != '' {
		return report_as_error(rep)
	}
	path := resolve_baseline_path(root, pol, baseline_path)
	baseline := read_baseline_strict(path)!
	text, kept, pruned := prune_baseline_rows(rep, baseline)!
	replace_baseline(path, text)!
	return kept, pruned
}

fn replace_baseline(path string, text string) ! {
	if path == '' {
		return error('VL-E005: no baseline path configured')
	}
	staging := os.join_path(os.dir(path), '.vlint-baseline-${os.getpid()}-${time.sys_mono_now()}')
	os.mkdir(staging, mode: 0o700) or {
		message := 'VL-E005: cannot stage baseline ${path}: ${err.msg()}'
		unsafe { err.free() }
		return error(message)
	}
	defer { os.rmdir(staging) or {} }
	pending := os.join_path(staging, 'baseline.jsonl')
	defer { os.rm(pending) or {} }
	os.write_file(pending, text) or {
		message := 'VL-E005: cannot write staged baseline ${path}: ${err.msg()}'
		unsafe { err.free() }
		return error(message)
	}
	// Unlike os.mv, rename cannot fall back to copying over the destination.
	$if windows {
		wide_pending := pending.to_wide()
		defer { unsafe { free(wide_pending) } }
		wide_path := path.to_wide()
		defer { unsafe { free(wide_path) } }
		if C.MoveFileExW(wide_pending, wide_path, 1) != 0 {
			return
		}
	} $else {
		if C.rename(&char(pending.str), &char(path.str)) == 0 {
			return
		}
	}
	return error('VL-E005: cannot replace baseline ${path}')
}
