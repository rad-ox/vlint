module engine

import arena
import encoding.utf8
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

// format_baseline_jsonl encodes findings as one sorted JSON object per line for baseline ratcheting.
pub fn format_baseline_jsonl(findings []config.Finding) string {
	mut sorted := findings.clone()
	defer { unsafe { sorted.free() } }
	sorted.sort_with_compare(compare_findings)
	mut buf := strings.new_builder(sorted.len * 110 + 16)
	defer { unsafe { buf.free() } }
	for f in sorted {
		if f.rule_id == 'VL000' {
			continue
		}
		buf.write_string('{"file":')
		write_json_str(mut buf, f.file)
		buf.write_string(',"rule_id":')
		write_json_str(mut buf, f.rule_id)
		buf.write_string(',"fingerprint":')
		write_json_str(mut buf, f.fingerprint)
		buf.writeln('}')
	}
	return copy_builder(mut buf)
}

fn parse_baseline_jsonl(text string) map[string]int {
	mut out := map[string]int{}
	if text == '' {
		return out
	}
	mut pos := 0
	for pos < text.len {
		mut end := pos
		for end < text.len && text[end] != `\n` {
			end++
		}
		mut line_end := end
		if line_end > pos && text[line_end - 1] == `\r` {
			line_end--
		}
		if line_end > pos {
			count_baseline_entry(unsafe { text.substr_unsafe(pos, line_end) }, mut out)
		}
		pos = if end < text.len { end + 1 } else { text.len }
	}
	return out
}

fn count_baseline_entry(line string, mut counts map[string]int) {
	row := decode_baseline_row(line) or { return }
	defer {
		unsafe {
			row.file.free()
			row.rule_id.free()
			row.fingerprint.free()
		}
	}
	key := baseline_key(row.file, row.rule_id, row.fingerprint)
	defer { unsafe { key.free() } }
	counts[key]++
}

fn decode_baseline_row(line string) ?BaselineRow {
	if !utf8.validate_str(line) {
		return none
	}
	mut j := BaselineJson{
		line: line
	}
	if !j.take(`{`) || j.take(`}`) {
		return none
	}
	mut required := ['', '', '']!
	mut valid := false
	defer {
		if !valid {
			for value in required {
				unsafe { value.free() }
			}
		}
	}
	for {
		name := j.read_string(true) or { return none }
		slot := match name {
			'file' { 0 }
			'rule_id' { 1 }
			'fingerprint' { 2 }
			else { -1 }
		}
		unsafe { name.free() }
		if !j.take(`:`) {
			return none
		}
		if slot >= 0 {
			// Duplicate keys use the last case-sensitive decoded member.
			unsafe { required[slot].free() }
			required[slot] = ''
			j.skip_space()
			if j.pos < line.len && line[j.pos] == `"` {
				required[slot] = j.read_string(true) or { return none }
			} else if !j.skip_value(0) {
				return none
			}
		} else if !j.skip_value(0) {
			return none
		}
		if j.take(`}`) {
			break
		}
		if !j.take(`,`) {
			return none
		}
	}
	j.skip_space()
	if j.pos != line.len || required[0] == '' || required[1] == '' || required[2] == '' {
		return none
	}
	valid = true
	return BaselineRow{
		file:        required[0]
		rule_id:     required[1]
		fingerprint: required[2]
		raw:         line
	}
}

struct BaselineJson {
	line string
mut:
	pos int
}

fn (mut j BaselineJson) skip_space() {
	for j.pos < j.line.len && j.line[j.pos] in [` `, `\t`, `\r`, `\n`] {
		j.pos++
	}
}

fn (mut j BaselineJson) take(ch u8) bool {
	j.skip_space()
	if j.pos < j.line.len && j.line[j.pos] == ch {
		j.pos++
		return true
	}
	return false
}

fn (mut j BaselineJson) skip_value(depth int) bool {
	// Match the old parser's nesting ceiling without unbounded recursion.
	if depth >= 1000 {
		return false
	}
	j.skip_space()
	if j.pos >= j.line.len {
		return false
	}
	start := j.pos
	ch := j.line[start]
	match ch {
		`{`, `[` {
			j.pos++
			end := if ch == `{` { `}` } else { `]` }
			if j.take(end) {
				return true
			}
			for {
				if ch == `{` {
					j.read_string(false) or { return false }
					if !j.take(`:`) {
						return false
					}
				}
				if !j.skip_value(depth + 1) {
					return false
				}
				if j.take(end) {
					return true
				}
				if !j.take(`,`) {
					return false
				}
			}
		}
		`"` {
			j.read_string(false) or { return false }
			return true
		}
		else {}
	}
	end := match ch {
		`t` { baseline_json_literal_end(j.line, start, 'true') }
		`f` { baseline_json_literal_end(j.line, start, 'false') }
		`n` { baseline_json_literal_end(j.line, start, 'null') }
		else { baseline_json_number_end(j.line, start) }
	}
	if end < 0 {
		return false
	}
	j.pos = end
	return true
}

fn (mut j BaselineJson) read_string(decode bool) ?string {
	if !j.take(`"`) {
		return none
	}
	start := j.pos
	mut end := start
	mut escaped := false
	for end < j.line.len && j.line[end] != `"` {
		if j.line[end] < 32 {
			return none
		}
		if j.line[end] == `\\` {
			escaped = true
			end++
		}
		end++
	}
	if end >= j.line.len {
		return none
	}
	j.pos = end + 1
	if !escaped {
		return if decode { unsafe { j.line.substr_unsafe(start, end) }.clone() } else { '' }
	}
	mut out := []u8{cap: if decode { end - start } else { 0 }}
	defer { unsafe { out.free() } }
	mut i := start
	for i < end {
		mut ch := j.line[i]
		i++
		if ch != `\\` {
			if decode {
				out << ch
			}
			continue
		}
		ch = j.line[i]
		i++
		if ch == `u` {
			mut point := baseline_hex_quad(j.line, i, end) or { return none }
			i += 4
			if point >= 0xd800 && point <= 0xdbff {
				if i + 2 > end || j.line[i] != `\\` || j.line[i + 1] != `u` {
					return none
				}
				lo := baseline_hex_quad(j.line, i + 2, end) or { return none }
				if lo < 0xdc00 || lo > 0xdfff {
					return none
				}
				point = 0x10000 + ((point - 0xd800) << 10) + lo - 0xdc00
				i += 6
			} else if point == 0 || (point >= 0xdc00 && point <= 0xdfff) {
				return none
			}
			if decode {
				append_json_codepoint(mut out, point)
			}
			continue
		}
		b := match ch {
			`"`, `\\`, `/` { ch }
			`b` { u8(8) }
			`f` { u8(12) }
			`n` { `\n` }
			`r` { `\r` }
			`t` { `\t` }
			else { return none }
		}
		if decode {
			out << b
		}
	}
	return if decode { out.bytestr() } else { '' }
}

fn baseline_hex_quad(line string, start int, end int) ?u32 {
	if start + 4 > end {
		return none
	}
	mut value := u32(0)
	for i in start .. start + 4 {
		ch := line[i]
		digit := match ch {
			`0`...`9` { ch - `0` }
			`a`...`f` { ch - `a` + 10 }
			`A`...`F` { ch - `A` + 10 }
			else { return none }
		}
		value = (value << 4) + digit
	}
	return value
}

fn append_json_codepoint(mut out []u8, n u32) {
	if n <= 0x7f {
		out << u8(n)
		return
	}
	if n <= 0x7ff {
		out << u8(0xc0 | (n >> 6))
	} else {
		if n <= 0xffff {
			out << u8(0xe0 | (n >> 12))
		} else {
			out << u8(0xf0 | (n >> 18))
			out << u8(0x80 | ((n >> 12) & 0x3f))
		}
		out << u8(0x80 | ((n >> 6) & 0x3f))
	}
	out << u8(0x80 | (n & 0x3f))
}

fn baseline_json_literal_end(line string, start int, literal string) int {
	end := start + literal.len
	if end > line.len || unsafe { line.substr_unsafe(start, end) } != literal {
		return -1
	}
	return baseline_json_scalar_end(line, end)
}

fn baseline_json_scalar_end(line string, end int) int {
	if end == line.len {
		return end
	}
	return match line[end] {
		` `, `\t`, `\r`, `\n`, `,`, `]`, `}` { end }
		else { -1 }
	}
}

fn baseline_json_number_end(line string, start int) int {
	mut i := start
	if line[i] == `-` {
		i++
	}
	if i == line.len || !line[i].is_digit() {
		return -1
	}
	if line[i] == `0` {
		i++
	} else {
		i = baseline_skip_digits(line, i)
	}
	if i < line.len && line[i] == `.` {
		fraction := i + 1
		i = baseline_skip_digits(line, fraction)
		if i == fraction {
			return -1
		}
	}
	if i < line.len && (line[i] == `e` || line[i] == `E`) {
		i++
		if i < line.len && (line[i] == `+` || line[i] == `-`) {
			i++
		}
		exponent := i
		i = baseline_skip_digits(line, i)
		if i == exponent {
			return -1
		}
	}
	return baseline_json_scalar_end(line, i)
}

fn baseline_skip_digits(line string, start int) int {
	mut i := start
	for i < line.len && line[i].is_digit() {
		i++
	}
	return i
}

fn baseline_key(file string, rule_id string, fingerprint string) string {
	mut buf := []u8{cap: file.len + rule_id.len + fingerprint.len + 2}
	append_str(mut buf, file)
	buf << 0
	append_str(mut buf, rule_id)
	buf << 0
	append_str(mut buf, fingerprint)
	res := buf.bytestr()
	unsafe { buf.free() }
	return res
}
