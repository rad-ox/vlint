module engine

import vlint.config

struct InlineAllow {
	line    int
	rule_id string
}

fn stale_suppression_finding(path string, allow InlineAllow) config.Finding {
	return config.Finding{
		rule_id:  'VL000'
		severity: .error
		file:     path
		line:     allow.line
		col:      1
		message:  'stale inline suppression vlint:allow(${allow.rule_id}) matched no finding'
	}
}

fn scan_inline_suppressions(file_path string, src string) ([]InlineAllow, []config.Finding) {
	mut allows := []InlineAllow{cap: 4}
	mut bad := []config.Finding{cap: 2}
	unsafe {
		allows.flags.set(.noslices)
		bad.flags.set(.noslices)
	}
	marker := 'vlint:allow('
	mut pos := 0
	mut line_nr := 1
	for pos < src.len {
		mut end := pos
		for end < src.len && src[end] != `\n` {
			end++
		}
		mut line_end := end
		if line_end > pos && src[line_end - 1] == `\r` {
			line_end--
		}
		line := unsafe { src.substr_unsafe(pos, line_end) }
		if cmt_idx := find_line_comment(line) {
			comment := unsafe { line.substr_unsafe(cmt_idx + 2, line.len) }
			if m_idx := comment.index(marker) {
				after := unsafe { comment.substr_unsafe(m_idx + marker.len, comment.len) }
				if close_idx := after.index(')') {
					rule_id := trim_spaces_view(unsafe { after.substr_unsafe(0, close_idx) })
					rest := trim_spaces_view(unsafe { after.substr_unsafe(close_idx + 1, after.len) })
					if rest.len > 1 && rest[0] == `:`
						&& trim_spaces_view(unsafe { rest.substr_unsafe(1, rest.len) }).len > 0 {
						allows << InlineAllow{
							line:    line_nr
							rule_id: rule_id
						}
					} else {
						bad << config.Finding{
							file:        file_path
							line:        line_nr
							col:         cmt_idx + 1
							rule_id:     'VL000'
							severity:    .error
							message:     'inline suppression vlint:allow(' + rule_id +
								') requires ": <reason>"'
							fingerprint: config.make_fingerprint(file_path, 'VL000', line)
						}
					}
				}
			}
		}
		pos = if end < src.len { end + 1 } else { src.len }
		line_nr++
	}
	return allows, bad
}

fn find_line_comment(line string) ?int {
	mut in_single := false
	mut in_double := false
	mut i := 0
	for i < line.len {
		c := line[i]
		if in_single {
			if c == `\\` && i + 1 < line.len {
				i += 2
				continue
			}
			if c == `'` {
				in_single = false
			}
			i++
			continue
		}
		if in_double {
			if c == `\\` && i + 1 < line.len {
				i += 2
				continue
			}
			if c == `"` {
				in_double = false
			}
			i++
			continue
		}
		if c == `'` {
			in_single = true
		} else if c == `"` {
			in_double = true
		} else if c == `/` && i + 1 < line.len && line[i + 1] == `/` {
			return i
		}
		i++
	}
	return none
}

fn match_inline_suppressions(allows []InlineAllow, f config.Finding, audit bool, mut matched map[string][]bool) bool {
	mut suppressed := false
	for idx, a in allows {
		if a.rule_id == f.rule_id && (a.line == f.line || a.line + 1 == f.line) {
			if !audit {
				return true
			}
			if f.file !in matched {
				matched[f.file] = []bool{len: allows.len}
			}
			matched[f.file][idx] = true
			suppressed = true
		}
	}
	return suppressed
}
