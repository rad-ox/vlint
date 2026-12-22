module config

import strings

const v_diff_caveat = 'A rule that stops applying does not prove that the defect is fixed; check the linked issue before removing workarounds.'

// VDiffRule is one rule whose applicability differs between two V versions.
pub struct VDiffRule {
pub:
	rule_id        string
	severity       Severity // The highest severity in the base tables and overrides.
	origin         RuleOrigin
	version_spec   string
	upstream_issue string
}

// VDiffReport is the outcome of one v-diff run. from and to borrow the caller's strings.
pub struct VDiffReport {
pub:
	exit_code     int
	ok            bool
	error_code    string
	error_message string
	from          string
	to            string
	stops         []VDiffRule
	starts        []VDiffRule
}

// v_diff_failure builds a failed report from a "VL-Ennn: ..." message, which it keeps.
pub fn v_diff_failure(from string, to string, message string) VDiffReport {
	return VDiffReport{
		exit_code:     2
		error_code:    extract_error_code(message)
		error_message: message
		from:          from
		to:            to
	}
}

fn v_diff_error(from string, to string, err IError) VDiffReport {
	message := err.msg()
	unsafe { err.free() }
	return v_diff_failure(from, to, message)
}

fn exact_v_range(raw string) !VersionRange {
	version := scan_v_version(raw, 0, raw.len) or {
		return error('VL-E003: v-diff requires an exact version (major.minor.patch), got "${raw}"')
	}
	return VersionRange{
		has_min: true
		min:     version
		has_max: true
		max:     version
	}
}

fn (p Policy) highest_severity(rule_id string) Severity {
	mut highest := p.rules[rule_id]
	for ov in p.overrides {
		severity := ov.rules[rule_id]
		if int(severity) > int(highest) {
			highest = severity
		}
	}
	return highest
}

// run_v_diff loads the policy at cfg and lists, in ID order, its configured rules
// that stop or start applying between the exact V versions from and to.
pub fn run_v_diff(cfg string, from string, to string) VDiffReport {
	from_range := exact_v_range(from) or { return v_diff_error(from, to, err) }
	to_range := exact_v_range(to) or { return v_diff_error(from, to, err) }
	policy := load_policy(cfg) or { return v_diff_error(from, to, err) }
	at_from := Policy{
		...policy
		v_range: from_range
	}
	at_to := Policy{
		...policy
		v_range: to_range
	}
	metas := all_rule_meta()
	defer { unsafe { (&array(&metas)).free() } }
	mut stops := []VDiffRule{cap: metas.len}
	mut starts := []VDiffRule{cap: metas.len}
	for meta in metas {
		severity := policy.highest_severity(meta.id)
		if severity == .off {
			continue
		}
		// The engine's own gc_none and version check decides both sides.
		applied := at_from.meta_applies_to_profile(meta)
		if applied == at_to.meta_applies_to_profile(meta) {
			continue
		}
		rule := VDiffRule{
			rule_id:        meta.id
			severity:       severity
			origin:         meta.origin
			version_spec:   meta.version_spec
			upstream_issue: meta.upstream_issue
		}
		if applied {
			stops << rule
		} else {
			starts << rule
		}
	}
	return VDiffReport{
		ok:     true
		from:   from
		to:     to
		stops:  stops
		starts: starts
	}
}

// format_v_diff_json renders a deterministic JSON report; failures use the same keys.
pub fn format_v_diff_json(rep VDiffReport) string {
	mut out := strings.new_builder((rep.stops.len + rep.starts.len) * 192 + 160)
	defer { unsafe { out.free() } }
	out.write_string('{"exit_code":')
	out.write_decimal(i64(rep.exit_code))
	out.write_string(',"ok":')
	out.write_string(if rep.ok { 'true' } else { 'false' })
	out.write_string(',"error_code":')
	write_v_diff_json_str(mut out, rep.error_code)
	out.write_string(',"from":')
	write_v_diff_json_str(mut out, rep.from)
	out.write_string(',"to":')
	write_v_diff_json_str(mut out, rep.to)
	out.write_string(',"stops_applying":')
	write_v_diff_json_rules(mut out, rep.stops)
	out.write_string(',"starts_applying":')
	write_v_diff_json_rules(mut out, rep.starts)
	out.write_u8(`}`)
	return copy_builder_text(mut out)
}

fn write_v_diff_json_rules(mut out strings.Builder, rules []VDiffRule) {
	out.write_u8(`[`)
	for i, rule in rules {
		if i > 0 {
			out.write_u8(`,`)
		}
		out.write_string('{"rule_id":')
		write_v_diff_json_str(mut out, rule.rule_id)
		out.write_string(',"severity":')
		write_v_diff_json_str(mut out, rule.severity.str())
		out.write_string(',"origin":')
		write_v_diff_json_str(mut out, rule.origin.str())
		out.write_string(',"version_spec":')
		write_v_diff_json_str(mut out, rule.version_spec)
		out.write_string(',"upstream_issue":')
		write_v_diff_json_str(mut out, rule.upstream_issue)
		out.write_u8(`}`)
	}
	out.write_u8(`]`)
}

fn write_v_diff_json_str(mut out strings.Builder, value string) {
	hex := '0123456789ABCDEF'
	out.write_u8(`"`)
	for b in value {
		if b == `"` || b == `\\` {
			out.write_u8(`\\`)
			out.write_u8(b)
		} else if b < 32 {
			out.write_string(r'\u00')
			out.write_u8(hex[b >> 4])
			out.write_u8(hex[b & 15])
		} else {
			out.write_u8(b)
		}
	}
	out.write_u8(`"`)
}

// format_v_diff_text renders the table and its caveat, or the error message of a failed run.
pub fn format_v_diff_text(rep VDiffReport) string {
	mut out := strings.new_builder((rep.stops.len + rep.starts.len) * 160 + 256)
	defer { unsafe { out.free() } }
	if !rep.ok {
		out.writeln(rep.error_message)
		return copy_builder_text(mut out)
	}
	out.write_string('V ')
	out.write_string(rep.from)
	out.write_string(' -> ')
	out.writeln(rep.to)
	if rep.stops.len == 0 && rep.starts.len == 0 {
		out.writeln('No configured rule stops or starts applying.')
	} else {
		mut width := 0
		for rules in [rep.stops, rep.starts]! {
			for rule in rules {
				if rule.rule_id.len > width {
					width = rule.rule_id.len
				}
			}
		}
		write_v_diff_row(mut out, width, 'change', 'rule', 'severity', 'origin', 'V versions',
			'upstream issue')
		for rule in rep.stops {
			write_v_diff_rule(mut out, width, 'stops', rule)
		}
		for rule in rep.starts {
			write_v_diff_rule(mut out, width, 'starts', rule)
		}
	}
	out.writeln(v_diff_caveat)
	return copy_builder_text(mut out)
}

fn write_v_diff_rule(mut out strings.Builder, width int, change string, rule VDiffRule) {
	issue := if rule.upstream_issue == '' { '-' } else { rule.upstream_issue }
	write_v_diff_row(mut out, width, change, rule.rule_id, rule.severity.str(), rule.origin.str(),
		rule.version_spec, issue)
}

fn write_v_diff_row(mut out strings.Builder, width int, change string, id string, severity string, origin string, spec string, issue string) {
	write_padded_field(mut out, change, 8)
	write_padded_field(mut out, id, width + 2)
	write_padded_field(mut out, severity, 10)
	write_padded_field(mut out, origin, 16)
	write_padded_field(mut out, spec, 18)
	out.writeln(issue)
}
