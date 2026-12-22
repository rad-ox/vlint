module engine

// Plumbing and rendering for --trace: reasons, related locations and analysis limits.
import strings
import vlint.config
import vlint.rules

const max_sarif_related = 100

// TraceContext is what one run knows before linting any V file.
struct TraceContext {
	enabled      bool
	prod_mode    bool
	prod_reason  string
	prod_origins []config.RelatedLocation
	limits       []config.TraceLimit
}

fn new_trace_context(pol config.Policy, build_sources map[string]string, trace bool) TraceContext {
	if !trace {
		return TraceContext{
			prod_mode: pol.prod || rules.build_sources_use_prod(build_sources)
		}
	}
	build := rules.analyze_build_prod(build_sources)
	return TraceContext{
		enabled:      true
		prod_mode:    pol.prod || build.uses_prod
		prod_reason:  if build.uses_prod { 'build-file' } else { 'profile-prod' }
		prod_origins: build.origins
		limits:       build.limits
	}
}

fn retain_trace_limits(limits []config.TraceLimit) []config.TraceLimit {
	if limits.len == 0 {
		return []config.TraceLimit{}
	}
	mut out := []config.TraceLimit{cap: limits.len}
	for limit in limits {
		out << owned_limit(limit)
	}
	return out
}

fn owned_limit(limit config.TraceLimit) config.TraceLimit {
	return config.TraceLimit{
		...limit
		code:    limit.code.clone()
		file:    limit.file.clone()
		message: limit.message.clone()
	}
}

// free_trace releases the trace data of a returned report, leaving other finding fields.
pub fn (rep &RunReport) free_trace() {
	for f in rep.findings {
		f.free_trace()
	}
	unsafe {
		for limit in rep.trace_limits {
			limit.code.free()
			limit.file.free()
			limit.message.free()
		}
		rep.trace_limits.free()
	}
}

fn write_location_line(mut out strings.Builder, file string, line int, message string) {
	out.write_string(file)
	out.write_u8(`:`)
	out.write_decimal(i64(line))
	out.write_string(': ')
	out.write_string(message)
}

fn write_text_related(mut out strings.Builder, f config.Finding) {
	for loc in f.related {
		out.write_string('    ')
		write_location_line(mut out, loc.file, loc.line, loc.message)
		out.write_u8(`\n`)
	}
}

fn write_text_limits(mut out strings.Builder, limits []config.TraceLimit) {
	for limit in limits {
		out.write_string(limit.file)
		out.write_u8(`:`)
		out.write_decimal(i64(limit.line))
		out.write_string(': trace-limit [')
		out.write_string(limit.code)
		out.write_string('] ')
		out.write_string(limit.message)
		out.write_u8(`\n`)
	}
}

fn write_github_related(mut out strings.Builder, f config.Finding) {
	for loc in f.related {
		write_github_escaped(mut out, '\n', false)
		write_github_escaped(mut out, loc.file, false)
		out.write_u8(`:`)
		out.write_decimal(i64(loc.line))
		out.write_string(': ')
		write_github_escaped(mut out, loc.message, false)
	}
}

// write_json_finding_trace adds the reason and related members of one diagnostic.
fn write_json_finding_trace(mut buf strings.Builder, f config.Finding) {
	buf.write_string(',"reason":')
	write_json_str(mut buf, f.reason)
	buf.write_string(',"related":[')
	for i, loc in f.related {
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

fn write_json_limits(mut buf strings.Builder, limits []config.TraceLimit) {
	buf.write_string(',"trace_limits":[')
	for i, limit in limits {
		if i > 0 {
			buf.write_u8(`,`)
		}
		buf.write_string('{"code":')
		write_json_str(mut buf, limit.code)
		buf.write_string(',"file":')
		write_json_str(mut buf, limit.file)
		buf.write_string(',"line":')
		buf.write_decimal(i64(limit.line))
		buf.write_string(',"message":')
		write_json_str(mut buf, limit.message)
		buf.write_u8(`}`)
	}
	buf.write_u8(`]`)
}

// write_sarif_message writes the result message, stating the total when locations are capped.
fn write_sarif_message(mut out strings.Builder, f config.Finding) {
	if f.related.len <= max_sarif_related {
		write_json_str(mut out, f.message)
		return
	}
	message := '${f.message} (showing ${max_sarif_related} of ${f.related.len} related locations)'
	write_json_str(mut out, message)
	unsafe { message.free() }
}

fn write_sarif_related_location(mut out strings.Builder, loc config.RelatedLocation) {
	end_line := if loc.end_line > 0 { loc.end_line } else { loc.line }
	end_col := if loc.end_col > 0 { loc.end_col } else { loc.col }
	write_sarif_physical_location(mut out, loc.file, loc.line, loc.col, end_line, end_col)
	out.write_string(',"message":{"text":')
	write_json_str(mut out, loc.message)
	out.write_u8(`}`)
}

// write_sarif_trace adds relatedLocations and, for ordered steps, a code flow
// that ends at the primary location.
fn write_sarif_trace(mut out strings.Builder, f config.Finding) {
	if f.related.len == 0 {
		return
	}
	out.write_string(',"relatedLocations":[')
	for i, loc in f.related {
		if i == max_sarif_related {
			break
		}
		if i > 0 {
			out.write_u8(`,`)
		}
		out.write_string('{"id":')
		out.write_decimal(i64(i + 1))
		out.write_u8(`,`)
		write_sarif_related_location(mut out, loc)
		out.write_u8(`}`)
	}
	out.write_u8(`]`)
	if !f.related_ordered {
		return
	}
	out.write_string(',"codeFlows":[{"threadFlows":[{"locations":[')
	for loc in f.related {
		out.write_string('{"location":{')
		write_sarif_related_location(mut out, loc)
		out.write_string('}},')
	}
	out.write_string('{"location":{')
	write_sarif_physical_location(mut out, f.file, f.line, f.col, f.effective_end_line(),
		f.effective_end_col())
	out.write_string(',"message":{"text":')
	write_json_str(mut out, f.message)
	out.write_string('}}}]}]}]')
}
