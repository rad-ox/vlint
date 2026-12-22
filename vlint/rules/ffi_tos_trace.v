module rules

// Trace data for ffi-tos-c-call-hazard: where the view held by an argument was created.
import v.flat
import vlint.config

// tos_view_origin locates the latest tracked tos assignment of the variable behind a
// reported argument. An inline view has none. The caller owns the result.
fn (fc &FfiChecker) tos_view_origin(arg &flat.Node, vars &FfiBindings) []config.RelatedLocation {
	if !fc.trace {
		return []config.RelatedLocation{}
	}
	name := tos_view_variable(fc.ast, arg)
	pos := vars.tos_origins[name] or { return []config.RelatedLocation{} }
	line0, col0 := flat_pos_line_col(fc.ast, fc.src, pos)
	return [
		config.RelatedLocation{
			role:     'origin'
			file:     fc.file_path.clone()
			line:     line0 + 1
			col:      col0 + 1
			end_line: line0 + 1
			end_col:  col0 + 1 + name.len
			message:  'tos view created here'
		},
	]
}

// tos_view_variable unwraps an argument the way expr_is_tos_view_or_ptr does and
// returns the variable it reaches, or an empty name.
fn tos_view_variable(a &flat.FlatAst, expr &flat.Node) string {
	n := unwrap_ffi_expr(a, expr)
	return match n.kind {
		.ident { n.value }
		.cast_expr, .prefix { tos_view_variable(a, a.child_node(n, 0)) }
		.selector {
			if n.value == 'str' { tos_view_variable(a, a.child_node(n, 0)) } else { '' }
		}
		else { '' }
	}
}
