module rules

import v.flat
import vlint.config

// FileLintContext carries read-only cross-file facts shared across per-file rule checks.
pub struct FileLintContext {
pub:
	prod_mode     bool
	float_guards  map[string]bool
	guarded       ComptimeDecls
	layouts       &StructLayouts = unsafe { nil }
	aliases       &TypeAliases   = unsafe { nil }
	shadowed_vlib map[string]bool
	trace         bool                     // Explain findings; never changes which are reported.
	prod_reason   string                   // Why -prod rules are active, when tracing.
	prod_origins  []config.RelatedLocation // Build lines that carry -prod, when tracing.
}

// check_parsed_file runs every applicable AST and source rule on a single parsed V file.
pub fn check_parsed_file(root string, path string, src string, ast &flat.FlatAst, cached_tree &MemFlatTree, v_sources map[string]string, pol config.Policy, mut storage StorageProgram, ctx FileLintContext) []config.Finding {
	mut out := []config.Finding{cap: 8}
	unsafe { out.flags.set(.noslices) }
	if pol.any_rule_requires_lowering(path) {
		append_owned_findings(mut out, check_file_memory_with_imports(path, src, ast, cached_tree, pol, mut
			storage, ctx.layouts, ctx.trace, ctx.shadowed_vlib))
	}
	append_owned_findings(mut out, check_ffi_rules_traced(path, src, ast, pol, ctx.float_guards,
		ctx.trace))
	if pol.effective_severity('ffi-local-header-hazard', path) != .off {
		append_owned_findings(mut out, check_local_c_headers(root, path, src, ast, pol))
	}
	if pol.effective_severity('build-comptime-guard-mismatch', path) != .off {
		append_owned_findings(mut out, check_file_comptime(ParsedUnit{path, src, ast}, pol,
			ctx.guarded))
	}
	if pol.effective_severity('build-submodule-vlib-conflict', path) != .off {
		append_owned_findings(mut out, check_vlib_shadowing_with_dirs(path, src, ast, pol,
			ctx.shadowed_vlib))
	}
	if pol.effective_severity('build-os-suffix-hazard', path) != .off {
		append_owned_findings(mut out, check_os_suffix_with_sources(path, src, v_sources, pol))
	}
	if ctx.prod_mode && pol.effective_severity('build-prod-assert-hazard', path) != .off {
		mut prod := check_prod_asserts(path, src, ast, pol, ctx.prod_mode)
		if ctx.trace {
			attach_prod_trace(mut prod, ctx.prod_reason, ctx.prod_origins)
		}
		append_owned_findings(mut out, prod)
	}
	if pol.effective_severity('build-sum-alias-hazard', path) != .off {
		append_owned_findings(mut out, check_sum_type_aliases(path, src, ast, pol, ctx.aliases))
	}
	if pol.effective_severity('build-test-global-hazard', path) != .off {
		append_owned_findings(mut out, check_test_global_mutations(path, src, ast, pol))
	}
	if pol.effective_severity('build-unsafe-call-hazard', path) != .off {
		append_owned_findings(mut out, check_unsafe_calls(path, src, ast, pol, ctx.layouts))
	}
	return out
}

// needs_cross_file_prepare reports whether any policy layer enables a cross-file rule.
pub fn needs_cross_file_prepare(pol config.Policy) bool {
	return pol.any_rule_needs_float_guards() || pol.any_rule_needs_comptime()
		|| pol.any_rule_needs_storage() || pol.any_rule_needs_struct_layouts()
		|| pol.any_rule_needs_type_aliases() || pol.any_rule_needs_main_modules()
}

// needs_main_modules_prepare reports whether any policy layer enables main-module aggregation.
pub fn needs_main_modules_prepare(pol config.Policy) bool {
	return pol.any_rule_needs_main_modules()
}

// needs_comptime_prepare reports whether any policy layer enables comptime preparation.
pub fn needs_comptime_prepare(pol config.Policy) bool {
	return pol.any_rule_needs_comptime()
}

// needs_storage_prepare reports whether this lint target needs storage-effect proofs.
pub fn needs_storage_prepare(pol config.Policy, path string) bool {
	return pol.any_rule_needs_storage_for(path)
}

// needs_struct_layouts_prepare reports whether any policy layer enables struct layout preparation.
pub fn needs_struct_layouts_prepare(pol config.Policy) bool {
	return pol.any_rule_needs_struct_layouts()
}

// needs_struct_layouts_prepare_for reports whether this lint target needs struct layout preparation.
pub fn needs_struct_layouts_prepare_for(pol config.Policy, path string) bool {
	return pol.any_rule_needs_struct_layouts_for(path)
}

// needs_type_aliases_prepare reports whether any policy layer enables type-alias preparation.
pub fn needs_type_aliases_prepare(pol config.Policy) bool {
	return pol.any_rule_needs_type_aliases()
}

// needs_type_aliases_prepare_for reports whether this lint target needs type-alias preparation.
pub fn needs_type_aliases_prepare_for(pol config.Policy, path string) bool {
	return pol.any_rule_needs_type_aliases_for(path)
}
