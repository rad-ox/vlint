module rules

import vlint.config

// needs_cross_file_prepare reports whether any policy layer enables a cross-file rule.
pub fn needs_cross_file_prepare(pol config.Policy) bool {
	return pol.any_rule_needs_float_guards() || pol.any_rule_needs_comptime()
		|| pol.any_rule_needs_storage() || pol.any_rule_needs_struct_layouts()
		|| pol.any_rule_needs_type_aliases()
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
