module rules

import vlint.config

fn policy_enables_rule(pol config.Policy, id string) bool {
	if pol.rules[id] != .off {
		return true
	}
	for override in pol.overrides {
		if override.rules[id] != .off {
			return true
		}
	}
	return false
}

// needs_cross_file_prepare reports whether any policy layer enables a cross-file rule.
pub fn needs_cross_file_prepare(pol config.Policy) bool {
	return policy_enables_rule(pol, 'VL007') || needs_comptime_prepare(pol)
		|| policy_enables_rule(pol, 'VL029')
}

// needs_comptime_prepare reports whether any policy layer enables VL008.
pub fn needs_comptime_prepare(pol config.Policy) bool {
	return policy_enables_rule(pol, 'VL008')
}

// needs_storage_prepare reports whether this lint target needs storage-effect proofs.
pub fn needs_storage_prepare(pol config.Policy, path string) bool {
	return pol.effective_severity('VL029', path) != .off
}
