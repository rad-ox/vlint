module rules

import vlint.config

const unambiguous_bad_os_suffixes = ['_other.c.v', '_nonlinux.c.v', '_nonlinux.v', '_nonwindows.c.v',
	'_nonwindows.v', '_nonmacos.c.v', '_nonmacos.v', '_nonposix.c.v', '_nonposix.v']!

const sibling_bad_os_suffixes = ['_other.v', '_fallback.c.v', '_fallback.v', '_generic.c.v',
	'_generic.v']!

const recognized_os_suffixes = ['_linux.c.v', '_linux.v', '_windows.c.v', '_windows.v', '_macos.c.v',
	'_macos.v', '_darwin.c.v', '_darwin.v', '_freebsd.c.v', '_freebsd.v', '_openbsd.c.v', '_openbsd.v',
	'_netbsd.c.v', '_netbsd.v', '_nix.c.v', '_nix.v', '_solaris.c.v', '_solaris.v', '_android.c.v',
	'_android.v', '_ios.c.v', '_ios.v', '_wasm32.c.v', '_wasm32.v']!

fn platform_split_dir_base(path string) (string, string) {
	mut sep := -1
	for i := path.len - 1; i >= 0; i-- {
		if path[i] == `/` || path[i] == `\\` {
			sep = i
			break
		}
	}
	if sep < 0 {
		return '', path
	}
	return unsafe { path.substr_unsafe(0, sep) }, unsafe { path.substr_unsafe(sep + 1, path.len) }
}

fn platform_strip_suffix(base string, suffixes []string) (string, string) {
	for suf in suffixes {
		if base.len > suf.len && base.ends_with(suf) {
			return unsafe { base.substr_unsafe(0, base.len - suf.len) }, suf
		}
	}
	return '', ''
}

fn has_os_specific_sibling(dir string, stem string, v_sources map[string]string) bool {
	if stem == '' || v_sources.len == 0 {
		return false
	}
	for other_path, _ in v_sources {
		other_dir, other_base := platform_split_dir_base(other_path)
		if other_dir != dir {
			continue
		}
		other_stem, _ := platform_strip_suffix(other_base, recognized_os_suffixes[..])
		if other_stem == stem {
			return true
		}
	}
	return false
}

// check_os_suffix_with_sources detects non-standard OS fallback suffixes that V compiles
// unconditionally on every OS instead of acting like _default.v / _default.c.v.
pub fn check_os_suffix_with_sources(file_path string, src string, v_sources map[string]string, pol config.Policy) []config.Finding {
	sev := pol.effective_severity('build-os-suffix-hazard', file_path)
	if sev == .off {
		return []config.Finding{}
	}
	dir, base := platform_split_dir_base(file_path)
	_, bad_unamb := platform_strip_suffix(base, unambiguous_bad_os_suffixes[..])
	mut matched_suffix := bad_unamb
	if matched_suffix == '' {
		stem, bad_sib := platform_strip_suffix(base, sibling_bad_os_suffixes[..])
		if bad_sib != '' && has_os_specific_sibling(dir, stem, v_sources) {
			matched_suffix = bad_sib
		}
	}
	if matched_suffix == '' {
		return []config.Finding{}
	}
	line_text := config.line_at(src, 1)
	defer { unsafe { line_text.free() } }
	mut out := []config.Finding{cap: 1}
	unsafe { out.flags.set(.noslices) }
	out << config.Finding{
		file:        file_path
		line:        1
		col:         1
		rule_id:     'build-os-suffix-hazard'
		severity:    sev
		message:     'V does not recognize this non-standard OS fallback file suffix and compiles it on every OS; use _default.v or _default.c.v'
		fingerprint: config.make_fingerprint(file_path, 'build-os-suffix-hazard', line_text)
	}
	return out
}

// check_os_suffix evaluates build-os-suffix-hazard for a single file without sibling context.
pub fn check_os_suffix(file_path string, src string, pol config.Policy) []config.Finding {
	empty := map[string]string{}
	defer { unsafe { empty.free() } }
	return check_os_suffix_with_sources(file_path, src, empty, pol)
}
