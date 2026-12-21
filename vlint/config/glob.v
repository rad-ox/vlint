module config

// match_glob matches a relative POSIX path against a glob supporting `*`, `?`, and `**`.
pub fn match_glob(pattern string, path string) bool {
	mut star_runs := 0
	mut prev_star := false
	for ch in pattern {
		if ch == `*` {
			if !prev_star {
				star_runs++
				prev_star = true
			}
		} else {
			prev_star = false
		}
	}
	rows := pattern.len + 1
	cols := path.len + 1
	if star_runs >= 2 && rows <= 4096 && cols <= 4096 {
		mut failed := []u8{len: rows * cols}
		defer { unsafe { failed.free() } }
		return match_glob_memo(pattern, 0, path, 0, cols, mut failed)
	}
	return match_glob_idx(pattern, 0, path, 0)
}

fn match_glob_memo(pat string, pi_start int, path string, si_start int, cols int, mut failed []u8) bool {
	entry := pi_start * cols + si_start
	if failed[entry] != 0 {
		return false
	}
	mut pi := pi_start
	mut si := si_start
	for pi < pat.len {
		if pat[pi] == `/` && pi + 3 == pat.len && pat[pi + 1] == `*`
			&& pat[pi + 2] == `*` {
			if si == path.len || path[si] == `/` {
				return true
			}
			failed[entry] = 1
			return false
		}
		if pi + 1 < pat.len && pat[pi] == `*` && pat[pi + 1] == `*`
			&& (pi == 0 || pat[pi - 1] == `/`) {
			if pi + 2 == pat.len {
				return true
			}
			if pat[pi + 2] == `/` {
				if match_glob_memo(pat, pi + 3, path, si, cols, mut failed) {
					return true
				}
				for k := si; k < path.len; k++ {
					if path[k] == `/`
						&& match_glob_memo(pat, pi + 3, path, k + 1, cols, mut failed) {
						return true
					}
				}
				failed[entry] = 1
				return false
			}
		}
		if pat[pi] == `*` {
			next_pi := pi + 1
			for k := si; k <= path.len; k++ {
				if k > si && path[k - 1] == `/` {
					break
				}
				if match_glob_memo(pat, next_pi, path, k, cols, mut failed) {
					return true
				}
			}
			failed[entry] = 1
			return false
		}
		if si >= path.len {
			failed[entry] = 1
			return false
		}
		if pat[pi] == `?` {
			if path[si] == `/` {
				failed[entry] = 1
				return false
			}
			pi++
			si++
			continue
		}
		if pat[pi] != path[si] {
			failed[entry] = 1
			return false
		}
		pi++
		si++
	}
	if si == path.len {
		return true
	}
	failed[entry] = 1
	return false
}

fn match_glob_idx(pat string, pi_start int, path string, si_start int) bool {
	mut pi := pi_start
	mut si := si_start
	for pi < pat.len {
		if pat[pi] == `/` && pi + 3 == pat.len && pat[pi + 1] == `*`
			&& pat[pi + 2] == `*` {
			return si == path.len || path[si] == `/`
		}
		if pi + 1 < pat.len && pat[pi] == `*` && pat[pi + 1] == `*`
			&& (pi == 0 || pat[pi - 1] == `/`) {
			if pi + 2 == pat.len {
				return true
			}
			if pat[pi + 2] == `/` {
				if match_glob_idx(pat, pi + 3, path, si) {
					return true
				}
				for k := si; k < path.len; k++ {
					if path[k] == `/` && match_glob_idx(pat, pi + 3, path, k + 1) {
						return true
					}
				}
				return false
			}
		}
		if pat[pi] == `*` {
			next_pi := pi + 1
			for k := si; k <= path.len; k++ {
				if k > si && path[k - 1] == `/` {
					break
				}
				if match_glob_idx(pat, next_pi, path, k) {
					return true
				}
			}
			return false
		}
		if si >= path.len {
			return false
		}
		if pat[pi] == `?` {
			if path[si] == `/` {
				return false
			}
			pi++
			si++
			continue
		}
		if pat[pi] != path[si] {
			return false
		}
		pi++
		si++
	}
	return si == path.len
}
