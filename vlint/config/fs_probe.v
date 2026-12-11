module config

import os

// path_is_file reports whether path refers to an existing regular file without
// triggering the V 0.5.3 POSIX os.stat() heap-promotion leak under -gc none.
pub fn path_is_file(path string) bool {
	if path == '' {
		return false
	}
	$if windows || freestanding || syscalls {
		return os.is_file(path)
	} $else {
		info := &C.stat{}
		defer { unsafe { free(info) } }
		if unsafe { C.stat(&char(path.str), info) } != 0 {
			return false
		}
		return os.Stat{
			mode: u32(info.st_mode)
		}.get_filetype() == .regular
	}
}

// path_is_dir reports whether path refers to an existing directory without
// triggering the V 0.5.3 POSIX os.stat() heap-promotion leak under -gc none.
pub fn path_is_dir(path string) bool {
	if path == '' {
		return false
	}
	$if windows || freestanding || syscalls {
		return os.is_dir(path)
	} $else {
		info := &C.stat{}
		defer { unsafe { free(info) } }
		if unsafe { C.stat(&char(path.str), info) } != 0 {
			return false
		}
		return os.Stat{
			mode: u32(info.st_mode)
		}.get_filetype() == .directory
	}
}
