#!/usr/bin/env bash
set -euo pipefail

verify_sha256() {
	if sha256sum --version 2>/dev/null | grep -q GNU; then
		sha256sum -c >/dev/null
	else
		shasum -a 256 -c >/dev/null
	fi
}

resolve_realpath() {
	if command -v realpath >/dev/null 2>&1; then
		realpath "$1"
	else
		python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$1"
	fi
}

# V 0.5.3's node payload table publishes pointers into disposable arenas.
# Build a local copy with scoped payload IDs; never modify the pinned toolchain.
src="$(dirname "$(resolve_realpath "$1")")/vlib/v/flat"
dst="$2/v/flat"
(
	cd "$src"
	verify_sha256 <<'EOF'
8558bdfc4aed07796528de9d3b1b1d92fa7bf04d92ab30a8e792a5b051bd0d1a  flat.v
6e1592921e6006c68ad115f20c1bfc5147e0778d01545e1554dae79da162ed5a  flat_payload.c.v
EOF
)
rm -rf "$dst"
mkdir -p "$dst"
cp -R "$src"/. "$dst"/
patch -f -s -d "$dst" -p0 < scripts/v053-flat-arena.patch

# The pinned compiler otherwise heap-promotes os.stat's C struct and never frees it.
pref_src="${src%/flat}/pref"
pref_dst="$2/v/pref"
(
	cd "$pref_src"
	echo '08b9c038f6fd69ecaef5a74e0e0afa6dbb5ebea9455a3c3a492c04a741d057ae  pref.v' | verify_sha256
)
rm -rf "$pref_dst"
mkdir -p "$pref_dst"
cp -R "$pref_src"/. "$pref_dst"/
patch -f -s -d "$pref_dst" -p0 < scripts/v053-pref-path.patch
