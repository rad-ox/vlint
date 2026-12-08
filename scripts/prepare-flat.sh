#!/usr/bin/env bash
set -euo pipefail

# V 0.5.3's node payload table publishes pointers into disposable arenas.
# Build a local copy with scoped payload IDs; never modify the pinned toolchain.
src="$(dirname "$(realpath "$1")")/vlib/v/flat"
dst="$2/v/flat"
(
	cd "$src"
	sha256sum -c --quiet <<'EOF'
8558bdfc4aed07796528de9d3b1b1d92fa7bf04d92ab30a8e792a5b051bd0d1a  flat.v
6e1592921e6006c68ad115f20c1bfc5147e0778d01545e1554dae79da162ed5a  flat_payload.c.v
EOF
)
mkdir -p "$dst"
cp -R "$src"/. "$dst"/
patch --batch --silent --directory "$dst" -p0 < scripts/v053-flat-arena.patch

# The pinned compiler otherwise heap-promotes os.stat's C struct and never frees it.
pref_src="${src%/flat}/pref"
pref_dst="$2/v/pref"
(
	cd "$pref_src"
	echo '08b9c038f6fd69ecaef5a74e0e0afa6dbb5ebea9455a3c3a492c04a741d057ae  pref.v' | sha256sum -c --quiet
)
mkdir -p "$pref_dst"
cp -R "$pref_src"/. "$pref_dst"/
patch --batch --silent --directory "$pref_dst" -p0 < scripts/v053-pref-path.patch
