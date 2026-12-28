#!/bin/sh
# Usage: scripts/package.sh VERSION EPOCH OUT LINUX_BIN
# Requires GNU tar, gzip, and GNU coreutils. Use a dedicated OUT with one writer.
set -eu

fail() { printf 'package.sh: %s\n' "$*" >&2; exit 1; }
[ "$#" -eq 4 ] || { printf 'Usage: %s VERSION EPOCH OUT LINUX_BIN\n' "$0" >&2; exit 2; }
version=$1 epoch=$2 out=$3 lin=$4
export TZ=UTC LC_ALL=C
unset TAR_OPTIONS GZIP
umask 022

case "$version" in
	''|[!0-9]*|*[!0-9A-Za-z.+-]*) fail 'VERSION must start with a digit and use only letters, digits, dot, plus or hyphen' ;;
esac
case "$epoch" in
	''|*[!0-9]*) fail 'EPOCH must be a non-negative integer (Unix seconds)' ;;
esac
case "$out" in
	'') fail 'OUT must not be empty' ;;
	-*) out=./$out ;;
esac

root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
[ -f "$lin" ] || fail "missing Linux binary: $lin"
[ -f "$root/scripts/pre-commit-vlint.sh" ] || fail 'missing scripts/pre-commit-vlint.sh'
for doc in LICENSE README.md .github/SECURITY.md CHANGELOG.md; do
	[ -f "$root/$doc" ] || fail "missing required release document: $doc"
done

pkg=vlint-$version-linux-x64
stage=$out/stage
[ ! -L "$stage" ] || fail 'OUT/stage must not be a symlink'
mkdir -p -- "$stage"
tmp=$(mktemp -d -- "$out/.package.XXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
trap 'exit 1' HUP INT TERM
tree=$tmp/$pkg

mkdir -- "$tree" "$tree/bin" "$tree/scripts"
printf '%s\n' "$version" >"$tree/VERSION"
cp -- "$lin" "$tree/bin/vlint"
cp -- "$root/scripts/pre-commit-vlint.sh" "$tree/scripts/"
cp -- "$root/LICENSE" "$root/README.md" "$root/.github/SECURITY.md" "$root/CHANGELOG.md" "$tree/"
(
	cd -- "$tree"
	# All payload paths, in byte order; the manifest does not hash itself.
	sha256sum CHANGELOG.md LICENSE README.md SECURITY.md VERSION \
		bin/vlint scripts/pre-commit-vlint.sh >SHA256SUMS
)
chmod 00755 "$tree" "$tree/bin" "$tree/scripts"
chmod 0644 "$tree/VERSION" "$tree/LICENSE" "$tree/README.md" "$tree/SECURITY.md" \
	"$tree/CHANGELOG.md" "$tree/SHA256SUMS"
chmod 0755 "$tree/bin/vlint" "$tree/scripts/pre-commit-vlint.sh"
find "$tree" -exec touch -h -d "@$epoch" {} +

# Separate tar and gzip so POSIX sh checks both exit codes before publication.
tar -C "$tmp" --sort=name --format=gnu --owner=0 --group=0 --numeric-owner \
	--mtime="@$epoch" -cf "$tmp/$pkg.tar" "$pkg"
gzip -n -9 -- "$tmp/$pkg.tar"
(cd -- "$tmp" && sha256sum -- "$pkg.tar.gz" >SHA256SUMS)

rm -rf -- "$stage/$pkg"
mv -T -- "$tree" "$stage/$pkg"
mv -fT -- "$tmp/$pkg.tar.gz" "$out/$pkg.tar.gz"
mv -fT -- "$tmp/SHA256SUMS" "$out/SHA256SUMS"
cat -- "$out/SHA256SUMS"
