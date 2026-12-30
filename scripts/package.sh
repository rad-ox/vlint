#!/bin/sh
# Usage: scripts/package.sh VERSION EPOCH OUT BIN [PLATFORM]
# Builds a deterministic GNU tar+gzip release archive on Linux and macOS.
# Use a dedicated OUT with one writer.
set -eu

fail() { printf 'package.sh: %s\n' "$*" >&2; exit 1; }
[ "$#" -eq 4 ] || [ "$#" -eq 5 ] || {
	printf 'Usage: %s VERSION EPOCH OUT BIN [PLATFORM]\n' "$0" >&2
	exit 2
}
version=$1 epoch=$2 out=$3 bin=$4 platform=${5:-}
export TZ=UTC LC_ALL=C
unset TAR_OPTIONS GZIP
umask 022

if [ -z "$platform" ]; then
	case "$(uname -s)" in
		Linux) os_name=linux ;;
		Darwin) os_name=macos ;;
		*) fail "unsupported OS: $(uname -s)" ;;
	esac
	case "$(uname -m)" in
		x86_64|amd64) arch_name=x64 ;;
		aarch64|arm64) arch_name=arm64 ;;
		*) fail "unsupported architecture: $(uname -m)" ;;
	esac
	platform=$os_name-$arch_name
fi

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
case "$platform" in
	''|[!a-z0-9]*|*[!a-z0-9-]*) fail "invalid PLATFORM: $platform" ;;
esac

hash_files() {
	if sha256sum --version 2>/dev/null | grep -q GNU; then
		sha256sum -- "$@"
	elif command -v shasum >/dev/null 2>&1; then
		shasum -a 256 -- "$@"
	else
		fail 'missing GNU sha256sum or shasum'
	fi
}

root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
[ -f "$bin" ] || fail "missing binary: $bin"
[ -f "$root/scripts/pre-commit-vlint.sh" ] || fail 'missing scripts/pre-commit-vlint.sh'
for doc in LICENSE README.md .github/SECURITY.md CHANGELOG.md; do
	[ -f "$root/$doc" ] || fail "missing required release document: $doc"
done

pkg=vlint-$version-$platform
stage=$out/stage
[ ! -L "$stage" ] || fail 'OUT/stage must not be a symlink'
mkdir -p -- "$stage"
tmp=$(mktemp -d -- "$out/.package.XXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
trap 'exit 1' HUP INT TERM
tree=$tmp/$pkg

mkdir -- "$tree" "$tree/bin" "$tree/scripts"
printf '%s\n' "$version" >"$tree/VERSION"
cp -- "$bin" "$tree/bin/vlint"
cp -- "$root/scripts/pre-commit-vlint.sh" "$tree/scripts/"
cp -- "$root/LICENSE" "$root/README.md" "$root/.github/SECURITY.md" "$root/CHANGELOG.md" "$tree/"
(
	cd -- "$tree"
	# All payload paths, in byte order; the manifest does not hash itself.
	hash_files CHANGELOG.md LICENSE README.md SECURITY.md VERSION \
		bin/vlint scripts/pre-commit-vlint.sh >SHA256SUMS
)
chmod 00755 "$tree" "$tree/bin" "$tree/scripts"
chmod 0644 "$tree/VERSION" "$tree/LICENSE" "$tree/README.md" "$tree/SECURITY.md" \
	"$tree/CHANGELOG.md" "$tree/SHA256SUMS"
chmod 0755 "$tree/bin/vlint" "$tree/scripts/pre-commit-vlint.sh"

if tar --version 2>/dev/null | grep -q 'GNU tar'; then
	find "$tree" -exec touch -h -d "@$epoch" {} +
	# Separate tar and gzip so POSIX sh checks both exit codes before publication.
	tar -C "$tmp" --sort=name --format=gnu --owner=0 --group=0 --numeric-owner \
		--mtime="@$epoch" -cf "$tmp/$pkg.tar" "$pkg"
	gzip -n -9 -- "$tmp/$pkg.tar"
else
	python3 - "$tmp" "$pkg" "$epoch" <<'PY'
import gzip, os, sys, tarfile

tmp_dir, pkg, epoch_str = sys.argv[1], sys.argv[2], sys.argv[3]
epoch = int(epoch_str)
root = os.path.join(tmp_dir, pkg)

entries = [root]
for dirpath, dirnames, filenames in os.walk(root):
    dirnames.sort()
    filenames.sort()
    for name in dirnames:
        entries.append(os.path.join(dirpath, name))
    for name in filenames:
        entries.append(os.path.join(dirpath, name))
entries.sort()

for path in entries:
    os.utime(path, (epoch, epoch), follow_symlinks=False)

out_path = os.path.join(tmp_dir, pkg + ".tar.gz")
with open(out_path, "wb") as raw:
    with gzip.GzipFile(filename="", mode="wb", fileobj=raw, compresslevel=9, mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.GNU_FORMAT) as tf:
            for path in entries:
                arcname = os.path.relpath(path, tmp_dir).replace(os.sep, "/")
                ti = tf.gettarinfo(path, arcname=arcname)
                ti.uid = 0
                ti.gid = 0
                ti.uname = ""
                ti.gname = ""
                ti.mtime = epoch
                if ti.isfile():
                    with open(path, "rb") as f:
                        tf.addfile(ti, f)
                else:
                    tf.addfile(ti)
PY
fi

(cd -- "$tmp" && hash_files "$pkg.tar.gz" >SHA256SUMS)

rm -rf -- "$stage/$pkg"
mv -- "$tree" "$stage/$pkg"
mv -f -- "$tmp/$pkg.tar.gz" "$out/$pkg.tar.gz"
mv -f -- "$tmp/SHA256SUMS" "$out/SHA256SUMS"
cat -- "$out/SHA256SUMS"
