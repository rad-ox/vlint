#!/usr/bin/env bash
# Portable git pre-commit hook for vlint (mechanism only; all rules/paths/baseline live in vlint.toml).
set -euo pipefail

ROOT="$(git rev-parse --show-toplevel)"
CFG="${VLINT_CONFIG:-$ROOT/vlint.toml}"
VLINT_BIN="${VLINT_BIN:-$(command -v vlint || true)}"

if [ -z "$VLINT_BIN" ]; then
  if [ "${VLINT_OPTIONAL:-0}" = "1" ]; then
    echo "vlint pre-commit: warning: vlint not found on PATH (skipping)" >&2
    exit 0
  fi
  echo "vlint pre-commit: vlint binary not found on PATH (install with 'make install' in vlint)" >&2
  exit 2
fi

# Keep the private snapshot under the repository rather than using system temp space.
WORK="$ROOT/.vlint-stage-$$-$RANDOM"
(umask 077; mkdir -- "$WORK")
trap 'rm -rf -- "$WORK"' EXIT
TMP_STAGE="$WORK/tree"
mkdir -- "$TMP_STAGE"

git -C "$ROOT" diff --cached --name-only -z --diff-filter=ACM > "$WORK/changed"
staged=()
while IFS= read -r -d '' f; do
  case "$f" in
    *.v|Makefile|*/Makefile|GNUmakefile|*/GNUmakefile|*.mk) staged+=("$f") ;;
  esac
done < "$WORK/changed"

if [ "${#staged[@]}" -eq 0 ]; then
  exit 0
fi

git -C "$ROOT" ls-files --stage -z > "$WORK/index"
while IFS= read -r -d '' entry; do
  IFS=' ' read -r mode oid stage <<< "${entry%%$'\t'*}"
  if [[ "$stage" == 0 && ( "$mode" == 100644 || "$mode" == 100755 ) ]]; then
    printf '%s\0' "${entry#*$'\t'}"
  fi
done < "$WORK/index" | git -C "$ROOT" -c core.autocrlf=false -c core.eol=lf checkout-index \
  --ignore-skip-worktree-bits --prefix="$TMP_STAGE/" --stdin -z

case "$CFG" in
  /*) ;;
  *) CFG="$PWD/$CFG" ;;
esac
CFG_REL=""
case "$CFG" in
  "$ROOT/"*)
    CFG_REL="${CFG#"$ROOT/"}"
    SNAP_CFG="$TMP_STAGE/$CFG_REL"
    ;;
  *) SNAP_CFG="$CFG" ;;
esac

# checkout-index can still apply .gitattributes text/eol/smudge filters.
# Restore exact raw index bytes in one batch pass when python3 is available;
# otherwise fall back to restoring only staged directories, policy, build, and baseline files.
if command -v python3 >/dev/null 2>&1; then
  python3 - "$ROOT" "$TMP_STAGE" "$WORK/index" <<'PY'
import os, subprocess, sys

root, stage_dir, index_file = sys.argv[1], sys.argv[2], sys.argv[3]
raw = open(index_file, "rb").read()
entries = []
for rec in raw.split(b"\0"):
    if not rec:
        continue
    meta, sep, path_b = rec.partition(b"\t")
    if not sep:
        continue
    parts = meta.split(b" ")
    if len(parts) == 3 and parts[2] == b"0" and parts[0] in (b"100644", b"100755"):
        entries.append((parts[1], path_b))

if entries:
    oids_path = os.path.join(os.path.dirname(index_file), "oids.txt")
    with open(oids_path, "wb") as f:
        for oid, _ in entries:
            f.write(oid + b"\n")
    with open(oids_path, "rb") as fin:
        proc = subprocess.Popen(
            ["git", "-C", root, "cat-file", "--batch"],
            stdin=fin,
            stdout=subprocess.PIPE,
        )
        assert proc.stdout is not None
        out = proc.stdout
        stage_b = os.fsencode(stage_dir)
        for _, path_b in entries:
            header = out.readline()
            if not header:
                sys.exit("vlint pre-commit: unexpected EOF from git cat-file --batch")
            parts = header.rstrip(b"\n").split(b" ")
            if len(parts) != 3:
                sys.exit(f"vlint pre-commit: bad cat-file header: {header!r}")
            size = int(parts[2])
            data = out.read(size)
            if len(data) != size:
                sys.exit("vlint pre-commit: truncated blob from git cat-file --batch")
            out.read(1)  # trailing LF
            dst = os.path.join(stage_b, path_b)
            with open(dst, "wb") as df:
                df.write(data)
        rc = proc.wait()
        if rc != 0:
            sys.exit(rc)
PY
else
  declare -A staged_dirs=()
  for f in "${staged[@]}"; do
    case "$f" in
      */*) staged_dirs["${f%/*}"]=1 ;;
      *) staged_dirs["."]=1 ;;
    esac
  done
  while IFS= read -r -d '' entry; do
    IFS=' ' read -r mode oid stage <<< "${entry%%$'\t'*}"
    if [[ "$stage" == 0 && ( "$mode" == 100644 || "$mode" == 100755 ) ]]; then
      rel="${entry#*$'\t'}"
      case "$rel" in
        */*) dir="${rel%/*}" ;;
        *) dir="." ;;
      esac
      if [[ -n "${staged_dirs[$dir]:-}" || "$rel" == "$CFG_REL" || "$rel" == *.jsonl || "$rel" == Makefile || "$rel" == */Makefile || "$rel" == GNUmakefile || "$rel" == */GNUmakefile || "$rel" == *.mk ]]; then
        git -C "$ROOT" cat-file blob "$oid" > "$TMP_STAGE/$rel"
      fi
    fi
  done < "$WORK/index"
fi
if [ ! -f "$SNAP_CFG" ]; then
  if [ "${VLINT_OPTIONAL:-0}" = "1" ]; then
    exit 0
  fi
  echo "vlint pre-commit: missing policy file $CFG (in-repository policies must be staged, fail-closed)" >&2
  exit 2
fi

printf '%s\0' "${staged[@]}" | "$VLINT_BIN" --config "$SNAP_CFG" --files-from - --null --summary "$TMP_STAGE"
