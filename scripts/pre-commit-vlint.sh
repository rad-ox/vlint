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
done < "$WORK/index" | git -C "$ROOT" checkout-index --ignore-skip-worktree-bits \
  --prefix="$TMP_STAGE/" --stdin -z

# checkout-index can apply CRLF and smudge conversions. Restore the exact index
# bytes so a staged policy, baseline and same-directory siblings are all consistent.
while IFS= read -r -d '' entry; do
  IFS=' ' read -r mode oid stage <<< "${entry%%$'\t'*}"
  if [[ "$stage" == 0 && ( "$mode" == 100644 || "$mode" == 100755 ) ]]; then
    git -C "$ROOT" cat-file blob "$oid" > "$TMP_STAGE/${entry#*$'\t'}"
  fi
done < "$WORK/index"

case "$CFG" in
  /*) ;;
  *) CFG="$PWD/$CFG" ;;
esac
case "$CFG" in
  "$ROOT/"*) SNAP_CFG="$TMP_STAGE/${CFG#"$ROOT/"}" ;;
  *) SNAP_CFG="$CFG" ;;
esac
if [ ! -f "$SNAP_CFG" ]; then
  if [ "${VLINT_OPTIONAL:-0}" = "1" ]; then
    exit 0
  fi
  echo "vlint pre-commit: missing policy file $CFG (in-repository policies must be staged, fail-closed)" >&2
  exit 2
fi

printf '%s\0' "${staged[@]}" | "$VLINT_BIN" --config "$SNAP_CFG" --files-from - --null --summary "$TMP_STAGE"
