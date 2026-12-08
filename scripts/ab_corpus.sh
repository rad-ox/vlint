#!/usr/bin/env bash
# External A/B precision & performance corpus harness for vlint.
# Kept strictly outside the shipped binary; target repos and pinned commits live
# in an explicit manifest file (Mechanism vs Policy: zero hardcoded repo lists).
#
# Usage:
#   scripts/ab_corpus.sh --bin-a <path> --bin-b <path> --manifest <file> --config-a <toml> --config-b <toml> [--work-dir <dir>]
#
# Manifest format (one entry per line, '#' comments ignored):
#   <owner/repo> <commit-sha-or-HEAD>
set -euo pipefail

BIN_A=""
BIN_B=""
MANIFEST=""
CFG_A=""
CFG_B=""
WORK_DIR="/tmp/vlint-ab-corpus"

while [ $# -gt 0 ]; do
  case "$1" in
    --bin-a) BIN_A="$2"; shift 2 ;;
    --bin-b) BIN_B="$2"; shift 2 ;;
    --manifest) MANIFEST="$2"; shift 2 ;;
    --config-a) CFG_A="$2"; shift 2 ;;
    --config-b) CFG_B="$2"; shift 2 ;;
    --work-dir) WORK_DIR="$2"; shift 2 ;;
    -h|--help)
      sed -n '2,12p' "$0"
      exit 0
      ;;
    *)
      echo "ab_corpus.sh: unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

for req_name in BIN_A BIN_B MANIFEST CFG_A CFG_B; do
  if [ -z "${!req_name}" ]; then
    echo "ab_corpus.sh: missing required flag for $req_name (run with --help)" >&2
    exit 2
  fi
done

for f in "$BIN_A" "$BIN_B" "$MANIFEST" "$CFG_A" "$CFG_B"; do
  if [ ! -e "$f" ]; then
    echo "ab_corpus.sh: path not found: $f" >&2
    exit 2
  fi
done

mkdir -p "$WORK_DIR/repos" "$WORK_DIR/results_A" "$WORK_DIR/results_B"

run_side() {
  local side="$1"
  local bin="$2"
  local cfg="$3"
  local slug="$4"
  local repo_dir="$5"
  local name="${slug//\//__}"
  local out_dir="$WORK_DIR/results_${side}/${name}"
  mkdir -p "$out_dir"

  set +e
  /usr/bin/time -f "elapsed=%e rss_kb=%M" -o "$out_dir/time" \
    "$bin" --config "$cfg" --format json "$repo_dir" \
    > "$out_dir/full.json" 2> "$out_dir/stderr"
  echo "$?" > "$out_dir/rc"
  "$bin" --config "$cfg" --summary --format json "$repo_dir" \
    > "$out_dir/summary.json" 2> "$out_dir/summary.stderr"
  set -e
}

while read -r slug ref _rest; do
  [ -z "${slug:-}" ] && continue
  case "$slug" in \#*) continue ;; esac
  ref="${ref:-HEAD}"
  name="${slug//\//__}"
  repo_dir="$WORK_DIR/repos/$name"
  if [ ! -d "$repo_dir/.git" ]; then
    git clone --depth 1 --quiet "https://github.com/${slug}.git" "$repo_dir"
  fi
  if [ "$ref" != "HEAD" ]; then
    git -C "$repo_dir" fetch --depth 1 --quiet origin "$ref"
    git -C "$repo_dir" checkout --quiet "$ref"
  fi
  run_side A "$BIN_A" "$CFG_A" "$slug" "$repo_dir"
  run_side B "$BIN_B" "$CFG_B" "$slug" "$repo_dir"
done < "$MANIFEST"

python3 - "$WORK_DIR" <<'PY'
import json, os, sys

base = sys.argv[1]
repos = sorted(os.listdir(os.path.join(base, "results_B")))
print(f"{'REPO':<28} | {'A_RC':>4} {'B_RC':>4} | {'A_T':>7} {'B_T':>7} | {'A_RSS':>6} {'B_RSS':>6} | {'A_HITS':>7} {'B_HITS':>7} {'DELTA':>7}")
print("-" * 104)

rule_a, rule_b = {}, {}
for r in repos:
    def load(side):
        d = os.path.join(base, f"results_{side}", r)
        rc = open(os.path.join(d, "rc")).read().strip()
        tm = open(os.path.join(d, "time")).read().strip()
        el = [x.split("=")[1] for x in tm.split() if x.startswith("elapsed=")][0]
        rss = int([x.split("=")[1] for x in tm.split() if x.startswith("rss_kb=")][0]) // 1024
        sdata = json.load(open(os.path.join(d, "summary.json")))
        rules = {it["rule_id"]: it["count"] for it in sdata.get("rules", [])}
        return rc, el, rss, rules
    arc, at, arss, ar = load("A")
    brc, bt, brss, br = load("B")
    for k, v in ar.items(): rule_a[k] = rule_a.get(k, 0) + v
    for k, v in br.items(): rule_b[k] = rule_b.get(k, 0) + v
    ah, bh = sum(ar.values()), sum(br.values())
    print(f"{r:<28} | {arc:>4} {brc:>4} | {at:>6}s {bt:>6}s | {arss:>4}MB {brss:>4}MB | {ah:>7} {bh:>7} {bh-ah:>+7}")

print("\n=== PER-RULE DELTAS (A -> B) ===")
changed = False
for rid in sorted(set(rule_a) | set(rule_b)):
    a, b = rule_a.get(rid, 0), rule_b.get(rid, 0)
    if a != b:
        changed = True
        print(f"  {rid}: {a} -> {b} ({b - a:+d})")
if not changed:
    print("  (no per-rule deltas)")
PY
