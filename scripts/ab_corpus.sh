#!/usr/bin/env bash
# External A/B precision & performance corpus harness for vlint.
# Kept strictly outside the shipped binary; target repos and pinned commits live
# in an explicit manifest file (Mechanism vs Policy: zero hardcoded repo lists).
#
# Usage:
#   scripts/ab_corpus.sh --bin-a <path> --bin-b <path> --manifest <file> --config-a <toml> --config-b <toml> [--work-dir <dir>] [--runs <N>] [--summary-json <path>]
#
# Manifest format (one entry per line, '#' comments ignored):
#   <owner/repo> <commit-sha-or-HEAD>
#
# --runs <N> times each side N times (positive integer, default 1), alternating
# A and B. Diagnostics come from the first run; a later run of the same side
# whose JSON report or exit code differs fails the comparison (exit 1). With
# N > 1, hit totals and per-rule deltas also come from the first run, and a
# --summary report whose per-rule counts disagree with it fails the comparison.
# Elapsed time is measured with a monotonic clock, peak RSS with GNU time.
# Percentiles use the nearest-rank method: the P-th percentile of N sorted
# samples is the sample at 1-based rank ceil(P * N / 100). The main table shows
# p50 elapsed time and the highest peak RSS of all runs (with one run, simply
# that run's values).
#
# Findings present on one side only, keyed by (file, rule_id, fingerprint) with
# multiplicity, are listed and saved to <work-dir>/changed_findings.json.
#
# --summary-json <path> also writes, for precision (VP/FP) tracking, the error,
# warn and total finding counts before (A) and after (B) per rule, per
# repository and overall, from the same source as the table. A non-empty
# error_code_before/after marks a repository whose counts are incomplete.
set -euo pipefail

BIN_A=""
BIN_B=""
MANIFEST=""
CFG_A=""
CFG_B=""
WORK_DIR="/tmp/vlint-ab-corpus"
RUNS=1
SUMMARY_JSON=""

while [ $# -gt 0 ]; do
  case "$1" in
    --bin-a) BIN_A="$2"; shift 2 ;;
    --bin-b) BIN_B="$2"; shift 2 ;;
    --manifest) MANIFEST="$2"; shift 2 ;;
    --config-a) CFG_A="$2"; shift 2 ;;
    --config-b) CFG_B="$2"; shift 2 ;;
    --work-dir) WORK_DIR="$2"; shift 2 ;;
    --runs)
      RUNS=""
      if [ $# -ge 2 ] && [[ "$2" =~ ^[0-9]+$ ]]; then
        RUNS="${2#"${2%%[!0]*}"}" # drop leading zeros; zero becomes empty
      fi
      # The run loop counts one past RUNS, which must still fit in int64.
      if [ -z "$RUNS" ] || (( ${#RUNS} > 19 )) ||
        { (( ${#RUNS} == 19 )) && [[ "$RUNS" > 9223372036854775806 ]]; }; then
        echo "ab_corpus.sh: --runs requires a positive integer (at most 9223372036854775806)" >&2
        exit 2
      fi
      shift 2 ;;
    --summary-json)
      if [ $# -lt 2 ] || [ -z "$2" ] || [ -d "$2" ]; then
        echo "ab_corpus.sh: --summary-json requires a file path" >&2
        exit 2
      fi
      SUMMARY_JSON="$2"; shift 2 ;;
    -h|--help)
      sed -n '2,29p' "$0"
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

# Runs a command, writes its monotonic wall time in ns to $1, keeps its status.
MEASURE='
import subprocess, sys, time
start = time.monotonic_ns()
rc = subprocess.call(sys.argv[2:])
elapsed = time.monotonic_ns() - start
with open(sys.argv[1], "w") as out:
    print(elapsed, file=out)
sys.exit(rc if rc >= 0 else 128 - rc)
'

# One timed run. Run 1 supplies the diagnostics; later runs must reproduce them.
run_side() {
  local side="$1"
  local bin="$2"
  local cfg="$3"
  local slug="$4"
  local repo_dir="$5"
  local run="$6"
  local out_dir="$WORK_DIR/results_${side}/${slug//\//__}"
  local report="$out_dir/full.json"
  local errors="$out_dir/stderr"
  local rc
  mkdir -p "$out_dir"
  if [ "$run" -eq 1 ]; then
    : > "$out_dir/samples"
  else
    report="$out_dir/repeat.json"
    errors="$out_dir/repeat.stderr"
  fi

  set +e
  python3 -c "$MEASURE" "$out_dir/elapsed_ns" \
    /usr/bin/time -f "rss_kb=%M" -o "$out_dir/time" \
    "$bin" --config "$cfg" --format json "$repo_dir" \
    > "$report" 2> "$errors"
  rc=$?
  set -e

  if ! [[ "$(< "$out_dir/time")" =~ rss_kb=([0-9]+) ]]; then
    echo "ab_corpus.sh: no GNU time measurement for side $side of $slug (see $errors)" >&2
    exit 1
  fi
  echo "$(< "$out_dir/elapsed_ns") ${BASH_REMATCH[1]}" >> "$out_dir/samples"

  if [ "$run" -eq 1 ]; then
    echo "$rc" > "$out_dir/rc"
  elif [ "$rc" != "$(< "$out_dir/rc")" ] || [ "$(< "$report")" != "$(< "$out_dir/full.json")" ]; then
    echo "ab_corpus.sh: diagnostics differ between repeated runs of side $side for $slug:" \
      "run 1 (rc $(< "$out_dir/rc"), $out_dir/full.json) vs run $run (rc $rc, $report)" >&2
    exit 1
  fi
}

summarize_side() {
  local side="$1"
  local bin="$2"
  local cfg="$3"
  local slug="$4"
  local repo_dir="$5"
  local out_dir="$WORK_DIR/results_${side}/${slug//\//__}"

  set +e
  "$bin" --config "$cfg" --summary --format json "$repo_dir" \
    > "$out_dir/summary.json" 2> "$out_dir/summary.stderr"
  set -e
}

REPORT_ARGS=()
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
  for ((run = 1; run <= RUNS; run++)); do
    run_side A "$BIN_A" "$CFG_A" "$slug" "$repo_dir" "$run"
    run_side B "$BIN_B" "$CFG_B" "$slug" "$repo_dir" "$run"
  done
  summarize_side A "$BIN_A" "$CFG_A" "$slug" "$repo_dir"
  summarize_side B "$BIN_B" "$CFG_B" "$slug" "$repo_dir"
  commit="$(git -C "$repo_dir" rev-parse HEAD)"
  REPORT_ARGS+=("$slug" "$commit")
done < "$MANIFEST"

python3 - "$WORK_DIR" "$RUNS" "$SUMMARY_JSON" "${REPORT_ARGS[@]}" <<'PY'
import json, os, sys

base, runs, summary_path = sys.argv[1], int(sys.argv[2]), sys.argv[3]
# Only the repositories of this run: the work directory may hold older results.
commits = dict(zip(sys.argv[4::2], sys.argv[5::2]))
slugs = sorted(commits, key=lambda s: s.replace("/", "__"))

def percentile(samples, p):
    """Nearest rank: the sample at 1-based rank ceil(p * n / 100)."""
    ordered = sorted(samples)
    return ordered[(p * len(ordered) + 99) // 100 - 1]

def load(side, slug):
    d = os.path.join(base, f"results_{side}", slug.replace("/", "__"))
    rc = open(os.path.join(d, "rc")).read().strip()
    samples = [line.split() for line in open(os.path.join(d, "samples"))]
    elapsed = [int(ns) / 1e9 for ns, _ in samples]
    try:
        full = json.load(open(os.path.join(d, "full.json")))
        sdata = json.load(open(os.path.join(d, "summary.json")))
    except ValueError:
        sys.exit(f"ab_corpus.sh: side {side} produced no JSON report for {slug} (rc {rc}); see {d}")
    findings = {}
    for it in full.get("diagnostics", []):
        key = (it["file"], it["rule_id"], it["fingerprint"])
        findings.setdefault(key, []).append(
            {k: it[k] for k in ("line", "col", "severity", "message")})
    # The summary has one row per rule and severity.
    rules, severities = {}, {}
    for it in sdata.get("rules", []):
        rules[it["rule_id"]] = rules.get(it["rule_id"], 0) + it["count"]
        by_rule = severities.setdefault(it["rule_id"], {})
        by_rule[it["severity"]] = by_rule.get(it["severity"], 0) + it["count"]
    if runs > 1:
        # Count run 1 itself: summary.json comes from a further, untimed run.
        summary, rules, severities = rules, {}, {}
        for (_, rid, _), occurrences in findings.items():
            rules[rid] = rules.get(rid, 0) + len(occurrences)
            by_rule = severities.setdefault(rid, {})
            for o in occurrences:
                by_rule[o["severity"]] = by_rule.get(o["severity"], 0) + 1
        if summary != rules:
            sys.exit(f"ab_corpus.sh: diagnostics differ between repeated runs of side {side} for {slug}: "
                     f"per-rule counts of {d}/summary.json disagree with run 1 ({d}/full.json)")
    return {
        "rc": rc,
        "p50": percentile(elapsed, 50),
        "p95": percentile(elapsed, 95),
        "rss": max(int(kb) for _, kb in samples) // 1024,
        "rules": rules,
        "severities": severities,
        "findings": findings,
        "error_code": full.get("error_code", ""),
    }

results = {slug: (load("A", slug), load("B", slug)) for slug in slugs}

print(f"{'REPO':<28} | {'A_RC':>4} {'B_RC':>4} | {'A_T':>8} {'B_T':>8} | {'A_RSS':>6} {'B_RSS':>6} | {'A_HITS':>7} {'B_HITS':>7} {'DELTA':>7}")
print("-" * 106)

rule_a, rule_b = {}, {}
for slug in slugs:
    a, b = results[slug]
    for k, v in a["rules"].items(): rule_a[k] = rule_a.get(k, 0) + v
    for k, v in b["rules"].items(): rule_b[k] = rule_b.get(k, 0) + v
    ah, bh = sum(a["rules"].values()), sum(b["rules"].values())
    print(f"{slug.replace('/', '__'):<28} | {a['rc']:>4} {b['rc']:>4} | {a['p50']:>7.3f}s {b['p50']:>7.3f}s | {a['rss']:>4}MB {b['rss']:>4}MB | {ah:>7} {bh:>7} {bh-ah:>+7}")

if runs > 1:
    print(f"\n=== TIMING ({runs} runs per side, nearest-rank percentiles) ===")
    print(f"{'REPO':<28} | {'SIDE':<4} | {'P50':>8} {'P95':>8} | {'PEAK_RSS':>8}")
    print("-" * 66)
    for slug in slugs:
        for side, res in zip("AB", results[slug]):
            print(f"{slug.replace('/', '__'):<28} | {side:<4} | {res['p50']:>7.3f}s {res['p95']:>7.3f}s | {res['rss']:>6}MB")

print("\n=== PER-RULE DELTAS (A -> B) ===")
changed = False
for rid in sorted(set(rule_a) | set(rule_b)):
    a, b = rule_a.get(rid, 0), rule_b.get(rid, 0)
    if a != b:
        changed = True
        print(f"  {rid}: {a} -> {b} ({b - a:+d})")
if not changed:
    print("  (no per-rule deltas)")

def one_sided(mine, other):
    """Keys with more occurrences in mine; count is the excess multiplicity."""
    rows = []
    for key in sorted(mine):
        excess = len(mine[key]) - len(other.get(key, []))
        if excess > 0:
            # Equal keys are indistinguishable, so keep every candidate location.
            rows.append({"file": key[0], "rule_id": key[1], "fingerprint": key[2],
                         "count": excess, "occurrences": mine[key]})
    return rows

print("\n=== CHANGED FINDINGS (A -> B) ===")
report = []
changed = False
for slug in slugs:
    a, b = results[slug]
    only_a = one_sided(a["findings"], b["findings"])
    only_b = one_sided(b["findings"], a["findings"])
    report.append({"repo": slug, "commit": commits[slug],
                   "error_code_a": a["error_code"], "error_code_b": b["error_code"],
                   "only_a": only_a, "only_b": only_b})
    for side, res in (("A", a), ("B", b)):
        if res["error_code"]:
            print(f"  WARNING: {slug}: side {side} reported {res['error_code']}; its findings are incomplete")
    if only_a or only_b:
        changed = True
        print(f"  {slug}:")
        for side, rows in (("A", only_a), ("B", only_b)):
            for row in rows:
                lines = ",".join(str(o["line"]) for o in row["occurrences"])
                print(f"    {side} only x{row['count']}: {row['file']} {row['rule_id']} {row['fingerprint']} (lines {lines})")
if not changed:
    print("  (no changed findings)")

path = os.path.join(base, "changed_findings.json")
with open(path, "w") as out:
    json.dump({"repositories": report}, out, indent=2)
    out.write("\n")
print(f"saved: {path}")

def counts(by_severity):
    error, warn = by_severity.get("error", 0), by_severity.get("warn", 0)
    return {"error": error, "warn": warn, "total": error + warn}

def merged(maps):
    out = {}
    for m in maps:
        for key, n in m.items():
            out[key] = out.get(key, 0) + n
    return out

def before_after(a_rules, b_rules):
    """Total findings and per-rule rows for {rule_id: {severity: count}} maps."""
    return {
        "total_findings": {"before": counts(merged(a_rules.values())),
                           "after": counts(merged(b_rules.values()))},
        "rules": [{"rule_id": rid, "before": counts(a_rules.get(rid, {})),
                   "after": counts(b_rules.get(rid, {}))}
                  for rid in sorted(set(a_rules) | set(b_rules))],
    }

if summary_path:
    total_a, total_b, repositories = {}, {}, []
    for slug in slugs:
        a, b = results[slug]
        for total, side in ((total_a, a), (total_b, b)):
            for rid, by_severity in side["severities"].items():
                total[rid] = merged((total.get(rid, {}), by_severity))
        repositories.append({
            "repo": slug, "commit": commits[slug],
            "rc_before": int(a["rc"]), "rc_after": int(b["rc"]),
            "error_code_before": a["error_code"], "error_code_after": b["error_code"],
            **before_after(a["severities"], b["severities"]),
        })
    os.makedirs(os.path.dirname(os.path.abspath(summary_path)), exist_ok=True)
    with open(summary_path, "w") as out:
        json.dump({"schema": "vlint-ab-summary/1", "runs": runs,
                   **before_after(total_a, total_b), "repositories": repositories},
                  out, indent=2)
        out.write("\n")
PY
