#!/usr/bin/env bash
# Performance benchmark for vlint; `make bench` builds the release binary first.
#
# Usage:
#   scripts/bench.sh [--runs <N>] [--bin <path>] [--format text|json] [--json <path>]
#                    [--baseline <json>] [--max-regression-pct <pct>]
#
# Workloads:
#   full_tree            lint this repository with its vlint.toml
#   stdin_path           lint vlint/engine/engine.v from stdin (editor latency,
#                        target p95 < 200 ms, reported but not enforced)
#   compare_large_build  --compare-to over a generated pair of trees: 200 Makefile
#                        recipes (the head adds -prod and variable references)
#                        and 10 small V files
#
# Each workload runs once cold, then N times warm (--runs, default 5). "cold" is
# the first run of the workload; OS caches are not dropped. p50 and p95 are
# nearest-rank percentiles of the warm runs, so p95 is the slowest run when N is
# below 20. Peak RSS covers all runs and needs GNU time at /usr/bin/time; without
# it, peak_rss_kb is null ("n/a" in text).
#
# --bin defaults to .build/vlint.prod. --json writes the JSON report to a file;
# --format json prints it to stdout instead of the text report. --baseline takes
# an earlier JSON report and fails when a warm p95 is more than
# --max-regression-pct percent (default 10) above it.
#
# Exit status: 0 success, 1 p95 regression, 2 usage or benchmark failure.
# Generated inputs stay in a fresh .build/bench.XXXXXX directory per run.
# Needs bash and python3.
set -euo pipefail

die() {
  echo "bench.sh: $*" >&2
  exit 2
}

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="$ROOT/.build/vlint.prod"
RUNS=5
FORMAT=text
JSON_PATH=""
BASELINE=""
MAX_PCT=10

while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help)
      sed -n '2,/^set -euo pipefail$/{/^set /!p;}' "$0"
      exit 0
      ;;
    --runs|--bin|--format|--json|--baseline|--max-regression-pct)
      if [ $# -lt 2 ] || [ -z "$2" ]; then die "$1 requires a value"; fi
      case "$1" in
        --runs) RUNS="$2" ;;
        --bin) BIN="$2" ;;
        --format) FORMAT="$2" ;;
        --json) JSON_PATH="$2" ;;
        --baseline) BASELINE="$2" ;;
        --max-regression-pct) MAX_PCT="$2" ;;
      esac
      shift 2
      ;;
    *) die "unknown argument: $1" ;;
  esac
done

[[ "$RUNS" =~ ^[1-9][0-9]{0,4}$ ]] || die "--runs requires a positive integer (at most 99999)"
[[ "$FORMAT" == text || "$FORMAT" == json ]] || die "--format must be text or json"
[ -f "$BIN" ] && [ -x "$BIN" ] || die "not an executable: $BIN (run make build PROD=1)"

mkdir -p "$ROOT/.build"
TMP="$(mktemp -d "$ROOT/.build/bench.XXXXXX")"

exec python3 - "$ROOT" "$TMP" "$BIN" "$RUNS" "$FORMAT" "$JSON_PATH" "$BASELINE" "$MAX_PCT" <<'PY'
import hashlib, json, math, os, subprocess, sys, time
from decimal import Decimal

root, tmp, binary, runs, fmt, json_path, baseline_path, max_pct = sys.argv[1:9]
binary = os.path.abspath(binary)
runs = int(runs)

SCHEMA = "vlint-bench/1"
NAMES = ("full_tree", "stdin_path", "compare_large_build")
STDIN_SOURCE = "vlint/engine/engine.v"
STDIN_TARGET_MS = 200
TIME_BIN = "/usr/bin/time"


def die(message):
    print(f"bench.sh: {message}", file=sys.stderr)
    sys.exit(2)


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", newline="\n") as out:
        out.write(text)


def positive_number(value):
    return type(value) in (int, float) and math.isfinite(value) and value > 0


def load_baseline(path):
    """p95 per workload of an earlier report; anything incomplete is refused."""
    try:
        with open(path) as source:
            report = json.load(source)
    except (OSError, ValueError) as err:
        die(f"cannot read baseline {path}: {err}")
    if not isinstance(report, dict) or report.get("schema") != SCHEMA:
        die(f"baseline {path} is not a {SCHEMA} report")
    p95 = {}
    for name in NAMES:
        try:
            p95[name] = report["workloads"][name]["p95_ms"]
        except (KeyError, TypeError):
            die(f"baseline {path} has no p95_ms for {name}")
        if not positive_number(p95[name]):
            die(f"baseline {path} has an invalid p95_ms for {name}")
    return p95


def synthesize():
    """Writes the same base and head trees on every invocation."""
    for side in ("base", "head"):
        head = side == "head"
        lines = ["V ?= v"]
        if head:
            lines += ["PROD_FLAGS ?= -prod", "RELEASE_FLAGS = -gc none $(PROD_FLAGS)"]
        for i in range(200):
            flags = "-gc none"
            if head:
                flags = ("-gc none -prod", "-gc none $(PROD_FLAGS)", "$(RELEASE_FLAGS)")[i % 3]
            lines += ["", f"t{i:03}:",
                      f"\t$(V) {flags} -o bin/t{i:03} vlint/synth/m{i % 10}.v"]
        write(os.path.join(tmp, side, "Makefile"), "\n".join(lines) + "\n")
        for i in range(10):
            # Odd head files gain a loop allocation: findings caused by code, too.
            part = "x.split(',').len" if head and i % 2 else "x.len"
            write(os.path.join(tmp, side, "vlint", "synth", f"m{i}.v"),
                  "module synth\n\n"
                  f"pub fn scale{i}(xs []string, factor f64) f64 {{\n"
                  f"\tassert xs.len > {i}\n"
                  "\tmut total := 0.0\n"
                  "\tfor x in xs {\n"
                  f"\t\ttotal += f64({part}) * factor + {i}.0\n"
                  "\t}\n"
                  "\treturn total\n"
                  "}\n")


def find_gnu_time():
    probe = os.path.join(tmp, "rss")
    try:
        done = subprocess.run([TIME_BIN, "-f", "%M", "-o", probe, binary, "--version"],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        with open(probe) as source:
            usable = done.returncode == 0 and source.read().strip().isdigit()
    except OSError:
        return None
    return TIME_BIN if usable else None


def run_once(argv, stdin_path, time_bin):
    rss_path = os.path.join(tmp, "rss")
    if time_bin:
        argv = [time_bin, "-f", "%M", "-o", rss_path] + argv
    with open(stdin_path or os.devnull, "rb") as stdin:
        start = time.monotonic_ns()
        done = subprocess.run(argv, cwd=root, stdin=stdin,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        elapsed = (time.monotonic_ns() - start) / 1e6
    rss = None
    if time_bin:
        # A non-zero exit puts a notice line before the measurement.
        with open(rss_path) as source:
            rss = int(source.read().split()[-1])
    return elapsed, rss, done


def percentile(samples, p):
    """Nearest rank: the sample at 1-based rank ceil(p * n / 100)."""
    ordered = sorted(samples)
    return ordered[(p * len(ordered) + 99) // 100 - 1]


def measure(name, argv, stdin_path, time_bin):
    samples, peaks, first = [], [], None
    for run in range(runs + 1):
        elapsed, rss, done = run_once(argv, stdin_path, time_bin)
        # 0 and 1 are completed lint runs; anything else did not do the work.
        if done.returncode not in (0, 1):
            sys.stderr.buffer.write(done.stdout + done.stderr)
            die(f"{name}: vlint exited {done.returncode}")
        if first is None:
            first = done
        elif (done.returncode, done.stdout) != (first.returncode, first.stdout):
            die(f"{name}: run {run + 1} differs from run 1 in exit code or output")
        samples.append(elapsed)
        if rss is not None:
            peaks.append(rss)
    warm = [round(ms, 3) for ms in samples[1:]]
    return {
        "exit_code": first.returncode,
        "cold_ms": round(samples[0], 3),
        "p50_ms": percentile(warm, 50),
        "p95_ms": percentile(warm, 95),
        "peak_rss_kb": max(peaks) if peaks else None,
        "samples_ms": warm,
    }, first.stdout


def text_report(report):
    lines = [f"vlint bench: {report['version']}, 1 cold + {runs} warm runs",
             f"{'WORKLOAD':<20} {'RC':>2} {'COLD_MS':>10} {'P50_MS':>10} {'P95_MS':>10} {'PEAK_RSS_KB':>12}"]
    for name, res in report["workloads"].items():
        rss = "n/a" if res["peak_rss_kb"] is None else res["peak_rss_kb"]
        lines.append(f"{name:<20} {res['exit_code']:>2} {res['cold_ms']:>10.1f} "
                     f"{res['p50_ms']:>10.1f} {res['p95_ms']:>10.1f} {rss:>12}")
    stdin = report["workloads"]["stdin_path"]
    verdict = "met" if stdin["within_target"] else "MISSED"
    lines.append(f"stdin_path target p95 < {STDIN_TARGET_MS} ms: {verdict}")
    lines.append(f"compare_large_build new findings: {report['workloads']['compare_large_build']['new_findings']}")
    comparison = report["comparison"]
    if comparison:
        lines.append(f"\nbaseline {comparison['baseline']} (limit +{comparison['max_regression_pct']:g}% on warm p95)")
        for name, row in comparison["workloads"].items():
            status = "REGRESSION" if row["regressed"] else "ok"
            lines.append(f"  {name:<20} {row['baseline_p95_ms']:>10.1f} -> "
                         f"{report['workloads'][name]['p95_ms']:>10.1f} ms  {row['delta_pct']:>+7.1f}%  {status}")
    return "\n".join(lines) + "\n"


def main():
    try:
        limit = float(max_pct)
    except ValueError:
        limit = math.nan
    if not (math.isfinite(limit) and limit >= 0):
        die("--max-regression-pct requires a finite number >= 0")
    # Read the baseline before measuring: a bad one must not cost a whole run.
    baseline = load_baseline(baseline_path) if baseline_path else None
    if baseline_path and json_path and os.path.realpath(json_path) == os.path.realpath(baseline_path):
        die("--json would overwrite the --baseline report; choose another path")
    if json_path and os.path.isdir(json_path):
        die(f"--json is a directory: {json_path}")

    version = subprocess.run([binary, "--version"], stdout=subprocess.PIPE, text=True)
    if version.returncode != 0:
        die(f"{binary} --version exited {version.returncode}")
    with open(binary, "rb") as source:
        digest = hashlib.sha256(source.read()).hexdigest()

    synthesize()
    time_bin = find_gnu_time()
    config = os.path.join(root, "vlint.toml")
    workloads = {
        "full_tree": ([binary, "--config", "vlint.toml", "."], None),
        "stdin_path": ([binary, "--config", "vlint.toml", "--stdin-path", STDIN_SOURCE, "."],
                       os.path.join(root, STDIN_SOURCE)),
        "compare_large_build": ([binary, "--config", config, "--format", "json",
                                 "--compare-to", os.path.join(tmp, "base"), os.path.join(tmp, "head")],
                                None),
    }
    results, outputs = {}, {}
    for name in NAMES:
        argv, stdin_path = workloads[name]
        results[name], outputs[name] = measure(name, argv, stdin_path, time_bin)

    stdin = results["stdin_path"]
    stdin["target_p95_ms"] = STDIN_TARGET_MS
    stdin["within_target"] = stdin["p95_ms"] < STDIN_TARGET_MS
    try:
        new = json.loads(outputs["compare_large_build"])["compare"]["new"]
    except (ValueError, KeyError, TypeError):
        die("compare_large_build: no comparison counts in the report")
    if new <= 0:
        die("compare_large_build: the generated change introduced no findings")
    results["compare_large_build"]["new_findings"] = new

    comparison = None
    if baseline:
        rows = {}
        for name in NAMES:
            old, now = baseline[name], results[name]["p95_ms"]
            rows[name] = {"baseline_p95_ms": old,
                          "delta_pct": round((now / old - 1) * 100, 2),
                          # Decimal: binary floats put an exact +10% above the limit.
                          "regressed": Decimal(str(now)) * 100 > Decimal(str(old)) * (100 + Decimal(str(limit)))}
        comparison = {"baseline": baseline_path, "max_regression_pct": limit,
                      "regressed": any(row["regressed"] for row in rows.values()),
                      "workloads": rows}

    report = {
        "schema": SCHEMA,
        "version": version.stdout.strip(),
        "binary_sha256": digest,
        "runs": runs,
        "rss_source": "gnu-time" if time_bin else None,
        "workloads": results,
        "comparison": comparison,
    }
    document = json.dumps(report, indent=2) + "\n"
    if json_path:
        write(os.path.abspath(json_path), document)
    sys.stdout.write(document if fmt == "json" else text_report(report))
    if comparison and comparison["regressed"]:
        slow = ", ".join(n for n, row in comparison["workloads"].items() if row["regressed"])
        print(f"bench.sh: warm p95 regressed more than {limit:g}%: {slow}", file=sys.stderr)
        sys.exit(1)


try:
    main()
except Exception as err:  # exit 1 is reserved for regressions
    die(f"{type(err).__name__}: {err}")
PY
