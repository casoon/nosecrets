#!/usr/bin/env bash
# Compares nosecrets with other secret scanners on the synthetic repository of bench.sh.
# Prints what each tool finds first, then time and memory, as Markdown tables.
#
#   scripts/bench-compare.sh
#
# Prerequisites: cargo, git, python3, hyperfine 2.x (for the peak memory), and any of gitleaks,
# betterleaks and trufflehog on the PATH; a missing one is skipped with a message.
# Environment: BENCH_RUNS (runs per command, default 50), BENCH_FILES (default 2000).
#
# Two tasks, every tool with its default configuration:
#   commit  10 staged files, 5 of them with a new planted token. Each tool runs the command its
#           project publishes as a pre-commit hook.
#   files   all files, in a copy without .git, because some tools would scan the Git objects too.
# Nothing is sent to a provider: TruffleHog runs with --no-verification and --no-update (its hook
# would report only tokens the provider confirms); the others verify only on request.
set -euo pipefail

for tool in cargo git python3 hyperfine; do
  command -v "$tool" > /dev/null || { echo "missing prerequisite: $tool" >&2; exit 1; }
done

repo="$(cd "$(dirname "$0")/.." && pwd)"
runs="${BENCH_RUNS:-50}"
files="${BENCH_FILES:-2000}"

cargo build --release --locked --quiet --manifest-path "$repo/Cargo.toml"
target="$(cargo metadata --format-version 1 --no-deps --manifest-path "$repo/Cargo.toml" | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')"
export PATH="$target/release:$PATH"

tools=(nosecrets)
for tool in gitleaks betterleaks trufflehog; do
  if command -v "$tool" > /dev/null; then tools+=("$tool"); else echo "skipped, not installed: $tool" >&2; fi
done

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/commit" "$work/found" "$work/time"

python3 "$repo/scripts/bench-corpus.py" "$work/commit" "$files" "$work/bytes"
git -C "$work/commit" init -q
git -C "$work/commit" add -A
git -C "$work/commit" -c user.name=bench -c user.email=bench@example.com commit -q -m "corpus"

mkdir "$work/files"
git -C "$work/commit" archive HEAD | tar -x -C "$work/files"

python3 - "$work/commit" <<'PY'
import os, random, string, sys, zlib

rng = random.Random(7)
digits = string.digits + string.ascii_uppercase + string.ascii_lowercase
for i in range(1, 11):
    path = os.path.join(sys.argv[1], f"pkg{(i * 3 + 1) % 40:02d}", f"mod{(i * 3 + 1) % 7}", f"file{i * 3 + 1:04d}.txt")
    with open(path, "a") as handle:
        handle.write(f'touched = "line {i}"\n')
        if i % 2:
            body = "".join(rng.choice(digits) for _ in range(30))
            # The checksum at the end of a GitHub token: CRC-32 in base62, six characters.
            crc = zlib.crc32(body.encode())
            body += "".join(digits[crc // 62**place % 62] for place in range(5, -1, -1))
            handle.write("GITHUB_TOKEN = \"" + "ghp" + "_" + body + "\"\n")
PY
git -C "$work/commit" add -A

command_for() { # tool, task
  case "$1/$2" in
    nosecrets/commit) echo "nosecrets scan --staged" ;;
    nosecrets/files) echo "nosecrets scan ." ;;
    gitleaks/commit) echo "gitleaks git --pre-commit --redact --staged --verbose" ;;
    gitleaks/files) echo "gitleaks dir . --redact" ;;
    betterleaks/commit) echo "bash -o pipefail -c 'git diff --cached --no-ext-diff --no-textconv --no-color --src-prefix=a/ --dst-prefix=b/ | betterleaks stdin --git-diff --redact'" ;;
    betterleaks/files) echo "betterleaks filesystem . --redact" ;;
    trufflehog/commit) echo "trufflehog git file://. --since-commit HEAD --no-verification --no-update --fail --trust-local-git-config" ;;
    trufflehog/files) echo "trufflehog filesystem . --no-verification --no-update --fail" ;;
  esac
}

report_for() { # tool, task: the same command with machine-readable output in a file
  local command out="$work/found/$2-$1.json"
  command="$(command_for "$1" "$2")"
  case "$1" in
    nosecrets) command="$command --format json > '$out'" ;;
    gitleaks) command="$command --report-format json --report-path '$out'" ;;
    betterleaks) command="${command/--redact/--redact --output $out}" ;;
    trufflehog) command="$command --json > '$out'" ;;
  esac
  # Every tool reports findings through its exit status.
  bash -c "$command" > /dev/null 2>&1 || true
}

for task in commit files; do
  cd "$work/$task"
  for tool in "${tools[@]}"; do
    report_for "$tool" "$task"
    hyperfine --warmup 5 --runs "$runs" --style none --shell none --ignore-failure \
      --export-json "$work/time/$task-$tool.json" -- "$(command_for "$tool" "$task")" > /dev/null 2>&1
  done
done

version_of() {
  case "$1" in
    gitleaks) echo "gitleaks $(gitleaks version)" ;;
    betterleaks) echo "betterleaks $(betterleaks version)" ;;
    *) "$1" --version 2>&1 | head -1 ;;
  esac
}
cpu="$( (sysctl -n machdep.cpu.brand_string 2> /dev/null || grep -m1 'model name' /proc/cpuinfo | cut -d: -f2) | sed 's/^ *//')"
cores="$( (sysctl -n hw.ncpu 2> /dev/null || nproc) | head -1)"
echo "$(for tool in "${tools[@]}"; do version_of "$tool"; done | paste -sd, - | sed 's/,/, /g'), $(hyperfine --version); $cpu, $cores cores, $(uname -sr); load average at the end $(uptime | sed 's/.*load averages*: *//' | cut -d' ' -f1 | tr -d ,)."
echo "$files files, about $(($(cat "$work/bytes") / 1000000)) MB; $runs runs per command after 5 warm-up runs."

python3 - "$work" "${tools[@]}" <<'PY'
import json, os, subprocess, sys

work, tools = sys.argv[1], sys.argv[2:]
titles = {"commit": "Commit: 10 staged files", "files": "All files"}

def planted(task):
    """(path, line) of every planted token the task should report."""
    places = set()
    if task == "commit":
        names = subprocess.run(["git", "diff", "--cached", "--name-only"], cwd=f"{work}/commit", capture_output=True, text=True, check=True).stdout.split()
    else:
        names = [os.path.relpath(os.path.join(d, f), f"{work}/files") for d, _, fs in os.walk(f"{work}/files") for f in fs]
    for name in names:
        with open(f"{work}/{task}/{name}") as handle:
            places.update((name, n) for n, line in enumerate(handle, 1) if line.startswith("GITHUB_TOKEN = "))
    return places

def reported(task, tool):
    """(path, line) of every finding, each place once."""
    path = f"{work}/found/{task}-{tool}.json"
    text = open(path).read() if os.path.exists(path) else ""
    if tool == "trufflehog":
        data = [next(iter(json.loads(line)["SourceMetadata"]["Data"].values())) for line in text.splitlines() if line.startswith('{"SourceMetadata"')]
        found = [(item["file"], item["line"]) for item in data]
    elif tool == "betterleaks":
        found = [(item["location"]["path"], item["location"]["start_line"]) for item in json.loads(text)["findings"]]
    elif tool == "gitleaks":
        found = [(item["File"], item["StartLine"]) for item in json.loads(text)]
    else:
        found = [(item["path"], item["line"]) for item in json.loads(text)]
    return {(os.path.normpath(name), line) for name, line in found}

for task, title in titles.items():
    places = planted(task)
    print(f"\n### {title}\n")
    print("| Tool | Planted tokens found | Other findings |")
    print("|---|---|---|")
    for tool in tools:
        found = reported(task, tool)
        print(f"| {tool} | {len(found & places)} of {len(places)} | {len(found - places)} |")
    rows = []
    for tool in tools:
        summary = json.load(open(f"{work}/time/{task}-{tool}.json"))["results"][0]["summary"]
        rows.append((summary["time_wall_clock"]["median"], tool, summary["memory_peak_resident"]["median"]))
    rows.sort()
    print("\n| Tool | Median | Factor to the fastest | Peak memory |")
    print("|---|---|---|---|")
    for median, tool, memory in rows:
        print(f"| {tool} | {median * 1000:.1f} ms | {median / rows[0][0]:.1f} | {memory / 1048576:.0f} MiB |")
PY
