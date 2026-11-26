import argparse
import json
import re
from collections import Counter
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent

# Matches standard `strace -f -tt` output lines, including failed calls like `= -1 ENOENT (No such file or directory)`
STRACE_LINE_RE = re.compile(
    r"^(?:(\d+)\s+)?"
    r"(\d{2}:\d{2}:\d{2}\.\d+)\s+"
    r"([a-zA-Z0-9_]+)\((.*)\)\s+=\s+"
    r"(-?\d+|0x[0-9a-fA-F]+|\?)"
    r"(?:\s+([A-Z0-9_]+)\s+\(([^)]+)\))?"
)


def build_category_map(config_path):
    """Build a syscall -> category lookup dictionary from strace_config.json."""
    with Path(config_path).open("r", encoding="utf-8") as f:
        cfg = json.load(f)

    mapping = {}
    for category, syscalls in cfg.get("syscall_categories", {}).items():
        for sc in syscalls:
            mapping[sc] = category
    return mapping


def extract_target(syscall, category, args_text):
    """Pull out the most useful target string (path, ip:port, socket path, or program)."""
    if category == "filesystem":
        m = re.search(r'"([^"]*)"', args_text)
        return m.group(1) if m else args_text[:80]

    if category == "network":
        # IPv4 address + port
        ip_m = re.search(r'inet_addr\("([^"]+)"\)', args_text)
        port_m = re.search(r"htons\((\d+)\)", args_text)
        if ip_m:
            return f"{ip_m.group(1)}:{port_m.group(1)}" if port_m else ip_m.group(1)

        # IPv6 address + port
        ip6_m = re.search(r'inet_pton\([^,]+,\s*"([^"]+)"', args_text)
        if ip6_m:
            return f"[{ip6_m.group(1)}]:{port_m.group(1)}" if port_m else ip6_m.group(1)

        # Local UNIX domain socket (very common on Android, e.g., /dev/socket/property_service)
        unix_m = re.search(r'sun_path="([^"]+)"', args_text)
        if unix_m:
            return f"unix:{unix_m.group(1)}"

        # socket(AF_UNIX, ...) -> return address family
        fam_m = re.match(r"([A-Z0-9_]+)", args_text.strip())
        return fam_m.group(1) if fam_m else args_text[:80]

    if category == "process":
        if syscall == "execve":
            m = re.search(r'"([^"]*)"', args_text)
            return m.group(1) if m else args_text[:80]
        # kill(pid, SIG...) -> return pid + signal
        return args_text.strip()[:80]

    return args_text.strip()[:80]


def parse_strace_file(raw_path, config_path, jsonl_path=None, summary_path=None):
    raw_path = Path(raw_path)
    cat_map = build_category_map(config_path)

    jsonl_file = (
        Path(jsonl_path)
        if jsonl_path
        else (ROOT_DIR / "outputs" / "task4_events.jsonl")
    )
    summary_file = (
        Path(summary_path)
        if summary_path
        else (ROOT_DIR / "outputs" / "task4_summary.json")
    )
    jsonl_file.parent.mkdir(parents=True, exist_ok=True)

    category_counts = Counter()
    syscall_counts = Counter()
    error_counts = Counter()
    failed_targets = Counter()
    total_events = 0
    skipped_lines = 0

    with raw_path.open("r", encoding="utf-8", errors="replace") as raw_fh, \
         jsonl_file.open("w", encoding="utf-8") as out_fh:
        for line in raw_fh:
            line = line.strip()
            if not line or "+++ exited" in line or "--- SIG" in line or "<unfinished" in line or "resumed>" in line:
                skipped_lines += 1
                continue

            m = STRACE_LINE_RE.match(line)
            if not m:
                skipped_lines += 1
                continue

            pid_str, ts, syscall, args_text, res_str, err_code, err_desc = m.groups()
            category = cat_map.get(syscall, "other")
            target = extract_target(syscall, category, args_text)
            is_error = res_str == "-1" or err_code is not None

            event = {
                "timestamp": ts,
                "pid": int(pid_str) if pid_str else None,
                "syscall": syscall,
                "category": category,
                "target": target,
                "arguments": args_text,
                "result": res_str,
                "status": "error" if is_error else "success",
                "error": f"{err_code} ({err_desc})" if err_code else None,
            }
            out_fh.write(json.dumps(event) + "\n")

            total_events += 1
            category_counts[category] += 1
            syscall_counts[syscall] += 1
            if is_error:
                err_label = f"{syscall}:{err_code or 'ERR'}"
                error_counts[err_label] += 1
                failed_targets[f"{syscall}({target}) -> {err_code or 'ERR'}"] += 1

    summary = {
        "raw_file": str(raw_path.relative_to(ROOT_DIR)) if raw_path.is_relative_to(ROOT_DIR) else str(raw_path),
        "jsonl_file": str(jsonl_file.relative_to(ROOT_DIR)) if jsonl_file.is_relative_to(ROOT_DIR) else str(jsonl_file),
        "total_parsed_events": total_events,
        "skipped_non_syscall_lines": skipped_lines,
        "calls_per_category": dict(category_counts.most_common()),
        "calls_per_syscall": dict(syscall_counts.most_common()),
        "top_failures": dict(error_counts.most_common(10)),
        "top_failed_targets": dict(failed_targets.most_common(10)),
    }
    summary_file.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    print("\n=== Task 4 strace Summary ===")
    print(f"Total parsed syscalls : {total_events} (skipped {skipped_lines} signal/meta lines)")
    print("Calls per category:")
    for cat, cnt in category_counts.most_common():
        print(f"  - {cat}: {cnt}")
    print("Calls per syscall:")
    for sc, cnt in syscall_counts.most_common():
        print(f"  - {sc}: {cnt}")
    print("Most common failures:")
    if error_counts:
        for err, cnt in error_counts.most_common(8):
            print(f"  - {err}: {cnt}")
    else:
        print("  - (none)")
    print("Top failed targets:")
    for target, cnt in failed_targets.most_common(8):
        print(f"  - {target}: {cnt}")
    print(f"\n[*] JSONL events saved to : {jsonl_file}")
    print(f"[*] Summary JSON saved to : {summary_file}")
    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Task 4: Parse raw strace output into JSONL + Summary")
    parser.add_argument(
        "--input",
        default=str(ROOT_DIR / "outputs" / "task4_raw.strace"),
        help="Path to raw strace capture file",
    )
    parser.add_argument(
        "--config",
        default=str(ROOT_DIR / "configs" / "strace_config.json"),
        help="Path to strace JSON config",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="Output path for parsed JSONL events",
    )
    args = parser.parse_args()
    parse_strace_file(args.input, args.config, jsonl_path=args.output)