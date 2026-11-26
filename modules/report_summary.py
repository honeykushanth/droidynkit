import argparse
import json
from collections import Counter
from datetime import datetime
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent


def load_jsonl(path):
    records = []
    if not path.exists():
        return records
    with path.open("r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if line:
                records.append(json.loads(line))
    return records


def summarize_task1(out_dir):
    obs_file = out_dir / "task1_observe.txt"
    mit_file = out_dir / "task1_mitigate.txt"
    lines = ["## Task 1: Emulator Detection & Mitigation", ""]

    if not obs_file.exists() and not mit_file.exists():
        lines.append("_No Task 1 logs found yet._\n")
        return "\n".join(lines)

    if obs_file.exists():
        obs_lines = [l for l in obs_file.read_text(encoding="utf-8").splitlines() if l.strip()]
        detected_before = next((l for l in obs_lines if "isDetected" in l), "N/A")
        lines.append(f"- **Observe mode unique events:** {len(obs_lines)}")
        lines.append(f"- **Baseline verdict:** `{detected_before}`")

    if mit_file.exists():
        mit_lines = [l for l in mit_file.read_text(encoding="utf-8").splitlines() if l.strip()]
        detected_after = next((l for l in mit_lines if "isDetected" in l), "N/A")
        spoofed = [l for l in mit_lines if "SPOOFED" in l or "HIDDEN" in l or "STRIPPED" in l]
        lines.append(f"- **Mitigate mode unique events:** {len(mit_lines)}")
        lines.append(f"- **Mitigated actions applied:** {len(spoofed)}")
        lines.append(f"- **Post-mitigation verdict:** `{detected_after}`")

    lines.append("")
    return "\n".join(lines)


def summarize_task2(out_dir):
    sc_file = out_dir / "task2_scenarios.json"
    lines = ["## Task 2: Emulator Environment Control", ""]
    if not sc_file.exists():
        lines.append("_No Task 2 scenario results found yet._\n")
        return "\n".join(lines)

    scenarios = json.loads(sc_file.read_text(encoding="utf-8"))
    lines.append("| Scenario | Battery Verified | Location Verified | Network Verified | App PID | Logcat Lines |")
    lines.append("| :--- | :---: | :---: | :---: | :---: | :---: |")
    for sc in scenarios:
        cond = sc["conditions"]
        app = sc["app_behavior"]
        lines.append(
            f"| `{sc['scenario']}` | {cond['battery']['verified']} | "
            f"{cond['location']['verified']} | {cond['network']['verified']} | "
            f"{app['pid']} | {app['total_log_lines']} |"
        )
    lines.append("")
    return "\n".join(lines)


def summarize_task3(out_dir):
    jsonl_file = out_dir / "task3_api_calls.jsonl"
    lines = ["## Task 3: Config-Driven Frida API Monitor (Java Layer)", ""]
    records = load_jsonl(jsonl_file)
    if not records:
        lines.append("_No Task 3 JSONL records found yet._\n")
        return "\n".join(lines)

    cat_counts = Counter(r.get("category", "unknown") for r in records)
    api_counts = Counter(f"{r.get('class')}.{r.get('method')}" for r in records)
    exc_count = sum(1 for r in records if r.get("exception"))

    lines.append(f"- **Total Java API calls captured:** {len(records)}")
    lines.append(f"- **Calls raising an exception:** {exc_count}")
    lines.append("- **Breakdown by category:**")
    for cat, cnt in cat_counts.most_common():
        lines.append(f"  - `{cat}`: {cnt}")
    lines.append("- **Observed APIs:**")
    for api, cnt in api_counts.most_common(10):
        lines.append(f"  - `{api}`: {cnt}")
    lines.append("")
    return "\n".join(lines)


def summarize_task4(out_dir):
    summary_file = out_dir / "task4_summary.json"
    lines = ["## Task 4: Native/System-Call Monitoring (strace)", ""]
    if not summary_file.exists():
        lines.append("_No Task 4 summary found yet._\n")
        return "\n".join(lines)

    data = json.loads(summary_file.read_text(encoding="utf-8"))
    lines.append(f"- **Total parsed system calls:** {data['total_parsed_events']}")
    lines.append("- **Calls per category:**")
    for cat, cnt in data.get("calls_per_category", {}).items():
        lines.append(f"  - `{cat}`: {cnt}")
    lines.append("- **Most common failures:**")
    for err, cnt in data.get("top_failures", {}).items():
        lines.append(f"  - `{err}`: {cnt}")
    lines.append("")
    return "\n".join(lines)


def generate_summary(output_path=None):
    out_dir = ROOT_DIR / "outputs"
    out_dir.mkdir(parents=True, exist_ok=True)
    md_file = Path(output_path) if output_path else (out_dir / "auto_summary.md")

    header = [
        "# droidynkit — Automated Dynamic Analysis Summary",
        "",
        f"Generated on: `{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}`",
        "",
    ]

    sections = [
        "\n".join(header),
        summarize_task1(out_dir),
        summarize_task2(out_dir),
        summarize_task3(out_dir),
        summarize_task4(out_dir),
    ]

    # Add a short automatic comparison between Java (Task 3) and Native (Task 4)
    t3_count = len(load_jsonl(out_dir / "task3_api_calls.jsonl"))
    t4_file = out_dir / "task4_summary.json"
    t4_count = json.loads(t4_file.read_text(encoding="utf-8")).get("total_parsed_events", 0) if t4_file.exists() else 0

    sections.append(
        "## Java vs. Native Visibility Note\n\n"
        f"During the captured runs, the Java-layer Frida monitor recorded **{t3_count}** API calls, "
        f"while `strace` captured **{t4_count}** kernel system calls. This highlights how native C/C++ "
        "libraries (such as `libemulatordetector.so`) can probe system files and open sockets "
        "directly through libc without invoking Java-layer APIs.\n"
    )

    md_text = "\n".join(sections)
    md_file.write_text(md_text, encoding="utf-8")
    print(f"[*] Automated summary report written to: {md_file}")
    return md_file


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Generate automated Markdown summary from Task 1-4 outputs")
    parser.add_argument("--output", default=None, help="Custom output Markdown path")
    args = parser.parse_args()
    generate_summary(output_path=args.output)