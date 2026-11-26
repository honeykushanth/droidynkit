import argparse
from pathlib import Path

from modules.report_summary import generate_summary
from modules.strace_capture import run_capture
from modules.strace_parse import parse_strace_file
from modules.task1_bypass import run_task1
from modules.task2_env_control import run_task2
from modules.task3_api_monitor import run_task3

ROOT_DIR = Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser(
        prog="droidynkit",
        description="Lightweight Android Dynamic Analysis CLI Framework (Tasks 1-4)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # Task 1
    p1 = sub.add_parser("task1", help="Run Task 1: Emulator detection observer / mitigator")
    p1.add_argument("--config", default=str(ROOT_DIR / "configs" / "spoof_profile.json"))
    p1.add_argument("--mode", choices=["observe", "mitigate"], default=None)
    p1.add_argument("--duration", type=int, default=10)

    # Task 2
    p2 = sub.add_parser("task2", help="Run Task 2: Scripted emulator environment scenarios")
    p2.add_argument("--config", default=str(ROOT_DIR / "configs" / "scenarios.json"))

    # Task 3
    p3 = sub.add_parser("task3", help="Run Task 3: Config-driven Frida Java API monitor")
    p3.add_argument("--config", default=str(ROOT_DIR / "configs" / "monitored_apis.json"))
    p3.add_argument("--package", default=None)
    p3.add_argument("--duration", type=int, default=12)
    p3.add_argument("--output", default=None)

    # Task 4
    p4 = sub.add_parser("task4", help="Run Task 4: Root strace capture + JSONL parser")
    p4.add_argument("--config", default=str(ROOT_DIR / "configs" / "strace_config.json"))
    p4.add_argument("--package", default=None)
    p4.add_argument("--no-restart", action="store_true")

    # Summary
    p5 = sub.add_parser("summary", help="Generate outputs/auto_summary.md from collected logs")
    p5.add_argument("--output", default=None)

    # Run everything in sequence
    p_all = sub.add_parser("all", help="Run Tasks 1-4 end-to-end and generate summary")
    p_all.add_argument("--duration", type=int, default=10)

    args = parser.parse_args()

    if args.command == "task1":
        run_task1(args.config, duration=args.duration, mode_override=args.mode)
    elif args.command == "task2":
        run_task2(args.config)
    elif args.command == "task3":
        run_task3(
            args.config,
            duration=args.duration,
            output_path=args.output,
            package_override=args.package,
        )
    elif args.command == "task4":
        raw_file = run_capture(
            args.config,
            package_override=args.package,
            fresh_launch=not args.no_restart,
        )
        parse_strace_file(raw_file, args.config)
    elif args.command == "summary":
        generate_summary(output_path=args.output)
    elif args.command == "all":
        print("\n[1/5] Task 1 — Observe & Mitigate")
        run_task1(ROOT_DIR / "configs" / "spoof_profile.json", duration=args.duration, mode_override="observe")
        run_task1(ROOT_DIR / "configs" / "spoof_profile.json", duration=args.duration, mode_override="mitigate")

        print("\n[2/5] Task 2 — Emulator Environment Scenarios")
        run_task2(ROOT_DIR / "configs" / "scenarios.json")

        print("\n[3/5] Task 3 — Frida Config-Driven API Monitor")
        run_task3(ROOT_DIR / "configs" / "monitored_apis.json", duration=args.duration)

        print("\n[4/5] Task 4 — Root strace Capture & Parse")
        cfg4 = ROOT_DIR / "configs" / "strace_config.json"
        raw_file = run_capture(cfg4)
        parse_strace_file(raw_file, cfg4)

        print("\n[5/5] Generating Automated Analysis Summary")
        generate_summary()


if __name__ == "__main__":
    main()