import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from modules.adb_helper import adb_shell, find_adb, force_stop, launch_app, run_adb


def wait_for_pid(package_name, timeout=10.0):
    """Poll pidof until the target app process appears."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        out = adb_shell(f"pidof {package_name}")
        if out:
            return out.split()[0]
        time.sleep(0.1)
    return None


def run_capture(config_path, output_path=None, package_override=None, fresh_launch=True):
    config_path = Path(config_path)
    with config_path.open("r", encoding="utf-8") as f:
        cfg = json.load(f)

    package_name = package_override or cfg["package_name"]
    duration = int(cfg.get("duration_seconds", 10))
    string_len = int(cfg.get("string_length", 256))
    follow_forks = bool(cfg.get("follow_forks", True))

    # Flatten configured categories into a single comma-separated -e trace=... list
    categories = cfg.get("syscall_categories", {})
    all_syscalls = []
    for syscalls in categories.values():
        for sc in syscalls:
            if sc not in all_syscalls:
                all_syscalls.append(sc)

    if not all_syscalls:
        raise ValueError("No syscalls configured in strace_config.json")

    trace_expr = ",".join(all_syscalls)
    out_file = (
        Path(output_path)
        if output_path
        else (ROOT_DIR / "outputs" / "task4_raw.strace")
    )
    out_file.parent.mkdir(parents=True, exist_ok=True)
    remote_tmp = "/data/local/tmp/droidynkit_strace.txt"

    # Remove any old trace file on the emulator
    adb_shell(f"rm -f {remote_tmp}", as_root=True)

    if fresh_launch:
        print(f"[*] Restarting {package_name} to capture fresh process activity...")
        force_stop(package_name)
        time.sleep(0.5)
        launch_app(package_name)

    pid = wait_for_pid(package_name, timeout=10.0)
    if not pid:
        raise RuntimeError(f"Could not find running PID for {package_name}")

    flags = ["-tt", f"-s {string_len}", f"-e trace={trace_expr}", f"-p {pid}", f"-o {remote_tmp}"]
    if follow_forks:
        flags.insert(0, "-f")

    strace_cmd = f"strace {' '.join(flags)}"
    print(f"[*] Attaching to PID {pid} as root:")
    print(f"    su 0 {strace_cmd}")

    # Run strace in background via adb shell so we can stop it cleanly after `duration`
    proc = subprocess.Popen(
        [find_adb(), "shell", f"su 0 {strace_cmd}"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )

    print(f"[*] Capturing syscalls for {duration} seconds... (tap/reopen the app if you want extra events)")
    try:
        # Halfway through a fresh launch, re-bring the main activity forward once
        # so UI/native lifecycle checks also appear inside the trace window.
        half = max(1, duration // 2)
        time.sleep(half)
        if fresh_launch:
            launch_app(package_name)
        time.sleep(max(1, duration - half))
    except KeyboardInterrupt:
        print("\n[*] Stopping early on user interrupt...")
    finally:
        # Send SIGINT to strace on the emulator so it detaches cleanly and flushes the file
        adb_shell("pkill -INT strace", as_root=True)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.terminate()

    # Pull raw strace output back to Windows
    run_adb(["pull", remote_tmp, str(out_file)], check=True)
    adb_shell(f"rm -f {remote_tmp}", as_root=True)

    line_count = sum(1 for _ in out_file.open("r", encoding="utf-8", errors="replace"))
    print(f"[*] Pulled {line_count} raw strace lines to {out_file}")
    return out_file


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Task 4: Root strace Capture Script")
    parser.add_argument(
        "--config",
        default=str(ROOT_DIR / "configs" / "strace_config.json"),
        help="Path to strace JSON config",
    )
    parser.add_argument(
        "--package",
        default=None,
        help="Optional package name override",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="Path for raw strace output file",
    )
    parser.add_argument(
        "--no-restart",
        action="store_true",
        help="Attach to already-running app without force-stopping it first",
    )
    args = parser.parse_args()
    run_capture(
        args.config,
        output_path=args.output,
        package_override=args.package,
        fresh_launch=not args.no_restart,
    )