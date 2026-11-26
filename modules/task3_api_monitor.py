import argparse
import json
import time
from collections import Counter
from pathlib import Path
import frida

ROOT_DIR = Path(__file__).resolve().parent.parent


def run_task3(config_path, duration=12, output_path=None, package_override=None):
    config_path = Path(config_path)
    with config_path.open("r", encoding="utf-8") as f:
        config = json.load(f)

    package_name = package_override or config["package_name"]
    js_path = ROOT_DIR / "frida_scripts" / "api_monitor.js"
    js_code = js_path.read_text(encoding="utf-8")

    out_file = (
        Path(output_path)
        if output_path
        else (ROOT_DIR / "outputs" / "task3_api_calls.jsonl")
    )
    out_file.parent.mkdir(parents=True, exist_ok=True)

    category_counts = Counter()
    api_counts = Counter()
    total_calls = 0
    hooked_count = 0
    total_overloads = 0
    skipped_hooks = []

    # Open JSONL file for streaming writes so records are saved even if interrupted
    fh = out_file.open("w", encoding="utf-8")

    def on_message(message, data):
        nonlocal total_calls, hooked_count, total_overloads
        if message["type"] == "send":
            payload = message["payload"]
            msg_type = payload.get("type")

            if msg_type == "hook_status":
                if payload["status"] == "hooked":
                    hooked_count += 1
                    total_overloads += payload["overload_count"]
                    print(
                        f"  [+] Hooked [{payload['category']}] "
                        f"{payload['class']}.{payload['method']} "
                        f"({payload['overload_count']} overloads)"
                    )
                else:
                    skipped_hooks.append(payload)
                    print(
                        f"  [!] Skipped {payload['class']}.{payload['method']}: "
                        f"{payload['reason']}"
                    )

            elif msg_type == "api_call":
                record = {
                    "timestamp": payload["timestamp"],
                    "category": payload["category"],
                    "class": payload["class"],
                    "method": payload["method"],
                    "overload": payload["overload"],
                    "args": payload["args"],
                    "return_value": payload["return_value"],
                    "exception": payload["exception"],
                }
                fh.write(json.dumps(record) + "\n")
                fh.flush()

                total_calls += 1
                category_counts[record["category"]] += 1
                api_counts[f"{record['class']}.{record['method']}"] += 1

                # Print first 20 calls live so you can see activity without flooding the terminal
                if total_calls <= 20:
                    args_str = ", ".join(str(a) for a in record["args"])
                    print(
                        f"  -> [{record['category']}] {record['class']}.{record['method']}"
                        f"({args_str}) => {record['return_value']}"
                    )
                elif total_calls == 21:
                    print("  ... (more calls being written silently to JSONL) ...")

        elif message["type"] == "error":
            print("[frida-error]", message.get("stack", message))

    device = frida.get_usb_device(timeout=10)
    print(f"[*] Spawning {package_name} with config {config_path.name}...")
    pid = device.spawn([package_name])
    session = device.attach(pid)

    script = session.create_script(js_code)
    script.on("message", on_message)
    script.load()

    stats = script.exports_sync.init(config)
    print(
        f"[*] Sent {stats['configured_apis']} configured APIs to Frida; "
        f"resuming app to attach hooks..."
    )
    device.resume(pid)

    print(
        f"[*] Monitoring for {duration} seconds... "
        f"(tap around in the app on the emulator to trigger more calls)"
    )
    try:
        time.sleep(duration)
    except KeyboardInterrupt:
        pass
    finally:
        session.detach()
        fh.close()

    print("\n=== Task 3 Monitor Summary ===")
    print(
        f"Configured APIs hooked: {hooked_count}/{len(config.get('apis', []))} "
        f"({total_overloads} total overloads)"
    )
    print(f"Total API calls logged: {total_calls}")
    print("Calls by category:")
    for cat, cnt in category_counts.most_common():
        print(f"  - {cat}: {cnt}")
    print("Top observed APIs:")
    for api_name, cnt in api_counts.most_common(10):
        print(f"  - {api_name}: {cnt}")
    print(f"[*] JSONL output saved to: {out_file}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Task 3: Config-Driven Frida API Monitor")
    parser.add_argument(
        "--config",
        default=str(ROOT_DIR / "configs" / "monitored_apis.json"),
        help="Path to monitored APIs JSON config",
    )
    parser.add_argument(
        "--package",
        default=None,
        help="Optional package name override (lets you reuse the same monitor on any APK)",
    )
    parser.add_argument(
        "--duration",
        type=int,
        default=12,
        help="Monitoring duration in seconds",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="Custom output JSONL file path",
    )
    args = parser.parse_args()
    run_task3(
        args.config,
        duration=args.duration,
        output_path=args.output,
        package_override=args.package,
    )