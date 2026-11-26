import argparse
import json
import time
from pathlib import Path
import frida

ROOT_DIR = Path(__file__).resolve().parent.parent


def run_task1(config_path, duration=10, mode_override=None):
    config_path = Path(config_path)
    with config_path.open("r", encoding="utf-8") as f:
        config = json.load(f)

    if mode_override:
        config["mode"] = mode_override

    package_name = config["package_name"]
    mode = config.get("mode", "observe")
    js_path = ROOT_DIR / "frida_scripts" / "environment_hooks.js"
    js_code = js_path.read_text(encoding="utf-8")

    out_dir = ROOT_DIR / "outputs"
    out_dir.mkdir(parents=True, exist_ok=True)
    log_file = out_dir / f"task1_{mode}.txt"

    seen = set()
    lines = []

    def on_message(message, data):
        if message["type"] == "send":
            payload = message["payload"]
            if payload.get("type") == "check_observed":
                key = (payload["api"], payload["target"], payload["observed"])
                # Deduplicate identical noisy repeats so the log stays readable
                if key in seen:
                    return
                seen.add(key)
                line = (
                    f"[{payload['category']}] {payload['api']} | "
                    f"{payload['target']} -> {payload['observed']}"
                )
                print(line)
                lines.append(line)
            else:
                print("[frida]", payload)
        elif message["type"] == "error":
            print("[frida-error]", message.get("stack", message))

    device = frida.get_usb_device(timeout=10)
    print(f"[*] Spawning {package_name} in '{mode}' mode...")
    pid = device.spawn([package_name])
    session = device.attach(pid)

    script = session.create_script(js_code)
    script.on("message", on_message)
    script.load()

    status = script.exports_sync.setup(config)
    print(f"[*] {status}")
    device.resume(pid)

    print(f"[*] Listening for {duration} seconds... (tap the app if needed)")
    try:
        time.sleep(duration)
    except KeyboardInterrupt:
        pass
    finally:
        session.detach()

    log_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"[*] Saved {len(lines)} unique observations to {log_file}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Task 1: Emulator Detection Observer & Mitigator")
    parser.add_argument(
        "--config",
        default=str(ROOT_DIR / "configs" / "spoof_profile.json"),
        help="Path to spoof profile JSON",
    )
    parser.add_argument(
        "--mode",
        choices=["observe", "mitigate"],
        default=None,
        help="Override mode from config file",
    )
    parser.add_argument(
        "--duration",
        type=int,
        default=12,
        help="Seconds to keep the Frida session alive",
    )
    args = parser.parse_args()
    run_task1(args.config, duration=args.duration, mode_override=args.mode)