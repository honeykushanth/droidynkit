import argparse
import json
import re
import sys
import time
from pathlib import Path

# Allow running directly via `python modules/task2_env_control.py` or `-m`
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from modules.adb_helper import adb_shell, force_stop, launch_app, run_adb

# Expected substrings from `adb emu network status` for common presets
EXPECTED_SPEED_HINTS = {
    "full": "0 bits/s",
    "gsm": "14400",
    "hscsd": "14400",
    "gprs": "40000",
    "edge": "473600",
    "umts": "384000",
    "hsdpa": "14400000",
    "lte": "100000000",
}

def adb_emu(cmd_parts):
    """Send a command to the Android emulator console via `adb emu`."""
    res = run_adb(["emu"] + list(cmd_parts), timeout=15)
    return res.stdout.strip()


def apply_and_verify_battery(level, ac_state):
    """Set battery level and AC status, then verify with `dumpsys battery`."""
    ac_resp = adb_emu(["power", "ac", ac_state])
    cap_resp = adb_emu(["power", "capacity", str(level)])
    time.sleep(1.5)

    # Don't trust console 'OK' alone — read the actual values from dumpsys
    dumpsys_out = adb_shell("dumpsys battery")
    level_match = re.search(r"level:\s*(\d+)", dumpsys_out)
    ac_match = re.search(r"AC powered:\s*(\w+)", dumpsys_out)

    observed_level = int(level_match.group(1)) if level_match else None
    observed_ac = ac_match.group(1).lower() if ac_match else None
    expected_ac = "true" if ac_state == "on" else "false"

    verified = (observed_level == level) and (observed_ac == expected_ac)
    return {
        "commands": [f"adb emu power ac {ac_state}", f"adb emu power capacity {level}"],
        "console_reply": f"ac={ac_resp!r}, capacity={cap_resp!r}",
        "expected": {"level": level, "ac_powered": expected_ac},
        "observed": {"level": observed_level, "ac_powered": observed_ac},
        "verified": verified,
    }


def apply_and_verify_location(lat, lon):
    """Set GPS coordinates and verify them in `dumpsys location`."""
    # Ensure master location switch is ON and allow root/shell to push mock fixes
    adb_shell("cmd location set-location-enabled true")
    adb_shell("appops set 0 android:mock_location allow")
    adb_shell("appops set com.android.shell android:mock_location allow")

    # 1. Send hardware GPS fix through emulator console (longitude comes FIRST)
    geo_resp = adb_emu(["geo", "fix", str(lon), str(lat)])

    # 2. Push the same fix via Android's test provider (latitude comes FIRST here)
    #    so LocationManagerService caches it immediately for dumpsys verification.
    adb_shell("cmd location providers add-test-provider gps")
    adb_shell("cmd location providers set-test-provider-enabled gps true")
    adb_shell(f"cmd location providers set-test-provider-location gps --location {lat},{lon}")
    time.sleep(1.0)

    dumpsys_out = adb_shell("dumpsys location")
    coord_match = re.search(r"Location\[gps\s+(-?\d+\.\d+),\s*(-?\d+\.\d+)", dumpsys_out)
    if not coord_match:
        coord_match = re.search(r"Location\[[^\]]+\s(-?\d+\.\d+),\s*(-?\d+\.\d+)", dumpsys_out)

    observed = None
    verified = False
    if coord_match:
        obs_lat = float(coord_match.group(1))
        obs_lon = float(coord_match.group(2))
        observed = {"latitude": obs_lat, "longitude": obs_lon}
        verified = abs(obs_lat - lat) < 0.01 and abs(obs_lon - lon) < 0.01

    return {
        "commands": [
            f"adb emu geo fix {lon} {lat}",
            f"adb shell cmd location providers set-test-provider-location gps --location {lat},{lon}",
        ],
        "console_reply": geo_resp,
        "expected": {"latitude": lat, "longitude": lon},
        "observed": observed,
        "verified": verified,
    }

def apply_and_verify_network(speed, delay):
    """Throttle emulator network speed/delay and verify using `network status`."""
    speed_resp = adb_emu(["network", "speed", speed])
    delay_resp = adb_emu(["network", "delay", delay])
    time.sleep(1.0)

    status_out = adb_emu(["network", "status"])
    down_match = re.search(r"download speed:\s*([^\r\n]+)", status_out, re.IGNORECASE)
    up_match = re.search(r"upload speed:\s*([^\r\n]+)", status_out, re.IGNORECASE)
    min_delay_match = re.search(r"minimum latency:\s*([^\r\n]+)", status_out, re.IGNORECASE)

    observed = {
        "download_speed": down_match.group(1).strip() if down_match else None,
        "upload_speed": up_match.group(1).strip() if up_match else None,
        "min_latency": min_delay_match.group(1).strip() if min_delay_match else None,
    }

    expected_hint = EXPECTED_SPEED_HINTS.get(speed.lower())
    if expected_hint and observed["download_speed"]:
        verified = expected_hint in observed["download_speed"].lower()
    else:
        verified = observed["download_speed"] is not None

    return {
        "commands": [f"adb emu network speed {speed}", f"adb emu network delay {delay}"],
        "console_reply": f"speed={speed_resp!r}, delay={delay_resp!r}",
        "expected": {"speed": speed, "delay": delay},
        "observed": observed,
        "verified": verified,
    }


def capture_app_behavior(package_name, run_seconds, log_path):
    """Force-stop app, clear logcat, relaunch under new conditions, and save logs."""
    force_stop(package_name)
    run_adb(["logcat", "-c"])
    time.sleep(1.0)

    launch_app(package_name)
    time.sleep(run_seconds)

    pid = adb_shell(f"pidof {package_name}").split()
    if pid:
        res = run_adb(["logcat", "-d", f"--pid={pid[0]}"], timeout=20)
        log_text = res.stdout
    else:
        res = run_adb(["logcat", "-d"], timeout=20)
        log_text = "\n".join(
            line for line in res.stdout.splitlines() if package_name in line
        )

    log_path.write_text(log_text, encoding="utf-8")
    lines = [l for l in log_text.splitlines() if l.strip()]

    highlights = [
        l for l in lines
        if any(k in l for k in ("Emulator", "Detection", " E ", " W ", "Battery", "Location"))
    ][:10]

    return {
        "pid": pid[0] if pid else None,
        "logcat_file": str(log_path.relative_to(ROOT_DIR)),
        "total_log_lines": len(lines),
        "sample_highlights": highlights,
    }


def run_task2(config_path):
    config_path = Path(config_path)
    with config_path.open("r", encoding="utf-8") as f:
        cfg = json.load(f)

    package_name = cfg["package_name"]
    run_seconds = cfg.get("run_seconds", 5)

    out_dir = ROOT_DIR / "outputs"
    out_dir.mkdir(parents=True, exist_ok=True)

    results = []
    for sc in cfg["scenarios"]:
        name = sc["name"]
        print(f"\n=== Running scenario: {name} ===")
        print(f"Description: {sc.get('description', '')}")

        battery = apply_and_verify_battery(sc["battery_level"], sc["ac_charging"])
        print(f"  [battery ] verified={battery['verified']} | observed={battery['observed']}")

        location = apply_and_verify_location(sc["latitude"], sc["longitude"])
        print(f"  [location] verified={location['verified']} | observed={location['observed']}")

        network = apply_and_verify_network(sc["network_speed"], sc["network_delay"])
        print(f"  [network ] verified={network['verified']} | observed={network['observed']}")

        log_path = out_dir / f"task2_logcat_{name}.txt"
        behavior = capture_app_behavior(package_name, run_seconds, log_path)
        print(f"  [app     ] pid={behavior['pid']} | captured {behavior['total_log_lines']} logcat lines")

        results.append({
            "scenario": name,
            "description": sc.get("description", ""),
            "conditions": {
                "battery": battery,
                "location": location,
                "network": network,
            },
            "app_behavior": behavior,
        })

    # Clean up test provider and restore normal network/battery state
    print("\n[*] Restoring emulator to default normal state...")
    adb_shell("cmd location providers remove-test-provider gps")
    adb_emu(["power", "ac", "on"])
    adb_emu(["power", "capacity", "100"])
    adb_emu(["network", "speed", "full"])
    adb_emu(["network", "delay", "none"])

    summary_file = out_dir / "task2_scenarios.json"
    summary_file.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"[*] Saved Task 2 summary to {summary_file}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Task 2: Emulator Environment Control")
    parser.add_argument(
        "--config",
        default=str(ROOT_DIR / "configs" / "scenarios.json"),
        help="Path to scenarios JSON config",
    )
    args = parser.parse_args()
    run_task2(args.config)