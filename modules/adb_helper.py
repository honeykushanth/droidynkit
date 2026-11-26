import os
import shutil
import subprocess
from pathlib import Path


def find_adb():
    """Locate adb from PATH or ANDROID_HOME without hard-coding local paths."""
    adb_path = shutil.which("adb")
    if adb_path:
        return adb_path

    sdk_root = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT")
    if sdk_root:
        exe_name = "adb.exe" if os.name == "nt" else "adb"
        candidate = Path(sdk_root) / "platform-tools" / exe_name
        if candidate.exists():
            return str(candidate)

    raise FileNotFoundError(
        "Could not find adb. Make sure Android platform-tools is in PATH or set ANDROID_HOME."
    )


def run_adb(args, timeout=30, check=False):
    """Run an adb command (pass args as a list) and return CompletedProcess."""
    cmd = [find_adb()] + list(args)
    result = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )
    if check and result.returncode != 0:
        raise RuntimeError(f"adb command failed ({' '.join(cmd)}): {result.stderr.strip()}")
    return result


def adb_shell(command, as_root=False, timeout=30):
    """Run a shell command on the emulator and return stdout."""
    if as_root:
        # Our google_apis emulator accepts `su 0 <cmd>` even when adbd isn't rooted
        res = run_adb(["shell", f"su 0 {command}"], timeout=timeout)
    else:
        res = run_adb(["shell", command], timeout=timeout)
    return res.stdout.strip()


def get_prop(prop_name):
    """Read a single Android system property using getprop."""
    return adb_shell(f"getprop {prop_name}")


def force_stop(package_name):
    """Stop an app cleanly so the next launch starts fresh."""
    run_adb(["shell", "am", "force-stop", package_name])


def launch_app(package_name):
    """Launch an app's main activity via monkey."""
    run_adb([
        "shell", "monkey",
        "-p", package_name,
        "-c", "android.intent.category.LAUNCHER",
        "1",
    ])


def take_screenshot(output_path):
    """Capture emulator screen safely (avoids PowerShell binary redirection issues)."""
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    remote_tmp = "/sdcard/_droidynkit_shot.png"
    run_adb(["shell", "screencap", "-p", remote_tmp], check=True)
    run_adb(["pull", remote_tmp, str(output_path)], check=True)
    run_adb(["shell", "rm", remote_tmp])
    return output_path


if __name__ == "__main__":
    # Quick sanity test when running this file directly
    print("ADB binary :", find_adb())
    print("Model prop :", get_prop("ro.product.model"))
    print("Hardware   :", get_prop("ro.hardware"))
    print("Fingerprint:", get_prop("ro.build.fingerprint"))