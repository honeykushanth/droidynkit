# droidynkit

A lightweight, config-driven Android dynamic analysis CLI framework built in Python and Frida for the IITH Malware Analysis Bootcamp (Android Dynamic Analysis).

The framework manages dynamic analysis from the command line without requiring Android Studio or hard-coded local file paths.

## Project Structure

```text
droidynkit/
├── main.py                      # Unified CLI entry point (tasks 1-4 + summary)
├── requirements.txt             # Python dependencies (Frida 16.7.19)
├── apks/
│   └── detector.apk             # Target lab APK (Reveny Emulator Detection sample)
├── configs/
│   ├── spoof_profile.json       # Task 1: Spoofed device values & hidden path keywords
│   ├── scenarios.json           # Task 2: Scripted battery, GPS, and network scenarios
│   ├── monitored_apis.json      # Task 3: 16 Java APIs across 8 categories
│   └── strace_config.json       # Task 4: Syscall categories, string length, duration
├── frida_scripts/
│   ├── environment_hooks.js     # Task 1: Native + Java observer & mitigation script
│   └── api_monitor.js           # Task 3: Generic config-driven Java API monitor
├── modules/
│   ├── adb_helper.py            # Shared subprocess wrapper for adb (uses PATH / ANDROID_HOME)
│   ├── task1_bypass.py          # Task 1 runner
│   ├── task2_env_control.py     # Task 2 scenario runner & dumpsys verifier
│   ├── task3_api_monitor.py     # Task 3 Frida API monitor -> JSONL
│   ├── strace_capture.py        # Task 4 root strace capture script
│   ├── strace_parse.py          # Task 4 regex parser -> JSONL + Counter summary
│   └── report_summary.py        # Combines outputs from Tasks 1-4 into auto_summary.md
├── outputs/                     # Captured logs, JSONL traces, and auto_summary.md
└── report/
    ├── Dynamic_Analysis_Report.md
    └── screenshots/             # Before/after emulator screenshots
```

## Prerequisites & CLI-Only Setup (No Android Studio)

1. **Java JDK 17** and **Python 3.10+** installed.
2. **Android SDK Command-Line Tools** installed (with `ANDROID_HOME` set and `cmdline-tools/latest/bin`, `platform-tools`, and `emulator` in `PATH`):

```bash
sdkmanager --licenses
sdkmanager "platform-tools" "emulator" "platforms;android-33" "system-images;android-33;google_apis;x86_64"
echo no | avdmanager create avd -n malware_lab -k "system-images;android-33;google_apis;x86_64" --force
```

3. **Python virtual environment & Frida:**

```bash
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

4. **Boot emulator, enable root, start `frida-server` (16.7.19 x86_64), and install target APK:**

```bash
emulator -avd malware_lab
adb wait-for-device
adb root
adb push frida-server /data/local/tmp/frida-server
adb shell chmod 755 /data/local/tmp/frida-server
adb shell /data/local/tmp/frida-server &
adb install apks/detector.apk
```

## Usage

All modules can be run either through `main.py` or standalone under `modules/`.

```bash
# Task 1: Observe emulator checks first, then run mitigation hooks
python main.py task1 --mode observe --duration 12
python main.py task1 --mode mitigate --duration 10

# Task 2: Run scripted battery, GPS, and network scenarios with dumpsys verification
python main.py task2

# Task 3: Run config-driven Java API monitor (add --package to target any other APK)
python main.py task3 --duration 12
python main.py task3 --package com.android.settings --duration 12 --output outputs/task3_settings_sample.jsonl

# Task 4: Capture native syscalls via root strace and parse into JSONL + summary
python main.py task4

# Generate combined Markdown summary from all collected outputs
python main.py summary

# Or run the full pipeline end-to-end
python main.py all --duration 10
```

## Configuration

- **Task 1 (`configs/spoof_profile.json`):** Edit `build_fields`, `system_properties`, `hidden_path_keywords`, or `cpuinfo_strip_keywords` to change the simulated device profile without touching JavaScript.
- **Task 2 (`configs/scenarios.json`):** Add or modify scenarios (`battery_level`, `ac_charging`, `latitude`, `longitude`, `network_speed`, `network_delay`).
- **Task 3 (`configs/monitored_apis.json`):** Add new `{ "category", "class", "method" }` entries (and optional `"overload"` type array) to monitor additional Java APIs with zero script edits.
- **Task 4 (`configs/strace_config.json`):** Adjust `syscall_categories`, `string_length`, and `duration_seconds` to tune what `strace` traces.