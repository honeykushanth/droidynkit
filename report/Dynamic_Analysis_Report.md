# Android Dynamic Analysis Report — `droidynkit`

# Honey Kushanth

### IITH Malware Analysis Bootcamp — Day 2 Assignment
**Android Dynamic Analysis**

**Target APK:** `detector.apk`

**Package Name:** `com.reveny.emulator.detection.sample`

**Repository:** [github.com/honeykushanth/droidynkit](https://github.com/honeykushanth/droidynkit)


---

## 1. Environment Setup (CLI-Only)

I set up the analysis environment on a Windows host using only the Android SDK Command-Line Tools (no Android Studio) so hardware acceleration (WHPX) worked smoothly without nested virtualization issues.

- **SDK & AVD creation:** Installed `platform-tools` (ADB 37.0.3), `emulator` (v37.3.10.0), and the rootable `system-images;android-33;google_apis;x86_64` image using `sdkmanager`, then created an AVD named `malware_lab` via `avdmanager`.
- **Root & Frida setup:** Booted `malware_lab`, switched `adbd` to root (`adb root`, verified `uid=0` via `adb shell id` and `adb shell "su 0 id"`), and installed `frida==16.7.19` and `frida-tools==13.7.1` in a Python 3.13 virtual environment. I used Frida 16 because it bundles the Android Java bridge natively without needing extra Node packaging steps. I then pushed the matching `frida-server-16.7.19-android-x86_64` binary to `/data/local/tmp/frida-server` and verified connectivity with `frida-ps -U`.
- **No hard-coded paths:** All Python scripts resolve `adb` dynamically through `shutil.which("adb")` or `ANDROID_HOME` (`modules/adb_helper.py`), and all parameters live in JSON files inside `configs/`.

---

## 2. Task 1: Emulator Detection Analysis and Mitigation

### 2.1 Observation-First Approach

Before changing any return values, I checked the emulator's baseline properties (`outputs/task1_env_baseline.txt`) and ran `frida_scripts/environment_hooks.js` in `observe` mode (`outputs/task1_observe.txt`). This revealed an important detail right away: `detector.apk` performs almost all of its checks inside a native C++ library (`libemulatordetector.so`) using `libc.so` calls (`__system_property_get`, `fopen`, `fgets`) rather than Java's `android.os.Build` class alone.

Baseline unhooked output from `EmulatorDetection.isDetected()` was **`true`**, with `getResult()` listing 5 detections:
- `- Detected Product: emu64x`
- `- Detected Device: emu64x`
- `- Detected Hypervisor in cpuinfo`
- `- Detected Emulator File: dev/qemu_pipe`
- `- Detected x86 Architecture`

### 2.2 Detailed Analysis of Detected Checks

Instead of cheating by forcing `EmulatorDetection.isDetected()` to return `false`, I mitigated the underlying native and Java checks using realistic Google Pixel 6 (`oriole`) values stored externally in `configs/spoof_profile.json`.

| # | Detection Category | API / Method / Property Examined | Observed Value Inside Emulator | Why Value Indicates an Emulator | Frida Hook Used to Handle Check | Behavior Before vs. After Instrumentation |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | System Properties / Build Info | `libc:__system_property_get("ro.build.product")` (plus `android.os.Build.PRODUCT`) | `emu64x` (`sdk_gphone64_x86_64` in Java `Build`) | `emu64x` and `sdk_gphone` are standard Android AVD product strings not found on retail phones. | `Interceptor.attach` on `libc.so!__system_property_get` replaces output buffer with `"oriole"` from `spoof_profile.json` and updates return length; Java `Build.PRODUCT` updated via `Java.use`. | **Before:** Flagged `- Detected Product: emu64x`. **After:** Returned `"oriole"`; product check passed. |
| 2 | System Properties / Build Info | `libc:__system_property_get("ro.product.device")` (plus `android.os.Build.DEVICE`) | `emu64x` | Virtual device identifier for x86_64 Android emulator images. | Same config-driven `__system_property_get` hook overwrites buffer with `"oriole"` and returns length `6`. | **Before:** Flagged `- Detected Device: emu64x`. **After:** Returned `"oriole"`; device check passed. |
| 3 | Files / Device Paths | `libc:fopen("dev/qemu_pipe")` (and `libc:access`) | `EXISTS/OPENED` (symlink to `/dev/goldfish_pipe`) | QEMU communication pipes (`qemu_pipe` / `goldfish_pipe`) only exist inside QEMU-based emulators. | `Interceptor.attach` on `libc.so!fopen`: if the path matches any keyword in `hidden_path_keywords` (e.g., `qemu`) and succeeds, close the real handle with `fclose` and replace return value with `NULL` (`ptr(0)`). | **Before:** Flagged `- Detected Emulator File: dev/qemu_pipe`. **After:** `fopen` returned `NULL`; file check passed. |
| 4 | Hardware / System Info (`/proc/cpuinfo`) | `libc:fopen("/proc/cpuinfo")` + `libc:fgets` / `__fgets_chk` | Opened `/proc/cpuinfo` containing `hypervisor` in CPU flags | Real mobile ARM SoCs do not expose a virtualization `hypervisor` flag in `/proc/cpuinfo`. | Track `FILE*` handles returned by `fopen("/proc/cpuinfo")` in a `Set`; on `fgets` / `__fgets_chk` for those handles, strip keywords listed in `cpuinfo_strip_keywords` (`hypervisor`, `qemu`, `ranchu`, `goldfish`) in place (safe because output is strictly shorter), then clean up on `fclose`. | **Before:** Flagged `- Detected Hypervisor in cpuinfo`. **After:** `hypervisor` stripped from read buffer; CPU info check passed. |
| 5 | Other (CPU Architecture) | `libc:__system_property_get("ro.product.cpu.abilist")` | `x86_64` | Consumer Android devices overwhelmingly run ARM (`arm64-v8a`), whereas desktop AVDs run `x86_64`. | `__system_property_get` hook replaces `ro.product.cpu.abilist` with `"arm64-v8a,armeabi-v7a,armeabi"` from `spoof_profile.json`. | **Before:** Flagged `- Detected x86 Architecture`. **After:** Returned ARM ABI list; architecture check passed. |

### 2.3 Before vs. After Verification

After running `python main.py task1 --mode mitigate --duration 10` (`outputs/task1_mitigate.txt`), all 16 spoof/hide/strip actions fired automatically from `configs/spoof_profile.json`, and `EmulatorDetection.isDetected()` naturally flipped from **`true`** to **`false`** with an empty `getResult()` string.

| Before Instrumentation (Baseline) | After Instrumentation (`mitigate` mode) |
| :---: | :---: |
| ![Before Mitigation](screenshots/task1_before.png) | ![After Mitigation](screenshots/task1_after.png) |

---

## 3. Task 2: Emulator Environment Control

### 3.1 Scenario Design & Interfaces Used

I defined three runtime scenarios in `configs/scenarios.json` (`normal`, `low_battery`, and `different_location`) modifying three emulator conditions programmatically via `modules/task2_env_control.py`:

1. **Battery (`adb emu power ac <on|off>`, `adb emu power capacity <level>`):** Verified by parsing `level:` and `AC powered:` from `adb shell dumpsys battery` with regex.
2. **Geographic Location (`adb emu geo fix <lon> <lat>` + `cmd location providers`):** Verified by parsing `Location[gps <lat>,<lon>` from `adb shell dumpsys location`. Note that `geo fix` expects **longitude before latitude**, whereas Android's `cmd location` expects `latitude,longitude`.
3. **Network Speed & Latency (`adb emu network speed <preset>`, `adb emu network delay <preset>`):** Verified by parsing `download speed:`, `upload speed:`, and `minimum latency:` from `adb emu network status`.

Between every scenario, the script calls `am force-stop` and clears `logcat -c` before relaunching `detector.apk`, ensuring each run starts fresh under the new conditions, and restores normal power/network settings at the end.

### 3.2 Real Verification Quirks Encountered

Testing verification instead of blindly trusting console `OK` responses caught two real emulator quirks:
- **Network `full` status format:** `adb emu network status` reports `0 bits/s (0.0 KB/s)` to mean "unlimited" rather than `"no limit"`, and reports `473600 bits/s` for `edge`. Updating the verification table to match real emulator output fixed false negatives.
- **Android 13 `dumpsys location` caching:** Even after `adb emu geo fix` returned `OK`, `dumpsys location` kept showing `last location=null` because `detector.apk` does not actively register a GPS listener. Granting mock location permission (`appops set 0 android:mock_location allow`) and pushing the same coordinates through `cmd location providers set-test-provider-location gps` caused Android's `LocationManagerService` to cache and expose the exact coordinates in `dumpsys location`.

### 3.3 Observed Results Across Scenarios

| Scenario | Battery (Verified) | Location (Verified) | Network (Verified) | App PID | Logcat Lines Captured |
| :--- | :--- | :--- | :--- | :---: | :---: |
| `normal` | 95%, AC `true` (`True`) | `17.385, 78.4867` Hyderabad (`True`) | `0 bits/s` (unlimited), `0 ms` (`True`) | 11602 | 43 |
| `low_battery` | 10%, AC `false` (`True`) | `17.385, 78.4867` Hyderabad (`True`) | `14400 bits/s` (GSM), `35 ms` (`True`) | 11920 | 43 |
| `different_location` | 65%, AC `false` (`True`) | `35.6762, 139.6503` Tokyo (`True`) | `473600 bits/s` (EDGE), `80 ms` (`True`) | 12047 | 44 |

**Application behavior comparison:** Comparing `outputs/task2_logcat_normal.txt`, `task2_logcat_low_battery.txt`, and `task2_logcat_different_location.txt` showed nearly identical startup traces (~43–44 lines each). This confirms `detector.apk` is environment-agnostic with respect to battery level, GPS coordinates, and network throttling—it executes its emulator checks immediately on launch regardless of power or location state.

---

## 4. Task 3: Configuration-Driven Frida API Monitor

### 4.1 Architecture & Reusability

To avoid writing one custom script per API or per APK, `frida_scripts/api_monitor.js` contains zero hard-coded class or method names. Instead, `modules/task3_api_monitor.py` loads `configs/monitored_apis.json`, sends it to Frida via `rpc.exports.init(config)`, and streams every observed call to `outputs/task3_api_calls.jsonl` (JSON Lines).

- **API coverage:** `configs/monitored_apis.json` monitors **16 APIs (46 overloads total)** spanning **8 categories**:
  - `filesystem`: `File.$init`, `File.exists`, `FileInputStream.$init`
  - `network`: `URL.$init`, `URL.openConnection`
  - `cryptography`: `Cipher.getInstance`, `MessageDigest.getInstance`
  - `telephony`: `TelephonyManager.getDeviceId`, `TelephonyManager.getNetworkOperatorName`
  - `shared_preferences`: `SharedPreferencesImpl.getString`, `SharedPreferencesImpl.getBoolean`, `ContextWrapper.getSharedPreferences`
  - `process_runtime`: `Runtime.exec`, `System.loadLibrary`
  - `package_info`: `ApplicationPackageManager.getPackageInfo`
  - `device_info`: `SystemProperties.get`
- **Method overloading:** Loops over `methodWrapper.overloads` automatically (and also supports an optional `"overload"` type array in JSON if only one signature is desired).
- **Self-watching recursion guard:** Uses a per-thread `busyThreads[tid]` flag while converting arguments/return values with `String(value)` so internal `toString()` calls cannot recurse back into a hook and crash the process.
- **Exception transparency:** Wraps `ov.apply(this, arguments)` in `try/catch`, logs the exception string in JSONL, and immediately **re-throws** the original error so app behavior is never modified.
- **Config-only extensibility & multi-APK proof:** I expanded the config from 14 to 16 APIs solely by editing `monitored_apis.json` (zero JS edits), and also ran the exact same script against `com.android.settings` using `--package` (`outputs/task3_settings_sample.jsonl`), where all 16/16 APIs (46 overloads) hooked cleanly.

### 4.2 Sample JSONL Records Captured on `detector.apk`

```json
{"timestamp": "2026-11-26T22:03:22.028Z", "category": "device_info", "class": "android.os.SystemProperties", "method": "get", "overload": "(java.lang.String)", "args": ["debug.force_rtl"], "return_value": "false", "exception": null}
{"timestamp": "2026-11-26T22:03:22.057Z", "category": "process_runtime", "class": "java.lang.System", "method": "loadLibrary", "overload": "(java.lang.String)", "args": ["framework-connectivity-jni"], "return_value": null, "exception": "Error: java.lang.UnsatisfiedLinkError: dlopen failed: library \"libframework-connectivity-jni.so\" not found"}
```

Notice the second record: the monitor logged the real `UnsatisfiedLinkError` exception and re-threw it cleanly so the app kept running normally.

---

## 5. Task 4: Native/System-Call Monitoring with `strace`

### 5.1 Config-Driven Root Capture & Parser

The emulator already includes `/system/bin/strace` (v4.25). `modules/strace_capture.py` reads `configs/strace_config.json` (syscall list across `filesystem`, `network`, and `process`, `string_length=256`, `duration_seconds=10`), restarts `detector.apk`, and attaches to its PID as root:

```bash
su 0 strace -f -tt -s 256 -e trace=openat,faccessat,unlinkat,socket,connect,bind,execve,kill -p 12830 -o /data/local/tmp/droidynkit_strace.txt
```

`modules/strace_parse.py` parses each raw line using a regular expression into structured JSON Lines (`outputs/task4_events.jsonl`) with `timestamp`, `pid`, `syscall`, `category`, `target`, `arguments`, `result`, `status`, and `error`, preserving failed calls (`-1 ENOENT`, `-1 EACCES`), and tallies counts with `collections.Counter` (`outputs/task4_summary.json`).

### 5.2 Summary of Captured Run (`detector.apk`, PID 12830)

- **Total parsed system calls:** 106 (out of 115 raw lines; 9 signal/meta lines skipped)
- **Calls per category:** `filesystem`: **104**, `network`: **2**, `process`: **0**
- **Calls per syscall:** `openat`: **86**, `faccessat`: **18**, `socket`: **1**, `connect`: **1**
- **Most common failures:** `openat:ENOENT`: **34**, `faccessat:ENOENT`: **4**, `openat:EACCES`: **1**

### 5.3 What `strace` Revealed That Frida (Task 3) Alone Missed

Comparing Task 3 (`outputs/task3_api_calls.jsonl`) against Task 4 (`outputs/task4_events.jsonl`) on the same APK clearly shows why Java-layer monitoring alone is insufficient for Android malware analysis:

1. **Java layer looked almost empty:** Even with 16 Java APIs (46 overloads) hooked—including `java.io.File.$init`, `File.exists`, and `FileInputStream.$init`—Task 3 recorded only **2 Java API calls** during execution.
2. **Native emulator probing was completely invisible to Java hooks:** `strace` captured **106 kernel syscalls**, exposing `libemulatordetector.so` directly reading `/proc/mounts` and `/proc/cpuinfo`, successfully opening `dev/qemu_pipe` (`fd=75`), and probing dozens of emulator artifact paths that returned `-1 ENOENT` (`fstab.andy`, `ueventd.andy.rc`, `fstab.nox`, `init.nox.rc`, `ueventd.nox.rc`, `dev/socket/qemud`, `/system/bin/ldmountsf`, `/system/bin/nox-prop`, `/system/bin/noxd`, `/system/lib/libnoxd.so`, `/system/lib/libnoxspeedup.so`, and `/vendor/lib64/egl/libGLES_emulation.so`).
3. **Native socket IPC invisible to Java network hooks:** While Java `java.net.URL` hooks saw zero network activity, `strace` caught a native `socket(AF_UNIX, SOCK_STREAM, 0)` and `connect` to `/dev/socket/prng_seeder`.

Together, Tasks 3 and 4 complement each other: Frida provides rich Java semantics (class names, method arguments, return objects, exceptions), while `strace` acts as a ground-truth safety net at the Linux kernel boundary that native JNI code cannot bypass.

---

## 6. Conclusion

By combining CLI-based emulator setup, config-driven Frida instrumentation (both native and Java), scripted environment control with `dumpsys` verification, and root-level `strace` parsing into `droidynkit`, I was able to analyze `detector.apk` end-to-end, mitigate all 5 of its emulator checks cleanly without hard-coded values, and generate an automated summary report (`outputs/auto_summary.md`).