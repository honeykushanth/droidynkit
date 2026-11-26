# droidynkit — Automated Dynamic Analysis Summary

Generated on: `2026-11-27 05:09:17`

## Task 1: Emulator Detection & Mitigation

- **Observe mode unique events:** 29
- **Baseline verdict:** `[summary] EmulatorDetection.isDetected | result -> true`
- **Mitigate mode unique events:** 45
- **Mitigated actions applied:** 16
- **Post-mitigation verdict:** `[summary] EmulatorDetection.isDetected | result -> false`

## Task 2: Emulator Environment Control

| Scenario | Battery Verified | Location Verified | Network Verified | App PID | Logcat Lines |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `normal` | True | True | True | 11602 | 43 |
| `low_battery` | True | True | True | 11920 | 43 |
| `different_location` | True | True | True | 12047 | 44 |

## Task 3: Config-Driven Frida API Monitor (Java Layer)

- **Total Java API calls captured:** 2
- **Calls raising an exception:** 1
- **Breakdown by category:**
  - `device_info`: 1
  - `process_runtime`: 1
- **Observed APIs:**
  - `android.os.SystemProperties.get`: 1
  - `java.lang.System.loadLibrary`: 1

## Task 4: Native/System-Call Monitoring (strace)

- **Total parsed system calls:** 106
- **Calls per category:**
  - `filesystem`: 104
  - `network`: 2
- **Most common failures:**
  - `openat:ENOENT`: 34
  - `faccessat:ENOENT`: 4
  - `openat:EACCES`: 1

## Java vs. Native Visibility Note

During the captured runs, the Java-layer Frida monitor recorded **2** API calls, while `strace` captured **106** kernel system calls. This highlights how native C/C++ libraries (such as `libemulatordetector.so`) can probe system files and open sockets directly through libc without invoking Java-layer APIs.
