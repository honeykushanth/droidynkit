"use strict";

let config = {
    mode: "observe",
    build_fields: {},
    system_properties: {},
    hidden_path_keywords: [],
    cpuinfo_strip_keywords: []
};

// Track open FILE* handles to /proc/cpuinfo so we only sanitize reads from that file
const cpuinfoStreams = new Set();

function isInterestingProp(name) {
    if (!name) return false;
    const prefixes = [
        "ro.product.", "ro.build.", "ro.hardware", "ro.boot.",
        "ro.kernel.qemu", "init.svc.", "gsm.", "ro.board."
    ];
    return prefixes.some(p => name.startsWith(p));
}

function isHiddenPath(path) {
    if (!path) return false;
    const lower = path.toLowerCase();
    return (config.hidden_path_keywords || []).some(k => lower.includes(k.toLowerCase()));
}

function isInterestingPath(path) {
    if (!path) return false;
    const lower = path.toLowerCase();
    return (
        isHiddenPath(path) ||
        lower.includes("/proc/cpuinfo") ||
        lower.includes("/proc/mounts") ||
        lower.includes("/proc/self/maps")
    );
}

function logEvent(category, api, target, observed) {
    send({
        type: "check_observed",
        mode: config.mode,
        category: category,
        api: api,
        target: target,
        observed: observed
    });
}

function sanitizeCpuinfoBuffer(bufPtr) {
    if (bufPtr.isNull()) return;
    let line = bufPtr.readCString();
    if (!line) return;

    let cleaned = line;
    for (const kw of (config.cpuinfo_strip_keywords || [])) {
        const pattern = new RegExp(kw, "gi");
        cleaned = cleaned.replace(pattern, "");
    }

    if (cleaned !== line) {
        // Removing characters always produces a shorter string, so writing back is safe
        bufPtr.writeUtf8String(cleaned);
        logEvent("hardware_cpuinfo", "libc:fgets(/proc/cpuinfo)", "hypervisor flag", "STRIPPED");
    }
}

function installNativeHooks() {
    const mitigate = config.mode === "mitigate";

    // 1. System properties (__system_property_get)
    const propGet = Module.findExportByName("libc.so", "__system_property_get");
    if (propGet) {
        Interceptor.attach(propGet, {
            onEnter(args) {
                this.propName = args[0].isNull() ? "" : args[0].readCString();
                this.outBuf = args[1];
            },
            onLeave(retval) {
                if (!isInterestingProp(this.propName)) return;
                const realVal = this.outBuf.isNull() ? "" : this.outBuf.readCString();

                if (mitigate && Object.prototype.hasOwnProperty.call(config.system_properties, this.propName)) {
                    const fakeVal = String(config.system_properties[this.propName]);
                    this.outBuf.writeUtf8String(fakeVal);
                    retval.replace(ptr(fakeVal.length));
                    logEvent(
                        "system_properties",
                        "libc:__system_property_get",
                        this.propName,
                        realVal + " -> SPOOFED: " + fakeVal
                    );
                } else {
                    logEvent("system_properties", "libc:__system_property_get", this.propName, realVal);
                }
            }
        });
    }

    // 2. Native fopen() for emulator files and /proc/cpuinfo tracking
    const fopenPtr = Module.findExportByName("libc.so", "fopen");
    if (fopenPtr) {
        Interceptor.attach(fopenPtr, {
            onEnter(args) {
                this.path = args[0].isNull() ? "" : args[0].readCString();
            },
            onLeave(retval) {
                if (!this.path) return;

                if (mitigate && isHiddenPath(this.path) && !retval.isNull()) {
                    // Close the real handle before returning NULL so we don't leak file descriptors
                    const fcloseAddr = Module.findExportByName("libc.so", "fclose");
                    if (fcloseAddr) {
                        const fcloseFn = new NativeFunction(fcloseAddr, "int", ["pointer"]);
                        fcloseFn(retval);
                    }
                    retval.replace(ptr(0));
                    logEvent("files_and_paths", "libc:fopen", this.path, "EXISTS -> HIDDEN (NULL)");
                    return;
                }

                if (mitigate && this.path === "/proc/cpuinfo" && !retval.isNull()) {
                    cpuinfoStreams.add(retval.toString());
                }

                if (isInterestingPath(this.path)) {
                    logEvent("files_and_paths", "libc:fopen", this.path, retval.isNull() ? "NOT_FOUND" : "EXISTS/OPENED");
                }
            }
        });
    }

    // 3. Clean up tracked /proc/cpuinfo handles on fclose()
    const fclosePtr = Module.findExportByName("libc.so", "fclose");
    if (fclosePtr) {
        Interceptor.attach(fclosePtr, {
            onEnter(args) {
                if (!args[0].isNull()) {
                    cpuinfoStreams.delete(args[0].toString());
                }
            }
        });
    }

    // 4. Sanitize lines read from /proc/cpuinfo (Android NDK calls __fgets_chk or fgets)
    if (mitigate) {
        ["fgets", "__fgets_chk"].forEach(fnName => {
            const fnPtr = Module.findExportByName("libc.so", fnName);
            if (!fnPtr) return;
            Interceptor.attach(fnPtr, {
                onEnter(args) {
                    this.buf = args[0];
                    this.streamKey = args[2].isNull() ? "" : args[2].toString();
                },
                onLeave(retval) {
                    if (!retval.isNull() && cpuinfoStreams.has(this.streamKey)) {
                        sanitizeCpuinfoBuffer(this.buf);
                    }
                }
            });
        });
    }

    // 5. Native access() check for emulator artifact files
    const accessPtr = Module.findExportByName("libc.so", "access");
    if (accessPtr) {
        Interceptor.attach(accessPtr, {
            onEnter(args) {
                this.path = args[0].isNull() ? "" : args[0].readCString();
            },
            onLeave(retval) {
                if (!isInterestingPath(this.path)) return;
                if (mitigate && isHiddenPath(this.path) && retval.toInt32() === 0) {
                    retval.replace(ptr(-1));
                    logEvent("files_and_paths", "libc:access", this.path, "EXISTS (0) -> HIDDEN (-1)");
                } else {
                    logEvent("files_and_paths", "libc:access", this.path, retval.toInt32() === 0 ? "EXISTS (0)" : "MISSING (-1)");
                }
            }
        });
    }
}

function installJavaHooks() {
    Java.perform(function () {
        // Also spoof Java android.os.Build fields from config (reusable across Java-based APKs)
        if (config.mode === "mitigate" && config.build_fields) {
            try {
                const Build = Java.use("android.os.Build");
                for (const [fieldName, fakeVal] of Object.entries(config.build_fields)) {
                    if (Build[fieldName]) {
                        const oldVal = Build[fieldName].value;
                        Build[fieldName].value = fakeVal;
                        logEvent("build_info", "android.os.Build." + fieldName, fieldName, oldVal + " -> SPOOFED: " + fakeVal);
                    }
                }
            } catch (e) {
                send({ type: "info", message: "Build field spoof note: " + e.message });
            }
        }

        // Observe final verdict from detector.apk (never altered directly)
        const Activity = Java.use("android.app.Activity");
        let hookedDetector = false;

        Activity.onCreate.overload("android.os.Bundle").implementation = function (bundle) {
            this.onCreate(bundle);
            if (hookedDetector) return;
            hookedDetector = true;

            try {
                const Detector = Java.use("com.reveny.emulatordetector.plugin.EmulatorDetection");
                Detector.isDetected.implementation = function () {
                    const res = this.isDetected();
                    logEvent("summary", "EmulatorDetection.isDetected", "result", String(res));
                    return res;
                };
                Detector.getResult.implementation = function () {
                    const res = this.getResult();
                    logEvent("summary", "EmulatorDetection.getResult", "details", String(res));
                    return res;
                };
            } catch (e) {
                send({ type: "info", message: "Detector class hook note: " + e.message });
            }
        };
    });
}

rpc.exports = {
    setup(userConfig) {
        config = userConfig;
        installNativeHooks();
        installJavaHooks();
        return "Hooks installed in " + config.mode + " mode";
    }
};