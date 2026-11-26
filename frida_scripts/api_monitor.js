"use strict";

// Per-thread busy map to stop the self-watching trap:
// calling toString() on an argument can trigger another hooked method on the same thread.
const busyThreads = {};
let maxArgLen = 200;

function safeFormat(value) {
    if (value === null || value === undefined) {
        return null;
    }
    try {
        let text = String(value);
        if (text.length > maxArgLen) {
            text = text.slice(0, maxArgLen) + "...(truncated)";
        }
        return text;
    } catch (e) {
        return "<unprintable:" + e.message + ">";
    }
}

function hookOneEntry(entry) {
    const className = entry.class;
    const methodName = entry.method;
    const category = entry.category || "uncategorized";
    const requestedOverload = entry.overload || null; // optional array of Java types

    let targetClass;
    try {
        targetClass = Java.use(className);
    } catch (e) {
        send({
            type: "hook_status",
            status: "skipped",
            class: className,
            method: methodName,
            reason: "Class not found: " + e.message
        });
        return 0;
    }

    const methodWrapper = targetClass[methodName];
    if (!methodWrapper || !methodWrapper.overloads) {
        send({
            type: "hook_status",
            status: "skipped",
            class: className,
            method: methodName,
            reason: "Method not found on class"
        });
        return 0;
    }

    // Hook either the single overload specified in config, or all overloads by default
    let overloadsToHook = methodWrapper.overloads;
    if (requestedOverload && Array.isArray(requestedOverload)) {
        try {
            overloadsToHook = [methodWrapper.overload.apply(methodWrapper, requestedOverload)];
        } catch (e) {
            send({
                type: "hook_status",
                status: "skipped",
                class: className,
                method: methodName,
                reason: "Requested overload not found: " + e.message
            });
            return 0;
        }
    }

    let count = 0;
    overloadsToHook.forEach(function (ov) {
        const sig = "(" + ov.argumentTypes.map(t => t.className).join(", ") + ")";

        ov.implementation = function () {
            const tid = Process.getCurrentThreadId();
            // If this thread is already formatting a previous hook's args, pass straight through
            if (busyThreads[tid]) {
                return ov.apply(this, arguments);
            }

            // Capture arguments safely before invoking the real method
            busyThreads[tid] = true;
            const formattedArgs = [];
            try {
                for (let i = 0; i < arguments.length; i++) {
                    formattedArgs.push(safeFormat(arguments[i]));
                }
            } finally {
                busyThreads[tid] = false;
            }

            let retVal;
            let caughtErr = null;

            try {
                retVal = ov.apply(this, arguments);
            } catch (err) {
                caughtErr = err;
            }

            // Build and send the structured JSON record
            busyThreads[tid] = true;
            try {
                send({
                    type: "api_call",
                    timestamp: new Date().toISOString(),
                    category: category,
                    class: className,
                    method: methodName,
                    overload: sig,
                    args: formattedArgs,
                    return_value: caughtErr ? null : (methodName === "$init" ? "void" : safeFormat(retVal)),
                    exception: caughtErr ? safeFormat(caughtErr) : null
                });
            } finally {
                busyThreads[tid] = false;
            }

            // Never swallow exceptions — re-throw so the app runs identically
            if (caughtErr !== null) {
                throw caughtErr;
            }
            return retVal;
        };
        count += 1;
    });

    send({
        type: "hook_status",
        status: "hooked",
        category: category,
        class: className,
        method: methodName,
        overload_count: count
    });
    return count;
}

rpc.exports = {
    init(userConfig) {
        maxArgLen = userConfig.max_arg_length || 200;
        const apis = userConfig.apis || [];

        // Java.perform runs asynchronously once ART finishes initializing after resume()
        Java.perform(function () {
            for (const entry of apis) {
                hookOneEntry(entry);
            }
        });

        return { configured_apis: apis.length };
    }
};