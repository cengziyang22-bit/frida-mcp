"""
Frida MCP Server — expose Frida dynamic instrumentation as MCP tools.
Uses FastMCP (stdio transport) for Claude Code / Claude Desktop integration.
"""
import sys
import logging
import threading
import time
import json
from typing import Optional

import frida
from mcp.server.fastmcp import FastMCP

# ── logging to stderr (stdout is the MCP protocol channel) ──────────
logging.basicConfig(level=logging.WARN, stream=sys.stderr, format="%(levelname)s:%(name)s:%(message)s")
log = logging.getLogger("frida_mcp")

# ── global state (kept across tool calls within one session) ────────
_session: Optional[frida.core.Session] = None
_device: Optional[frida.core.Device] = None
_attached_pid: Optional[int] = None
_attached_name: Optional[str] = None
_hook_queue: list[str] = []  # captured hook output
_hook_lock = threading.Lock()

mcp = FastMCP("frida")


# ═══════════════════════════════════════════════════════════════════════
# Helpers
# ═══════════════════════════════════════════════════════════════════════

def _get_device() -> frida.core.Device:
    """Get local Frida device (cached)."""
    global _device
    if _device is None:
        _device = frida.get_local_device()
    return _device


def _on_hook_message(message: dict, data) -> None:
    """Callback for Frida script messages — collects into queue."""
    if message["type"] == "send":
        with _hook_lock:
            _hook_queue.append(message["payload"])
    elif message["type"] == "error":
        with _hook_lock:
            _hook_queue.append(f"[ERROR] {message.get('description', str(message))}")


def _require_session():
    """Raise if no process is attached."""
    if _session is None:
        raise RuntimeError("No process attached. Use attach_process first.")


# ═══════════════════════════════════════════════════════════════════════
# Process management tools
# ═══════════════════════════════════════════════════════════════════════

@mcp.tool(
    name="list_processes",
    annotations={"title": "List running processes", "readOnlyHint": True, "destructiveHint": False},
)
def list_processes(filter_name: str = "") -> str:
    """List running processes visible to Frida.

    Args:
        filter_name: Optional substring to filter by process name (case-insensitive).
                     e.g. "wechat", "chrome", "notepad"
    """
    device = _get_device()
    procs = device.enumerate_processes()

    if filter_name:
        procs = [p for p in procs if filter_name.lower() in p.name.lower()]

    lines = [f"{'PID':>8s}  {'Name':<40s}"]
    lines.append("-" * 52)
    for p in sorted(procs, key=lambda x: x.name.lower())[:80]:
        lines.append(f"{p.pid:>8d}  {p.name:<40s}")

    return "\n".join(lines) + f"\n\nTotal: {len(procs)} process(es)"


@mcp.tool(
    name="attach_process",
    annotations={"title": "Attach to a process", "readOnlyHint": False, "destructiveHint": False},
)
def attach_process(target: str) -> str:
    """Attach Frida to a running process. Must call before any hook/read operations.

    Args:
        target: Process name (e.g. "Weixin.exe") or PID (e.g. "8128").
                Prefer PID when multiple instances with the same name exist.
    """
    global _session, _attached_pid, _attached_name

    # Detach previous session if any
    if _session is not None:
        try:
            _session.detach()
        except Exception:
            pass

    device = _get_device()

    # Try as PID first, then as name
    try:
        pid = int(target)
        _session = device.attach(pid)
        _attached_pid = pid
        _attached_name = None
    except ValueError:
        _session = device.attach(target)
        _attached_pid = _session._impl.pid
        _attached_name = target

    # Get arch from the process itself via a quick script
    arch_str = "unknown"
    try:
        s = _session.create_script("send(Process.arch);")
        arch_data = []
        def _arch_msg(msg, data):
            if msg["type"] == "send":
                arch_data.append(msg["payload"])
        s.on("message", _arch_msg)
        s.load()
        time.sleep(0.2)
        s.unload()
        if arch_data:
            arch_str = arch_data[0]
    except Exception:
        pass

    return (
        f"Attached PID={_attached_pid}  Arch={arch_str}\n"
        f"OK — ready for introspection."
    )


@mcp.tool(
    name="detach_process",
    annotations={"title": "Detach from current process", "readOnlyHint": False, "destructiveHint": False},
)
def detach_process() -> str:
    """Detach Frida from the currently attached process. Cleans up all hooks."""
    global _session, _attached_pid, _attached_name, _hook_queue
    if _session is None:
        return "Not attached to any process."
    try:
        _session.detach()
    except Exception:
        pass
    _session = None
    _attached_pid = None
    _attached_name = None
    with _hook_lock:
        _hook_queue.clear()
    return "Detached."


@mcp.tool(
    name="get_process_info",
    annotations={"title": "Get info about attached process", "readOnlyHint": True, "destructiveHint": False},
)
def get_process_info() -> str:
    """Get basic info about the currently attached process."""
    _require_session()
    return (
        f"PID: {_attached_pid}\n"
        f"Name: {_attached_name or 'N/A'}"
    )


# ═══════════════════════════════════════════════════════════════════════
# Module & Memory tools
# ═══════════════════════════════════════════════════════════════════════

@mcp.tool(
    name="list_modules",
    annotations={"title": "List loaded modules/DLLs", "readOnlyHint": True, "destructiveHint": False},
)
def list_modules(filter_name: str = "") -> str:
    """List all loaded modules/DLLs in the attached process.

    Args:
        filter_name: Optional substring to filter module name (case-insensitive).
    """
    _require_session()

    script = _session.create_script("""
    var mods = Process.enumerateModules();
    var result = [];
    mods.forEach(function(m) {
        result.push({name: m.name, base: m.base.toString(), size: m.size});
    });
    send(JSON.stringify(result));
    """)
    result_data = []

    def on_msg(msg, data):
        if msg["type"] == "send":
            result_data.append(msg["payload"])

    script.on("message", on_msg)
    script.load()
    time.sleep(0.5)

    if not result_data:
        return "No data returned."

    mods = json.loads(result_data[0])
    if filter_name:
        mods = [m for m in mods if filter_name.lower() in m["name"].lower()]

    lines = [f"{'Base':>20s}  {'Size':>12s}  Name"]
    lines.append("-" * 70)
    for m in sorted(mods, key=lambda x: x["name"].lower()):
        lines.append(f"{m['base']:>20s}  {m['size']:>12,d}  {m['name']}")

    return "\n".join(lines) + f"\n\nTotal: {len(mods)} module(s)"


@mcp.tool(
    name="find_export",
    annotations={"title": "Find exported function address", "readOnlyHint": True, "destructiveHint": False},
)
def find_export(function_name: str, module_name: str = "") -> str:
    """Find the address of an exported function by name.

    Args:
        function_name: Name of the function (e.g. "DrawTextW", "send").
        module_name: Optional module to restrict search (e.g. "user32.dll").
                     If empty, searches all modules.
    """
    _require_session()

    script = _session.create_script(f"""
    var addr = Module.getGlobalExportByName('{function_name}');
    if (addr) {{
        send('{{"found": true, "address": "' + addr.toString() + '"}}');
    }} else {{
        send('{{"found": false}}');
    }}
    """)
    result_data = []

    def on_msg(msg, data):
        if msg["type"] == "send":
            result_data.append(msg["payload"])

    script.on("message", on_msg)
    script.load()
    time.sleep(0.3)

    if not result_data:
        return "No result."

    r = json.loads(result_data[0])
    if r["found"]:
        return f"[FOUND] {function_name} @ {r['address']}"
    return f"[NOT FOUND] {function_name} not found in any module."


@mcp.tool(
    name="read_memory",
    annotations={"title": "Read process memory", "readOnlyHint": True, "destructiveHint": False},
)
def read_memory(address: str, size: int = 256) -> str:
    """Read raw memory from the attached process.

    Args:
        address: Memory address to read (hex or decimal, e.g. "0x7ffb5fa80000" or "140702123456789").
        size: Number of bytes to read (default 256, max 4096).
    """
    _require_session()
    size = min(size, 4096)

    # Normalize address
    if address.startswith("0x") or address.startswith("0X"):
        addr = int(address, 16)
    else:
        addr = int(address)

    script = _session.create_script(
        "try { "
        "var p = new NativePointer(" + str(addr) + "); "
        "var bytes = p.readByteArray(" + str(size) + "); "
        "var hex = ''; "
        "var arr = new Uint8Array(bytes); "
        "for (var i = 0; i < arr.length; i++) { "
        "var b = arr[i].toString(16); "
        "if (b.length == 1) b = '0' + b; "
        "hex += b + ' '; "
        "if ((i + 1) % 16 == 0) hex += '\\n'; "
        "} "
        "send(JSON.stringify({ok: true, hex: hex})); "
        "} catch(e) { "
        "send(JSON.stringify({ok: false, error: e.message})); "
        "}"
    )
    result_data = []

    def on_msg(msg, data):
        if msg["type"] == "send":
            result_data.append(msg["payload"])

    script.on("message", on_msg)
    script.load()
    time.sleep(0.5)

    if not result_data:
        return "No data returned."
    r = json.loads(result_data[0])
    if r["ok"]:
        return r["hex"]
    return f"Error: {r['error']}"


@mcp.tool(
    name="read_string",
    annotations={"title": "Read string from process memory", "readOnlyHint": True, "destructiveHint": False},
)
def read_string(address: str, max_length: int = 512, encoding: str = "utf16") -> str:
    """Read a string from the attached process's memory at the given address.

    Args:
        address: Memory address (hex like "0x7ff..." or decimal).
        max_length: Max characters to read (default 512).
        encoding: String encoding — "utf16" (Windows default), "utf8", or "ansi".
    """
    _require_session()
    max_length = min(max_length, 4096)

    if address.startswith("0x") or address.startswith("0X"):
        addr = int(address, 16)
    else:
        addr = int(address)

    if encoding == "utf16":
        reader = "new NativePointer(" + str(addr) + ").readUtf16String(" + str(max_length) + ")"
    elif encoding == "utf8":
        reader = "new NativePointer(" + str(addr) + ").readUtf8String(" + str(max_length) + ")"
    else:
        reader = "new NativePointer(" + str(addr) + ").readAnsiString(" + str(max_length) + ")"

    script = _session.create_script(
        "try { "
        "var s = " + reader + "; "
        "send(JSON.stringify({ok: true, text: s})); "
        "} catch(e) { "
        "send(JSON.stringify({ok: false, error: e.message})); "
        "}"
    )
    result_data = []

    def on_msg(msg, data):
        if msg["type"] == "send":
            result_data.append(msg["payload"])

    script.on("message", on_msg)
    script.load()
    time.sleep(0.3)

    if not result_data:
        return "No data returned."
    r = json.loads(result_data[0])
    if r["ok"]:
        return r["text"]
    return f"Error: {r['error']}"


# ═══════════════════════════════════════════════════════════════════════
# Hook & intercept tools
# ═══════════════════════════════════════════════════════════════════════

@mcp.tool(
    name="hook_function",
    annotations={"title": "Hook a function and watch calls", "readOnlyHint": False, "destructiveHint": True},
)
def hook_function(
    function_name: str,
    duration_seconds: float = 5.0,
    trace_args: bool = True,
    trace_return: bool = False,
    max_args: int = 4,
) -> str:
    """Hook a function by name in the attached process. Captures calls for the
    specified duration and returns the results. Use this to spy on API calls.

    Args:
        function_name: Name of the exported function to hook (e.g. "MessageBoxW",
                       "WriteFile", "RegQueryValueExW"). Searches all modules.
        duration_seconds: How long to listen for calls (default 5, max 30).
        trace_args: Capture function arguments (default True).
        trace_return: Also capture return value on function exit (default False).
        max_args: Number of arguments to capture (default 4).

    Returns captured call logs — one call per line with timestamp and arguments.
    """
    global _hook_queue
    _require_session()
    duration_seconds = min(duration_seconds, 30)

    with _hook_lock:
        _hook_queue.clear()

    # Build the onEnter / onLeave via closure pattern
    if trace_args and trace_return:
        body = (
            "function() { "
            "var start = Date.now(); "
            "return { "
            "onEnter: function(args) { "
            "var t = Date.now() - start; "
            "var parts = [t + 'ms ENTER ']; "
            f"for (var i = 0; i < Math.min({max_args}, 8); i++) {{ "
            "try { parts.push('arg' + i + '=' + args[i].toString()); } catch(e) { parts.push('arg' + i + '=?'); } "
            "} "
            "send(parts.join(' ')); "
            "}, "
            "onLeave: function(retval) { "
            "var t = Date.now() - start; "
            "send(t + 'ms LEAVE ret=' + retval.toString()); "
            "} "
            "}; "
            "}()"
        )
    elif trace_args:
        body = (
            "function() { "
            "var start = Date.now(); "
            "return { "
            "onEnter: function(args) { "
            "var t = Date.now() - start; "
            "var parts = [t + 'ms ']; "
            f"for (var i = 0; i < Math.min({max_args}, 8); i++) {{ "
            "try { parts.push('arg' + i + '=' + args[i].toString()); } catch(e) { parts.push('arg' + i + '=?'); } "
            "} "
            "send(parts.join(' ')); "
            "} "
            "}; "
            "}()"
        )
    else:
        body = (
            "function() { "
            "var count = 0; "
            "var start = Date.now(); "
            "return { "
            "onEnter: function(args) { "
            "count++; "
            "send((Date.now() - start) + 'ms call #' + count); "
            "} "
            "}; "
            "}()"
        )

    script = _session.create_script(
        "var addr = Module.getGlobalExportByName('" + function_name + "'); "
        "if (!addr) { "
        "send('ERROR: " + function_name + " not found'); "
        "} else { "
        "send('INFO: hooked " + function_name + " @ ' + addr.toString()); "
        "Interceptor.attach(addr, " + body + "); "
        "}"
    )

    script.on("message", _on_hook_message)
    script.load()

    # Wait for the specified duration
    log.info(f"Hook active for {duration_seconds}s...")
    time.sleep(duration_seconds + 0.5)
    script.unload()

    with _hook_lock:
        results = list(_hook_queue)
        _hook_queue.clear()

    if not results:
        return f"Hook installed for {duration_seconds}s — no calls captured for {function_name}.\nTry a longer duration or trigger the function in the app."

    return f"Hook results for {function_name} ({duration_seconds}s):\n" + "\n".join(results) + f"\n\n{len(results)} event(s)"


@mcp.tool(
    name="hook_functions_batch",
    annotations={"title": "Hook multiple functions at once", "readOnlyHint": False, "destructiveHint": True},
)
def hook_functions_batch(function_names: str, duration_seconds: float = 5.0) -> str:
    """Hook multiple functions simultaneously. Useful for tracing related APIs.

    Args:
        function_names: Comma-separated function names (e.g. "DrawTextW,ExtTextOutW,TextOutW").
        duration_seconds: How long to listen (default 5, max 30).
    """
    _require_session()
    duration_seconds = min(duration_seconds, 30)
    names = [n.strip() for n in function_names.split(",") if n.strip()]

    global _hook_queue
    with _hook_lock:
        _hook_queue.clear()

    hooked = []
    for fn_name in names:
        script = _session.create_script(
            "var addr = Module.getGlobalExportByName('" + fn_name + "'); "
            "if (!addr) { "
            "send('SKIP: " + fn_name + " not found'); "
            "} else { "
            "send('HOOK: " + fn_name + " @ ' + addr.toString()); "
            "Interceptor.attach(addr, function() { "
            "var start = Date.now(); "
            "return { "
            "onEnter: function(args) { "
            "var parts = ['" + fn_name + " ' + (Date.now() - start) + 'ms']; "
            "for (var i = 0; i < Math.min(4, 8); i++) { "
            "try { parts.push('arg' + i + '=' + args[i].toString()); } catch(e) {} "
            "} "
            "send(parts.join(' ')); "
            "} "
            "}; "
            "}()); "
            "}"
            "}"
        )
        script.on("message", _on_hook_message)
        script.load()
        hooked.append(script)

    time.sleep(duration_seconds + 0.5)

    for s in hooked:
        try:
            s.unload()
        except Exception:
            pass

    with _hook_lock:
        results = list(_hook_queue)
        _hook_queue.clear()

    skip_lines = [r for r in results if r.startswith("SKIP:")]
    real_lines = [r for r in results if not r.startswith("SKIP:") and not r.startswith("HOOK:")]

    if not real_lines:
        hooked_info = [r for r in results if r.startswith("HOOK:")]
        summary = "\n".join(skip_lines + hooked_info)
        return f"{summary}\n\nNo calls captured in {duration_seconds}s. Trigger the relevant UI actions."

    return (
        "\n".join([r for r in results if r.startswith("HOOK:") or r.startswith("SKIP:")])
        + f"\n\n--- {len(real_lines)} call(s) captured ---\n"
        + "\n".join(real_lines)
    )


# ═══════════════════════════════════════════════════════════════════════
# Script execution
# ═══════════════════════════════════════════════════════════════════════

@mcp.tool(
    name="run_script",
    annotations={"title": "Run JavaScript in process", "readOnlyHint": False, "destructiveHint": True},
)
def run_script(js_code: str, timeout_seconds: float = 5.0) -> str:
    """Execute arbitrary JavaScript/Frida code in the attached process.

    This is the most powerful tool — you can hook any function, read/write memory,
    enumerate modules, call internal functions, etc. Full Frida 17.x API available.

    Use `send(...)` in your script to return data. The script runs in the target
    process context. All `console.log` / `send` output is captured and returned.

    Args:
        js_code: Frida-compatible JavaScript code to execute.
                 Available globals: Module, Process, Memory, Interceptor, Thread, etc.
        timeout_seconds: Max execution time (default 5, max 30).

    Example:
        // List all modules with "sql" in the name
        Process.enumerateModules().filter(m => m.name.includes('sql'))
            .forEach(m => send(m.name + ' @ ' + m.base));

        // Hook a function and log its arguments
        var addr = Module.getGlobalExportByName('MessageBoxW');
        Interceptor.attach(addr, {
            onEnter: function(args) { send('hwnd=' + args[0] + ' text=' + args[2].readUtf16String()); }
        });
    """
    _require_session()
    timeout_seconds = min(timeout_seconds, 30)

    global _hook_queue
    with _hook_lock:
        _hook_queue.clear()

    # Wrap user code so that `send` auto-JSONifies objects
    wrapped = f"""
    (function() {{
        var _origSend = send;
        send = function(data) {{
            if (typeof data === 'object') {{
                _origSend(JSON.stringify(data));
            }} else {{
                _origSend(String(data));
            }}
        }};
        {js_code}
    }})();
    """

    try:
        script = _session.create_script(wrapped)
        script.on("message", _on_hook_message)
        script.load()
        time.sleep(timeout_seconds + 0.3)
        script.unload()
    except Exception as e:
        return f"Script error: {e}"

    with _hook_lock:
        results = list(_hook_queue)
        _hook_queue.clear()

    if not results:
        return f"Script ran — no output (no `send()` calls or console.log)."

    # Filter out error-like results
    errors = [r for r in results if r.startswith("[ERROR]")]
    data = [r for r in results if not r.startswith("[ERROR]")]

    out = ""
    if errors:
        out += "Errors:\n" + "\n".join(errors) + "\n\n"
    if data:
        out += "Output:\n" + "\n".join(data)

    return out or "Script completed."


# ═══════════════════════════════════════════════════════════════════════
# Entry point
# ═══════════════════════════════════════════════════════════════════════

def main():
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
