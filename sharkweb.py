#!/usr/bin/env python3
"""
sharkweb — browser UI for Attack Shark mice. Runs on Linux and macOS.

    sharkui                 # starts the server and opens your browser
    sharkui --no-browser    # just serve
    SHARK_SIM=1 sharkui     # UI with a simulated mouse (no hardware)

Why a web UI instead of Tk: macOS system Python ships without tkinter, and a
config tool must open with zero installs. This is one stdlib process serving one
page on 127.0.0.1 - identical on every platform.
"""
import json
import os
import socket
import sys
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sharkcore as core  # noqa: E402

STATE = {"events": [], "monitoring": False, "last": {}}
LOCK = threading.Lock()


# ------------------------------------------------------------------ helpers

_LAYOUT_CACHE = {}


def layout_for(hid, model, probe=False, budget=6.0):
    """Cached layout lookup.

    probe=False is catalog-only and instant - /api/state must never block on a
    device that may take 8 s per candidate layout to stay silent. The UI calls
    POST /api/identify when it wants the tool to actually work it out.
    """
    if model is None:
        return None, "no model id"
    now = time.time()
    hit = _LAYOUT_CACHE.get(model)
    if hit and now - hit[2] < 300:
        return hit[0], hit[1]
    entry = core.load_catalog().get(f"0x{model:02x}") or {}
    if entry.get("layout"):
        _LAYOUT_CACHE[model] = (entry["layout"], "catalog", now)
        return entry["layout"], "catalog"
    if not probe:
        return None, "unknown"
    layout, source, _detail = core.resolve_layout(hid, model, budget=budget)
    _LAYOUT_CACHE[model] = (layout, source, now)
    return layout, source


def gather_state():
    """Read the device. Cached for 2 s: the snapshot waits for heartbeats, and
    an uncached call took long enough to break readiness checks."""
    now = time.time()
    if STATE.get("cached") and now - STATE.get("cached_at", 0) < 2.0:
        return STATE["cached"]
    out = {"platform": core.PLATFORM, "sim": core.sim_mode(),
           "version": core.tool_version()}
    try:
        dev = core.find_device()
        out["device"] = core.describe(dev)
        out["backend"] = dev["backend"]
        hid = core.open_device(dev)
        try:
            snap = core.model_snapshot(hid, 5)
            mid = snap["model"]
            layout, lsource = layout_for(hid, mid)
        finally:
            hid.close()
        out.update({
            "model": mid,
            "model_name": core.MODELS.get(mid, "unlisted") if mid is not None else None,
            "battery": snap["battery"],
            "charging": snap["charging"],
            "link": bool(snap["heartbeats"]),
            "layout": layout,
            "layout_source": lsource,
        })
        if mid is None:
            out["verdict"] = ("bad", "NO MODEL ID",
                              "The receiver answers nothing. Wake the mouse (click it) "
                              "and re-scan.")
        elif layout:
            out["verdict"] = ("ok", f"CONFIGURABLE — {layout} layout",
                              "DPI stages, polling rate and lighting can be read and "
                              "written on this model.")
        else:
            hint = ("Model id is outside the documented protocol family, so writes "
                    "are disabled by design — a wrong layout would scramble every DPI "
                    "stage.")
            if snap["battery"] is not None and snap["battery"] <= 15:
                hint += (f" Battery is at {snap['battery']}%: several Attack Shark "
                         "firmwares refuse configuration transfers when nearly flat. "
                         "Charge to full, then re-scan.")
            out["verdict"] = ("warn", f"UNVERIFIED MODEL — 0x{mid:02x}", hint)
    except Exception as e:  # noqa: BLE001
        out.update({"device": None, "link": False, "battery": None,
                    "verdict": ("bad", "NO DEVICE", str(e))})
    STATE["last"] = out
    STATE["cached"] = out
    STATE["cached_at"] = time.time()
    return out


def run_read():
    lines = []
    try:
        dev = core.find_device()
        hid = core.open_device(dev)
        try:
            snap = core.model_snapshot(hid, 5)
            layout = core.MODEL_LAYOUT.get(snap["model"])
            lines.append(f"device   {core.describe(dev)}")
            lines.append(f"model    0x{snap['model']:02x} "
                         f"({core.MODELS.get(snap['model'], 'unlisted')})  "
                         f"battery {snap['battery']}%  layout {layout or 'unverified'}")
            lines.append("")
            for rid, size, what in ((0x0B, 8, "info/version"), (0x06, 9, "polling"),
                                    (0x05, 13, "lighting/power"),
                                    (0x04, core.LAYOUT_LEN.get(layout or "", 56), "dpi")):
                data, strat, log = core.read_block(hid, rid, size)
                if data:
                    lines.append(f"0x{rid:02x} {what:12s} [{strat}] {data.hex(' ')}")
                    if rid == 0x06:
                        lines.append(f"     polling ~{core.POLL_CODES.get(data[3], '?')} Hz")
                    if rid == 0x04 and layout:
                        lines.append(f"     active stage {data[24]}")
                        for st, dpi in core.dpi_from_block(data, layout):
                            lines.append(f"     stage {st}: {dpi} dpi")
                else:
                    lines.append(f"0x{rid:02x} {what:12s} no response")
                    lines.extend(f"     {l}" for l in log)
        finally:
            hid.close()
    except Exception as e:  # noqa: BLE001
        lines.append(f"! {e}")
    return "\n".join(lines)


def monitor_thread():
    try:
        dev = core.find_device()
        hid = core.open_device(dev)
        try:
            for ev in hid.events(3600):
                if not STATE["monitoring"]:
                    break
                with LOCK:
                    STATE["events"].append({
                        "t": time.strftime("%H:%M:%S"),
                        "model": ev["model"], "evt": ev["evt"],
                        "name": core.EVT.get(ev["evt"], "?"),
                        "v0": ev["v0"], "v1": ev["v1"],
                    })
                    STATE["events"] = STATE["events"][-200:]
        finally:
            hid.close()
    except Exception as e:  # noqa: BLE001
        with LOCK:
            STATE["events"].append({"t": time.strftime("%H:%M:%S"), "error": str(e)})
    STATE["monitoring"] = False


# ------------------------------------------------------------------ HTTP
def apply_dpi(stages, active):
    dev = core.find_device()
    hid = core.open_device(dev)
    try:
        snap = core.model_snapshot(hid, 4)
        layout, _src = layout_for(hid, snap["model"], probe=False)
        if not layout:
            return {"ok": False, "error": f"model 0x{snap['model']:02x} has no "
                                          f"verified layout - writes disabled"}
        acked, block, seen = core.write_dpi(hid, layout, stages, active)
        data, _, _ = core.read_block(hid, 0x04, core.LAYOUT_LEN.get(layout, 52))
        return {"ok": acked, "layout": layout, "block": block.hex(" "),
                "readback": core.dpi_from_block(data, layout) if data else [],
                "error": None if acked else "no ack from the mouse"}
    finally:
        hid.close()


def apply_polling(hz):
    dev = core.find_device()
    hid = core.open_device(dev)
    try:
        snap = core.model_snapshot(hid, 4)
        if not layout_for(hid, snap["model"], probe=False)[0]:
            return {"ok": False, "error": f"model 0x{snap['model']:02x} has no "
                                          f"verified layout - writes disabled"}
        acked, block, seen = core.write_polling(hid, hz)
        data, _, _ = core.read_block(hid, 0x06, 9)
        return {"ok": acked, "block": block.hex(" "),
                "readback": core.POLL_CODES.get(data[3]) if data else None,
                "error": None if acked else "no ack from the mouse"}
    finally:
        hid.close()


def _model_of(hid):
    return core.model_snapshot(hid, 4)["model"]


def read_config():
    dev = core.find_device()
    hid = core.open_device(dev)
    try:
        snap = core.model_snapshot(hid, 4)
        layout, lsource = layout_for(hid, snap["model"])
        out = {"model": snap["model"], "layout": layout, "layout_source": lsource,
               "stages": [],
               "active": None, "polling": None}
        if not layout:
            return out
        data, _, _ = core.read_block(hid, 0x04, core.LAYOUT_LEN.get(layout, 52))
        if data:
            out["stages"] = [d for _s, d in core.dpi_from_block(data, layout)]
            out["active"] = data[24]
        data, _, _ = core.read_block(hid, 0x06, 9)
        if data:
            out["polling"] = core.POLL_CODES.get(data[3])
        return out
    finally:
        hid.close()


def raw_write(report, hexs, force):
    block = bytearray.fromhex(hexs.replace("0x", "").replace(" ", "").replace(",", ""))
    if report:
        block[0] = int(report, 0)
    dev = core.find_device()
    hid = core.open_device(dev)
    try:
        snap = core.model_snapshot(hid, 4)
        verified = bool(layout_for(hid, snap["model"], probe=False)[0])
        if not verified and not force:
            return {"ok": False, "error": f"model 0x{snap['model']:02x} unverified - "
                                          f"tick Force to send raw bytes anyway"}
        acked, seen = core.write_block(hid, bytes(block))
        return {"ok": acked, "sent": bytes(block).hex(" "),
                "error": None if acked else "no ack from the mouse"}
    finally:
        hid.close()


class Handler(BaseHTTPRequestHandler):
    server_version = "sharkui"

    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="application/json"):
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode()
        elif isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        try:
            self.wfile.write(body)
        except BrokenPipeError:
            pass

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/":
            return self._send(200, page(), "text/html; charset=utf-8")
        if path == "/api/ping":
            return self._send(200, {"ok": True, "version": core.tool_version()})
        if path == "/api/diagnostics":
            rep = {"version": core.tool_version(), "platform": core.PLATFORM,
                   "sim": core.sim_mode(), "python": sys.version.split()[0],
                   "devices": [], "selected": None, "state": STATE.get("last", {}),
                   "events": STATE.get("events", [])[-20:]}
            try:
                for d in core.enumerate_devices():
                    rep["devices"].append({
                        "node": d.get("node"), "transport": d.get("transport"),
                        "vid": d.get("vid"), "pid": d.get("pid"),
                        "iface": d.get("iface"),
                        "feature_pages": sorted(d.get("feature_pages") or [])})
                rep["selected"] = core.describe(core.find_device())
            except Exception as e:  # noqa: BLE001
                rep["error"] = str(e)
            return self._send(200, rep)
        if path == "/api/state":
            return self._send(200, gather_state())
        if path == "/api/config":
            return self._send(200, read_config())
        if path == "/api/backup":
            dev = core.find_device()
            hid = core.open_device(dev)
            try:
                out = core.backup(hid, os.path.join(
                    os.environ.get("TMPDIR", "/tmp"), "shark-backup.json"))
            finally:
                hid.close()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Disposition",
                             'attachment; filename="shark-backup.json"')
            body = json.dumps(out, indent=2).encode()
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            return self.wfile.write(body)
        if path == "/api/events":
            q = self.path.split("since=")
            since = int(q[1].split("&")[0]) if len(q) > 1 and q[1].isdigit() else 0
            with LOCK:
                return self._send(200, {"monitoring": STATE["monitoring"],
                                        "events": STATE["events"][since:],
                                        "total": len(STATE["events"])})
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else b""
        path = self.path.split("?")[0]

        def payload():
            try:
                return json.loads(body or b"{}")
            except Exception:
                return {}

        if path == "/api/identify":
            def work():
                # probe once: model_report() would resolve again (and probing is
                # expensive - each silent layout costs seconds of USB timeouts)
                dev = core.find_device()
                hid = core.open_device(dev)
                try:
                    model = _model_of(hid)
                    layout, source, detail = core.resolve_layout(
                        hid, model, budget=4.0)
                    _LAYOUT_CACHE[model] = (layout, source, time.time())
                    entry = core.load_catalog().get(f"0x{model:02x}") or {}
                    return {"model": model,
                            "name": entry.get("name") or core.MODELS.get(model),
                            "layout": layout, "source": source, "detail": detail}
                finally:
                    hid.close()
            try:
                return self._send(200, work())
            except Exception as e:  # noqa: BLE001
                return self._send(200, {"error": str(e)})
        if path == "/api/read":
            return self._send(200, {"text": run_read()})
        if path == "/api/dpi":
            p = payload()
            stages = [int(x) for x in str(p.get("stages", "")).replace(",", " ").split()]
            try:
                return self._send(200, apply_dpi(stages, int(p.get("active") or 1)))
            except Exception as e:  # noqa: BLE001
                return self._send(200, {"ok": False, "error": str(e)})
        if path == "/api/polling":
            p = payload()
            try:
                return self._send(200, apply_polling(int(p.get("hz") or 0)))
            except Exception as e:  # noqa: BLE001
                return self._send(200, {"ok": False, "error": str(e)})
        if path == "/api/write":
            p = payload()
            try:
                return self._send(200, raw_write(p.get("report"), p.get("hex", ""),
                                                 bool(p.get("force"))))
            except Exception as e:  # noqa: BLE001
                return self._send(200, {"ok": False, "error": str(e)})
        if path == "/api/restore":
            p = payload()
            dev = core.find_device()
            hid = core.open_device(dev)
            try:
                path_tmp = os.path.join(os.environ.get("TMPDIR", "/tmp"), "shark-restore.json")
                with open(path_tmp, "w") as fh:
                    json.dump(p, fh)
                results = core.restore(hid, path_tmp, bool(p.get("force")))
            finally:
                hid.close()
            return self._send(200, {"ok": all(r[2] for r in results),
                                    "results": results})
        if path == "/api/monitor":
            if STATE["monitoring"]:
                STATE["monitoring"] = False
                return self._send(200, {"monitoring": False})
            STATE["monitoring"] = True
            with LOCK:
                STATE["events"] = []
            threading.Thread(target=monitor_thread, daemon=True).start()
            return self._send(200, {"monitoring": True})
        return self._send(404, {"error": "not found"})


def free_port(preferred=8765):
    for p in (preferred, 8766, 8767, 0):
        try:
            s = socket.socket()
            s.bind(("127.0.0.1", p))
            port = s.getsockname()[1]
            s.close()
            return port
        except OSError:
            continue
    return preferred


def main(argv=None):
    argv = argv or sys.argv[1:]
    port = free_port()
    if "--port" in argv:
        port = int(argv[argv.index("--port") + 1])
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    url = f"http://127.0.0.1:{port}/"
    mode = "SIMULATED" if core.sim_mode() else "hardware"
    print(f"sharkui ({mode}) -> {url}")
    print("Ctrl-C to stop")
    if "--no-browser" not in argv:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
    return 0


# ----------------------------------------------------------------- page
# The UI is ui.html, not a Python string: it is edited as a page, and the
# server re-reads it when the file changes so a reload shows the new markup.
_PAGE_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ui.html")
_pcache = {"mtime": None, "html": ""}


def page():
    try:
        st = os.stat(_PAGE_FILE)
        if st.st_mtime != _pcache["mtime"]:
            with open(_PAGE_FILE, encoding="utf-8") as fh:
                _pcache["html"] = fh.read()
            _pcache["mtime"] = st.st_mtime
        return _pcache["html"]
    except OSError as e:
        return ("<!doctype html><body style=\"font:14px system-ui;padding:40px\">"
                f"<h1>sharkui</h1><p>ui.html is missing next to sharkweb.py: {e}</p>")


if __name__ == "__main__":
    sys.exit(main())
