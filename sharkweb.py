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
def gather_state():
    """Read the device. Cached for 2 s: the snapshot waits for heartbeats, and
    an uncached call took long enough to break readiness checks."""
    now = time.time()
    if STATE.get("cached") and now - STATE.get("cached_at", 0) < 2.0:
        return STATE["cached"]
    out = {"platform": core.PLATFORM, "sim": core.sim_mode()}
    try:
        dev = core.find_device()
        out["device"] = core.describe(dev)
        out["backend"] = dev["backend"]
        hid = core.open_device(dev)
        try:
            snap = core.model_snapshot(hid, 5)
        finally:
            hid.close()
        mid = snap["model"]
        layout = core.MODEL_LAYOUT.get(mid) if mid is not None else None
        out.update({
            "model": mid,
            "model_name": core.MODELS.get(mid, "unlisted") if mid is not None else None,
            "battery": snap["battery"],
            "charging": snap["charging"],
            "link": bool(snap["heartbeats"]),
            "layout": layout,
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
        layout = core.MODEL_LAYOUT.get(snap["model"])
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
        if snap["model"] not in core.MODEL_LAYOUT:
            return {"ok": False, "error": f"model 0x{snap['model']:02x} has no "
                                          f"verified layout - writes disabled"}
        acked, block, seen = core.write_polling(hid, hz)
        data, _, _ = core.read_block(hid, 0x06, 9)
        return {"ok": acked, "block": block.hex(" "),
                "readback": core.POLL_CODES.get(data[3]) if data else None,
                "error": None if acked else "no ack from the mouse"}
    finally:
        hid.close()


def read_config():
    dev = core.find_device()
    hid = core.open_device(dev)
    try:
        snap = core.model_snapshot(hid, 4)
        layout = core.MODEL_LAYOUT.get(snap["model"])
        out = {"model": snap["model"], "layout": layout, "stages": [],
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
        verified = snap["model"] in core.MODEL_LAYOUT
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
            return self._send(200, PAGE, "text/html; charset=utf-8")
        if path == "/api/ping":
            return self._send(200, {"ok": True})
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


PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>sharkui — Attack Shark</title>
<style>
:root{--bg:#0f1117;--card:#181c25;--card2:#1f2531;--line:#2b3240;--txt:#d7dee9;
--dim:#7b8496;--accent:#7aa2f7;--ok:#9ece6a;--warn:#e0af68;--bad:#f7768e}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--txt);
font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Ubuntu,sans-serif;
padding:22px;min-height:100vh;display:flex;flex-direction:column}
h1{font-size:19px;margin:0;letter-spacing:.14em;font-weight:700}
.sub{color:var(--dim);font-size:12px;margin-top:3px;font-family:ui-monospace,monospace}
.pill{display:inline-flex;align-items:center;gap:7px;padding:5px 12px;border-radius:999px;
background:var(--card2);font-size:12px;color:var(--dim)}
.dot{width:8px;height:8px;border-radius:50%;background:var(--dim)}
.grid{display:grid;grid-template-columns:340px 1fr;gap:16px;margin-top:18px;flex:1;
align-items:stretch}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px}
.card.grow{display:flex;flex-direction:column;min-height:0}
.card.grow .console{flex:1;min-height:220px}
.lbl{font-size:10px;letter-spacing:.12em;color:var(--dim);text-transform:uppercase}
.batt{font-size:52px;font-weight:700;line-height:1;margin:6px 0 10px}
.bar{height:9px;border-radius:6px;background:var(--card2);overflow:hidden}
.bar>i{display:block;height:100%;background:var(--accent);border-radius:6px;
transition:width .4s ease,background .4s}
.meta{color:var(--dim);font-size:12px;margin-top:9px}
.verdict{font-weight:700;letter-spacing:.04em;margin-bottom:6px}
.hint{color:var(--dim);font-size:13px}
button{background:var(--card2);color:var(--txt);border:0;border-radius:9px;
padding:9px 15px;font-size:13px;cursor:pointer;font-family:inherit}
button:hover{background:#2b3444}
button.primary{background:var(--accent);color:#0b0e14;font-weight:600}
button.primary:hover{background:#94b5ff}
.console{background:#0c0f15;border:1px solid var(--line);border-radius:10px;
padding:12px;height:270px;overflow:auto;font-family:ui-monospace,SFMono-Regular,monospace;
font-size:12px;white-space:pre-wrap;color:#aab4c6;margin-top:12px}
.row{display:flex;gap:9px;flex-wrap:wrap;align-items:center}
.foot{margin-top:auto;padding-top:16px;color:var(--dim);font-size:11px;
display:flex;justify-content:space-between}
input{background:var(--card2);border:1px solid var(--line);border-radius:8px;
color:var(--txt);padding:7px 10px;font:inherit;font-family:ui-monospace,monospace;
font-size:12px}
input:focus{outline:1px solid var(--accent)}
input[type=checkbox]{width:16px;height:16px;accent-color:var(--accent)}
.seg{display:inline-flex;background:var(--card2);border-radius:9px;overflow:hidden}
.seg button{background:transparent;border-radius:0;padding:7px 13px;font-size:12px}
.seg button.on{background:var(--accent);color:#0b0e14;font-weight:600}
.ctl{display:grid;grid-template-columns:118px 1fr auto;gap:10px;align-items:center;
padding:9px 0;border-top:1px solid var(--line)}
.ctl:first-of-type{border-top:0}
.ctl label{color:var(--dim);font-size:12px}
.disabled{opacity:.45;pointer-events:none}
.tiny{color:var(--dim);font-size:11px}
.badge{font-family:ui-monospace,monospace;background:var(--card2);padding:3px 8px;
border-radius:6px}
@media(max-width:760px){.grid{grid-template-columns:1fr}}
</style></head><body>
<div class="row" style="justify-content:space-between;align-items:flex-start">
  <div><h1>ATTACK SHARK</h1>
    <div class="sub" id="dev">scanning…</div></div>
  <div class="pill"><span class="dot" id="dot"></span><span id="link">…</span></div>
</div>

<div class="grid">
  <div>
    <div class="card">
      <div class="lbl">Battery</div>
      <div class="batt" id="batt">—</div>
      <div class="bar"><i id="bar" style="width:0%"></i></div>
      <div class="meta" id="bstate">no heartbeat yet</div>
    </div>
    <div class="card" style="margin-top:16px">
      <div class="lbl">Configuration</div>
      <div class="verdict" id="vtitle">checking…</div>
      <div class="hint" id="vhint"></div>
    </div>
  </div>
  <div style="display:flex;min-height:0">
    <div class="card grow" style="flex:1">
      <div class="row" style="justify-content:space-between">
        <div class="lbl">Events / output</div>
        <div class="row">
          <button class="primary" onclick="readCfg()">Read settings</button>
          <button id="monbtn" onclick="toggleMon()">Monitor</button>
          <button onclick="scan()">Re-scan</button>
        </div>
      </div>
      <div class="console" id="log">ready.</div>
    </div>
  </div>
</div>

<div class="card" style="margin-top:16px">
  <div class="row" style="justify-content:space-between;margin-bottom:4px">
    <div class="lbl">Controls</div>
    <div class="tiny" id="ctlnote"></div>
  </div>
  <div id="controls" class="disabled">
    <div class="ctl">
      <label>DPI stages</label>
      <div class="row">
        <input id="stages" size="26" placeholder="800,1600,3200">
        <span class="tiny">active</span>
        <input id="active" size="3" value="1">
      </div>
      <button class="primary" onclick="setDpi()">Apply</button>
    </div>
    <div class="ctl">
      <label>Polling rate</label>
      <div class="seg" id="pollseg">
        <button onclick="setPoll(125)">125</button>
        <button onclick="setPoll(250)">250</button>
        <button onclick="setPoll(500)">500</button>
        <button onclick="setPoll(1000)">1000</button>
      </div>
      <span class="tiny" id="pollnow">—</span>
    </div>
    <div class="ctl">
      <label>Profile</label>
      <div class="row">
        <button onclick="backupCfg()">Backup</button>
        <button onclick="document.getElementById('rfile').click()">Restore</button>
        <input type="file" id="rfile" accept=".json" style="display:none" onchange="restoreCfg(this)">
      </div>
      <span class="tiny">raw blocks, JSON</span>
    </div>
  </div>
  <div class="ctl" style="margin-top:6px">
    <label>Raw write</label>
    <div class="row">
      <input id="wreport" size="4" placeholder="0x04">
      <input id="whex" size="40" placeholder="04 34 01 ...">
      <label class="tiny" style="display:flex;align-items:center;gap:6px">
        <input type="checkbox" id="wforce"> force</label>
    </div>
    <button onclick="rawWrite()">Send</button>
  </div>
</div>

<div class="foot">
  <span id="plat">—</span>
  <span class="badge" id="backend">—</span>
</div>

<script>
let since=0, monTimer=null, busy=false;
const $=id=>document.getElementById(id);
function log(t,clear){const l=$('log'); if(clear) l.textContent=''; 
  l.textContent += (l.textContent && !clear ? '\n':'') + t; l.scrollTop=l.scrollHeight;}
function pill(ok,text){$('dot').style.background= ok?'var(--ok)':'var(--bad)';
  $('link').textContent=text; $('link').style.color= ok?'var(--ok)':'var(--bad)';}
async function scan(){
  try{
    const s=await (await fetch('/api/state')).json();
    $('dev').textContent = s.device || 'no device';
    $('plat').textContent = 'platform: '+(s.platform||'?')+(s.sim?'  · simulated':'');
    $('backend').textContent = 'backend: '+(s.backend||'none');
    pill(!!s.link, s.link?'linked':'no heartbeats');
    const b=s.battery;
    $('batt').textContent = (b==null?'—':b+'%');
    $('batt').style.color = (b!=null&&b<=15)?'var(--bad)':'var(--txt)';
    $('bar').style.width=(b||0)+'%';
    $('bar').style.background=(b!=null&&b<=15)?'var(--bad)':'var(--accent)';
    $('bstate').textContent = b==null ? 'no battery heartbeat — mouse asleep or off'
      : (s.charging?'charging':'on battery') + (b<=15?'  ·  charge before configuring':'');
    const v=s.verdict||['warn','',''];
    const col={ok:'var(--ok)',warn:'var(--warn)',bad:'var(--bad)'}[v[0]]||'var(--warn)';
    $('vtitle').textContent=v[1]||''; $('vtitle').style.color=col;
    $('vhint').textContent=v[2]||'';
  }catch(e){ log('state error: '+e); }
}
async function readCfg(){
  if(busy) return; busy=true; log('reading config blocks…',true);
  try{ const r=await (await fetch('/api/read',{method:'POST'})).json();
    log(r.text||'(no output)',true); }catch(e){ log('error: '+e); }
  busy=false;
}
async function toggleMon(){
  const r=await (await fetch('/api/monitor',{method:'POST'})).json();
  if(r.monitoring){ $('monbtn').textContent='Stop'; $('monbtn').classList.add('primary');
    log('monitoring…',true); since=0; poll();
  } else { $('monbtn').textContent='Monitor'; $('monbtn').classList.remove('primary');
    if(monTimer) clearTimeout(monTimer); monTimer=null; }
}
async function poll(){
  try{
    const r=await (await fetch('/api/events?since='+since)).json();
    for(const e of r.events){
      if(e.error){ log('! '+e.error); continue; }
      log(`${e.t}  model=0x${e.model.toString(16).padStart(2,'0')} `+
          `evt=0x${e.evt.toString(16).padStart(2,'0')} ${e.name}  v0=${e.v0} v1=${e.v1}`);
      if(e.evt===0x40){ const v=e.v1<=100?e.v1:Math.floor(e.v1/10);
        $('batt').textContent=v+'%'; $('bar').style.width=v+'%'; }
    }
    since=r.total;
    if(r.monitoring) monTimer=setTimeout(poll,700);
    else { $('monbtn').textContent='Monitor'; $('monbtn').classList.remove('primary'); }
  }catch(e){ monTimer=setTimeout(poll,1500); }
}
scan(); setInterval(scan, 5000);
loadConfig();
if(location.hash === '#read') readCfg();

/* ---- controls ---- */
function markPoll(hz){
  document.querySelectorAll('#pollseg button').forEach(
    b => b.classList.toggle('on', b.textContent === String(hz)));
}
async function loadConfig(){
  try{
    const c = await (await fetch('/api/config')).json();
    const known = !!c.layout;
    $('controls').className = known ? '' : 'disabled';
    $('ctlnote').textContent = known
      ? 'layout ' + c.layout
      : 'writes disabled — no verified layout for model 0x' +
        (c.model!=null ? c.model.toString(16).padStart(2,'0') : '??');
    if(c.stages && c.stages.length){
      $('stages').value = c.stages.join(',');
      if(c.active) $('active').value = c.active;
    }
    if(c.polling){ $('pollnow').textContent = c.polling + ' Hz'; markPoll(c.polling); }
  }catch(e){ log('config error: ' + e); }
}
async function post(url, obj){
  return await (await fetch(url, {method:'POST', body: JSON.stringify(obj||{})})).json();
}
async function setDpi(){
  log('applying DPI…', true);
  const r = await post('/api/dpi', {stages: $('stages').value, active: +$('active').value});
  if(!r.ok){ log('FAILED: ' + (r.error||'no ack'), true); return; }
  log('ack  ' + r.block, true);
  if(r.readback) log('readback  ' + r.readback.map(x=>x[0]+':'+x[1]).join(', '));
  loadConfig();
}
async function setPoll(hz){
  log('setting ' + hz + ' Hz…', true);
  const r = await post('/api/polling', {hz});
  if(!r.ok){ log('FAILED: ' + (r.error||'no ack'), true); return; }
  log('ack  ' + r.block + '\nreadback  ~' + r.readback + ' Hz', true);
  markPoll(r.readback); $('pollnow').textContent = r.readback + ' Hz';
}
function backupCfg(){ window.location = '/api/backup'; }
async function restoreCfg(inp){
  const f = inp.files[0]; if(!f) return;
  try{
    const j = JSON.parse(await f.text());
    j.force = true;
    log('restoring ' + f.name + '…', true);
    const r = await post('/api/restore', j);
    log((r.ok ? 'restored ' : 'partial: ') +
        (r.results||[]).map(x=>x[0]+' '+x[1]+' '+(x[2]?'acked':'NO ACK')).join('\n'), true);
  }catch(e){ log('restore failed: ' + e, true); }
  inp.value = '';
}
async function rawWrite(){
  const hex = $('whex').value.trim();
  if(!hex){ log('nothing to send', true); return; }
  log('raw write ' + hex + '…', true);
  const r = await post('/api/write', {report: $('wreport').value.trim() || null,
    hex, force: $('wforce').checked});
  log(r.ok ? 'acked  ' + r.sent : 'FAILED: ' + (r.error||'no ack'), true);
}
</script></body></html>
"""

if __name__ == "__main__":
    sys.exit(main())
