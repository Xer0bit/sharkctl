#!/usr/bin/env python3
"""
sharkctl — Attack Shark mouse configuration for Linux and macOS.

  sharkctl info        model id, battery, layout, verdict
  sharkctl battery     one line
  sharkctl monitor     live decoded events
  sharkctl read        raw config blocks (any handshake that answers)
  sharkctl diagnose    devices, backends, interface table, attempt log
  sharkctl udev        print the Linux udev rule
  sharkctl web         start the browser UI
  sharkctl selftest    prove the toolchain works (uses the simulator)

  -d NODE   pick a device     -w SECS  listen time (default 6)
  SHARK_SIM=1               run against a simulated mouse (any OS)

The mouse works as a mouse already; this replaces the vendor's Windows
configurator. Settings live in the mouse's flash, so nothing keeps running.
Exit codes: 0 ok, 1 error, 2 no device.
"""
import argparse
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sharkcore as core  # noqa: E402


def cmd_info(a):
    dev = core.find_device(a.device)
    print(f"backend   : {dev['backend']}   ({core.describe(dev)})")
    hid = core.open_device(dev)
    try:
        snap = core.model_snapshot(hid, a.wait)
        rep = core.model_report(hid, snap["model"])
    finally:
        hid.close()
    mid = snap["model"]
    print(f"model id  : {f'0x{mid:02x}' if mid is not None else 'n/a'}"
          f"  {rep['name'] or 'unlisted'}")
    if snap["battery"] is not None:
        print(f"battery   : {snap['battery']}% "
              f"({'charging' if snap['charging'] else 'on battery'})")
    if not snap["heartbeats"]:
        print("link      : NO heartbeats - mouse asleep or off")
    print(f"layout    : {rep['layout'] or 'unknown -> read-only'} "
          f"({rep['source']})")
    return 0


def cmd_battery(a):
    dev = core.find_device(a.device)
    hid = core.open_device(dev)
    try:
        snap = core.model_snapshot(hid, max(a.wait, 8))
    finally:
        hid.close()
    if snap["battery"] is None:
        print("no battery heartbeat (mouse asleep?)")
        return 1
    print(f"{snap['battery']}% {'(charging)' if snap['charging'] else '(on battery)'}")
    return 0


def cmd_monitor(a):
    dev = core.find_device(a.device)
    hid = core.open_device(dev)
    print(f"monitoring {core.describe(dev)} - Ctrl-C to stop")
    try:
        for ev in hid.events(a.seconds):
            print(f"{time.strftime('%H:%M:%S')}  model=0x{ev['model']:02x} "
                  f"evt=0x{ev['evt']:02x} ({core.EVT.get(ev['evt'], '?'):18s}) "
                  f"v0={ev['v0']:3d} v1={ev['v1']:3d}", flush=True)
    except KeyboardInterrupt:
        print()
    finally:
        hid.close()
    return 0


def cmd_read(a):
    dev = core.find_device(a.device)
    hid = core.open_device(dev)
    try:
        snap = core.model_snapshot(hid, a.wait)
        layout = core.MODEL_LAYOUT.get(snap["model"])
        print(f"model 0x{snap['model']:02x} ({core.MODELS.get(snap['model'], 'unlisted')})"
              f", battery {snap['battery']}%, layout {layout or 'unverified'}\n")
        for rid, size, what in ((0x0B, 8, "info/version"), (0x06, 9, "polling"),
                                (0x05, 13, "lighting/power"),
                                (0x04, core.LAYOUT_LEN.get(layout or "", 56), "dpi")):
            data, strat, log = core.read_block(hid, rid, size)
            if data:
                print(f"0x{rid:02x} {what:12s} [{strat}] {data.hex(' ')}")
                if rid == 0x06:
                    print(f"      polling ~{core.POLL_CODES.get(data[3], '?')} Hz")
                if rid == 0x04 and layout:
                    print(f"      active stage {data[24]}")
                    for st, dpi in core.dpi_from_block(data, layout):
                        print(f"      stage {st}: {dpi} dpi")
            else:
                print(f"0x{rid:02x} {what:12s} no response")
                for line in log:
                    print(f"      {line}")
    finally:
        hid.close()
    return 0


def cmd_diagnose(a):
    print(f"platform  : {core.PLATFORM}   python {sys.version.split()[0]}"
          f"{'   [SIMULATED]' if core.sim_mode() else ''}")
    devs = core.enumerate_devices()
    if not devs:
        print("devices   : none matching vendor 0x1d57 (dongle 0xfa60 / cable 0xfa61 "
              "/ bluetooth 0x55)")
    for d in devs:
        pages = ",".join(f"0x{p:02x}" for p in sorted(d.get("feature_pages") or []))
        print(f"  {d['node']:14s} {d.get('transport', '?'):9s} pid=0x{d['pid']:04x} "
              f"iface={d['iface']} feature_pages={pages or '-'}")
    if devs and not any(0x0B in (d.get("feature_pages") or set()) for d in devs):
        print("  ! no interface exposes feature reports on usage page 0x0B — that is "
              "the configuration channel.")
        print("    Bluetooth mode on many of these mice is audio/input only; configure "
              "over the 2.4G dongle or the USB cable.")
    try:
        dev = core.find_device(a.device)
    except RuntimeError as e:
        print(f"\n{e}")
        return 2
    print(f"\nselected  : {core.describe(dev)}")
    hid = core.open_device(dev)
    try:
        snap = core.model_snapshot(hid, max(a.wait, 6))
        mid = snap["model"]
        print(f"heartbeats: {snap['heartbeats']}   model "
              f"{f'0x{mid:02x}' if mid is not None else 'n/a'}")
        print("\nhandshake attempts:")
        for rid, size in ((0x0B, 8), (0x06, 9)):
            data, strat, log = core.read_block(hid, rid, size)
            print(f"  0x{rid:02x}: " + (f"OK via {strat} -> {data.hex(' ')}"
                                        if data else "no answer"))
            for line in log:
                print(f"        {line}")
    finally:
        hid.close()
    return 0


def _require_layout(hid, force, what):
    """Ask the device what it is, then gate the write on a real answer."""
    rep = core.model_report(hid)
    layout = rep["layout"]
    if layout or force:
        if rep["source"] == "probed":
            print(f"layout   : {layout} (auto-detected, remembered in "
                  f"{rep['detail'].get('saved', '~/.config/sharkctl/models.json')})")
        return layout or "x3", rep
    scores = ", ".join(f"{name}={score}" for score, name, _ in
                       rep["detail"].get("scores", []))
    raise RuntimeError(
        f"model 0x{rep['model']:02x} does not answer a readable DPI block "
        f"({scores or 'no reply'}) — {what} would write guessed bytes.\n"
        f"Refusing. Charge the mouse and run `sharkctl identify`, or send your own "
        f"bytes with `sharkctl write --force`.")


def cmd_identify(a):
    dev = core.find_device(a.device)
    hid = core.open_device(dev)
    try:
        rep = core.model_report(hid)
        mid = rep["model"]
        print(f"device    : {core.describe(dev)}")
        print(f"model id  : {f'0x{mid:02x}' if mid is not None else 'none yet'}"
              f"  {rep['name'] or ''}")
        print(f"layout    : {rep['layout'] or 'unknown'}"
              f"  (from {rep['source']})")
        for score, layout, notes in rep["detail"].get("scores", []):
            print(f"  {layout:4s} score {score}/5  {'; '.join(notes)}")
        if rep["source"] == "catalog":
            print(f"catalog   : {rep['catalog']}")
        if rep.get("detail", {}).get("saved"):
            print(f"learned   : saved to {rep['detail']['saved']}")
        if not rep["layout"]:
            print("\nNo layout could be proven, so the tool stays read-only for this "
                  "model.\nMost common cause: the mouse is nearly flat — charge it to "
                  "100% and re-run.")
        return 0 if rep["layout"] else 2
    finally:
        hid.close()


def cmd_dpi(a):
    stages = [int(x) for x in a.stages.split(",") if x.strip()]
    colors = a.colors.split(",") if a.colors else None
    dev = core.find_device(a.device)
    hid = core.open_device(dev)
    try:
        layout, snap = _require_layout(hid, a.force, "a DPI write")
        acked, block, seen = core.write_dpi(hid, layout, stages, a.active, colors)
        print(f"layout   : {layout}   model 0x{snap['model']:02x}")
        print(f"block    : {block.hex(' ')}")
        print(f"ack      : {'yes' if acked else 'NO ACK (not applied)'}"
              f"   events seen: {len(seen)}")
        if acked:
            data, _, _ = core.read_block(hid, 0x04, core.LAYOUT_LEN.get(layout, 52))
            if data:
                got = core.dpi_from_block(data, layout)
                print("readback : " + ", ".join(f"{s}:{d}" for s, d in got))
        return 0 if acked else 1
    finally:
        hid.close()


def cmd_polling(a):
    dev = core.find_device(a.device)
    hid = core.open_device(dev)
    try:
        layout, snap = _require_layout(hid, a.force, "a polling write")
        acked, block, seen = core.write_polling(hid, a.hz)
        print(f"block    : {block.hex(' ')}")
        print(f"ack      : {'yes' if acked else 'NO ACK (not applied)'}")
        data, _, _ = core.read_block(hid, 0x06, 9)
        if data:
            print(f"readback : ~{core.POLL_CODES.get(data[3], '?')} Hz")
        return 0 if acked else 1
    finally:
        hid.close()


def cmd_write(a):
    """Raw block write: your bytes, your responsibility."""
    raw = a.hex.replace("0x", "").replace(" ", "").replace(",", "")
    block = bytearray.fromhex(raw)
    if a.report:
        block[0] = int(a.report, 0)
    dev = core.find_device(a.device)
    hid = core.open_device(dev)
    try:
        rep = core.model_report(hid)
        mid = rep["model"]
        verified = bool(rep["layout"])
        print(f"model 0x{mid:02x}  layout "
              f"{rep['layout'] or 'UNVERIFIED'} ({rep['source']})")
        print(f"sending {len(block)}B: {bytes(block).hex(' ')}")
        if not verified and not a.force:
            print("refused: unverified model. Re-run with --force if you captured "
                  "these bytes yourself.")
            return 1
        acked, seen = core.write_block(hid, bytes(block))
        print(f"ack      : {'yes' if acked else 'NO ACK (not applied)'}")
        return 0 if acked else 1
    finally:
        hid.close()


def cmd_backup(a):
    dev = core.find_device(a.device)
    hid = core.open_device(dev)
    try:
        out = core.backup(hid, a.path)
    finally:
        hid.close()
    got = ", ".join(f"{k}({v['name']})" for k, v in out["blocks"].items())
    print(f"saved {len(out['blocks'])} blocks -> {a.path}")
    print(f"  {got or 'none readable (device did not answer)'}")
    return 0


def cmd_restore(a):
    dev = core.find_device(a.device)
    hid = core.open_device(dev)
    try:
        rep = core.model_report(hid)
        if not rep["layout"] and not a.force:
            print(f"model 0x{rep['model']:02x} unverified; restoring your own dump "
                  f"is still a raw write. Re-run with --force.")
            return 1
        results = core.restore(hid, a.path, a.force)
    finally:
        hid.close()
    for rid, name, acked, seen in results:
        print(f"{rid} {name:10s} {'acked' if acked else 'NO ACK'}")
    return 0 if all(r[2] for r in results) else 1


def cmd_udev(_a):
    print('# Attack Shark: dongle (fa60), cable (fa61) and Bluetooth (0055)')
    print('SUBSYSTEM=="hidraw", ATTRS{idVendor}=="1d57", TAG+="uaccess", MODE="0660"')
    return 0


def cmd_web(a):
    import sharkweb
    args = ["--port", str(a.port)]
    if a.no_browser:
        args.append("--no-browser")
    return sharkweb.main(args)


def cmd_selftest(_a):
    """Exercise the whole stack against the simulator - works on any machine."""
    os.environ["SHARK_SIM"] = "1"
    ok = True
    print("1. enumerate .....", end=" ")
    devs = core.enumerate_devices()
    print("ok" if devs else "FAIL")
    ok = ok and bool(devs)
    dev = core.find_device()
    hid = core.open_device(dev)
    print("2. battery .......", end=" ")
    snap = core.model_snapshot(hid, 3)
    print(f"{snap['battery']}%  model 0x{snap['model']:02x}")
    ok = ok and snap["battery"] is not None
    print("3. polling block .", end=" ")
    data, strat, _ = core.read_block(hid, 0x06, 9)
    print(f"[{strat}] {data.hex(' ')}" if data else "FAIL")
    ok = ok and bool(data)
    hid.close()
    print("4. dpi decode ....", end=" ")
    hid = core.open_device(dev)
    block, _, _ = core.read_block(hid, 0x04, 56)
    hid.close()
    stages = core.dpi_from_block(block, "x3") if block else []
    print(", ".join(f"{s}:{d}" for s, d in stages) or "FAIL")
    ok = ok and bool(stages)
    print("\nSELFTEST", "PASS" if ok else "FAIL")
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser(prog="sharkctl", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-d", "--device")
    ap.add_argument("-w", "--wait", type=float, default=6)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("info", "read", "diagnose", "udev", "battery", "selftest",
                 "identify"):
        sub.add_parser(name)
    p = sub.add_parser("monitor")
    p.add_argument("--seconds", type=float, default=3600)

    d = sub.add_parser("dpi", help="set DPI stages")
    d.add_argument("--stages", required=True, help="e.g. 800,1600,3200")
    d.add_argument("--active", type=int, default=1)
    d.add_argument("--colors", help="#ff0000,#00ff00,...")
    d.add_argument("--force", action="store_true")

    pl = sub.add_parser("polling", help="set polling rate")
    pl.add_argument("hz", type=int, choices=[125, 250, 500, 1000])
    pl.add_argument("--force", action="store_true")

    wr = sub.add_parser("write", help="send a raw config block")
    wr.add_argument("--hex", required=True)
    wr.add_argument("--report", help="override report id, e.g. 0x04")
    wr.add_argument("--force", action="store_true")

    bk = sub.add_parser("backup", help="dump readable blocks to JSON")
    bk.add_argument("path")
    rs = sub.add_parser("restore", help="write dumped blocks back")
    rs.add_argument("path")
    rs.add_argument("--force", action="store_true")

    w = sub.add_parser("web")
    w.add_argument("--port", type=int, default=8765)
    w.add_argument("--no-browser", action="store_true")

    a = ap.parse_args()
    fn = {"info": cmd_info, "read": cmd_read, "diagnose": cmd_diagnose,
          "udev": cmd_udev, "battery": cmd_battery, "monitor": cmd_monitor,
          "web": cmd_web, "selftest": cmd_selftest, "dpi": cmd_dpi,
          "polling": cmd_polling, "write": cmd_write, "backup": cmd_backup,
          "restore": cmd_restore, "identify": cmd_identify}[a.cmd]
    try:
        return fn(a) or 0
    except RuntimeError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
