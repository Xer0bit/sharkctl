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
    finally:
        hid.close()
    mid = snap["model"]
    print(f"model id  : {f'0x{mid:02x}' if mid is not None else 'n/a'}"
          f"  {core.MODELS.get(mid, 'unlisted') if mid is not None else ''}")
    if snap["battery"] is not None:
        print(f"battery   : {snap['battery']}% "
              f"({'charging' if snap['charging'] else 'on battery'})")
    if not snap["heartbeats"]:
        print("link      : NO heartbeats - mouse asleep or off")
    layout = core.MODEL_LAYOUT.get(mid) if mid is not None else None
    print(f"layout    : {layout or 'unknown -> read-only (writes disabled)'}")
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
        print("devices   : none matching 1d57:fa60 / 1d57:fa61")
    for d in devs:
        pages = ",".join(f"0x{p:02x}" for p in sorted(d.get("feature_pages") or []))
        print(f"  {d['node']:14s} backend={d['backend']:5s} pid=0x{d['pid']:04x} "
              f"iface={d['iface']} feature_pages={pages or '-'}")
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


def cmd_udev(_a):
    print('SUBSYSTEM=="hidraw", ATTRS{idVendor}=="1d57", ATTRS{idProduct}=="fa60", '
          'TAG+="uaccess", MODE="0660"')
    print('SUBSYSTEM=="hidraw", ATTRS{idVendor}=="1d57", ATTRS{idProduct}=="fa61", '
          'TAG+="uaccess", MODE="0660"')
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
    for name in ("info", "read", "diagnose", "udev", "battery", "selftest"):
        sub.add_parser(name)
    p = sub.add_parser("monitor")
    p.add_argument("--seconds", type=float, default=3600)
    w = sub.add_parser("web")
    w.add_argument("--port", type=int, default=8765)
    w.add_argument("--no-browser", action="store_true")

    a = ap.parse_args()
    fn = {"info": cmd_info, "read": cmd_read, "diagnose": cmd_diagnose,
          "udev": cmd_udev, "battery": cmd_battery, "monitor": cmd_monitor,
          "web": cmd_web, "selftest": cmd_selftest}[a.cmd]
    try:
        return fn(a) or 0
    except RuntimeError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
