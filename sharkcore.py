#!/usr/bin/env python3
"""
sharkcore — transport + protocol for Attack Shark mice. Cross-platform.

Three backends behind one API:

  LinuxBackend   /dev/hidrawN via HIDIOCGFEATURE / HIDIOCSFEATURE (no deps)
  MacBackend     macOS IOKit (IOHIDManager / IOHIDDevice) via ctypes (no deps),
                 or the `hid` module (hidapi) when it is installed - preferred,
                 because it also gives input reports without a run loop
  SimBackend     no hardware; plausible model-0x10 responses so the UI can be
                 used and tested anywhere (export SHARK_SIM=1)

Protocol (reverse-engineered from the sibling models X3/X6/X11):

  input  report 0x03 : 03 <model> <evt> <v0> <v1>
                       evt 0x40 battery, 0x10 dpi stage, 0x50 write ack
  config feature ids : 0x04 dpi, 0x05 lighting/power, 0x06 polling, 0x0b info
  write packet       : [id, len, 0x01, payload..., csum_hi, csum_lo, 0...]
  read               : SET 0xA0 -> poll GET 0xA0 until byte1==1 -> GET <id>
"""
import os
import re
import select
import sys
import time

PLATFORM = sys.platform
IOC_RW = 3
HIDIOC_GET, HIDIOC_SET = 0x07, 0x06

VENDOR = 0x1D57                      # Attack Shark / Beken receiver vendor
DEVICE_IDS = {
    (VENDOR, 0xFA60): "2.4G dongle",
    (VENDOR, 0xFA61): "USB cable",
    0x0055: "Bluetooth",             # BT mode reports product id 0x55
}
BUS_NAMES = {0x0003: "usb", 0x0005: "bluetooth", 0x0018: "i2c", 0x0001: "pci"}


def parse_hidraw_uevent(text, node=""):
    """Parse a hidraw uevent. Bus is NOT always 0003 - Bluetooth is 0005."""
    m = re.search(r"HID_ID=([0-9A-Fa-f]{4,8}):([0-9A-Fa-f]{8}):([0-9A-Fa-f]{8})", text)
    if not m:
        return None
    bus, vid, pid = int(m.group(1), 16), int(m.group(2), 16), int(m.group(3), 16)
    name = re.search(r"HID_NAME=(.*)", text)
    phys = re.search(r"input(\d+)", text)
    return {
        "node": node, "bus": bus,
        "transport": BUS_NAMES.get(bus, f"0x{bus:04x}"),
        "vid": vid, "pid": pid,
        "iface": int(phys.group(1)) if phys else -1,
        "name": (name.group(1).strip() if name else "?"),
    }


def is_candidate(dev):
    """Vendor match covers dongle, cable and Bluetooth; name is the fallback
    for stacks that report vendor 0x0000 over BT."""
    if dev.get("vid") == VENDOR:
        return True
    name = (dev.get("name") or "").lower()
    return any(k in name for k in ("attack shark", "attackshark"))

MODELS = {
    0x55: "X11", 0x07: "X11SE", 0xBE: "X11PRO", 0x10: "unknown (this unit)",
}
LAYOUT_LEN = {"x3": 52, "x11": 56}
MODEL_LAYOUT = {0x55: "x11", 0x07: "x11", 0xBE: "x11"}
POLL_CODES = {0x08: 125, 0x04: 250, 0x02: 500, 0x01: 1000}
POLL_CODES_INV = {v: k for k, v in POLL_CODES.items()}
EVT = {0x10: "dpi stage changed", 0x20: "polling changed", 0x40: "battery",
       0x50: "write ack", 0x60: "battery ticks", 0x70: "lighting", 0x80: "profile"}


def tool_version():
    """Version from the VERSION file next to the code, so a stale install is
    visible from the UI instead of being guessed at."""
    try:
        here = os.path.dirname(os.path.abspath(__file__))
        with open(os.path.join(here, "VERSION")) as fh:
            return fh.read().strip() or "dev"
    except OSError:
        return "dev"


def sim_mode():
    return os.environ.get("SHARK_SIM", "").strip() not in ("", "0", "false")


# ------------------------------------------------------------------ Linux
def _ioc(dir_bits, nr, size):
    return (dir_bits << 30) | (size << 16) | (ord("H") << 8) | nr


def _feature_pages(desc):
    """Usage pages that carry FEATURE reports."""
    pages, i, page = set(), 0, None
    while i < len(desc):
        p = desc[i]
        if p == 0xFE:
            i += 3 + desc[i + 1]
            continue
        size = [0, 1, 2, 4][p & 3]
        typ, tag = (p >> 2) & 3, p >> 4
        data = int.from_bytes(desc[i + 1:i + 1 + size], "little") if size else 0
        if typ == 1 and tag == 0:
            page = data
        if typ == 0 and tag == 11:
            pages.add(page)
        i += 1 + size
    return pages


def linux_nodes():
    out = []
    # injectable so the enumerator can be tested without the hardware
    base_dir = os.environ.get("SHARK_SYSFS_HIDRAW", "/sys/class/hidraw")
    if not os.path.isdir(base_dir):
        return out
    for n in sorted(os.listdir(base_dir)):
        base = f"{base_dir}/{n}"
        try:
            uev = open(f"{base}/device/uevent").read()
        except OSError:
            continue
        parsed = parse_hidraw_uevent(uev, f"/dev/{n}")
        if not parsed:
            continue
        try:
            pages = _feature_pages(open(f"{base}/device/report_descriptor", "rb").read())
        except OSError:
            pages = set()
        parsed.update(backend="linux", feature_pages=pages)
        out.append(parsed)
    return out


class LinuxBackend:
    def __init__(self, dev):
        self.node = dev["node"]
        self._open()

    def _open(self):
        try:
            self.fd = os.open(self.node, os.O_RDWR | os.O_NONBLOCK)
        except PermissionError:
            raise RuntimeError(
                f"{self.node}: permission denied.\n"
                f"  sharkctl udev | sudo tee /etc/udev/rules.d/70-sharkctl.rules\n"
                f"  sudo udevadm control --reload && sudo udevadm trigger -c add")

    def _reopen(self):
        try:
            os.close(self.fd)
        except OSError:
            pass
        time.sleep(0.15)
        self._open()

    def close(self):
        try:
            os.close(self.fd)
        except OSError:
            pass

    def get_feature(self, rid, size, retries=3):
        import fcntl
        err = None
        for _ in range(retries):
            buf = bytearray(size)
            buf[0] = rid
            try:
                fcntl.ioctl(self.fd, _ioc(IOC_RW, HIDIOC_GET, size), buf)
                return bytes(buf)
            except OSError as e:
                err = e
                if isinstance(e, (BrokenPipeError, ConnectionError)) or e.errno in (32, 108):
                    self._reopen()
                else:
                    time.sleep(0.2)
        raise err

    def set_feature(self, data, retries=4):
        import fcntl
        err = None
        for _ in range(retries):
            buf = bytearray(data)
            try:
                fcntl.ioctl(self.fd, _ioc(IOC_RW, HIDIOC_SET, len(buf)), buf)
                return bytes(buf)
            except OSError as e:
                err = e
                if isinstance(e, (BrokenPipeError, ConnectionError)) or e.errno in (32, 108):
                    self._reopen()
                else:
                    time.sleep(0.2)
        raise err

    def events(self, seconds):
        end = time.time() + seconds
        while time.time() < end:
            r, _, _ = select.select([self.fd], [], [], min(0.5, max(0, end - time.time())))
            if not r:
                continue
            try:
                data = os.read(self.fd, 64)
            except (BlockingIOError, OSError):
                continue
            if data and data[0] == 0x03 and len(data) >= 5:
                yield _decode_input(data)


# ------------------------------------------------------------------ macOS
def mac_devices():
    """Enumerate IOHID devices matching our vendor ids (no deps, via ctypes)."""
    try:
        import ctypes
        import ctypes.util
    except ImportError:
        return []
    cf_path = ctypes.util.find_library("CoreFoundation")
    io_path = ctypes.util.find_library("IOKit")
    if not (cf_path and io_path):
        return []
    cf = ctypes.cdll.LoadLibrary(cf_path)
    io = ctypes.cdll.LoadLibrary(io_path)
    CFIndex, CFTypeRef = ctypes.c_long, ctypes.c_void_p
    cf.CFStringCreateWithCString.restype = CFTypeRef
    cf.CFStringCreateWithCString.argtypes = [CFTypeRef, ctypes.c_char_p, ctypes.c_uint32]
    cf.CFNumberCreate.restype = CFTypeRef
    cf.CFNumberCreate.argtypes = [CFTypeRef, ctypes.c_int, ctypes.c_void_p]
    cf.CFDictionaryCreate.restype = CFTypeRef
    cf.CFDictionaryCreate.argtypes = [CFTypeRef, ctypes.POINTER(CFTypeRef),
                                      ctypes.POINTER(CFTypeRef), CFIndex,
                                      ctypes.c_void_p, ctypes.c_void_p]
    cf.CFSetGetCount.restype = CFIndex
    cf.CFSetGetCount.argtypes = [CFTypeRef]
    cf.CFSetGetValues.argtypes = [CFTypeRef, ctypes.POINTER(CFTypeRef)]
    cf.CFRelease.argtypes = [CFTypeRef]
    io.IOHIDManagerCreate.restype = CFTypeRef
    io.IOHIDManagerCreate.argtypes = [CFTypeRef, ctypes.c_uint32]
    io.IOHIDManagerSetDeviceMatching.argtypes = [CFTypeRef, CFTypeRef]
    io.IOHIDManagerOpen.argtypes = [CFTypeRef, ctypes.c_uint32]
    io.IOHIDManagerCopyDevices.restype = CFTypeRef
    io.IOHIDManagerCopyDevices.argtypes = [CFTypeRef]
    io.IOHIDDeviceGetProperty.restype = CFTypeRef
    io.IOHIDDeviceGetProperty.argtypes = [CFTypeRef, CFTypeRef]
    cf.CFNumberGetValue.argtypes = [CFTypeRef, ctypes.c_int, ctypes.c_void_p]

    UTF8 = 0x08000100
    KEYCB = ctypes.c_void_p.in_dll(cf, "kCFTypeDictionaryKeyCallBacks")
    VALCB = ctypes.c_void_p.in_dll(cf, "kCFTypeDictionaryValueCallBacks")

    def cfstr(s):
        return cf.CFStringCreateWithCString(None, s.encode(), UTF8)

    def cfnum(v):
        cv = ctypes.c_int32(v)
        return cf.CFNumberCreate(None, 9, ctypes.byref(cv))     # kCFNumberSInt32Type

    def getnum(dev, key):
        k = cfstr(key)
        val = io.IOHIDDeviceGetProperty(dev, k)
        cf.CFRelease(k)
        if not val:
            return None
        out = ctypes.c_int32(0)
        cf.CFNumberGetValue(val, 9, ctypes.byref(out))
        return out.value

    def getstr(dev, key):
        k = cfstr(key)
        val = io.IOHIDDeviceGetProperty(dev, k)
        cf.CFRelease(k)
        if not val:
            return ""
        cf.CFStringGetCString.argtypes = [CFTypeRef, ctypes.c_char_p, CFIndex, ctypes.c_uint32]
        buf = ctypes.create_string_buffer(256)
        cf.CFStringGetCString(val, buf, 256, UTF8)
        return buf.value.decode(errors="replace")

    mgr = io.IOHIDManagerCreate(None, 0)
    keys = (CFTypeRef * 1)(cfstr("VendorID"))
    vals = (CFTypeRef * 1)(cfnum(0x1D57))
    match = cf.CFDictionaryCreate(None, keys, vals, 1,
                                  ctypes.byref(KEYCB), ctypes.byref(VALCB))
    io.IOHIDManagerSetDeviceMatching(mgr, match)
    io.IOHIDManagerOpen(mgr, 0)
    devset = io.IOHIDManagerCopyDevices(mgr)
    out = []
    if devset:
        n = cf.CFSetGetCount(devset)
        arr = (CFTypeRef * max(n, 1))()
        cf.CFSetGetValues(devset, arr)
        for i in range(n):
            d = arr[i]
            out.append({
                "backend": "mac", "handle": d, "vid": getnum(d, "VendorID"),
                "pid": getnum(d, "ProductID"),
                "name": getstr(d, "Product") or "Attack Shark",
                "iface": getnum(d, "PrimaryUsagePage") or -1,
                "usage_page": getnum(d, "PrimaryUsagePage"),
                "feature_pages": set(),
                "node": f"mac:{i}",
                "_io": io, "_cf": cf,
            })
    return out


class MacBackend:
    """IOKit feature reports. Prefers the `hid` module when available."""

    def __init__(self, dev):
        self.dev = dev
        self._hid = None
        if dev.get("_hidapi"):
            self._hid = dev["_hidapi"]
            return
        io, cf = dev["_io"], dev["_cf"]
        self.io, self.cf = io, cf
        if io.IOHIDDeviceOpen(dev["handle"], 0) != 0:
            raise RuntimeError("IOHIDDeviceOpen failed (another process may hold it, "
                               "or the device needs Input Monitoring permission)")
        self.rl = cf.CFRunLoopGetCurrent()

    def get_feature(self, rid, size, retries=3):
        if self._hid:
            data = self._hid.get_feature_report(rid, size)
            return bytes(data)
        import ctypes
        err = None
        for _ in range(retries):
            buf = (ctypes.c_ubyte * size)()
            length = ctypes.c_uint32(size)
            rc = self.io.IOHIDDeviceGetReport(self.dev["handle"], 2, rid, buf,
                                              ctypes.byref(length))
            if rc == 0:
                return bytes(bytearray(buf[:length.value]))
            err = RuntimeError(f"IOHIDDeviceGetReport rc={rc}")
            time.sleep(0.2)
        raise err

    def set_feature(self, data, retries=4):
        if self._hid:
            self._hid.send_feature_report(bytes(data))
            return bytes(data)
        import ctypes
        err = None
        for _ in range(retries):
            buf = (ctypes.c_ubyte * len(data))(*data)
            rc = self.io.IOHIDDeviceSetReport(self.dev["handle"], 2, data[0], buf, len(data))
            if rc == 0:
                return bytes(data)
            err = RuntimeError(f"IOHIDDeviceSetReport rc={rc}")
            time.sleep(0.2)
        raise err

    def events(self, seconds):
        """Input reports. Needs hidapi; IOKit callbacks need a run loop we skip."""
        if not self._hid:
            return
        end = time.time() + seconds
        while time.time() < end:
            data = self._hid.read(64, timeout_ms=200)
            if data and data[0] == 0x03 and len(data) >= 5:
                yield _decode_input(data)

    def close(self):
        if self._hid:
            try:
                self._hid.close()
            except Exception:
                pass


# ------------------------------------------------------------------ simulator
class SimBackend:
    """Fake but faithful-enough device, so the UI works with no hardware."""

    def __init__(self, dev=None):
        self.model = int(os.environ.get("SHARK_SIM_MODEL", "0x10"), 0)
        self.battery = 87
        self.charging = False
        self.polling = 1000
        self.stages = [800, 1600, 2400, 3200, 6400]
        self.active = 2
        self._acks = []
        self._t0 = time.time()
        self._store = os.path.join(os.environ.get("TMPDIR", "/tmp"), "shark_sim_state.json")
        try:
            import json
            with open(self._store) as fh:
                s = json.load(fh)
            if s.get("model") == self.model:
                self.polling = s.get("polling", self.polling)
                self.stages = s.get("stages", self.stages)
                self.active = s.get("active", self.active)
        except Exception:
            pass

    def _save(self):
        try:
            import json
            with open(self._store, "w") as fh:
                json.dump({"model": self.model, "polling": self.polling,
                           "stages": self.stages, "active": self.active}, fh)
        except Exception:
            pass

    def get_feature(self, rid, size):
        # encode with the real encoders so the simulator round-trips exactly the
        # way the hardware's layout would - decoding then agrees with writing
        layout = MODEL_LAYOUT.get(self.model, "x3")
        if rid == 0x04:
            block = (encode_dpi_x11(self.stages, self.active) if layout == "x11"
                     else encode_dpi_x3(self.stages, self.active))
            return bytes(block[:size]).ljust(size, b"\0")
        data = bytearray(size)
        data[0] = rid
        if rid == 0x06:
            data[3] = POLL_CODES_INV[self.polling]
        elif rid == 0x0B:
            data[1:4] = bytes((0x01, 0x12, 0x00))
        elif rid == 0xA0:
            data[1] = 0x01                       # ready
        return bytes(data)

    def set_feature(self, data):
        if data[0] == 0xA0:
            return bytes(data)
        layout = MODEL_LAYOUT.get(self.model, "x3")
        if data[0] == 0x06 and len(data) > 3:
            self.polling = POLL_CODES.get(data[3], self.polling)
        elif data[0] == 0x04:
            got = dpi_from_block(data, layout)
            if got:
                self.stages = [d for _s, d in got]
            if len(data) > 24 and data[24]:
                self.active = data[24]
        self._save()
        # every applied write is acked the way real hardware does it
        self._acks.append({"model": self.model, "evt": 0x50, "v0": 0,
                           "v1": data[0], "raw": bytes([3, self.model, 0x50, 0, data[0]])})
        return bytes(data)

    def events(self, seconds):
        end = time.time() + seconds
        while time.time() < end:
            if self._acks:
                yield self._acks.pop(0)
                continue
            time.sleep(0.4)
            yield {"model": self.model, "evt": 0x40,
                   "v0": 3 if self.charging else 1, "v1": self.battery,
                   "raw": bytes([3, self.model, 0x40, 1, self.battery])}

    def close(self):
        pass


# ------------------------------------------------------------------ shared
def _decode_input(data):
    return {"model": data[1], "evt": data[2], "v0": data[3], "v1": data[4],
            "raw": data}


def enumerate_devices():
    """All candidate devices, whatever the platform."""
    if sim_mode():
        return [{"backend": "sim", "node": "sim:0", "vid": 0x1D57, "pid": 0xFA60,
                 "iface": 2, "name": "Attack Shark (simulated)", "feature_pages": {0x0B}}]
    if PLATFORM.startswith("linux"):
        return [d for d in linux_nodes() if is_candidate(d)]
    if PLATFORM == "darwin":
        devs = []
        try:
            import hid  # hidapi
            for d in hid.enumerate(0x1D57, 0):
                devs.append({"backend": "mac", "handle": None, "vid": d["vendor_id"],
                             "pid": d["product_id"], "iface": d.get("interface_number", -1),
                             "usage_page": d.get("usage_page"), "feature_pages": set(),
                             "name": d.get("product_string") or "Attack Shark",
                             "node": f"mac:{d.get('path', b'').decode(errors='replace')}",
                             "_hidapi": None})
            if devs:
                return devs
        except Exception:
            pass
        for d in mac_devices():
            if d.get("vid") == VENDOR or is_candidate(d):
                d.setdefault("transport", "bluetooth" if not d.get("pid") else "usb")
                devs.append(d)
        return devs
    return []


def find_device(explicit=None):
    devs = enumerate_devices()
    if explicit:
        for d in devs:
            if d["node"] == explicit or str(d.get("iface")) == str(explicit):
                return d
        raise RuntimeError(f"no device matching {explicit!r}; found: "
                           + ", ".join(d["node"] for d in devs))
    if not devs:
        raise RuntimeError(
            "No Attack Shark receiver found.\n"
            "  Linux : 1d57:fa60 / 1d57:fa61 on /dev/hidraw*\n"
            "  macOS : dongle plugged in? System Settings > Privacy & Security >\n"
            "          Input Monitoring must include your terminal/Python\n"
            "  Try SHARK_SIM=1 to explore without hardware.")
    if sim_mode():
        return devs[0]
    cfg = [d for d in devs if 0x0B in d.get("feature_pages", set())]
    if cfg:
        # prefer USB interface 2 (the documented config channel), then any
        # numbered interface, then Bluetooth nodes (which report iface -1)
        return sorted(cfg, key=lambda d: (0 if d["iface"] == 2 else 1,
                                          0 if d["iface"] >= 0 else 1,
                                          d["iface"]))[0]
    if PLATFORM.startswith("linux"):
        cfg = [d for d in devs if d["iface"] == 2]
        if cfg:
            return cfg[0]
    return sorted(devs, key=lambda d: (d.get("usage_page") or 0))[-1]


def open_device(dev=None):
    dev = dev or find_device()
    b = dev["backend"]
    if b == "sim":
        return SimBackend(dev)
    if b == "linux":
        return LinuxBackend(dev)
    if b == "mac":
        if dev.get("_hidapi") is None and dev["node"].startswith("mac:") and dev.get("handle"):
            return MacBackend(dev)
        # hidapi path: open by path
        import hid
        dev = dict(dev)
        dev["_hidapi"] = hid.device()
        path = dev["node"][4:]
        dev["_hidapi"].open_path(path.encode())
        return MacBackend(dev)
    raise RuntimeError(f"unknown backend {b}")


# ----------------------------------------------------------------- protocol
def read_block(hid, rid, size, budget=12.0):
    """Try every known handshake shape within `budget` seconds."""
    log = []
    deadline_all = time.time() + budget

    def _try(name, payload):
        if time.time() > deadline_all:
            log.append(f"{name}: out of time")
            return None
        try:
            hid.set_feature(payload)
        except Exception as e:
            log.append(f"{name}: SET {e.__class__.__name__}")
            return None
        deadline = min(deadline_all, time.time() + 3.0)
        while time.time() < deadline:
            time.sleep(0.1)
            try:
                ack = hid.get_feature(0xA0, 8)
            except Exception:
                continue
            if len(ack) > 1 and ack[1] == 0x01:
                break
        else:
            log.append(f"{name}: no a0 01 ready flag")
            return None
        for _ in range(2):
            if time.time() > deadline_all:
                break
            try:
                data = hid.get_feature(rid, size)
            except Exception as e:
                log.append(f"{name}: GET 0x{rid:02x} {e.__class__.__name__}")
                continue
            if data[0] == rid and any(data[1:]):
                return data, name, log
            log.append(f"{name}: empty/echoed reply")
        return None

    for name, payload in (
        ("A0/01", [0xA0, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00]),
        ("A0/00", [0xA0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
    ):
        got = _try(name, payload)
        if got:
            return got
    if time.time() < deadline_all:
        try:
            data = hid.get_feature(rid, size)
            if data[0] == rid and any(data[1:]):
                return data, "bare-GET", log
        except Exception as e:
            log.append(f"bare-GET: {e.__class__.__name__}")
    return None, None, log


def model_snapshot(hid, seconds=6):
    snap = {"model": None, "battery": None, "charging": None, "heartbeats": 0}
    for ev in hid.events(seconds):
        snap["heartbeats"] += 1
        snap["model"] = ev["model"]
        if ev["evt"] == 0x40:
            snap["battery"] = ev["v1"] if ev["v1"] <= 100 else ev["v1"] // 10
            snap["charging"] = ev["v0"] in (2, 3)
        if snap["heartbeats"] >= 3:
            break
    return snap


def dpi_from_block(block, layout):
    """Decode stages. Bounds-checked: a short or truncated read must not raise."""
    out = []
    n = len(block)

    def at(i):
        return block[i] if i < n else 0

    if layout == "x3":
        for i in range(7):
            low, high = at(8 + i), at(16 + i)
            if low == 0 and high == 0:
                continue
            out.append((i + 1, ((low | (high << 8)) + 1) * 50))
    elif layout == "x11":
        for i in range(8):
            c, f = at(8 + i), at(16 + i)
            if c == 0:
                continue
            high_bit = (at(6) >> i) & 1
            dpi = round(c * 42.55 * (2 ** (f + high_bit)))
            out.append((i + 1, int(round(dpi / 50) * 50)))
    return out


def describe(dev):
    """Human-readable one-liner for a device dict."""
    if dev["backend"] == "sim":
        return "simulated device (SHARK_SIM=1)"
    return (f"{dev['node']} · {dev['name']} · {dev.get('transport', '?')} "
            f"pid 0x{dev['pid']:04x}")


# ----------------------------------------------------------------- writes
def wire_checksum(buf, end):
    """Big-endian 16-bit sum of bytes[3:end] - the checksum the mouse expects."""
    s = sum(buf[3:end]) & 0xFFFF
    return s >> 8, s & 0xFF


def encode_dpi_x3(stages, active=1, colors=None):
    """52-byte report 0x04 for the X3/X6 layout. dpi = (u16 + 1) * 50."""
    buf = bytearray(52)
    buf[0], buf[1], buf[2] = 0x04, 52, 0x01
    mask = 0
    for i, dpi in enumerate(stages[:7]):
        raw = max(0, min(0xFFFF, int(dpi) // 50 - 1))
        buf[8 + i] = raw & 0xFF
        buf[16 + i] = (raw >> 8) & 0xFF
        mask |= 1 << i
    buf[5] = mask
    buf[24] = max(1, min(8, int(active)))
    cols = colors or [(255, 0, 0), (0, 255, 0), (0, 128, 255), (255, 255, 0),
                      (0, 255, 255), (255, 64, 0), (255, 255, 255)]
    for i, c in enumerate(cols[:8]):
        r, g, b = _rgb(c)
        buf[25 + i * 3:28 + i * 3] = bytes((r, g, b))
    hi, lo = wire_checksum(buf, 50)
    buf[50], buf[51] = hi, lo
    return bytes(buf)


def _rgb(c):
    if isinstance(c, str):
        c = c.lstrip("#")
        return int(c[0:2], 16), int(c[2:4], 16), int(c[4:6], 16)
    return tuple(c)[:3]


def encode_dpi_x11(stages, active=1):
    """56-byte report 0x04 for the X11 family (slider n, code = round(50n/42.55))."""
    buf = bytearray(56)
    buf[0], buf[1], buf[2] = 0x04, 56, 0x01
    mask, high = 0, 0
    for i, dpi in enumerate(stages[:8]):
        n = int(dpi) // 50 if int(dpi) <= 10000 else 100 + int(dpi) // 100
        c = min(255, max(1, round(n * 50 / 42.55)))
        f = 1 if n > 200 else 0
        buf[8 + i] = c
        buf[16 + i] = f
        if n >= 221:
            high |= 1 << i
        mask |= 1 << i
    buf[5], buf[6], buf[7] = mask, high, high
    buf[24] = max(1, min(8, int(active)))
    buf[49] = 0x02
    hi, lo = wire_checksum(buf, 50)
    buf[50], buf[51] = hi, lo
    return bytes(buf)


def encode_polling(hz):
    """9-byte report 0x06: code at [3], complement at [4]."""
    code = POLL_CODES_INV.get(int(hz))
    if code is None:
        raise RuntimeError(f"unsupported polling rate {hz}; pick one of "
                           f"{sorted(POLL_CODES_INV)} Hz")
    buf = bytearray(9)
    buf[0], buf[1], buf[2] = 0x06, 9, 0x01
    buf[3] = code
    buf[4] = (~code) & 0xFF
    return bytes(buf)


def write_block(hid, block, wait=2.5):
    """Send a config block and wait for the mouse's ack (event 0x50, v0 == 0).

    Returns (acked: bool, seen: list of event dicts). A write that is not acked
    is NOT reported as success - the mouse tells us, we just listen.
    """
    hid.set_feature(block)
    seen = []
    for ev in hid.events(wait):
        seen.append(ev)
        if ev["evt"] == 0x50 and ev["v0"] == 0:
            return True, seen
    return False, seen


def write_dpi(hid, layout, stages, active=1, colors=None):
    if layout == "x3":
        block = encode_dpi_x3(stages, active, colors)
    elif layout == "x11":
        block = encode_dpi_x11(stages, active)
    else:
        raise RuntimeError(f"no DPI encoder for layout {layout!r}")
    acked, seen = write_block(hid, block)
    return acked, block, seen


def write_polling(hid, hz):
    block = encode_polling(hz)
    acked, seen = write_block(hid, block)
    return acked, block, seen


def backup(hid, path):
    """Dump every readable block to JSON so it can be restored later."""
    import json
    out = {"tool": "sharkctl", "when": time.strftime("%Y-%m-%dT%H:%M:%S"), "blocks": {}}
    for rid, size, name in ((0x0B, 8, "info"), (0x06, 9, "polling"),
                            (0x05, 13, "lighting"), (0x04, 56, "dpi")):
        data, strat, _log = read_block(hid, rid, size)
        if data:
            out["blocks"][f"0x{rid:02x}"] = {"name": name, "hex": data.hex(),
                                             "strategy": strat}
    with open(path, "w") as fh:
        json.dump(out, fh, indent=2)
    return out


def restore(hid, path, force=False):
    """Write dumped blocks back. Round-trips raw bytes: no layout knowledge needed."""
    import json
    with open(path) as fh:
        data = json.load(fh)
    results = []
    for rid_hex, item in data.get("blocks", {}).items():
        block = bytes.fromhex(item["hex"])
        acked, seen = write_block(hid, block)
        results.append((rid_hex, item.get("name", ""), acked, len(seen)))
    return results


# ----------------------------------------------------------------- smart ID
# The model id arrives from the device; the *layout* used to be a hardcoded
# table. Now the tool learns it: catalog first, then probe the device with both
# candidate block lengths and keep the one whose checksum and decoded values
# actually validate. A learned result is remembered per model id.
CATALOG_FILES = [
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "models.json"),
    os.path.join(os.path.expanduser("~"), ".config", "sharkctl", "models.json"),
]


def load_catalog():
    import json
    cat = {}
    for path in CATALOG_FILES:
        try:
            with open(path) as fh:
                cat.update(json.load(fh))
        except (OSError, ValueError):
            continue
    return cat


def save_learned(model, layout, note=""):
    """Remember a probed layout in the user catalog (~/.config/sharkctl)."""
    import json
    path = CATALOG_FILES[1]
    os.makedirs(os.path.dirname(path), exist_ok=True)
    try:
        with open(path) as fh:
            cat = json.load(fh)
    except (OSError, ValueError):
        cat = {}
    key = f"0x{model:02x}"
    entry = cat.get(key) or {}
    entry.update({"layout": layout, "source": "probed", "note": note,
                  "learned": time.strftime("%Y-%m-%dT%H:%M:%S")})
    entry.setdefault("name", MODELS.get(model, f"model 0x{model:02x}"))
    cat[key] = entry
    with open(path, "w") as fh:
        json.dump(cat, fh, indent=2, sort_keys=True)
    return path


def validate_dpi_block(data, layout):
    """Score how well `data` reads as a report 0x04 in `layout` (0..5).

    The checksum is the real signal: a wrong interpretation of a 52-byte block
    as 56 (or vice versa) almost never satisfies it *and* decodes to sane DPIs.
    """
    n = LAYOUT_LEN.get(layout)
    notes = []
    if n is None or len(data) < n:
        return 0, ["short read"]
    if data[0] != 0x04:
        return 0, [f"report id 0x{data[0]:02x} != 0x04"]
    score = 0
    if data[1] != n:
        # the device states its own block length; a mismatch is disqualifying,
        # not merely a deduction (the checksum region is identical for both
        # layouts, so without this an X3 block "passes" as X11)
        return 0, [f"length byte {data[1]} != {n}"]
    score += 1
    s = sum(data[3:50]) & 0xFFFF
    if data[50] == (s >> 8) and data[51] == (s & 0xFF):
        score += 2
        notes.append("checksum ok")
    else:
        notes.append("checksum mismatch")
    stages = dpi_from_block(data, layout)
    plausible = bool(stages) and len(stages) <= 8 and all(
        50 <= d <= 30000 for _s, d in stages)
    if plausible:
        score += 2
        notes.append("stages " + ",".join(str(d) for _s, d in stages))
    else:
        notes.append("implausible stages")
    if layout == "x11" and data[49] == 0x02:
        score += 1
        notes.append("x11 terminator 0x02")
    return score, notes


def detect_layout(hid, model=None, budget=8.0):
    """Probe the device for report 0x04 at every candidate length and score it."""
    results = []
    for layout in ("x3", "x11"):
        data, strategy, _log = read_block(
            hid, 0x04, LAYOUT_LEN[layout], budget=budget)
        if not data:
            results.append((0, layout, None, None, ["no answer"]))
            continue
        score, notes = validate_dpi_block(data, layout)
        results.append((score, layout, data, strategy, notes))
    results.sort(key=lambda r: -r[0])
    best = results[0] if results else (0, None, None, None, [])
    return (best[1] if best[0] >= 4 else None), best[2], results


def resolve_layout(hid, model=None, budget=8.0):
    """Catalog -> probe. Returns (layout|None, source, detail)."""
    if model is None:
        model = model_snapshot(hid, 4)["model"]
    if model is None:
        return None, "no model id", {}
    entry = load_catalog().get(f"0x{model:02x}") or {}
    if entry.get("layout"):
        return entry["layout"], "catalog", entry
    layout, _data, results = detect_layout(hid, model, budget=budget)
    detail = {"scores": [(r[0], r[1], r[4]) for r in results]}
    if layout:
        path = save_learned(model, layout, note="auto-detected by checksum")
        detail["saved"] = path
        return layout, "probed", detail
    return None, "unknown", detail


def model_report(hid, model=None):
    """Everything the tool can say about this model without being told anything."""
    if model is None:
        snap = model_snapshot(hid, 5)
        model = snap["model"]
    entry = load_catalog().get(f"0x{model:02x}") if model is not None else None
    out = {"model": model,
           "name": (entry or {}).get("name") or (MODELS.get(model) if model is not None else None),
           "catalog": entry or {},
           "layout": None, "source": "unknown", "detail": {}}
    if model is None:
        return out
    layout, source, detail = resolve_layout(hid, model)
    out.update(layout=layout, source=source, detail=detail)
    return out


