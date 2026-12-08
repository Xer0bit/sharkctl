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

DEVICE_IDS = {
    (0x1D57, 0xFA60): "2.4G dongle",
    (0x1D57, 0xFA61): "USB cable",
}

MODELS = {
    0x55: "X11", 0x07: "X11SE", 0xBE: "X11PRO", 0x10: "unknown (this unit)",
}
LAYOUT_LEN = {"x3": 52, "x11": 56}
MODEL_LAYOUT = {0x55: "x11", 0x07: "x11", 0xBE: "x11"}
POLL_CODES = {0x08: 125, 0x04: 250, 0x02: 500, 0x01: 1000}
POLL_CODES_INV = {v: k for k, v in POLL_CODES.items()}
EVT = {0x10: "dpi stage changed", 0x20: "polling changed", 0x40: "battery",
       0x50: "write ack", 0x60: "battery ticks", 0x70: "lighting", 0x80: "profile"}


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
    base_dir = "/sys/class/hidraw"
    if not os.path.isdir(base_dir):
        return out
    for n in sorted(os.listdir(base_dir)):
        base = f"{base_dir}/{n}"
        try:
            uev = open(f"{base}/device/uevent").read()
        except OSError:
            continue
        m = re.search(r"HID_ID=0003:([0-9A-F]{8}):([0-9A-F]{8})", uev)
        if not m:
            continue
        vid, pid = int(m.group(1), 16), int(m.group(2), 16)
        name = re.search(r"HID_NAME=(.*)", uev)
        phys = re.search(r"input(\d+)", uev)
        try:
            pages = _feature_pages(open(f"{base}/device/report_descriptor", "rb").read())
        except OSError:
            pages = set()
        out.append({"backend": "linux", "node": f"/dev/{n}", "vid": vid, "pid": pid,
                    "iface": int(phys.group(1)) if phys else -1,
                    "name": (name.group(1).strip() if name else "?"),
                    "feature_pages": pages})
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
        self.model = 0x10
        self.battery = 87
        self.charging = False
        self.polling = 1000
        self.stages = [800, 1600, 2400, 3200, 6400]
        self.active = 2
        self._t0 = time.time()

    def get_feature(self, rid, size):
        data = bytearray(size)
        data[0] = rid
        if rid == 0x06:
            data[3] = POLL_CODES_INV[self.polling]
        elif rid == 0x04:
            for i, dpi in enumerate(self.stages[:7]):
                raw = dpi // 50 - 1
                data[8 + i] = raw & 0xFF
                data[16 + i] = (raw >> 8) & 0xFF
            data[24] = self.active
            cols = [(255, 0, 0), (0, 255, 0), (0, 128, 255), (255, 255, 0),
                    (0, 255, 255)]
            for i, (r, g, b) in enumerate(cols):
                data[25 + i * 3:28 + i * 3] = bytes((r, g, b))
        elif rid == 0x0B:
            data[1:4] = bytes((0x01, 0x12, 0x00))
        elif rid == 0xA0:
            data[1] = 0x01                       # ready
        return bytes(data)

    def set_feature(self, data):
        if data[0] == 0xA0:
            return bytes(data)
        if data[0] == 0x06 and len(data) > 3:
            self.polling = POLL_CODES.get(data[3], self.polling)
        return bytes(data)

    def events(self, seconds):
        end = time.time() + seconds
        while time.time() < end:
            time.sleep(0.5)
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
        return [d for d in linux_nodes() if (d["vid"], d["pid"]) in DEVICE_IDS]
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
            if (d["pid"] or 0) in (0xFA60, 0xFA61):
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
        return sorted(cfg, key=lambda d: d["iface"])[0]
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
    out = []
    if layout == "x3":
        for i in range(7):
            low, high = block[8 + i], block[16 + i]
            if low == 0 and high == 0:
                continue
            out.append((i + 1, ((low | (high << 8)) + 1) * 50))
    elif layout == "x11":
        for i in range(8):
            c, f = block[8 + i], block[16 + i]
            if c == 0:
                continue
            high_bit = (block[6] >> i) & 1
            dpi = round(c * 42.55 * (2 ** (f + high_bit)))
            out.append((i + 1, int(round(dpi / 50) * 50)))
    return out


def describe(dev):
    """Human-readable one-liner for a device dict."""
    if dev["backend"] == "sim":
        return "simulated device (SHARK_SIM=1)"
    return f"{dev['node']} · {dev['name']} · pid 0x{dev['pid']:04x}"
