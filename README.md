# sharkctl

**Configure Attack Shark mice on Linux and macOS.** DPI stages, polling rate, lighting, sleep timers and battery — over raw HID feature reports. No vendor app, no Windows, no pip install.

```bash
sharkctl info      # model, battery, layout
sharkui            # browser UI -> http://127.0.0.1:8765
```

![sharkui light](docs/ui.png)

<sub>Light and dark follow the system appearance · `?theme=dark` · `?view=controls` for deep links</sub>

![sharkui dark](docs/ui-dark.png)

The vendor's configurator (`AttackShark.exe`) is Windows-only. The mouse already works as a mouse on Linux and macOS — the kernel HID driver handles that. What's missing is the *configuration* channel, and that is what this project speaks. Settings are stored in the mouse's flash, so nothing has to keep running afterwards.

**Controls:** DPI stages (per-stage colour where the firmware supports it), polling rate, profile backup/restore, and a raw block editor for anything not yet decoded. Every write is checksummed, acked by the device, and read back.

---

## Status — read this before installing

This is an honest matrix. Nothing here claims a feature it cannot deliver.

| Model | id | Read | Write DPI / polling | Notes |
|---|---|---|---|---|
| X3 / X6 | varies | ✅ | ✅ layout implemented | 52-byte report `0x04`, `dpi = (u16+1)*50` |
| X11 / X11SE / X11PRO | `0x55` / `0x07` / `0xBE` | ✅ | ✅ layout implemented | 56-byte report `0x04`, slider-encoded DPI |
| **Unknown ids (e.g. `0x10`)** | — | ✅ raw bytes | ❌ **refused by design** | model outside the documented protocol family |

**A note on model `0x10`.** The development unit reports model id `0x10`, which is not in the documented protocol family. Its config blocks do not answer the `0xA0` handshake, so this tool stays **read-only** for it and prints why. Writing a guessed layout would silently scramble every stored DPI stage — a greyed-out control that explains itself beats a working-looking toggle that corrupts your settings. If you own a `0x10` unit that answers after a full charge, see [Adding a model](#adding-a-model) and send a capture.

## Install

Requires Python 3.9+. Nothing else.

```bash
git clone https://github.com/Xer0bit/sharkctl.git
cd sharkctl
./install.sh
```

The installer copies the modules to `~/.local/bin`, creates the `sharkctl` / `sharkui` commands, and on Linux installs a udev rule so the device is reachable without root:

```bash
sudo sh install.sh          # once, for the udev rule only — Linux; skip on macOS
```

Verify without any hardware:

```bash
sharkctl selftest
# 1. enumerate ..... ok
# 2. battery ....... 87%  model 0x10
# 3. polling block . [A0/01] 06 00 00 01 00 00 00 00 00
# 4. dpi decode .... 1:800, 2:1600, 3:2400, 4:3200, 5:6400
# SELFTEST PASS
```

## Usage

### UI

```bash
sharkui                 # server + opens your browser
sharkui --no-browser    # just serve
SHARK_SIM=1 sharkui     # UI with a simulated mouse, no hardware
```

A single stdlib process serving one page on `127.0.0.1`. Same markup on both platforms — deliberately not Tk, because **macOS system Python ships without tkinter** and a config tool must open with zero installs.

### CLI

```bash
sharkctl identify              # model id, layout, and how it was determined
sharkctl info                  # model id, battery, charging state, layout
sharkctl battery               # one line, scriptable
sharkctl monitor               # live decoded events
sharkctl read                  # attempt every handshake, dump raw block bytes
sharkctl dpi --stages 800,1600,3200 --active 2      # write DPI stages
sharkctl dpi --stages 400,1200 --colors '#ff0000,#00ff00'
sharkctl polling 1000          # 125 / 250 / 500 / 1000 Hz
sharkctl backup ~/mouse.json   # dump every readable block
sharkctl restore ~/mouse.json  # write them back
sharkctl write --hex "04 34 01 ..." --force         # raw block, your bytes
sharkctl diagnose              # devices, backends, interface table, attempt log
sharkctl udev                  # print the Linux udev rule
sharkctl web --port 9000       # browser UI, custom port
sharkctl selftest              # simulator smoke test
```

`-d NODE` picks a device, `-w SECS` sets the listen window. Exit codes: `0` ok, `1` error, `2` no device — so scripts can branch on capability instead of guessing.

### Writes are acknowledged, not assumed

Every control writes a checksummed block, then **waits for the mouse's own ack** (input event `0x50`, `v0 == 0`) and re-reads the block to show what landed:

```console
$ sharkctl dpi --stages 400,1200,2600,4800 --active 3
layout   : x11   model 0x55
block    : 04 38 01 00 00 0f 00 00 09 1c 3d 71 ...
ack      : yes   events seen: 1
readback : 1:400, 2:1200, 3:2600, 4:4800
```

No ack means no claim of success — the command exits `1` and says `NO ACK (not applied)`. `backup`/`restore` round-trip raw bytes, so they work even on a model whose layout nobody has decoded: restore writes back exactly what the device gave you.

## It identifies the mouse itself

Nothing is hardcoded per model. `sharkctl identify` reads the **model id** from the
device's input report (`03 <model> …`), checks the catalog (`models.json`), and if
the model is unknown **probes the device**: it asks for report `0x04` at both
candidate lengths and scores each reading on

- the length byte the device itself reports — a mismatch is *disqualifying*, not a deduction
- the 16-bit checksum over bytes 3–49
- whether the decoded DPI stages are plausible (50–30000, 1–8 stages)
- the X11 terminator byte `0x02`

The interpretation that validates is used, and remembered in
`~/.config/sharkctl/models.json`, so the next run needs no probing:

```console
$ sharkctl identify
model id  : 0x10
layout    : x3  (from probed)
  x3   score 5/5  checksum ok; stages 800,1600,2400,3200,6400
  x11  score 0/5  length byte 52 != 56
learned   : saved to ~/.config/sharkctl/models.json
```

If nothing validates, the tool stays **read-only** and says so. A wrong DPI block
overwrites every stage at once — proving the layout matters more than guessing it.

## Run it on macOS

Same code, different transport — IOKit instead of Linux `hidraw`. Nothing needs
installing beyond Python; no Tk, no kernel extension, no daemon.
Full guide and troubleshooting: **[docs/MACOS.md](docs/MACOS.md)**.

```bash
git clone https://github.com/Xer0bit/sharkctl.git
cd sharkctl
./install.sh
echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.zshrc && source ~/.zshrc
```

Then the one step that decides whether it works at all:

> **System Settings → Privacy & Security → Input Monitoring** → add your terminal
> **and** `/usr/bin/python3` → **quit and reopen the terminal**.
> The permission is read at process start, so a granted-but-unrestarted terminal,
> or a stale entry left behind by a Python upgrade, both look exactly like
> "no device found".

```bash
sharkctl selftest     # runs with no hardware at all
sharkctl identify     # finds the mouse and works out its layout
sharkui               # → http://127.0.0.1:8765
```

Optional but better: `python3 -m pip install hidapi` — IOKit covers feature
reports, but live *input* heartbeats (battery, DPI-stage changes) need it.

| | Linux | macOS |
|---|---|---|
| Transport | `/dev/hidraw*` + `HIDIOCGFEATURE` ioctls | IOKit `IOHIDManager` (ctypes) or hidapi |
| Permission | udev rule, `TAG+="uaccess"` | Input Monitoring, per app |
| Root needed | no | no |
| Autostart | `systemctl --user enable sharkui` | Login Item, or `sharkui-run` |
| Live input events | always | needs `hidapi` |

## How it works

The receiver enumerates as **`1d57:fa60`** (dongle) or **`1d57:fa61`** (cable) and exposes four HID interfaces. Only one carries the config channel:

| Interface | Role |
|---|---|
| 0 | keyboard |
| 1 | mouse |
| **2** | **configuration** — FEATURE reports on usage page `0x0B` |
| 3 | keyboard |

### Finding the config interface

Don't trust the collection's primary page — it is usually `0x01` (Generic Desktop) on every interface. Parse each `report_descriptor` and collect the usage pages that carry **FEATURE main items**:

```python
if typ == 0 and tag == 11:      # FEATURE
    pages.add(current_usage_page)
```

Whichever node has `0x0B` in that set is the config channel.

### Report sizes come from the descriptor

`Report Count × Report Size` is the **payload** size, *excluding* the report ID byte. On this receiver:

| Report | Payload | Wire bytes (`+id`) | Contents |
|---|---|---|---|
| `0x04` | 51 | 52 | DPI stages, colours, active stage |
| `0x05` | 12 | 13 | lighting, sleep, debounce |
| `0x06` | 8 | 9 | polling rate |
| `0x0b` | 7 | 8 | info / version |
| `0xa0` | 7 | 8 | read handshake |

Pass `payload + 1` to the ioctl with `buf[0] = report_id`. One byte off returns `EPIPE` and looks like a dead device.

### Packets

Write block:

```
[id, total_len, 0x01, payload…, csum_hi, csum_lo, 0…]
csum = sum(bytes[3 : n-1]) & 0xffff        # big-endian
```

Read block:

```
SET_FEATURE 0xA0  [a0 00 01 00 00 00 00 00]
poll GET_FEATURE 0xA0   until byte1 == 0x01   (the device is ready)
GET_FEATURE <id>        -> byte0 must equal <id>, and any(byte1..) must be true
```

That last condition matters: an all-zero or echoed reply is **not** a setting, it's a dead channel. Rejecting it is the difference between a tool that works and one that writes garbage.

### Events

Input report `0x03` on the usage-page-`0x0A` collection:

```
03 <model> <evt> <v0> <v1>

evt 0x10  active DPI stage changed      v0 = stage 1..8
evt 0x20  polling rate changed
evt 0x40  battery heartbeat             v0: 1 on battery, 3 charging | v1: percent
evt 0x50  write ack                     v0 == 0 means success
evt 0x60  battery ticks
evt 0x70  lighting mode changed
evt 0x80  profile re-saved
```

Heartbeats are also the cheapest liveness proof: present means awake, silent means asleep or off.

### Bluetooth mode

The same mouse exposes three transports, and they are **not** equivalent:

| Mode | Vendor:product | Transport | Configuration channel |
|---|---|---|---|
| 2.4G dongle | `1d57:fa60` | USB | yes — interface 2, usage page `0x0B` |
| USB cable | `1d57:fa61` | USB | yes — same protocol, no radio in the way |
| Bluetooth | `1d57:0055` | BR/EDR | **firmware-dependent** |

Detection is vendor-wide, so all three are found automatically — the enumerator
reads the HID bus rather than assuming USB (`bus 0003`), which is what used to
hide Bluetooth devices (`bus 0005`). If both the dongle and a Bluetooth link are
up, the USB configuration interface wins.

**The honest part:** on many of these mice the Bluetooth profile is input-only —
no interface exposes feature reports on usage page `0x0B`, so there is nothing to
write to. `sharkctl diagnose` says so explicitly:

```
  /dev/hidraw3   bluetooth pid=0x0055 iface=-1 feature_pages=-
  ! no interface exposes feature reports on usage page 0x0B — that is the
    configuration channel.
    Bluetooth mode on many of these mice is audio/input only; configure over the
    2.4G dongle or the USB cable.
```

Battery reading may still work over Bluetooth when the device answers input
report `0x03`; DPI, polling and lighting generally do not. That is the firmware,
not the tool.

## Platform backends

| Backend | Platform | Mechanism |
|---|---|---|
| `LinuxBackend` | Linux | `/dev/hidraw*` + `HIDIOCGFEATURE` / `HIDIOCSFEATURE` ioctls |
| `MacBackend` | macOS | IOKit `IOHIDManager` / `IOHIDDeviceGetReport` / `IOHIDDeviceSetReport` via **ctypes** — zero dependencies |
| `hid` module | macOS | hidapi, preferred when installed (also delivers input reports) |
| `SimBackend` | any | `SHARK_SIM=1` — full UI and selftest with no hardware |

All four sit behind one API, so the CLI and UI never branch on platform.

### macOS

1. `python3` from Xcode CLT, Homebrew or python.org. **Tk not required.**
2. **System Settings → Privacy & Security → Input Monitoring** must include your terminal. Without it `IOHIDDeviceOpen` fails and the tool reports *no device* — a permission, not a bug.
3. Optional: `python3 -m pip install hidapi`. IOKit handles feature reports; live *input* heartbeats need a run-loop callback that the pure-ctypes path doesn't set up, and hidapi provides them.
4. `~/.local/bin` isn't on macOS's default `PATH` — add it in `~/.zshrc`.

## Troubleshooting

| Symptom | Cause |
|---|---|
| `permission denied` on `/dev/hidrawN` | udev rule missing — `sudo sh install.sh` |
| Blocks all `no answer`, heartbeats present | device, not code: charge it, or the model id is undocumented |
| Battery shows 1–10 % and nothing configures | several firmwares refuse config while nearly flat — charge fully first |
| `no device` on macOS | Input Monitoring permission |
| `EPIPE` on the first write, then success | normal: usbhid closes the control pipe after a failed transfer; the tool reopens and retries |
| Bluetooth mouse not found | the enumerator now accepts bus `0005` (Bluetooth) and any product id from vendor `1d57`; if it still misses, run `sharkctl diagnose` and check the transport column |
| Bluetooth found but nothing configures | input-only BT profile — configure over the dongle or cable |
| `sharkui did not answer on http://127.0.0.1:8765/` | the launcher prints the log path; it tries 8765 → 8766 → 8767. Run `python3 ~/.local/bin/sharkweb.py --no-browser --port 8765` in the foreground for the real error. On macOS this was `setsid`, which does not exist there — fixed in 1.1.0 |
| `read` seems to hang | a failed control transfer blocks ~5 s in the kernel; the probe is time-boxed to 12 s per block by design |

Run `sharkctl diagnose` first — it prints the interface table, the selected node, heartbeat count and every handshake attempt with its reason.

## Adding a model

1. Charge to 100 %, keep the mouse awake, then capture raw blocks:
   ```bash
   sharkctl read
   ```
2. Change one setting at a time in the official Windows app (one DPI stage, then polling) and diff the bytes to find which field moved.
3. Add it to `sharkcore.py`:
   ```python
   MODELS[0x10] = "your model"
   MODEL_LAYOUT[0x10] = "x3"        # or "x11", or write a new layout function
   LAYOUT_LEN["x3"] = <wire length from the descriptor>
   ```
4. Still silent? Capture the vendor app's traffic with usbmon + Wireshark (or `chrome://usb-internals` against a web configurator), then map the payload byte by byte.

Only then should `MODEL_LAYOUT` gain an entry. A wrong DPI block corrupts every stage at once.

## What this does not do

- No firmware / DFU flashing — that is how a config tool becomes a paperweight.
- No macro upload.
- No writes to a model whose layout is unverified.
- No telemetry, no network calls. The UI binds to `127.0.0.1` only.

## Credits

The protocol was reverse-engineered by others; this project applies it across platforms and refuses to guess beyond it:

- [`AlternativeLua/attack-shark-x3-driver`](https://github.com/AlternativeLua/attack-shark-x3-driver) — X3 block layouts, handshake, event codes
- [`MiguelSanzBr/attackshark-x11-linux`](https://github.com/MiguelSanzBr/attackshark-x11-linux) — X11 `docs/PROTOCOL.md`, the most detailed write-up
- [`blak0p/attack-shark-linux`](https://github.com/blak0p/attack-shark-linux) — X6 dongle/cable ids, 56-byte config report

No code or artwork from the vendor's application is included.

## License

MIT — see [LICENSE](LICENSE). Not affiliated with Attack Shark. Use at your own risk; the write path is gated for a reason.
