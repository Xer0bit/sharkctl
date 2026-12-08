# Running sharkctl on macOS

Everything works on macOS — battery, model detection, DPI, polling, backup/restore,
the browser UI. The transport is different (IOKit instead of Linux `hidraw`), and
macOS has one permission that will bite you if you skip it.

There is no vendor software needed, no daemon, no kernel extension, and no `pip
install` required for the basics.

---

## 1. What you need

| | |
|---|---|
| Python | 3.9 or newer — Xcode Command Line Tools, Homebrew, or [python.org](https://www.python.org/downloads/macos/) |
| Mouse | connected by its **2.4G dongle** (`1d57:fa60`) or **USB cable** (`1d57:fa61`) |
| Tk / Qt | **not needed** — the UI is a page in your browser |

Check Python:

```bash
python3 -V          # 3.9+ expected
xcrun --find python3 2>/dev/null || echo "using Homebrew/system python"
```

> Apple silicon: use an arm64 Python (`python3 -c "import platform;print(platform.machine())"` → `arm64`).
> Mixing an arm64 interpreter with x86_64 packages is the usual cause of "module not found" later.

## 2. Install

```bash
git clone https://github.com/Xer0bit/sharkctl.git
cd sharkctl
./install.sh
```

That copies the modules to `~/.local/bin` and creates three commands:

| command | what it does |
|---|---|
| `sharkctl` | CLI |
| `sharkui` | local server for the UI |
| `sharkui-run` | starts the UI if needed, then opens your browser |

Add the directory to your `PATH` (macOS does not include it by default):

```bash
echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.zshrc
source ~/.zshrc
```

## 3. Grant Input Monitoring — the step everyone misses

macOS blocks direct HID access until you allow it. **Without this, the tool reports
"no device" even though the mouse is plugged in.**

1. Open **System Settings → Privacy & Security → Input Monitoring**
2. Click **+**, press <kbd>⌘</kbd><kbd>⇧</kbd><kbd>G</kbd>, and add your terminal app
   — Terminal, iTerm2, Ghostty, or VS Code, whichever you run `sharkctl` from.
   Add `/usr/bin/python3` (or your Homebrew `python3`) as well if the terminal alone
   is not enough.
3. **Quit and reopen the terminal** — the permission is read at process start, not
   on the fly.
4. Verify:

```bash
sharkctl selftest      # works with no hardware at all
sharkctl identify      # should now find the device
```

On macOS 14+ you may also see a prompt asking for **Input Monitoring** the first
time; accept it. If the list shows your terminal but it still fails, toggle it off
and on again — a stale TCC entry after a Python upgrade is common, and it looks
exactly like a missing device.

## 4. See what macOS thinks is connected

```bash
system_profiler SPUSBDataType | grep -A6 -i "attack\|2.4G"
```

Or find the ids directly:

```bash
python3 - <<'EOF'
import hid   # only if you installed hidapi (optional)
for d in hid.enumerate(0x1d57, 0):
    print(hex(d['product_id']), d.get('product_string'), 'usage', hex(d.get('usage_page') or 0))
EOF
```

`0xfa60` = dongle, `0xfa61` = cable. Both are supported.

## 5. Bluetooth mode

Pair the mouse with macOS first, outside this tool:

1. Put the mouse in Bluetooth mode — usually **hold the mode/pairing button ~3 s**
   until the LED flashes fast.
2. **System Settings → Bluetooth** → pair **ATTACK SHARK …** (product id `0x0055`).
3. `sharkctl diagnose` should now list it with transport `bluetooth`:

```
  mac:…   ATTACK SHARK X11   bluetooth   pid=0x0055
```

**Expect partial function.** Over Bluetooth many of these mice expose an
input-only profile: no feature reports on usage page `0x0B`, so there is no
configuration channel — no DPI, polling or lighting. Battery may still read if
the device sends input report `0x03`. Use the 2.4G dongle or the USB cable to
configure, and Bluetooth for daily use if you prefer.

If the mouse does not appear in System Settings at all, that is a pairing problem
rather than a tool problem: remove the old pairing on both sides, toggle the
mouse back into 2.4G and then to BT, and retry. macOS will not show a device that
is paired to another host and currently connected there.

## 6. Run it

### The UI
```bash
sharkui            # serves http://127.0.0.1:8765 and opens it
sharkui --no-browser
sharkui-run        # start it in the background if needed, then open the tab
```

`sharkui-run` is the launcher: it reuses a server that is already up, otherwise
starts one detached (`nohup` — macOS has no `setsid`), waits for `/api/ping`, and
falls back to port **8766** or **8767** if 8765 is taken by something that does not
answer. If it cannot find any port it prints the log rather than failing silently.
It stays in the foreground; stop it with <kbd>Ctrl</kbd><kbd>C</kbd>. For a menu-free
quick launch use `sharkui-run`, which starts the server in the background if it
isn't already up and then opens the tab.

### The CLI
```bash
sharkctl identify                 # model id, layout, how it was determined
sharkctl info                     # model, battery, layout
sharkctl battery                  # one line
sharkctl read                     # raw config blocks
sharkctl dpi --stages 800,1600,3200 --active 2
sharkctl polling 1000
sharkctl backup ~/mouse.json
sharkctl monitor                  # live events
```

## 7. It identifies the mouse by itself

You never edit a table. `sharkctl identify` does this:

1. reads the **model id** from the device's input report (`03 <model> …`)
2. looks it up in the catalog (`models.json`, plus anything you have learned)
3. if the model is unknown, **probes the device**: it requests report `0x04` at
   both candidate lengths (52 and 56 bytes) and scores each interpretation on
   - the length byte the device itself reports (a mismatch is disqualifying)
   - the 16-bit checksum over bytes 3–49
   - whether the decoded DPI stages are plausible (50–30000, 1–8 stages)
   - the X11 terminator byte `0x02`
4. keeps the interpretation that validates, and **remembers it** in
   `~/.config/sharkctl/models.json`

```console
$ sharkctl identify
device    : mac:/…
model id  : 0x10
layout    : x3  (from probed)
  x3   score 5/5  checksum ok; stages 800,1600,2400,3200,6400
  x11  score 0/5  length byte 52 != 56
learned   : saved to ~/.config/sharkctl/models.json
```

If nothing validates it stays **read-only** rather than guessing — a wrong DPI
block overwrites every stage at once.

## 8. Optional: better live events

```bash
python3 -m pip install hidapi
```

IOKit handles feature reports fine without it, but live *input* reports (the
battery heartbeat, DPI-stage changes) need a run-loop callback that the plain
ctypes path does not set up. With hidapi installed, `sharkctl monitor` and the UI's
Monitor tab get real-time events. Without it, battery and configuration still work.

## 9. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `no device` | Input Monitoring not granted, or the terminal wasn't restarted after granting |
| `Operation not permitted` | same permission; also check the mouse isn't held by another app (Windows VM, Parallels USB passthrough, vendor app in Wine) |
| Bluetooth paired but tool sees nothing | older build: the enumerator assumed USB (`bus 0003`). Update, then `sharkctl diagnose` — the transport column should say `bluetooth` |
| Device appears, zero heartbeats | mouse switched off or asleep — click it, or it is at very low battery |
| `layout unknown`, blocks silent | device refuses config; charge to 100 % and re-run `sharkctl identify` |
| Battery shows 1–10 % | charge first — several firmwares refuse configuration when nearly flat |
| `sharkui` opens but the page is blank | the server printed an error; run `sharkui --no-browser` in a terminal and read it |
| `sharkui did not answer on http://127.0.0.1:8765/` | read the log it prints (`$TMPDIR/sharkui.log`). The launcher tries 8765 → 8766 → 8767, so check which port actually answers. Run `python3 ~/.local/bin/sharkweb.py --no-browser --port 8765` in the foreground to see the real error |
| `setsid: command not found` | you are running a launcher older than v1.1 — macOS has no `setsid`. `cd sharkctl && git pull && ./install.sh` |
| pip install fails on arm64 | your `python3` and the wheel architectures differ — use one interpreter for both |
| Port 8765 busy | `sharkui --port 8800` |

### Start the UI at login (LaunchAgent)

```bash
mkdir -p ~/Library/LaunchAgents
cat > ~/Library/LaunchAgents/dev.sharkctl.sharkui.plist <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>dev.sharkctl.sharkui</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/bin/env</string><string>python3</string>
    <string>REPLACE_WITH_HOME/.local/bin/sharkweb.py</string>
    <string>--no-browser</string><string>--port</string><string>8765</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardErrorPath</key><string>/tmp/sharkui.log</string>
</dict></plist>
EOF
launchctl load ~/Library/LaunchAgents/dev.sharkctl.sharkui.plist
```
Replace `REPLACE_WITH_HOME` with your home path (`echo $HOME`). Remove with
`launchctl unload …` and delete the file.

## 10. Remove it

```bash
rm -rf ~/.local/bin/shark* ~/.config/sharkctl
# then delete the terminal entry from System Settings → Privacy & Security → Input Monitoring
```

## 11. Differences from Linux

| | Linux | macOS |
|---|---|---|
| Transport | `/dev/hidraw*` + `HIDIOCGFEATURE` ioctls | IOKit `IOHIDManager` (ctypes) or hidapi |
| Permission | udev rule, `TAG+="uaccess"` | Input Monitoring in System Settings |
| Root needed | no | no (permission is per-app, not per-user) |
| Autostart | systemd user unit (`sharkui.service`) | Login Item, or the LaunchAgent below |
| Live input events | always | needs `hidapi` |

Everything above the transport — protocol, checksums, detection, the UI — is the
same code on both platforms.
