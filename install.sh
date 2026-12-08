#!/bin/sh
# sharkctl installer - Linux and macOS. No dependencies beyond python3.
# Safe under sudo: with sudo it installs for the invoking user (SUDO_USER),
# never for root, and only touches the udev rule with privilege.
set -eu

SRC="$(cd "$(dirname "$0")" && pwd)"
PLATFORM="$(uname -s)"
RUNNING_AS_ROOT=0
[ "$(id -u)" = 0 ] && RUNNING_AS_ROOT=1

if [ "$RUNNING_AS_ROOT" = 1 ] && [ -n "${SUDO_USER:-}" ] && [ "${SUDO_USER}" != root ]; then
    TARGET_USER="$SUDO_USER"
elif [ "$RUNNING_AS_ROOT" = 1 ]; then
    TARGET_USER="root"
else
    TARGET_USER="$(id -un)"
fi
if command -v getent >/dev/null 2>&1; then
    TARGET_HOME="$(getent passwd "$TARGET_USER" | cut -d: -f6)"
else
    TARGET_HOME="$(eval echo "~$TARGET_USER")"
fi
PREFIX="${PREFIX:-$TARGET_HOME/.local/bin}"

echo "platform : $PLATFORM"
echo "user     : $TARGET_USER"
echo "install  : $PREFIX"

mkdir -p "$PREFIX"

for f in sharkcore.py sharkctl.py sharkweb.py ui.html models.json VERSION; do
    install -m 644 "$SRC/$f" "$PREFIX/$f"
done
install -m 755 "$SRC/sharkctl.py" "$PREFIX/sharkctl.py"
install -m 755 "$SRC/sharkweb.py" "$PREFIX/sharkweb.py"
install -m 755 "$SRC/launcher.sh" "$PREFIX/sharkui-run"

ln -sf "$PREFIX/sharkctl.py" "$PREFIX/sharkctl"
ln -sf "$PREFIX/sharkweb.py" "$PREFIX/sharkui"
ln -sf "$PREFIX/sharkweb.py" "$PREFIX/sharkweb"

echo "installed: sharkctl, sharkui (browser UI), sharkui-run (launcher)"

if [ "$PLATFORM" = Linux ]; then
    APPDIR="$TARGET_HOME/.local/share/applications"
    mkdir -p "$APPDIR"
    cat > "$APPDIR/sharkui.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=sharkui
GenericName=Mouse Configuration
Comment=Attack Shark mouse configurator (battery, DPI, polling, monitor)
Exec=$PREFIX/sharkui-run
Icon=input-mouse
Terminal=false
Categories=Settings;HardwareSettings;
Keywords=mouse;dpi;polling;attack shark;hidraw;
StartupNotify=true
EOF
    echo "menu     : $APPDIR/sharkui.desktop"
fi

if [ "$PLATFORM" = Linux ]; then
    UNITDIR="$TARGET_HOME/.config/systemd/user"
    mkdir -p "$UNITDIR"
    cat > "$UNITDIR/sharkui.service" <<EOF
[Unit]
Description=sharkui - local UI server for sharkctl
Documentation=file://$TARGET_HOME/.local/share/applications/sharkui.desktop
After=graphical-session.target

[Service]
Type=simple
ExecStart=$PREFIX/sharkweb.py --no-browser --port 8765
Restart=on-failure
RestartSec=3

[Install]
WantedBy=default.target
EOF
    echo "service  : $UNITDIR/sharkui.service (starts on demand)"
    if [ "$RUNNING_AS_ROOT" = 1 ] && [ "$TARGET_USER" != root ]; then
        chown "$TARGET_USER:$TARGET_USER" "$UNITDIR/sharkui.service" 2>/dev/null || true
    fi
    TUID="$(id -u "$TARGET_USER" 2>/dev/null || echo 1000)"
    if [ "$RUNNING_AS_ROOT" = 0 ]; then
        systemctl --user daemon-reload 2>/dev/null || true
    else
        su -l "$TARGET_USER" -c "XDG_RUNTIME_DIR=/run/user/$TUID systemctl --user daemon-reload" \
            >/dev/null 2>&1 || true
    fi
fi

if [ "$PLATFORM" = Linux ] && [ -d /etc/udev/rules.d ] && command -v udevadm >/dev/null 2>&1; then
    RULE=/etc/udev/rules.d/70-sharkctl.rules
    if [ "$RUNNING_AS_ROOT" = 1 ]; then
        printf '%s\n' \
          'SUBSYSTEM=="hidraw", ATTRS{idVendor}=="1d57", ATTRS{idProduct}=="fa60", TAG+="uaccess", MODE="0660"' \
          'SUBSYSTEM=="hidraw", ATTRS{idVendor}=="1d57", ATTRS{idProduct}=="fa61", TAG+="uaccess", MODE="0660"' \
          > "$RULE"
        udevadm control --reload && udevadm trigger --subsystem-match=hidraw
        echo "udev     : rule installed ($RULE)"
    elif [ -f "$RULE" ]; then
        echo "udev     : rule already present"
    else
        echo "udev     : run once with sudo to allow non-root access:"
        echo "           sudo sh $SRC/install.sh"
    fi
fi

if [ "$RUNNING_AS_ROOT" = 1 ] && [ "$TARGET_USER" != root ]; then
    chown -h "$TARGET_USER:$TARGET_USER" "$PREFIX"/shark*.py "$PREFIX"/sharkctl \
          "$PREFIX"/sharkui "$PREFIX"/sharkweb "$PREFIX"/sharkui-run 2>/dev/null || true
    [ -f "$TARGET_HOME/.local/share/applications/sharkui.desktop" ] && \
        chown "$TARGET_USER:$TARGET_USER" \
              "$TARGET_HOME/.local/share/applications/sharkui.desktop" 2>/dev/null || true
fi

# legacy: the first release shipped a Tk app as sharkui.py; the UI is a web
# page now, so a leftover copy would shadow nothing but confuse people.
rm -f "$PREFIX/sharkui.py" 2>/dev/null || true

case "$PLATFORM" in
Darwin)
    echo
    echo "macOS notes:"
    echo "  1. python3 must exist (Xcode CLT, Homebrew, or python.org)."
    echo "     Tk is NOT needed - the UI is a browser page."
    echo "  2. Grant Input Monitoring to your terminal:"
    echo "     System Settings > Privacy & Security > Input Monitoring"
    echo "     Without it, opening the HID device fails and you see 'no device'."
    echo "  3. Optional but better:  python3 -m pip install hidapi"
    echo "     Enables live input events (battery/DPI heartbeats) via IOKit."
    ;;
*)
    [ "$PLATFORM" = Linux ] || echo "unknown platform - simulator works: SHARK_SIM=1 sharkui"
    ;;
esac

case ":$PATH:" in
    *":$PREFIX:"*) ;;
    *) echo "note     : add to PATH ->  export PATH=\"$PREFIX:\$PATH\"" ;;
esac

echo
echo "verify   : sharkctl selftest      (runs on the simulator, no hardware)"
echo "open UI  : sharkui-run            (or the 'sharkui' menu entry)"
echo "read hw  : sharkctl info"
